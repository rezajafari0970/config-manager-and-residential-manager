#!/usr/bin/env python3
"""Exercise the datacenter exit witnesses without issuing network requests."""
import concurrent.futures
import importlib.util
import ipaddress
import json
import pathlib
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("minimal_health", pathlib.Path(__file__).with_name("minimal-health.py"))
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)

IPV4 = "8.8.8.8"
IPV6 = "2606:4700:4700::1111"
PRIMARY = {"ipify": IPV4, "amazon": IPV4, "ifconfig": IPV6}
DUAL = "https://api64.ipify.org?format=json"
ORIGINAL = {
    "ipify": "https://api.ipify.org?format=json",
    "amazon": "https://checkip.amazonaws.com/",
    "ifconfig": "https://ifconfig.co/ip",
}


class ExitWitnessTests(unittest.TestCase):
    def collect(self, primary, dual_ip=IPV6, failure=None, timeout=11):
        calls = {}

        def curl(args, *, capture_output, timeout, env):
            output = pathlib.Path(args[args.index("--output") + 1])
            _, provider, wave = output.name.split("-")
            key = (provider, int(wave))
            self.assertNotIn(key, calls)
            calls[key] = args[-1]
            self.assertEqual(args[:2], ["/usr/bin/curl", "-q"])
            self.assertEqual(args[args.index("--proxy") + 1], "socks5h://127.0.0.1:10808")
            self.assertEqual(args[args.index("--noproxy") + 1], "")
            self.assertEqual(args[args.index("--proto") + 1], "=https")
            self.assertEqual(args[args.index("--connect-timeout") + 1], "3")
            self.assertEqual(args[args.index("--max-filesize") + 1], "128")
            self.assertEqual(int(args[args.index("--max-time") + 1]), budget)
            self.assertEqual(timeout, budget + 1)
            self.assertTrue(capture_output)
            self.assertEqual(env, {"PATH": "/usr/bin:/usr/sbin"})
            for flag in ("-4", "-6", "-k", "-L", "--ipv4", "--ipv6", "--insecure", "--location", "--resolve"):
                self.assertNotIn(flag, args)

            dual = args[-1] == DUAL
            if dual and failure == "timeout":
                raise subprocess.TimeoutExpired(args[0], timeout)
            value = dual_ip if dual else primary.get(provider)
            if value is None:
                return SimpleNamespace(returncode=28, stdout=b"")
            body = (json.dumps({"ip": value}) if provider == "ipify" else value + "\n").encode("ascii")
            output.write_bytes(body)
            meta = {"http_code": 200, "ssl_verify_result": 0, "size_download": len(body)}
            if dual and failure == "tls":
                meta["ssl_verify_result"] = 1
            return SimpleNamespace(returncode=0, stdout=json.dumps(meta).encode())

        budget = min(7, timeout)
        with tempfile.TemporaryDirectory() as folder, concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            with patch.object(health.subprocess, "run", side_effect=curl):
                receipt = health.exit_proof(pool, folder, timeout)
        return calls, receipt

    def test_guarded_wave_reuses_ipify_slot_and_preserves_receipt_schema(self):
        calls, receipt = self.collect(PRIMARY)
        self.assertEqual(calls, {
            **{(name, 0): url for name, url in ORIGINAL.items()},
            **{(name, 1): DUAL if name == "ipify" else url for name, url in ORIGINAL.items()},
        })
        v4 = "v4" + ipaddress.ip_address(IPV4).packed.hex()
        v6 = "v6" + ipaddress.ip_address(IPV6).packed.hex()
        self.assertEqual(receipt, {
            "network_exit_version": "v4", "network_exit_status": "observed",
            "network_exit_ipify_0": v4, "network_exit_amazon_0": v4, "network_exit_ifconfig_0": v6,
            "network_exit_ipify_1": v6, "network_exit_amazon_1": v4, "network_exit_ifconfig_1": v6,
        })

    def test_other_conflicts_use_the_original_second_wave(self):
        for primary in (
            dict(PRIMARY, amazon="1.1.1.1"),
            dict(PRIMARY, amazon=None),
            dict(PRIMARY, ipify=None),
            dict(PRIMARY, ifconfig="1.1.1.1"),
            dict(PRIMARY, ifconfig="::ffff:1.1.1.1"),
            dict(PRIMARY, ipify=IPV6, amazon=IPV6, ifconfig=IPV4),
            dict(PRIMARY, ifconfig="ff0e::1"),
            dict(PRIMARY, ipify="224.0.0.1", amazon="224.0.0.1"),
        ):
            with self.subTest(primary=primary):
                calls, _ = self.collect(primary, timeout=4)
                self.assertEqual(calls, {(name, wave): url for wave in (0, 1) for name, url in ORIGINAL.items()})

    def test_single_address_keeps_one_wave(self):
        for ifconfig in (IPV4, None, "fd00::1"):
            with self.subTest(ifconfig=ifconfig):
                calls, _ = self.collect(dict(PRIMARY, ifconfig=ifconfig))
                self.assertEqual(calls, {(name, 0): url for name, url in ORIGINAL.items()})

    def test_dual_endpoint_can_return_ipv4(self):
        _, receipt = self.collect(PRIMARY, dual_ip=IPV4)
        self.assertEqual(receipt["network_exit_ipify_1"], receipt["network_exit_ipify_0"])
        self.assertNotEqual(receipt["network_exit_ipify_1"], receipt["network_exit_ifconfig_0"])

    def test_failed_corroboration_never_adds_evidence_or_retries(self):
        for failure in ("tls", "timeout"):
            with self.subTest(failure=failure):
                calls, receipt = self.collect(PRIMARY, failure=failure, timeout=5)
                self.assertEqual(len(calls), 6)
                self.assertNotIn("network_exit_ipify_1", receipt)
                self.assertIn("network_exit_ifconfig_0", receipt)
                self.assertEqual(receipt["network_exit_ipify_0"], receipt["network_exit_amazon_0"])

    def test_cancelled_first_wave_cannot_schedule_a_second_wave(self):
        future = concurrent.futures.Future()
        future.cancel()
        with patch.object(concurrent.futures.Executor, "submit", return_value=future) as submissions:
            with self.assertRaises(concurrent.futures.CancelledError):
                health.exit_proof(concurrent.futures.Executor(), "/unused", 7)
        self.assertEqual(submissions.call_count, 3)


if __name__ == "__main__":
    unittest.main()
