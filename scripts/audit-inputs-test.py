"""Offline regression tests for conversion inventory receipts."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from audit_inputs import conversion_pages, raw_revision_error


def digest(body):
    return hashlib.sha256(body).hexdigest()


class AuditInputsTest(unittest.TestCase):
    def test_live_pages_keep_first_identity_and_report_cap(self):
        rows = [{"id": i, "revision": 1} for i in range(100)]
        pages = [{"entries": rows}, {"entries": [{"id": 5, "revision": 2}, {"id": 100}]}]
        entries, receipt = conversion_pages(pages.__getitem__)
        self.assertEqual(entries, rows + [{"id": 100}])
        self.assertEqual(receipt["duplicate_ids_ignored"], 1)
        self.assertEqual(receipt["pages_read"], 2)
        self.assertFalse(receipt["page_limit_reached"])
        _, capped = conversion_pages(pages.__getitem__, page_limit=1)
        self.assertTrue(capped["page_limit_reached"])
        _, empty = conversion_pages(lambda _: {"entries": []}, page_limit=1)
        self.assertFalse(empty["page_limit_reached"])
        with self.assertRaises(ValueError):
            conversion_pages(pages.__getitem__, page_limit=0)

    def test_original_and_served_digest_are_separate(self):
        body = b"labeled"
        original = digest(b"original")
        headers = {"X-Raw-SHA256": original, "X-Content-SHA256": digest(body)}
        self.assertIsNone(raw_revision_error(body, headers, original))
        self.assertEqual(raw_revision_error(body, headers, digest(b"new")), "snapshot_changed")
        self.assertEqual(raw_revision_error(b"tampered", headers, original),
                         "snapshot_integrity_failed")
        for header in headers:
            with self.subTest(header=header):
                incomplete = headers.copy()
                del incomplete[header]
                self.assertEqual(raw_revision_error(body, incomplete, original),
                                 "snapshot_unverifiable")
                self.assertEqual(raw_revision_error(body, {**headers, header: "malformed"}, original),
                                 "snapshot_unverifiable")
        self.assertEqual(raw_revision_error(body, headers, None), "snapshot_unverifiable")

    def test_template_audit_uses_checked_response_and_compiler_version(self):
        path = Path(__file__).resolve().with_name("template-audit.py")
        spec = importlib.util.spec_from_file_location("template_audit", path)
        audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(audit)
        original = digest(b"original label")
        body = b"country label"
        entry = {"id": "fixture", "kind": "vless", "hash": original, "available": True,
                 "state": "verified", "code": "ok"}
        plan = {"version": "fixture-template-version", "candidates": [], "code": "fixture"}
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / "report.json"
            args = SimpleNamespace(base="http://fixture.invalid", host="fixture.invalid",
                                   compiler="fixture-compiler", report=str(target), per_family=1)
            for valid in (True, False):
                headers = {"X-Content-SHA256": digest(body)}
                if valid:
                    headers["X-Raw-SHA256"] = original
                def response(request, timeout):
                    data, metadata = {
                        "/api/conversions?page=0": (json.dumps({"entries": [entry]}).encode(), {}),
                        "/output/raw/fixture?preview=1": (body, headers),
                    }[request.selector]
                    stream = io.BytesIO(data)
                    stream.headers = metadata
                    return stream
                result = SimpleNamespace(stdout=json.dumps(plan).encode())
                with self.subTest(valid=valid), mock.patch.object(audit.urllib.request, "urlopen", response), \
                     mock.patch.object(audit.subprocess, "run", return_value=result) as compiler, \
                     contextlib.redirect_stdout(io.StringIO()):
                    audit.run(args)
                    report = json.loads(target.read_text())
                    row, = report["records"]
                    if valid:
                        compiler.assert_called_once()
                        self.assertEqual(compiler.call_args.kwargs["input"], body)
                        self.assertEqual((row["raw_sha256"], row["export_sha256"]), (original, digest(body)))
                        self.assertEqual(report["template"], plan["version"])
                    else:
                        compiler.assert_not_called()
                        self.assertEqual(row["prepare"], "snapshot_unverifiable")
                        self.assertIsNone(report["template"])


if __name__ == "__main__":
    unittest.main()
