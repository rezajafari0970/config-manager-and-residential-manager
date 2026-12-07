#!/usr/bin/env python3
"""Regression: each Go worker slot maps to one authorized sandbox namespace."""
import importlib.util
import pathlib
import unittest
import contextlib
from unittest import mock
from types import SimpleNamespace

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('probe_one', HERE/'probe-one.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

class SlotContractTests(unittest.TestCase):
    def test_all_worker_slots_including_hex_letters(self):
        self.assertEqual(probe.MAX_SLOT,20)
        for slot in range(0,probe.MAX_SLOT+1):
            with self.subTest(slot=slot):
                name='crw'+'abc123'+format(8192+slot,'x')
                self.assertTrue(probe.OWN.fullmatch(name),name)

    def test_outside_capacity_not_owned(self):
        for slot in (21,22,24,31,64):
            with self.subTest(slot=slot):
                name='crw'+'abc123'+format(8192+slot,'x')
                self.assertFalse(probe.OWN.fullmatch(name),name)
        self.assertFalse(probe.OWN.fullmatch('otherabc1232014'))

    def test_scoped_cleanup_requires_complete_empty_inventory(self):
        scope = 'crwabc1232011'
        def check(status=0, output=b'{"nftables":[]}', residual=False, global_clean=False, missing=False, leaked=False):
            def command(argv, **kwargs):
                if 'list' in argv:
                    return SimpleNamespace(returncode=status, stdout=output)
                return SimpleNamespace(returncode=0)
            def scan(folder):
                if missing:
                    raise FileNotFoundError
                items = [SimpleNamespace(name=scope)] if leaked and folder == '/run/netns' else []
                return contextlib.nullcontext(iter(items))
            with mock.patch.object(probe.os, 'scandir', side_effect=scan), \
                 mock.patch.object(probe.os, 'lstat', side_effect=None if residual else FileNotFoundError), \
                 mock.patch.object(probe.subprocess, 'run', side_effect=command), \
                 mock.patch.object(probe.pathlib.Path, 'glob', return_value=()), \
                 mock.patch.object(probe.pathlib.Path, 'write_text'), \
                 mock.patch.object(probe.pathlib.Path, 'rmdir'):
                return probe.cleanup() if global_clean else probe.cleanup(17, 'abc123')
        self.assertEqual(check(), scope)
        self.assertIsNone(check(status=1))
        self.assertIsNone(check(output=b'{}'))
        self.assertIsNone(check(residual=True))
        self.assertIsNone(check(missing=True))
        self.assertIsNone(check(leaked=True))
        self.assertIsNone(check(global_clean=True))
        self.assertIsNone(check(output=b'{"nftables":[{"table":{"name":"crwabc1232011","family":"inet"}}]}'))
        self.assertEqual(check(output=b'{"nftables":[{"table":{"name":"crwabc1232010","family":"inet"}}]}'), scope)


if __name__ == '__main__':
    unittest.main()
