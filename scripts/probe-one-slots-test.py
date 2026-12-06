#!/usr/bin/env python3
"""Regression: each Go worker slot maps to one authorized sandbox namespace."""
import importlib.util
import pathlib
import unittest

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

if __name__ == '__main__':
    unittest.main()
