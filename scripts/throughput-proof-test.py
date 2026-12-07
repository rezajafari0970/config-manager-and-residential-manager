#!/usr/bin/env python3
"""Regression coverage for lifetime job flags, partial observations, and follow-up attempts."""
import importlib.util
import sqlite3
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('proof', Path(__file__).with_name('throughput-proof.py'))
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class ThroughputProofTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT);
            INSERT INTO metadata VALUES('egress-first-results-since','100');
            CREATE TABLE egress_events(hash TEXT,at INTEGER,first_result_scope TEXT);
            CREATE INDEX egress_events_time ON egress_events(at);
        """)
        self.db.executemany("INSERT INTO egress_events VALUES(?,?,?)", [
            ('earlier', 99, 'current'), ('a', 100, 'current'), ('a', 150, ''),
            ('a', 160, ''), ('b', 170, 'withdrawn'), ('c', 200, 'historical'),
            ('later', 201, 'withdrawn'),
        ])

    def test_counts_first_completions_once_and_every_followup_attempt(self):
        report = proof.residential_completions(self.db, 100, 200)
        self.assertEqual(report['completed_events'], 5)
        self.assertEqual(report['first_completed_rows'], 3)
        self.assertEqual(report['observed_followup_events'], 2)
        self.assertEqual(report['unclassified_events'], 0)
        empty = proof.residential_completions(self.db, 210, 220)
        self.assertEqual(empty['first_completed_rows'], 0)

    def test_partial_or_future_scopes_do_not_invent_full_window_counts(self):
        self.db.execute("UPDATE metadata SET value='160'")
        report = proof.residential_completions(self.db, 100, 200)
        self.assertIsNone(report['first_completed_rows'])
        self.assertEqual(report['observed_first_events'], 2)
        self.assertEqual(report['observed_followup_events'], 1)
        self.assertEqual(report['unclassified_events'], 2)
        self.db.execute("UPDATE metadata SET value='100'")
        self.db.execute("UPDATE egress_events SET first_result_scope='new-scope' WHERE hash='b'")
        report = proof.residential_completions(self.db, 100, 200)
        self.assertEqual(report['unclassified_events'], 1)
        self.assertIsNone(report['first_completed_rows'])

    def test_older_installations_preserve_available_evidence(self):
        self.db.execute("DELETE FROM metadata")
        self.assertIsNone(proof.residential_completions(self.db, 100, 200)['first_completed_rows'])
        self.db.execute("ALTER TABLE egress_events DROP COLUMN first_result_scope")
        report = proof.residential_completions(self.db, 100, 200)
        self.assertEqual(report['completed_events'], 5)
        self.assertEqual(report['unclassified_events'], 5)
        self.assertIsNone(report['first_completed_rows'])
        self.db.execute("DROP TABLE egress_events")
        report = proof.residential_completions(self.db, 100, 200)
        self.assertIsNone(report['completed_events'])


if __name__ == '__main__':
    unittest.main()
