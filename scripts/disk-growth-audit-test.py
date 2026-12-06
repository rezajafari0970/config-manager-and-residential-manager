#!/usr/bin/env python3
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

path = pathlib.Path(__file__).with_name('disk-growth-audit.py')
spec = importlib.util.spec_from_file_location('disk_growth', path)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class DiskGrowthTests(unittest.TestCase):
    def test_legacy_timeout_keeps_last_observation_and_only_counts_current_measurements(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            project = p/'project'
            other = p/'external'
            old = {str(project): {'bytes': 20}, str(other): {'bytes': 30}}
            log = p/'log.jsonl'
            log.write_text(json.dumps({'timestamp': 100, 'roots': old}) + '\n')
            state = p/'latest.json'
            state.write_text(json.dumps({'timestamp': 200, 'roots': {str(project): {'error': 'timeout'}}}))
            history = audit.previous_sizes(state, log)
            probe = mock.Mock(return_value=('timeout', None))
            failed = audit.snapshot(history, [project], p, measure_root=probe, now=lambda: 300)
            probe.assert_called_once()
            self.assertEqual(probe.call_args.args[0], project)
            self.assertEqual(failed['measured'], 0)
            entry = failed['roots'][str(project)]
            self.assertEqual((entry['status'], entry['last_measured_bytes'], entry['last_measured_at']),
                             ('timeout', 20, 100))
            self.assertNotIn('bytes', entry)
            self.assertNotIn('growth_bytes', entry)
            self.assertEqual(failed['roots'][str(other)]['status'], 'outside_project')
            self.assertTrue(failed['warnings'])
            audit.save(failed, state, log)
            resumed = audit.snapshot(audit.previous_sizes(state, log), [project], p,
                                     measure_root=lambda *_: ('measured', 28), now=lambda: 400)
            self.assertEqual(resumed['measured'], 1)
            self.assertEqual(resumed['roots'][str(project)]['growth_bytes'], 8)
            self.assertEqual(resumed['roots'][str(project)]['compared_at'], 100)

    def test_global_budget_and_snapshot_only(self):
        ticks = [0]
        runs = []
        def work(root, budget):
            runs.append(budget)
            ticks[0] += budget
            return 'timeout', None
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            roots = [p/str(i) for i in range(8)]
            (p/'panel.db').write_bytes(b'data')
            report = audit.snapshot({}, roots, p, measure_root=work, clock=lambda: ticks[0])
            self.assertEqual(len(runs), 3)
            self.assertEqual(sum(runs), audit.TOTAL_SECONDS)
            self.assertEqual(report['roots'][str(roots[-1])]['status'], 'budget_exhausted')
            self.assertIn('panel.db', report['database_allocated_bytes'])
            dry = audit.snapshot({}, roots, p, scan=False, measure_root=work)
            self.assertEqual(len(runs), 3)
            self.assertEqual(dry['measured'], 0)
            self.assertTrue(all(v['status']=='snapshot_only' for v in dry['roots'].values()))

    def test_abort_current_child_and_skip_other_scans_when_pressure_rises(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            child = mock.Mock(returncode=-9)
            child.communicate.side_effect = [subprocess.TimeoutExpired('du', 0.25), ('', None)]
            pressure = iter((0, 12)).__next__
            with mock.patch.object(audit.subprocess, 'Popen', return_value=child) as popen:
                def work(root, budget):
                    return audit.measure(root, budget, pressure=pressure)
                report = audit.snapshot({}, [p, p/'unvisited'], p, measure_root=work)
            child.kill.assert_called_once()
            popen.assert_called_once()
            self.assertEqual(report['measured'], 0)
            self.assertEqual(report['roots'][str(p)]['status'], 'io_pressure')
            self.assertEqual(report['roots'][str(p/'unvisited')]['status'], 'io_pressure')

    def test_measure_small_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root/'file').write_bytes(b'data')
            status, size = audit.measure(root, 1, pressure=lambda: 0)
            self.assertEqual(status, 'measured')
            self.assertGreater(size, 0)


if __name__ == '__main__':
    unittest.main()
