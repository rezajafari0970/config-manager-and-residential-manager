#!/usr/bin/env python3
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

path = Path(__file__).with_name('verify-go-modules.py')
spec = importlib.util.spec_from_file_location('verify_go_modules', path)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


@contextlib.contextmanager
def fake_go(base, script):
    go = base / 'go'
    go.write_text('#!' + sys.executable + '\n' + script)
    go.chmod(0o700)
    with mock.patch.dict(os.environ, {'PATH': str(base) + os.pathsep + os.environ['PATH']}):
        yield


class VerifierTests(unittest.TestCase):
    def test_scope_and_direct_go_arguments(self):
        self.assertTrue(tool.managed('0::/configrepairmaintenance.slice/run-1.scope'))
        for row in ('0::/system.slice/app.service', '0::/notconfigrepairmaintenance.slice/x',
                    '0::/configrepairmaintenance.slice-other/x', ''):
            self.assertFalse(tool.managed(row))
        with mock.patch.object(Path, 'read_text', return_value='0::/user.slice/x'), \
                mock.patch.object(os, 'execvp', side_effect=SystemExit(9)) as run:
            with self.assertRaises(SystemExit):
                tool.main()
        run.assert_called_once_with('go', ('go', 'mod', 'verify'))

    def test_window_uses_current_stalls_hysteresis_and_fresh_counters(self):
        gate = tool.StallWindow()
        self.assertTrue(gate.ready(0, 0.1, 150))
        self.assertFalse(gate.ready(0.1, 0.3, 55_150))
        self.assertTrue(gate.ready(2.1, 0.3, 55_150))
        self.assertFalse(gate.ready(3, 4.1, 55_150))
        self.assertFalse(gate.ready(4, 2.8, 55_150))
        self.assertTrue(gate.ready(5, 1.9, 55_150))
        with self.assertRaises(ValueError):
            gate.ready(6, 0, 1)

    def test_missing_metrics_or_deadline_never_starts_go(self):
        with mock.patch.object(subprocess, 'Popen') as run, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(tool.verify(lambda: (_ for _ in ()).throw(OSError()), lambda: 0), 75)
            self.assertEqual(tool.verify(lambda: (50, 0), lambda: 0, idle_limit=0.03, tick=0.005), 75)
            self.assertEqual(tool.verify(lambda: (0, 0), lambda: signal.SIGTERM), 143)
        run.assert_not_called()

    @unittest.skipUnless(hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'),
                         'requires Linux pidfds')
    def test_managed_child_preserves_go_output_arguments_and_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            receipt = base/'receipt'
            source = ('import json,sys,pathlib,os\n'
                      f'pathlib.Path({str(receipt)!r}).write_text(json.dumps([sys.argv[1:],os.getpid()]))\n'
                      'sys.exit(19)\n')
            with fake_go(base, source):
                self.assertEqual(tool.verify(lambda: (0.1, 0), lambda: 0), 19)
            self.assertEqual(json.loads(receipt.read_text())[0], ['mod', 'verify'])

    @unittest.skipUnless(hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'),
                         'requires Linux pidfds')
    def test_interrupt_paused_verifier_signals_only_owned_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            pidfile = base/'pid'
            source = (f'import os,time,pathlib\npathlib.Path({str(pidfile)!r}).write_text(str(os.getpid()))\n'
                      'time.sleep(20)\n')
            sent = []
            original = signal.pidfd_send_signal
            def record(fd, sig):
                info = Path(f'/proc/self/fdinfo/{fd}').read_text()
                pid = int(next(x.split()[1] for x in info.splitlines() if x.startswith('Pid:')))
                sent.append((pid, sig))
                return original(fd, sig)
            def interrupted():
                return signal.SIGTERM if pidfile.exists() and any(s == signal.SIGSTOP for _,s in sent) else 0
            with fake_go(base, source), mock.patch.object(signal, 'pidfd_send_signal', side_effect=record):
                self.assertEqual(tool.verify(lambda: (0,0), interrupted, tick=0.01, time_limit=3), 143)
            pid = int(pidfile.read_text())
            self.assertEqual({k for k,_ in sent}, {pid})
            self.assertIn(signal.SIGKILL, [s for _,s in sent])
            with self.assertRaises(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)


if __name__ == '__main__':
    unittest.main()
