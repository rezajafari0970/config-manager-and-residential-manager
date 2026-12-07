#!/usr/bin/env python3
"""Run Go's module verifier while protecting shared maintenance hosts from I/O stalls."""
import collections
import ctypes
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

GO_VERIFY = ('go', 'mod', 'verify')
TEMPORARY_FAILURE = 75


def managed(cgroups):
    return any(line.startswith('0::/configrepairmaintenance.slice/') for line in cgroups.splitlines())


def full_pressure():
    for line in Path('/proc/pressure/io').read_text().splitlines():
        parts = line.split()
        if parts and parts[0] == 'full':
            fields = dict(x.split('=', 1) for x in parts[1:])
            average, total = float(fields['avg10']), int(fields['total'])
            if math.isfinite(average) and 0 <= average <= 100 and total >= 0:
                return average, total
    raise ValueError('missing I/O pressure sample')


class StallWindow:
    """Track full-stall microseconds, which update before kernel averages."""
    def __init__(self):
        self.history = collections.deque()
        self.high = True

    def ready(self, now, average, total):
        if self.history and total < self.history[-1][1]:
            raise ValueError('I/O pressure counter reset')
        self.history.append((now, total))
        while len(self.history) > 1 and self.history[1][0] <= now - 2:
            self.history.popleft()
        if average >= 4:
            self.high = True
        if average <= 2:
            self.high = False
        return not self.high and total - self.history[0][1] < 40_000


def child_setup(parent_pid):
    # A stopped verifier must die if the supervisor is killed, even by SIGKILL.
    # Set this after fork, then check for a parent death racing that setup.
    if ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent_pid:
        os._exit(TEMPORARY_FAILURE)


def verify(read_pressure, interrupted, *, idle_limit=120, time_limit=3600, tick=0.1):
    start = last_run = time.monotonic()
    gate = StallWindow()
    child = None
    descriptor = None
    parent = os.getpid()
    def send(sig):
        try:
            signal.pidfd_send_signal(descriptor, sig)
        except ProcessLookupError:
            pass
    try:
        while True:
            if interrupted():
                return 128 + interrupted()
            now = time.monotonic()
            if child is not None and (status := child.poll()) is not None:
                return status if status >= 0 else 128 - status
            if now-start >= time_limit or now-last_run >= idle_limit:
                print('Go module verification deferred: shared storage did not provide enough headroom.', file=sys.stderr)
                return TEMPORARY_FAILURE
            if gate.ready(now, *read_pressure()):
                if child is None:
                    env = dict(os.environ, GOMAXPROCS='1', GOPROXY='off', GOTOOLCHAIN='local')
                    child = subprocess.Popen(GO_VERIFY, env=env, start_new_session=True,
                                             preexec_fn=lambda: child_setup(parent))
                    descriptor = os.pidfd_open(child.pid)
                else:
                    send(signal.SIGCONT)
                last_run = time.monotonic()
                # Keep even a newly cold cache from running for seconds before
                # PSI's ten-second average changes. A 40 ms stall then denies
                # further quanta until the two-second window clears.
                try:
                    status = child.wait(timeout=0.05)
                    return status if status >= 0 else 128 - status
                except subprocess.TimeoutExpired:
                    send(signal.SIGSTOP)
            time.sleep(tick)
    except (OSError, KeyError, ValueError, AttributeError, subprocess.SubprocessError) as exc:
        print('Could not complete paced Go module verification:', type(exc).__name__, file=sys.stderr)
        return TEMPORARY_FAILURE
    finally:
        if child is not None and child.poll() is None:
            if descriptor is None:
                child.kill()  # Our own unreaped direct child, if pidfd setup failed.
            else:
                send(signal.SIGKILL)
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                print('Verifier is still waiting for kernel I/O after termination.', file=sys.stderr)
        if descriptor is not None:
            os.close(descriptor)


def main():
    try:
        membership = Path('/proc/self/cgroup').read_text()
    except OSError:
        membership = ''
    if not managed(membership):
        os.execvp(GO_VERIFY[0], GO_VERIFY)
    requested = []
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, lambda signum, _frame: requested.append(signum))
    return verify(full_pressure, lambda: requested[0] if requested else 0)


if __name__ == '__main__':
    sys.exit(main())
