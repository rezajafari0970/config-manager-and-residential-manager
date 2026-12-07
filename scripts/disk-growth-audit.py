#!/usr/bin/env python3
"""Bound project disk measurements and retain prior observations across gaps."""
import argparse
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

DATA = Path('/var/lib/config-repair')
PROJECT_ROOTS = (DATA, Path('/var/backups/config-repair'), Path('/opt/config-repair/releases'))
STATE = Path('/var/lib/config-repair-disk-audit/latest.json')
LOG = Path('/var/log/config-repair-disk-growth.jsonl')
PER_ROOT_SECONDS = 5
TOTAL_SECONDS = 15
MAX_IO_FULL_AVG10 = 8
LOG_LIMIT = 2 * 1024 * 1024


def previous_sizes(state, log):
    """Recover even when the last legacy report contains only a timeout."""
    sizes = {}

    def remember(row):
        for path, entry in row['roots'].items():
            if isinstance(entry.get('bytes'), int):
                sample = (row['timestamp'], entry['bytes'])
            elif isinstance(entry.get('last_measured_bytes'), int):
                sample = (entry['last_measured_at'], entry['last_measured_bytes'])
            else:
                continue
            if path not in sizes or sample[0] > sizes[path][0]:
                sizes[path] = sample

    for file in (log.with_suffix('.jsonl.1'), log, state):
        try:
            with file.open() as f:
                for line in f:
                    try:
                        remember(json.loads(line))
                    except (ValueError, KeyError, TypeError, AttributeError):
                        continue
        except OSError:
            continue
    return sizes


def io_pressure():
    try:
        for line in Path('/proc/pressure/io').read_text().splitlines():
            fields = line.split()
            if fields and fields[0] == 'full':
                return float(dict(field.split('=', 1) for field in fields[1:])['avg10'])
    except (OSError, KeyError, ValueError):
        pass
    return None


def measure(root, budget, clock=time.monotonic, pressure=io_pressure):
    """Only one short, single-filesystem walk at a time, aborted on pressure."""
    deadline = clock() + budget
    value = pressure()
    if value is not None and value >= MAX_IO_FULL_AVG10:
        return 'io_pressure', None
    if not root.is_dir():
        return 'unavailable', None
    try:
        proc = subprocess.Popen(['du', '-sx', '--block-size=1', '--', str(root)],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    except OSError:
        return 'unavailable', None
    reason = 'timeout'
    while clock() < deadline:
        try:
            out, _ = proc.communicate(timeout=max(0, min(0.25, deadline-clock())))
        except subprocess.TimeoutExpired:
            value = pressure()
            if value is not None and value >= MAX_IO_FULL_AVG10:
                reason = 'io_pressure'
                break
            continue
        if proc.returncode == 0:
            try:
                return 'measured', int(out.split()[0])
            except (ValueError, IndexError):
                pass
        return 'unavailable', None
    proc.kill()
    try:
        proc.communicate(timeout=0.5)
    except subprocess.TimeoutExpired:
        proc.stdout.close()
        # A kernel-blocked child cannot complete immediately. Stop any further
        # walks this run. The systemd service owns the entire process cgroup.
        return 'io_stalled', None
    return reason, None


def snapshot(history, roots=PROJECT_ROOTS, data_dir=DATA, scan=True, measure_root=measure,
             clock=time.monotonic, now=time.time):
    started = clock()
    at = int(now())
    usage = shutil.disk_usage('/')
    disk = {'total': usage.total, 'used': usage.used, 'free': usage.free,
            'percent': round(100 * usage.used / max(1, usage.used + usage.free), 1)}
    fs = os.statvfs('/')
    disk.update(inodes_total=fs.f_files, inodes_available=fs.f_favail)
    result = {'timestamp': at, 'disk': disk, 'roots': {}, 'warnings': [],
              'database_allocated_bytes': {}, 'measurement_budget_seconds': TOTAL_SECONDS}
    for name in ('panel.db', 'panel.db-wal', 'panel.db-shm'):
        try:
            result['database_allocated_bytes'][name] = (data_dir/name).stat().st_blocks * 512
        except (FileNotFoundError, PermissionError):
            continue

    stopped = ''
    # Historical scopes outside this service remain visible with their true
    # timestamp. Their content is never scanned by this project.
    scope = {str(root) for root in roots}
    for root in (*roots, *(Path(path) for path in sorted(history.keys() - scope))):
        key = str(root)
        began = clock()
        available = started + TOTAL_SECONDS - began
        budget = min(PER_ROOT_SECONDS, max(0, available))
        size = None
        if key not in scope:
            status = 'outside_project'
        elif not scan:
            status = 'snapshot_only'
        elif stopped:
            status = stopped
        elif budget <= 0:
            status = 'budget_exhausted'
        else:
            status, size = measure_root(root, budget)
            if status in ('io_pressure', 'io_stalled'):
                stopped = status
        entry = {'status': status, 'elapsed_seconds': round(clock()-began, 3),
                 'budget_seconds': round(budget, 3) if key in scope and scan else 0}
        prior = history.get(key)
        if status == 'measured':
            entry['bytes'] = size
            if prior:
                entry.update(growth_bytes=size-prior[1], compared_at=prior[0])
                if entry['growth_bytes'] > 2 * 1024**3:
                    result['warnings'].append('growth_over_2GiB:' + key)
        else:
            if prior:
                entry.update(last_measured_at=prior[0], last_measured_bytes=prior[1])
            if key in scope and scan:
                result['warnings'].append('unmeasured:' + status + ':' + key)
        result['roots'][key] = entry
    result['measured'] = sum(v['status'] == 'measured' for v in result['roots'].values())
    result['project_roots'] = len(scope)
    result['elapsed_seconds'] = round(clock()-started, 3)
    if disk['percent'] >= 85:
        result['warnings'].append('disk_usage_above_85_percent')
    if usage.free < 10*1024**3:
        result['warnings'].append('free_space_below_10GiB')
    return result


def save(result, state, log):
    state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = state.with_suffix('.tmp')
    line = json.dumps(result, ensure_ascii=False)
    temp.write_text(line + '\n')
    os.replace(temp, state)
    if log.exists() and log.stat().st_size > LOG_LIMIT:
        log.replace(log.with_suffix('.jsonl.1'))
    with log.open('a') as f:
        f.write(line + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--snapshot-only', action='store_true',
                        help='report current filesystem and database sizes without scanning or saving')
    args = parser.parse_args()
    result = snapshot(previous_sizes(STATE, LOG), scan=not args.snapshot_only)
    if args.snapshot_only:
        print(json.dumps(result))
    else:
        save(result, STATE, LOG)
        print(json.dumps({k: result[k] for k in ('disk', 'measured', 'project_roots', 'warnings')}))
