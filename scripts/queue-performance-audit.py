#!/usr/bin/env python3
"""Read-only queue throughput and admission audit; no leases or state changes."""
import argparse
import json
import sqlite3
import time
from pathlib import Path

def report(path):
    now = int(time.time() * 1000)
    db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True, timeout=10)
    db.execute('PRAGMA query_only=ON')
    try:
        db.execute('BEGIN')
        def one(sql, args=()):
            return db.execute(sql, args).fetchone()[0]
        metrics = {
            'observed_at_ms': now,
            'conversion_queued': one("SELECT count(*) FROM conversion_jobs WHERE state='queued'"),
            'conversion_queued_unstarted': one("SELECT count(*) FROM conversion_jobs j JOIN conversion_schedule s ON s.hash=j.hash WHERE j.state='queued' AND s.last_started=0"),
            'conversion_running': one("SELECT count(*) FROM conversion_jobs WHERE state='running'"),
            'conversion_results_last_5m': one("SELECT count(*) FROM conversion_results WHERE tested>?", (now-300000,)),
            'conversion_results_last_15m': one("SELECT count(*) FROM conversion_results WHERE tested>?", (now-900000,)),
            'conversion_first_assessed_last_5m': one("SELECT count(*) FROM conversion_first_assessed WHERE tested>?", (now-300000,)),
            'conversion_first_assessed_last_15m': one("SELECT count(*) FROM conversion_first_assessed WHERE tested>?", (now-900000,)),
            'egress_pending_historical_total': one("SELECT count(*) FROM egress_jobs WHERE state='PENDING'"),
            'egress_fresh_arrivals_last_60m': one("SELECT count(*) FROM egress_first_arrivals WHERE received_at>?", (now-3600000,)),
            'egress_results_last_15m': one("SELECT count(*) FROM egress_jobs WHERE tested>?", (now-900000,)),
        }
        # Several sources can pin one identity. If any representative still
        # lacks a recorded endpoint diagnosis, keep it in the unresolved set.
        distribution = db.execute('''
            WITH identity_status AS (
              SELECT b.identity, min(CASE
                WHEN r.tested>0 AND r.version=w.version AND r.core='passed'
                 AND r.connection='not_run' AND r.code='nonpublic_endpoint_blocked' THEN 2
                WHEN r.tested>0 AND r.version=w.version AND r.core='passed'
                 AND r.connection='not_run' AND r.code='endpoint_dns_failed' THEN 1
                ELSE 0 END) AS status
              FROM conversion_first_backlog b
              CROSS JOIN conversion_worker w ON w.id=1
              LEFT JOIN conversion_results r ON r.hash=b.hash
              GROUP BY b.identity
            )
            SELECT count(*), count(*) FILTER(WHERE status=0),
                   count(*) FILTER(WHERE status=1), count(*) FILTER(WHERE status=2)
            FROM identity_status
        ''').fetchone()
        metrics.update(zip(('conversion_first_backlog_unique',
                            'conversion_first_backlog_without_endpoint_diagnosis',
                            'conversion_first_backlog_dns_unresolved',
                            'conversion_first_backlog_policy_unavailable'), distribution))
        metrics['conversion_worker'] = dict(zip(
            ('status', 'active', 'code'),
            db.execute('SELECT status,active,code FROM conversion_worker WHERE id=1').fetchone()
        ))
        metrics['egress_worker'] = dict(zip(
            ('status', 'active', 'code'),
            db.execute('SELECT status,active,code FROM egress_worker WHERE id=1').fetchone()
        ))
        return metrics
    finally:
        db.close()

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    inputs = p.add_mutually_exclusive_group()
    inputs.add_argument('--db', help='path of the panel database')
    inputs.add_argument('--config', type=Path, help='read the database path from the panel configuration')
    p.add_argument('--log', help='optional bounded JSONL audit log')
    args = p.parse_args()
    database = args.db or '/var/lib/config-repair/panel.db'
    if args.config:
        database = json.loads(args.config.read_text())['database']
        if not isinstance(database, str) or not Path(database).is_absolute():
            p.error('panel database path must be absolute')
    data = report(database)
    if args.log:
        target = Path(args.log)
        if target.exists() and target.stat().st_size > 2 * 1024 * 1024:
            target.replace(target.with_suffix(target.suffix + '.1'))
        with target.open('a') as output:
            output.write(json.dumps(data, ensure_ascii=False) + '\n')
    print(json.dumps(data, ensure_ascii=False, indent=2))
