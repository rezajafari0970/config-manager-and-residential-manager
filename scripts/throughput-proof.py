#!/usr/bin/env python3
"""Read-only evidence-backed throughput gate for each production pipeline."""
import argparse
import json
import sqlite3
import time
from pathlib import Path

WINDOW_MS = 15 * 60 * 1000
TARGET = 2000

def evaluate(db_path, now_ms=None):
    now = int(time.time() * 1000) if now_ms is None else now_ms
    since = now - WINDOW_MS
    db = sqlite3.connect('file:' + db_path + '?mode=ro', uri=True, timeout=15)
    db.execute('PRAGMA query_only=ON')
    try:
        def count(sql, args=()):
            return db.execute(sql, args).fetchone()[0]
        # Unique immutable identities, not repeated attempts or HTTP ping alone.
        first = count('SELECT count(*) FROM conversion_first_assessed WHERE tested>=? AND tested<=?', (since, now))
        ordinary = count('SELECT count(*) FROM conversion_results WHERE tested>=? AND tested<=?', (since, now))
        ordinary_verified = count("""SELECT count(*) FROM conversion_results
            WHERE tested>=? AND tested<=? AND core='passed' AND connection='passed'
            AND valid_until>tested AND runtime_hash=candidate_hash""", (since, now))
        residential = count('SELECT count(*) FROM egress_jobs WHERE tested>=? AND tested<=?', (since, now))
        residential_first = count('SELECT count(*) FROM egress_jobs WHERE tested>=? AND tested<=? AND first_completed=1', (since, now))
        # A large historical pending population is not proof of runnable queue depth.
        waiting = count("SELECT count(*) FROM conversion_jobs WHERE state='queued'")
        untouched = count("""SELECT count(*) FROM conversion_jobs j
            JOIN conversion_schedule s ON s.hash=j.hash
            WHERE j.state='queued' AND s.last_started=0""")
        incoming = count('SELECT count(*) FROM egress_first_arrivals WHERE received_at>=? AND received_at<=?', (since, now))
        sources = count('SELECT count(*) FROM sources WHERE enabled=1')
        # Capacity planning is a lower bound, not a linear scaling promise.
        # Different service paths share CPU, SQLite writes and network sockets.
        ordinary_rate = first / 15
        residential_rate = residential / 15
        result = {
            'window_minutes': 15,
            'from_ms': since,
            'to_ms': now,
            'target_unique_complete_tests': TARGET,
            'pipelines': {
                'acquisition': {'enabled_sources': sources, 'first_arrivals_in_window': incoming,
                                'goal_met': None, 'reason': 'source throughput target not specified'},
                'ordinary_first': {'unique_identities_assessed': first, 'rate_per_minute': round(first/15, 2),
                                   'goal_met': first >= TARGET},
                'ordinary_total': {'raw_results': ordinary, 'rate_per_minute': round(ordinary/15, 2),
                                   'goal_met': ordinary >= TARGET},
                'ordinary_healthy': {'verified_passed': ordinary_verified,
                                     'note': 'subset of ordinary results, not an independent throughput target'},
                'residential': {'result_rows': residential, 'first_completed_rows': residential_first,
                                'rate_per_minute': round(residential/15, 2),
                                'goal_met': residential >= TARGET},
                'queue': {'ordinary_waiting': waiting, 'ordinary_unstarted': untouched,
                          'goal_met': None, 'reason': 'must compare arrival and completion over sustained load'},
            },
            'all_measured_throughput_goals_met': first >= TARGET and ordinary >= TARGET and residential >= TARGET,
            'capacity_gap': {
                'required_per_minute_per_pipeline': round(TARGET / 15, 2),
                'ordinary_first_rate_multiplier_needed': round(TARGET / first, 2) if first else None,
                'residential_rate_multiplier_needed': round(TARGET / residential, 2) if residential else None,
                'ordinary_first_minutes_for_2000_at_observed_rate': round(TARGET / ordinary_rate, 1) if ordinary_rate else None,
                'residential_minutes_for_2000_at_observed_rate': round(TARGET / residential_rate, 1) if residential_rate else None,
                'single_server_only': True,
                'upgrade_decision': 'measure_after_queue_sql_and_probe_cost_optimizations',
                'capacity_scaling_is_not_assumed_linear': True,
            },
        }
        return result
    finally:
        db.close()

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--db', default='/var/lib/config-repair/panel.db')
    p.add_argument('--output')
    args = p.parse_args()
    data = evaluate(args.db)
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix+'.tmp')
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n')
        tmp.replace(target)
    print(json.dumps(data, ensure_ascii=False, indent=2))
