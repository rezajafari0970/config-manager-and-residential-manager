package panel

import (
	"context"
	"database/sql"
	"errors"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"strings"
	"time"
)

const probeMaintenanceTurn = `coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='conversion-first-grants'),0)>=7`

// Drive initial discovery from current source memberships. Most overdue raw
// jobs can belong to already-assessed identities or withdrawn sources. The
// writer still checks exact ownership, diagnostic backoff and all alias leases.
var ordinaryCurrentFirst = ordinaryLeasedAliases + `
SELECT j.hash FROM memberships m
 CROSS JOIN sources src ON src.id=m.source_id AND src.enabled=1
 CROSS JOIN artifacts ar ON ar.id=m.artifact_id AND ar.expires>?1
 CROSS JOIN conversion_jobs j ON j.hash=m.raw_hash
 CROSS JOIN conversion_ready_queue ready ON ready.hash=j.hash
 LEFT JOIN conversion_schedule fifo ON fifo.hash=j.hash
 LEFT JOIN conversion_first_turns turns ON turns.source_id=m.source_id
 WHERE j.token='' AND (j.next_run<=?1 OR j.version!=?2)
 AND NOT (` + probeMaintenanceTurn + `)
 AND NOT EXISTS(SELECT 1 FROM conversion_first_assessed a WHERE a.identity=m.artifact_id)
 AND NOT EXISTS(SELECT 1 FROM config_controls cc WHERE cc.id=m.artifact_id AND cc.expires>?1)
 AND NOT EXISTS(SELECT 1 FROM conversion_results r WHERE r.hash=j.hash AND r.version=?2 AND ` + endpointPreflightReceipt + `)
 AND j.hash NOT IN busy_aliases
 GROUP BY j.hash
 ORDER BY CASE WHEN coalesce(fifo.created,0)>?1-86400000 AND fifo.created<=?1-600000 AND fifo.last_started=0 THEN 0 ELSE 1 END,
 CASE WHEN coalesce(fifo.created,0)>?1-86400000 AND fifo.created<=?1-600000 AND fifo.last_started=0 THEN fifo.created END,
 min(coalesce(turns.started,0)),max(coalesce(fifo.created,0),coalesce(fifo.last_started,0)),j.hash LIMIT 1`

type probeClaimHint struct {
	hash, kind string
	size       int64
	direct     bool
}

// Readers may need to enumerate the fleet. The writer receives at most eight
// ranked alternatives and performs only exact, indexed lease/ownership checks.
func (s *Store) readProbeShortlist(ctx context.Context, now int64, full bool) ([]probeClaimHint, error) {
	wait, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	reader, err := s.workerReader().Conn(wait)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		// Workers can saturate their isolated pool. Borrow an ordinary WAL reader
		// for a bounded interval, then yield both pools before writer admission.
		fallback, stop := context.WithTimeout(ctx, 300*time.Millisecond)
		defer stop()
		reader, err = s.reader().Conn(fallback)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(fallback.Err(), context.DeadlineExceeded) {
				return nil, nil
			}
			return nil, err
		}
		defer reader.Close()
		hints, err := rankProbeShortlist(fallback, reader, now, full)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(fallback.Err(), context.DeadlineExceeded) {
			return nil, nil
		}
		return hints, err
	}
	defer reader.Close()
	return rankProbeShortlist(ctx, reader, now, full)
}

func rankProbeShortlist(ctx context.Context, reader *sql.Conn, now int64, full bool) ([]probeClaimHint, error) {
	query := func(qctx context.Context, stmt string, detailed, direct bool, args ...any) ([]probeClaimHint, error) {
		// All callers supply a package-owned ordered SELECT ending in LIMIT 1.
		rows, err := reader.QueryContext(qctx, strings.TrimSuffix(strings.TrimSpace(stmt), "LIMIT 1")+"LIMIT 8", args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var hints []probeClaimHint
		for rows.Next() {
			hint := probeClaimHint{direct: direct}
			if detailed {
				var revision int64
				var first, neverTested bool
				err = rows.Scan(&hint.hash, &hint.kind, &hint.size, &revision, &first, &neverTested)
			} else {
				err = rows.Scan(&hint.hash)
			}
			if err != nil {
				return nil, err
			}
			hints = append(hints, hint)
		}
		return hints, rows.Err()
	}
	if !full {
		// Recover an interrupted lease before admitting new work. All fast lanes
		// are hints and can omit aliases currently busy on another worker.
		const expired = `SELECT j.hash FROM conversion_jobs j JOIN conversion_ready_queue r ON r.hash=j.hash
 WHERE j.token!='' AND j.lease_until<=?1 AND (j.next_run<=?1 OR j.version!=?2)
 ORDER BY j.lease_until,j.hash LIMIT 1`
		for _, lane := range []struct {
			sql     string
			version bool
		}{
			{expired, true}, {ordinaryCurrentFirst, true}, {ordinaryOverdueLiveRaw, true}, {ordinaryFastUnmeasuredFirst, true},
			{ordinaryDueInfrastructure, false}, {ordinaryFastAssessedMaintenance, true},
		} {
			args := []any{now}
			if lane.version {
				args = append(args, convert.Version)
			}
			budget := 200 * time.Millisecond
			// These indexed lanes protect current admission and the committed eighth
			// grant. A busy WAL read is cheaper than an unnecessary full-fleet ranking.
			if lane.sql == ordinaryCurrentFirst || lane.sql == ordinaryFastAssessedMaintenance {
				budget = time.Second
			}
			hintCtx, cancel := context.WithTimeout(ctx, budget)
			hints, err := query(hintCtx, lane.sql, false, false, args...)
			expiredHint := errors.Is(hintCtx.Err(), context.DeadlineExceeded)
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil && !expiredHint {
				return nil, err
			}
			if len(hints) > 0 {
				return hints, nil
			}
		}
	}
	hints, err := query(ctx, ordinaryProbeReadyCandidate, true, false, now, convert.Version)
	if err != nil || len(hints) > 0 {
		return hints, err
	}
	// A full authoritative work view is needed only for a directly seeded job
	// missing the indexed projection. Empty or fully leased queues stay cheap.
	var missing bool
	err = reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM conversion_jobs j WHERE
 (j.token='' OR j.lease_until<=?1) AND (j.next_run<=?1 OR j.version!=?2)
 AND NOT EXISTS(SELECT 1 FROM conversion_ready_queue q WHERE q.hash=j.hash))`, now, convert.Version).Scan(&missing)
	if err != nil || !missing {
		return nil, err
	}
	return query(ctx, ordinaryProbeCandidate, true, true, now, convert.Version)
}
