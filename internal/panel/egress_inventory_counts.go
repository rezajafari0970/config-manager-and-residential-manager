package panel

import (
	"context"
	"strings"
)

type egressInventoryCounts struct {
	states                                                 map[string]int
	queue                                                  map[string]int
	total, first, assessed, retained, partial, recoverable int
	withdrawn, retainedWithdrawn                           int
	enabled                                                bool
}

// Project hash keys before joining. A work lookup otherwise expands the full
// eligibility expression once per bucket or copies archived reports into the
// temporary relation. Partial routes already have a sparse expression index.
// Keep the display of due work in sync with the dispatcher's deadline and
// network-hold checks, using the presentation snapshot's fixed timestamp.
var egressInventoryCountsSQL = `SELECT * FROM (WITH work(hash) AS MATERIALIZED (
 SELECT hash FROM egress_work
), present(hash) AS MATERIALIZED (
 SELECT u.hash FROM (SELECT DISTINCT artifact_id FROM memberships) m
 CROSS JOIN egress_unique u ON u.identity=m.artifact_id
)
SELECT egress_jobs.state,CASE WHEN egress_jobs.paused!=0 THEN 'paused'
 WHEN egress_jobs.token!='' AND egress_jobs.lease_until>?1 THEN 'running'
 WHEN w.hash IS NULL THEN 'cached'
 WHEN (SELECT enabled FROM egress_settings WHERE id=1)=0 THEN 'paused'
 WHEN ` + strings.ReplaceAll(egressClaimDue, ":claim_now", "?1") + ` THEN 'due'
 ELSE 'scheduled' END AS bucket,
 count(*),count(*) FILTER(WHERE egress_jobs.tested=0),count(*) FILTER(WHERE egress_jobs.tested>0),
 count(*) FILTER(WHERE egress_jobs.ever_accepted=1),
 count(*) FILTER(WHERE p.hash IS NULL),count(*) FILTER(WHERE p.hash IS NULL AND egress_jobs.ever_accepted=1),
 count(*) FILTER(WHERE egress_jobs.hash IN(SELECT hash FROM egress_jobs INDEXED BY egress_partial WHERE json_extract(decision,'$.route')='PARTIAL_DIFFERENCE')),
 count(*) FILTER(WHERE egress_jobs.paused=0 AND w.hash IS NOT NULL AND egress_jobs.token!='' AND egress_jobs.lease_until<=?1),
 (SELECT enabled FROM egress_settings WHERE id=1)
 FROM egress_inventory egress_jobs LEFT JOIN work w ON w.hash=egress_jobs.hash LEFT JOIN present p ON p.hash=egress_jobs.hash
 GROUP BY egress_jobs.state,bucket)`

func readEgressInventoryCounts(ctx context.Context, q databaseQuery) (egressInventoryCounts, error) {
	out := egressInventoryCounts{states: map[string]int{}, queue: map[string]int{"paused": 0, "running": 0, "due": 0, "scheduled": 0, "cached": 0}}
	rows, err := q.QueryContext(ctx, egressInventoryCountsSQL, readStamp(ctx))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var state, bucket string
		var n, first, assessed, retained, withdrawn, retainedWithdrawn, partial, recoverable int
		if err := rows.Scan(&state, &bucket, &n, &first, &assessed, &retained, &withdrawn, &retainedWithdrawn, &partial, &recoverable, &out.enabled); err != nil {
			return out, err
		}
		out.total += n
		out.states[state] += n
		out.queue[bucket] += n
		out.first += first
		out.assessed += assessed
		out.retained += retained
		out.withdrawn += withdrawn
		out.retainedWithdrawn += retainedWithdrawn
		out.partial += partial
		out.recoverable += recoverable
	}
	return out, rows.Err()
}
