package panel

import (
	"context"
	"database/sql"
)

// A collector identity needs one initial ordinary assessment. Keep its actual
// tested raw digest for provenance. Publication remains bound to exact, current
// source membership and the existing template/connection receipts.
const ordinaryAssessment = `tested>0 AND version!='' AND (
 core='failed' OR (core='passed' AND connection IN ('passed','partial','failed'))
 OR (core='not_run' AND rule='preparation' AND code!='' AND code NOT IN
 ('original_blob_unavailable','candidate_blob_unavailable','probe_preparation_failed','preparation_recovered','probe_infrastructure_error','probe_job_timeout','probe_resource_or_signal_failure','missing_runtime_asset')))`

func (s *Store) migrateV51() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version >= 51 {
		return err
	}
	_, err = tx.Exec(`
 CREATE INDEX IF NOT EXISTS conversion_membership_raw_source ON memberships(raw_hash,source_id);
 CREATE INDEX IF NOT EXISTS conversion_active_leases ON conversion_jobs(lease_until,hash) WHERE token!='';
 CREATE TABLE IF NOT EXISTS conversion_first_turns(
 source_id TEXT PRIMARY KEY REFERENCES sources(id) ON DELETE CASCADE,started INTEGER NOT NULL
 ) WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS conversion_first_assessed(
 identity TEXT PRIMARY KEY,hash TEXT NOT NULL,version TEXT NOT NULL,tested INTEGER NOT NULL
 ) WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS conversion_first_backlog(
 source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,identity TEXT NOT NULL,
 hash TEXT NOT NULL REFERENCES egress_jobs(hash) ON DELETE CASCADE,
 PRIMARY KEY(source_id,identity)) WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS conversion_first_backlog_identity ON conversion_first_backlog(identity);
 CREATE INDEX IF NOT EXISTS conversion_first_backlog_hash ON conversion_first_backlog(hash);
 CREATE TRIGGER IF NOT EXISTS conversion_first_source_changed AFTER UPDATE OF url_hash ON sources WHEN NEW.url_hash!=OLD.url_hash BEGIN
 DELETE FROM conversion_first_backlog WHERE source_id=NEW.id; END;
 INSERT OR IGNORE INTO conversion_first_assessed(identity,hash,version,tested)
 SELECT o.identity,r.hash,r.version,r.tested FROM conversion_results r JOIN egress_owners o ON o.hash=r.hash
 WHERE ` + ordinaryAssessment + ` ORDER BY r.tested,r.hash;
 CREATE VIEW IF NOT EXISTS conversion_first_inputs AS
 SELECT hash,kind,size FROM (
 SELECT b.hash,e.kind,e.size,row_number() OVER(PARTITION BY b.identity ORDER BY
 CASE WHEN j.token!='' AND j.lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) THEN 0 ELSE 1 END,b.hash) AS representative
 FROM conversion_first_backlog b JOIN sources s ON s.id=b.source_id AND s.enabled=1
 JOIN egress_jobs e ON e.hash=b.hash AND e.state!='DELETED' AND e.paused=0
 LEFT JOIN conversion_jobs j ON j.hash=b.hash
 WHERE NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=b.identity AND c.expires>CAST(unixepoch('subsec')*1000 AS INTEGER))
 AND NOT EXISTS(SELECT 1 FROM input_blocked i WHERE i.hash=b.hash)
 AND NOT EXISTS(SELECT 1 FROM input_blocked_identities i WHERE i.identity=b.identity)
 AND (j.token!='' AND j.lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) OR NOT EXISTS(
 SELECT 1 FROM memberships m JOIN sources ms ON ms.id=m.source_id AND ms.enabled=1 JOIN artifacts a ON a.id=m.artifact_id
 WHERE m.artifact_id=b.identity AND a.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)))
 ) WHERE representative=1;
 CREATE VIEW IF NOT EXISTS conversion_work_inputs AS SELECT hash,kind,size FROM conversion_inputs
 UNION ALL SELECT f.hash,f.kind,f.size FROM conversion_first_inputs f
 WHERE NOT EXISTS(SELECT 1 FROM conversion_inputs i WHERE i.hash=f.hash);`)
	if err != nil {
		return err
	}
	for _, action := range []string{"INSERT", "UPDATE"} {
		// This includes fresh, byte-identical receipt reuse. Neither admission
		// nor a worker's infrastructure failure is a first assessment.
		_, err = tx.Exec("CREATE TRIGGER IF NOT EXISTS conversion_first_result_" + action + " AFTER " + action + ` ON conversion_results WHEN
 EXISTS(SELECT 1 FROM conversion_results WHERE hash=NEW.hash AND ` + ordinaryAssessment + `)
 BEGIN
 INSERT OR IGNORE INTO conversion_first_assessed(identity,hash,version,tested)
 SELECT DISTINCT identity,NEW.hash,NEW.version,NEW.tested FROM egress_owners WHERE hash=NEW.hash
 ON CONFLICT(identity) DO NOTHING;
 DELETE FROM conversion_first_backlog WHERE identity IN (SELECT identity FROM egress_owners WHERE hash=NEW.hash);
 END;`)
		if err != nil {
			return err
		}
	}
	// Only a saved first-assessment owner demonstrates that an old withdrawal
	// was natural. A historical raw blob by itself cannot establish permission.
	if err = rememberOrdinaryFirst(context.Background(), tx, `SELECT b.source_id,u.identity,b.hash,j.kind,j.size FROM egress_first_backlog b JOIN egress_unique u ON u.hash=b.hash JOIN egress_jobs j ON j.hash=b.hash`); err != nil {
		return err
	}
	if _, err = tx.Exec("PRAGMA user_version=51"); err != nil {
		return err
	}
	return tx.Commit()
}

// records is a trusted SELECT of source_id, identity, hash, kind and size. The
// tested representative remains stable across cosmetic aliases; an already
// leased exact source raw can finish its first assessment after withdrawal.
func rememberOrdinaryFirst(ctx context.Context, tx *sql.Tx, records string, args ...any) error {
	_, err := tx.ExecContext(ctx, `WITH received AS (`+records+`) INSERT OR IGNORE INTO conversion_first_backlog(source_id,identity,hash)
 SELECT r.source_id,r.identity,CASE WHEN j.token!='' AND j.lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) THEN r.hash ELSE u.hash END
 FROM received r JOIN egress_unique u ON u.identity=r.identity JOIN sources s ON s.id=r.source_id AND s.enabled=1
 LEFT JOIN conversion_jobs j ON j.hash=r.hash
 WHERE NOT EXISTS(SELECT 1 FROM conversion_first_assessed a WHERE a.identity=r.identity)
 AND NOT EXISTS(SELECT 1 FROM input_exclusions x WHERE x.identity=r.identity)
 AND NOT EXISTS(SELECT 1 FROM egress_iran_guard g WHERE g.identity=r.identity)
 AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=r.identity AND c.action='deleted' AND c.expires>CAST(unixepoch('subsec')*1000 AS INTEGER))
 ON CONFLICT(source_id,identity) DO UPDATE SET hash=excluded.hash
 WHERE conversion_first_backlog.hash!=excluded.hash AND EXISTS(
 SELECT 1 FROM conversion_jobs active WHERE active.hash=excluded.hash AND active.token!='' AND active.lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER))`, args...)
	return err
}

// Charge a shared first observation to each owning source. Ranking uses the
// least recently served owner before FIFO within the existing first-test lane.
const conversionFirstSources = `SELECT source_id FROM memberships WHERE raw_hash=i.hash
 UNION SELECT source_id FROM conversion_first_backlog WHERE hash=i.hash`

const conversionFirstSourceOrder = `coalesce((SELECT min(coalesce(t.started,0)) FROM (` + conversionFirstSources + `) own
 JOIN sources s ON s.id=own.source_id AND s.enabled=1 LEFT JOIN conversion_first_turns t ON t.source_id=own.source_id),0)`

func recordFirstProbeTurn(ctx context.Context, tx *sql.Tx, hash string, now int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO conversion_first_turns(source_id,started)
 SELECT s.id,? FROM sources s WHERE s.enabled=1 AND s.id IN (
 SELECT source_id FROM memberships WHERE raw_hash=? UNION SELECT source_id FROM conversion_first_backlog WHERE hash=?)
 ON CONFLICT(source_id) DO UPDATE SET started=excluded.started`, now, hash, hash)
	return err
}

// Prepared templates have their own byte-level lease guard. Before preparation,
// also serialize probes of raw aliases belonging to a currently leased identity.
const ordinaryLeasedAliases = `WITH busy_aliases(hash) AS MATERIALIZED (
 SELECT DISTINCT alias.hash FROM conversion_jobs busy CROSS JOIN egress_owners owner ON owner.hash=busy.hash
 CROSS JOIN egress_owners alias ON alias.identity=owner.identity WHERE busy.token!='' AND busy.lease_until>?1
) `

// A local preparation failure can set next_run without measuring anything.
// Use the durable assessment of the collector identity for lane assignment.
// A returning alias with a prior result still receives any due health or
// compatibility renewal, without taking another identity's first-probe turn.
var ordinaryProbeCandidate = ordinaryLeasedAliases + `, due AS MATERIALIZED (
 SELECT hash,revision,next_run,token,lease_until,version FROM conversion_jobs
 WHERE (token='' OR lease_until<=?1) AND (next_run<=?1 OR version!=?2)
 AND (token!='' OR ` + endpointRetryAllowed("conversion_jobs.hash", "?1", "?2") + `)
 ), ready AS NOT MATERIALIZED (
 SELECT i.hash,i.kind,i.size,j.revision,j.next_run,fifo.created,fifo.last_started,
 (j.token!='' AND j.lease_until<=?1) AS expired_lease,
 NOT EXISTS(SELECT 1 FROM egress_owners o JOIN conversion_first_assessed a ON a.identity=o.identity WHERE o.hash=i.hash) AND NOT EXISTS(SELECT 1 FROM conversion_results r WHERE r.hash=i.hash AND r.version=?2 AND ` + endpointPreflightReceipt + `) AS unmeasured,
 NOT EXISTS(SELECT 1 FROM conversion_results receipt WHERE receipt.hash=i.hash
  AND NOT (receipt.core='blocked' AND receipt.connection='not_run'
   AND receipt.code IN ('probe_infrastructure_error','probe_job_timeout','probe_resource_or_signal_failure'))) AS never_tested,
 (coalesce(fifo.created,0)>?1-86400000 AND fifo.created+600000<=?1 AND coalesce(fifo.last_started,0)=0
  AND NOT EXISTS(SELECT 1 FROM conversion_results receipt WHERE receipt.hash=i.hash
  AND NOT (receipt.core='blocked' AND receipt.connection='not_run'
   AND receipt.code IN ('probe_infrastructure_error','probe_job_timeout','probe_resource_or_signal_failure')))) AS overdue_first
 FROM due j CROSS JOIN conversion_work_inputs i ON j.hash=i.hash
 LEFT JOIN conversion_schedule fifo ON fifo.hash=j.hash
 WHERE j.hash NOT IN busy_aliases
 AND NOT EXISTS(SELECT 1 FROM template_preparations own
 JOIN template_preparations same ON same.candidate_hash=own.candidate_hash AND same.version=own.version AND same.engine=own.engine
 JOIN conversion_jobs busy ON busy.hash=same.hash
 WHERE own.hash=j.hash AND own.candidate_hash!='' AND busy.hash!=j.hash AND busy.token!='' AND busy.lease_until>?1)
 ), turn(maintenance) AS (SELECT coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='conversion-first-grants'),0)>=7)
 SELECT hash,kind,size,revision,unmeasured,never_tested FROM ready i CROSS JOIN turn
 ORDER BY expired_lease DESC,((unmeasured OR never_tested)=maintenance),
 CASE WHEN (unmeasured OR never_tested) AND EXISTS(
  SELECT 1 FROM memberships m CROSS JOIN sources src ON src.id=m.source_id AND src.enabled=1
  CROSS JOIN artifacts a ON a.id=m.artifact_id AND a.expires>?1 WHERE m.raw_hash=i.hash
  AND NOT EXISTS(SELECT 1 FROM conversion_first_assessed done WHERE done.identity=m.artifact_id)
 ) THEN 0 WHEN unmeasured THEN 1 WHEN never_tested THEN 2 ELSE 3 END,(never_tested=0),
 overdue_first DESC,CASE WHEN overdue_first THEN coalesce(created,0) ELSE 0 END,
 CASE WHEN unmeasured OR never_tested THEN ` + conversionFirstSourceOrder + ` ELSE 0 END,
 CASE WHEN unmeasured OR never_tested THEN max(coalesce(created,0),coalesce(last_started,0)) ELSE next_run END,hash LIMIT 1`

// Indexed projection keeps the expensive ordinary/retained ownership views
// out of the candidate ranking hot path. Lease issuance still rechecks them.
var ordinaryProbeReadyCandidate = ordinaryLeasedAliases + `, due AS MATERIALIZED (
 SELECT hash,revision,next_run,token,lease_until,version FROM conversion_jobs
 WHERE (token='' OR lease_until<=?1) AND (next_run<=?1 OR version!=?2)
 AND (token!='' OR ` + endpointRetryAllowed("conversion_jobs.hash", "?1", "?2") + `)
 ), ready AS NOT MATERIALIZED (
 SELECT i.hash,i.kind,i.size,j.revision,j.next_run,fifo.created,fifo.last_started,
 (j.token!='' AND j.lease_until<=?1) AS expired_lease,
 NOT EXISTS(SELECT 1 FROM egress_owners o JOIN conversion_first_assessed a ON a.identity=o.identity WHERE o.hash=i.hash) AND NOT EXISTS(SELECT 1 FROM conversion_results r WHERE r.hash=i.hash AND r.version=?2 AND ` + endpointPreflightReceipt + `) AS unmeasured,
 NOT EXISTS(SELECT 1 FROM conversion_results receipt WHERE receipt.hash=i.hash
  AND NOT (receipt.core='blocked' AND receipt.connection='not_run'
   AND receipt.code IN ('probe_infrastructure_error','probe_job_timeout','probe_resource_or_signal_failure'))) AS never_tested,
 (coalesce(fifo.created,0)>?1-86400000 AND fifo.created+600000<=?1 AND coalesce(fifo.last_started,0)=0
  AND NOT EXISTS(SELECT 1 FROM conversion_results receipt WHERE receipt.hash=i.hash
  AND NOT (receipt.core='blocked' AND receipt.connection='not_run'
   AND receipt.code IN ('probe_infrastructure_error','probe_job_timeout','probe_resource_or_signal_failure')))) AS overdue_first
 FROM due j CROSS JOIN conversion_ready_queue i ON j.hash=i.hash
 LEFT JOIN conversion_schedule fifo ON fifo.hash=j.hash
 WHERE j.hash NOT IN busy_aliases
 AND NOT EXISTS(SELECT 1 FROM template_preparations own
 JOIN template_preparations same ON same.candidate_hash=own.candidate_hash AND same.version=own.version AND same.engine=own.engine
 JOIN conversion_jobs busy ON busy.hash=same.hash
 WHERE own.hash=j.hash AND own.candidate_hash!='' AND busy.hash!=j.hash AND busy.token!='' AND busy.lease_until>?1)
 ), turn(maintenance) AS (SELECT coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='conversion-first-grants'),0)>=7)
 SELECT hash,kind,size,revision,unmeasured,never_tested FROM ready i CROSS JOIN turn
 ORDER BY expired_lease DESC,((unmeasured OR never_tested)=maintenance),
 CASE WHEN (unmeasured OR never_tested) AND EXISTS(
  SELECT 1 FROM memberships m CROSS JOIN sources src ON src.id=m.source_id AND src.enabled=1
  CROSS JOIN artifacts a ON a.id=m.artifact_id AND a.expires>?1 WHERE m.raw_hash=i.hash
  AND NOT EXISTS(SELECT 1 FROM conversion_first_assessed done WHERE done.identity=m.artifact_id)
 ) THEN 0 WHEN unmeasured THEN 1 WHEN never_tested THEN 2 ELSE 3 END,(never_tested=0),
 overdue_first DESC,CASE WHEN overdue_first THEN coalesce(created,0) ELSE 0 END,
 CASE WHEN unmeasured OR never_tested THEN ` + conversionFirstSourceOrder + ` ELSE 0 END,
 CASE WHEN unmeasured OR never_tested THEN max(coalesce(created,0),coalesce(last_started,0)) ELSE next_run END,hash LIMIT 1`

// Validate one WAL-prefetched candidate after acquiring the writer. The
// optimistic read never grants a lease: eligibility, ownership and competing
// canonical aliases are fenced again in this transaction.
var ordinaryPrefetchedCandidate = `
SELECT i.kind,i.size,j.revision,
 NOT EXISTS(SELECT 1 FROM egress_owners o JOIN conversion_first_assessed a ON a.identity=o.identity WHERE o.hash=j.hash)
 AND NOT EXISTS(SELECT 1 FROM conversion_results r WHERE r.hash=j.hash AND r.version=?3 AND ` + endpointPreflightReceipt + `),
 NOT EXISTS(SELECT 1 FROM conversion_results receipt WHERE receipt.hash=j.hash
  AND NOT (receipt.core='blocked' AND receipt.connection='not_run'
   AND receipt.code IN ('probe_infrastructure_error','probe_job_timeout','probe_resource_or_signal_failure')))
FROM conversion_jobs j JOIN conversion_ready_queue i ON i.hash=j.hash
WHERE j.hash=?1
 AND (j.token='' OR j.lease_until<=?2)
 AND (j.next_run<=?2 OR j.version!=?3)
 AND (j.token!='' OR ` + endpointRetryAllowed("j.hash", "?2", "?3") + `)
 AND NOT EXISTS (
  SELECT 1 FROM egress_owners owner
  JOIN egress_owners alias ON alias.identity=owner.identity
  JOIN conversion_jobs busy ON busy.hash=alias.hash
  WHERE owner.hash=j.hash AND busy.token!='' AND busy.lease_until>?2)
 AND NOT EXISTS (
  SELECT 1 FROM template_preparations own
  JOIN template_preparations same ON same.candidate_hash=own.candidate_hash AND same.version=own.version AND same.engine=own.engine
  JOIN conversion_jobs busy ON busy.hash=same.hash
  WHERE own.hash=j.hash AND own.candidate_hash!='' AND busy.hash!=j.hash AND busy.token!='' AND busy.lease_until>?2)
`

// Fast first-test lane: select a current live raw which has waited at least ten
// minutes without any result. This WAL-reader hint does not lease anything.
// Writer-side ordinaryPrefetchedCandidate and ownership checks remain the sole
// authorities; a stale hint always falls back to normal fair selection.
var ordinaryOverdueLiveRaw = `
SELECT clock.hash FROM conversion_schedule clock INDEXED BY conversion_schedule_fifo
CROSS JOIN conversion_jobs j ON j.hash=clock.hash
CROSS JOIN conversion_ready_queue ready ON ready.hash=clock.hash
WHERE clock.created>?1-86400000 AND clock.created<=?1-600000 AND clock.last_started=0
 AND j.token='' AND (j.next_run<=?1 OR j.version!=?2)
 AND NOT EXISTS(SELECT 1 FROM conversion_results receipt WHERE receipt.hash=j.hash)
 AND coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='conversion-first-grants'),0)<7
 AND CASE WHEN EXISTS(SELECT 1 FROM memberships WHERE raw_hash=j.hash)
 THEN ` + conversionOwnershipScope("j.hash") + " SELECT " + currentConversionMember + `) ELSE 0 END
ORDER BY clock.created,clock.hash LIMIT 1`

// An old unstarted sandbox is not a failed VPN. Opportunistically renew a
// fresh source-owned infrastructure failure after the due initial-test lane,
// retaining the seven-to-one maintenance turn and all writer-side fences.
// Start with recoverable receipts. A candidate consults just its current
// owners and their historical aliases, including exclusions on a sibling.
var ordinaryDueInfrastructure = `
SELECT receipt.hash FROM conversion_results receipt
CROSS JOIN conversion_jobs j ON j.hash=receipt.hash
CROSS JOIN conversion_ready_queue ready ON ready.hash=receipt.hash
WHERE receipt.core='blocked' AND receipt.connection='not_run' AND receipt.code='probe_infrastructure_error'
 AND receipt.tested+120000<=?1
 AND j.token='' AND j.next_run<=?1
 AND coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='conversion-first-grants'),0)<7
 AND EXISTS(SELECT 1 FROM memberships WHERE raw_hash=receipt.hash)
 AND ` + conversionOwnershipScope("receipt.hash") + ` SELECT ` + currentConversionMemberAt("?1") + `)
ORDER BY receipt.tested,receipt.hash LIMIT 1`

// First-test indexed lane. Historical turnover can create thousands of due
// maintenance jobs. When a raw has no receipt, rank just the missing raws,
// retaining the EXACT same source-turn and FIFO clocks as the full selector.
// All alias and ownership exclusions are checked again by the writer.
// Check the receipt before fetching queue and FIFO rows for the few survivors.
// The presence of an expired lease defers to the authoritative selector,
// which always reclaims interrupted work before issuing a fresh lease.
const ordinaryFastUnmeasuredFirst = `
SELECT j.hash FROM conversion_jobs j
LEFT JOIN conversion_results receipt ON receipt.hash=j.hash
CROSS JOIN conversion_ready_queue i ON i.hash=j.hash
CROSS JOIN conversion_schedule fifo ON fifo.hash=j.hash
WHERE j.token='' AND (j.next_run<=?1 OR j.version!=?2)
 AND (
   receipt.hash IS NULL OR
   (receipt.core='blocked' AND receipt.connection='not_run'
    AND receipt.code IN ('probe_infrastructure_error','probe_job_timeout','probe_resource_or_signal_failure'))
 )
 AND coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='conversion-first-grants'),0)<7
 AND NOT EXISTS(SELECT 1 FROM conversion_jobs expired
   JOIN conversion_ready_queue ready ON ready.hash=expired.hash
   WHERE expired.token!='' AND expired.lease_until<=?1)
ORDER BY ` + conversionFirstSourceOrder + `,
 max(coalesce(fifo.created,0),coalesce(fifo.last_started,0)),j.hash LIMIT 1`

// Maintenance grant after seven first tests. A current, already assessed raw
// may be renewed without expanding the historical first-assessment graph.
// This is an advisory hint only: the writer still checks ownership, aliases,
// candidate-level leases and current policy before issuing a job.
var ordinaryFastAssessedMaintenance = `
SELECT j.hash FROM conversion_jobs j
JOIN conversion_ready_queue i ON i.hash=j.hash
JOIN conversion_results r ON r.hash=j.hash
WHERE j.token='' AND (j.next_run<=?1 OR j.version!=?2)
 AND coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='conversion-first-grants'),0)>=7
 AND ` + endpointRetryAllowed("j.hash", "?1", "?2") + `
 AND EXISTS(SELECT 1 FROM egress_owners owner
   JOIN conversion_first_assessed assessed ON assessed.identity=owner.identity
   WHERE owner.hash=j.hash)
 AND NOT EXISTS(SELECT 1 FROM conversion_jobs expired
   JOIN conversion_ready_queue ready ON ready.hash=expired.hash
   WHERE expired.token!='' AND expired.lease_until<=?1)
ORDER BY j.next_run,j.hash LIMIT 1`
