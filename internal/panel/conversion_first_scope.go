package panel

import "strings"

// Callers that have an affected set can narrow whole identity partitions before
// ranking aliases. Filtering raw hashes inside ROW_NUMBER changes the winner.
const rankedConversionFirst = ` SELECT hash,kind,size FROM (
 SELECT b.hash,e.kind,e.size,row_number() OVER(PARTITION BY b.identity ORDER BY
 CASE WHEN j.token!='' AND j.lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) THEN 0 ELSE 1 END,b.hash) AS representative
 FROM conversion_first_backlog b CROSS JOIN sources s ON s.id=b.source_id AND s.enabled=1
 CROSS JOIN egress_jobs e ON e.hash=b.hash AND e.state!='DELETED' AND e.paused=0
 LEFT JOIN conversion_jobs j ON j.hash=b.hash
 WHERE NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=b.identity AND c.expires>CAST(unixepoch('subsec')*1000 AS INTEGER))
 AND NOT EXISTS(SELECT 1 FROM input_blocked i WHERE i.hash=b.hash)
 AND NOT EXISTS(SELECT 1 FROM input_blocked_identities i WHERE i.identity=b.identity)
 AND (j.token!='' AND j.lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) OR NOT EXISTS(
 SELECT 1 FROM memberships m JOIN sources ms ON ms.id=m.source_id AND ms.enabled=1 JOIN artifacts a ON a.id=m.artifact_id
 WHERE m.artifact_id=b.identity AND a.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)))
`
const selectedConversionFirst = ` ) WHERE representative=1`

// A rollback-compatible view optimization fixes a pathological query plan: scanning historical egress
// jobs by paused status instead of starting with the small retained first
// backlog. CROSS JOIN fixes join order without changing eligibility.
func (s *Store) optimizeConversionFirstScope() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var definition string
	if err = tx.QueryRow("SELECT sql FROM sqlite_master WHERE type='view' AND name='conversion_first_inputs'").Scan(&definition); err != nil {
		return err
	}
	if strings.Contains(definition, "CROSS JOIN egress_jobs e") {
		return nil
	}
	_, err = tx.Exec(`DROP VIEW conversion_work_inputs; DROP VIEW conversion_first_inputs;
 CREATE VIEW conversion_first_inputs AS
` + rankedConversionFirst + selectedConversionFirst + `;
 CREATE VIEW conversion_work_inputs AS SELECT hash,kind,size FROM conversion_inputs UNION ALL SELECT f.hash,f.kind,f.size FROM conversion_first_inputs f WHERE NOT EXISTS(SELECT 1 FROM conversion_inputs i WHERE i.hash=f.hash);`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// Materializing ordinary ownership once avoids expanding the expensive
// eligibility graph again for each retained first-assessment alias. This is
// a pure view optimization: the same authoritative source and exclusion rules
// apply, and the existing schema version remains rollback-compatible.
func (s *Store) optimizeConversionWorkInputs() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var definition string
	if err = tx.QueryRow("SELECT sql FROM sqlite_master WHERE type='view' AND name='conversion_work_inputs'").Scan(&definition); err != nil {
		return err
	}
	if strings.Contains(definition, "ordinary AS MATERIALIZED") {
		return nil
	}
	_, err = tx.Exec(`DROP VIEW conversion_work_inputs;
 CREATE VIEW conversion_work_inputs AS
 WITH ordinary AS MATERIALIZED (SELECT hash,kind,size FROM conversion_inputs)
 SELECT hash,kind,size FROM ordinary
 UNION ALL SELECT f.hash,f.kind,f.size FROM conversion_first_inputs f
 WHERE NOT EXISTS(SELECT 1 FROM ordinary i WHERE i.hash=f.hash);`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// Keep FIFO rows in lockstep with newly admitted jobs. Previously every
// worker claim scanned all historical jobs to INSERT OR IGNORE schedule rows.
// The trigger is installed after legacy migrations and preserves the existing
// first-clock schedule trigger. Backfill is idempotent for older databases.
func (s *Store) ensureConversionScheduleTrigger() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`CREATE TRIGGER IF NOT EXISTS conversion_job_schedule AFTER INSERT ON conversion_jobs BEGIN
 INSERT OR IGNORE INTO conversion_schedule(hash,created)
 VALUES(NEW.hash,CAST(unixepoch('subsec')*1000 AS INTEGER)); END;
 INSERT OR IGNORE INTO conversion_schedule(hash,created)
 SELECT hash,CAST(unixepoch('subsec')*1000 AS INTEGER) FROM conversion_jobs;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// Ready inputs are an indexed, durable projection of current ownership.
// Synchronizers update this in the same transaction as conversion_jobs.
// A live ownership recheck at lease issuance remains mandatory because time-
// dependent exclusions can change between synchronizations.
func (s *Store) ensureConversionReadyQueue() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`CREATE INDEX IF NOT EXISTS conversion_excluded_raw ON input_exclusions(hash);
 CREATE INDEX IF NOT EXISTS conversion_infrastructure_retry ON conversion_results(tested,hash)
 WHERE core='blocked' AND connection='not_run' AND code='probe_infrastructure_error';
 CREATE TABLE IF NOT EXISTS conversion_ready_queue(
 hash TEXT PRIMARY KEY REFERENCES conversion_jobs(hash) ON DELETE CASCADE,
 kind TEXT NOT NULL,size INTEGER NOT NULL) WITHOUT ROWID;
 INSERT OR IGNORE INTO conversion_ready_queue(hash,kind,size)
 SELECT i.hash,i.kind,i.size FROM conversion_work_inputs i
 JOIN conversion_jobs j ON j.hash=i.hash;
 DELETE FROM conversion_ready_queue WHERE hash NOT IN (SELECT hash FROM conversion_work_inputs);`)
	if err != nil {
		return err
	}
	return tx.Commit()
}
