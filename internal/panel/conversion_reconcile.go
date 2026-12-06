package panel

import (
	"context"
	"log"
	"time"
)

// A small self-healing lane covers inputs that become eligible through
// independent Residential/egress transitions between source synchronizations.
// All admissions are verified against the authoritative live input view inside
// the writer transaction. No result, health, or label is manufactured.
// Restrict the window to complete alias partitions that contain a missing
// projection. Ranking all retained identities on every audit is unnecessary.
const missingConversionWork = `
WITH missing_retained(identity) AS MATERIALIZED (
 SELECT DISTINCT b.identity FROM conversion_first_backlog b
 WHERE NOT EXISTS(SELECT 1 FROM conversion_ready_queue q JOIN conversion_jobs j ON j.hash=q.hash WHERE q.hash=b.hash)
), retained AS (` + rankedConversionFirst + `
 AND b.identity IN (SELECT identity FROM missing_retained)
` + selectedConversionFirst + `)
SELECT i.hash FROM conversion_inputs i WHERE NOT EXISTS
 (SELECT 1 FROM conversion_ready_queue q JOIN conversion_jobs j ON j.hash=q.hash WHERE q.hash=i.hash)
UNION
SELECT f.hash FROM retained f WHERE NOT EXISTS
 (SELECT 1 FROM conversion_ready_queue q JOIN conversion_jobs j ON j.hash=q.hash WHERE q.hash=f.hash)
LIMIT 64`

func (s *Store) reconcileMissingConversionWork(ctx context.Context) (int, error) {
	rows, err := s.workerReader().QueryContext(ctx, missingConversionWork)
	if err != nil {
		return 0, err
	}
	hashes := make([]string, 0, 64)
	for rows.Next() {
		var hash string
		if err = rows.Scan(&hash); err != nil {
			break
		}
		hashes = append(hashes, hash)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil || len(hashes) == 0 {
		return 0, err
	}

	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return 0, err
	}
	defer release()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `
CREATE TEMP TABLE IF NOT EXISTS conversion_audit_candidates(hash TEXT PRIMARY KEY) WITHOUT ROWID;
DELETE FROM temp.conversion_audit_candidates;
CREATE TEMP TABLE IF NOT EXISTS conversion_audit_live(hash TEXT PRIMARY KEY,kind TEXT,size INTEGER) WITHOUT ROWID;
DELETE FROM temp.conversion_audit_live;`)
	if err != nil {
		return 0, err
	}
	for _, hash := range hashes {
		if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO temp.conversion_audit_candidates(hash) VALUES(?)", hash); err != nil {
			return 0, err
		}
	}
	_, err = tx.ExecContext(ctx, `
INSERT OR IGNORE INTO temp.conversion_audit_live(hash,kind,size)
SELECT i.hash,i.kind,i.size FROM conversion_inputs i
JOIN temp.conversion_audit_candidates candidate ON candidate.hash=i.hash;
INSERT OR IGNORE INTO temp.conversion_audit_live(hash,kind,size)
`+rankedConversionFirst+`
 AND b.identity IN (
  SELECT alias.identity FROM temp.conversion_audit_candidates c
  CROSS JOIN conversion_first_backlog alias ON alias.hash=c.hash)
`+selectedConversionFirst+`
 AND hash IN (SELECT hash FROM temp.conversion_audit_candidates);`)
	if err != nil {
		return 0, err
	}
	admitted, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO conversion_jobs(hash) SELECT hash FROM temp.conversion_audit_live;`)
	if err != nil {
		return 0, err
	}
	ready, err := tx.ExecContext(ctx, `
INSERT INTO conversion_ready_queue(hash,kind,size)
SELECT hash,kind,size FROM temp.conversion_audit_live WHERE true
ON CONFLICT(hash) DO UPDATE SET kind=excluded.kind,size=excluded.size
WHERE kind!=excluded.kind OR size!=excluded.size;`)
	if err != nil {
		return 0, err
	}
	n, _ := admitted.RowsAffected()
	m, _ := ready.RowsAffected()
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return int(n + m), nil
}

func (s *Store) RunConversionQueueReconciler(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for s.backgroundIO.wait(ctx, 10*time.Second) {
		sub, cancel := context.WithTimeout(ctx, 15*time.Second)
		recovered, err := s.reconcileMissingConversionWork(sub)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Printf("conversion queue reconciliation will retry: %T", err)
		}
		if recovered > 0 {
			log.Printf("conversion_queue_recovered=%d", recovered)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
