package panel

import (
	"context"
	"database/sql"
)

// conversionAffected records exact raw aliases belonging to a source before
// its generation is replaced. Both the source and its historical first-probe
// aliases must be considered. The caller owns the writer transaction.
func conversionAffected(ctx context.Context, tx *sql.Tx, source string) error {
	_, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS conversion_affected(hash TEXT PRIMARY KEY) WITHOUT ROWID;
 DELETE FROM temp.conversion_affected;
 INSERT OR IGNORE INTO temp.conversion_affected(hash)
 SELECT raw_hash FROM memberships WHERE source_id=?1;
 INSERT OR IGNORE INTO temp.conversion_affected(hash)
 SELECT hash FROM conversion_first_backlog WHERE source_id=?1;
 INSERT OR IGNORE INTO temp.conversion_affected(hash)
 SELECT a.hash FROM egress_owners a WHERE a.identity IN
 (SELECT artifact_id FROM memberships WHERE source_id=?1 UNION SELECT identity FROM conversion_first_backlog WHERE source_id=?1)`, source)
	return err
}

// syncConversionAffected is a bounded, exact-delta path for a single source
// replacement. Up to 4096 exact raw aliases are reconciled atomically.
// A larger batch falls back to the comprehensive ownership reconciliation.
// Every candidate remains checked against authoritative current ownership.
func syncConversionAffected(ctx context.Context, tx *sql.Tx, source string) (bool, error) {
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO temp.conversion_affected(hash)
 SELECT raw_hash FROM memberships WHERE source_id=?1;
 INSERT OR IGNORE INTO temp.conversion_affected(hash)
 SELECT hash FROM conversion_first_backlog WHERE source_id=?1;
 INSERT OR IGNORE INTO temp.conversion_affected(hash)
 SELECT a.hash FROM egress_owners a WHERE a.identity IN
 (SELECT artifact_id FROM memberships WHERE source_id=?1 UNION SELECT identity FROM conversion_first_backlog WHERE source_id=?1)`, source)
	if err != nil {
		return false, err
	}
	var n int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM temp.conversion_affected`).Scan(&n); err != nil {
		return false, err
	}
	if n > 4096 {
		return false, nil
	}
	// Evaluate current ownership for just the affected raw digests. This
	// preserves shared sources and a retained leased first assessment.
	_, err = tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS conversion_delta_live(hash TEXT PRIMARY KEY,kind TEXT,size INTEGER) WITHOUT ROWID;
 DELETE FROM temp.conversion_delta_live;
 INSERT OR IGNORE INTO temp.conversion_delta_live(hash,kind,size)
 SELECT m.raw_hash,m.kind,m.size FROM temp.conversion_affected changed
 JOIN memberships m ON m.raw_hash=changed.hash
 JOIN artifacts a ON a.id=m.artifact_id
 JOIN sources src ON src.id=m.source_id AND src.enabled=1
 WHERE a.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)
 AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.expires>CAST(unixepoch('subsec')*1000 AS INTEGER))
 AND m.raw_hash NOT IN (SELECT hash FROM input_blocked)
 AND a.id NOT IN (SELECT identity FROM input_blocked_identities);
 INSERT OR IGNORE INTO temp.conversion_delta_live(hash,kind,size)
 SELECT e.hash,e.kind,e.size FROM temp.conversion_affected changed
 JOIN egress_eligible e ON e.hash=changed.hash;
 INSERT OR IGNORE INTO temp.conversion_delta_live(hash,kind,size)
 `+rankedConversionFirst+`
 AND b.identity IN (SELECT alias.identity FROM temp.conversion_affected changed
                    CROSS JOIN conversion_first_backlog alias ON alias.hash=changed.hash)
 `+selectedConversionFirst+`
 AND hash IN (SELECT hash FROM temp.conversion_affected);
 DELETE FROM conversion_jobs WHERE hash IN (SELECT hash FROM temp.conversion_affected)
 AND NOT EXISTS(SELECT 1 FROM temp.conversion_delta_live live WHERE live.hash=conversion_jobs.hash);
 INSERT OR IGNORE INTO conversion_jobs(hash) SELECT hash FROM temp.conversion_delta_live;
 INSERT INTO conversion_ready_queue(hash,kind,size)
 SELECT hash,kind,size FROM temp.conversion_delta_live WHERE true
 ON CONFLICT(hash) DO UPDATE SET kind=excluded.kind,size=excluded.size
 WHERE kind!=excluded.kind OR size!=excluded.size`)
	return err == nil, err
}
