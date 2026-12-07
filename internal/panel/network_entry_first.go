package panel

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"time"
)

// This is an accounting fact only. Input ownership, endpoint receipts and
// publishable evidence all have their own bounded lifetimes and fences.
// The parse trigger runs inside the existing token/lease/ownership-checked
// update. The delete trigger preserves older facts during online backfill.
const networkFirstDDL = `
 CREATE TABLE IF NOT EXISTS network_entry_first_assessments(
 fingerprint BLOB PRIMARY KEY CHECK(typeof(fingerprint)='blob' AND length(fingerprint)=32),
 first_assessed INTEGER NOT NULL CHECK(first_assessed>0)
 ) WITHOUT ROWID;
 CREATE TRIGGER IF NOT EXISTS network_entry_first_on_parse AFTER UPDATE OF parsed ON network_entry_profiles
 WHEN OLD.parsed=0 AND NEW.parsed>0 AND length(unhex(NEW.identity))=32
 AND NOT EXISTS(SELECT 1 FROM network_entry_first_assessments WHERE fingerprint=unhex(NEW.identity)) BEGIN
 INSERT INTO network_entry_first_assessments(fingerprint,first_assessed) VALUES(unhex(NEW.identity),NEW.parsed); END;
 CREATE TRIGGER IF NOT EXISTS network_entry_first_on_delete BEFORE DELETE ON network_entry_profiles
 WHEN OLD.parsed>0 AND length(unhex(OLD.identity))=32
 AND NOT EXISTS(SELECT 1 FROM network_entry_first_assessments WHERE fingerprint=unhex(OLD.identity)) BEGIN
 INSERT INTO network_entry_first_assessments(fingerprint,first_assessed) VALUES(unhex(OLD.identity),OLD.parsed); END;`

const networkFirstPage = 128
const networkFirstCursor = "network-entry-first-backfill-v1"

// Walk the existing primary key once. Reading the upper key, recording the
// small page and moving its cursor share one commit. No old profile can be
// lost to simultaneous retention cleanup, and a crash repeats at most a page.
func (s *Store) backfillNetworkFirstPage(ctx context.Context) (bool, error) {
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return false, err
	}
	defer release()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var cursor string
	err = tx.QueryRowContext(ctx, "SELECT value FROM metadata WHERE key=?", networkFirstCursor).Scan(&cursor)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if cursor == "done" {
		return true, nil
	}
	var upper sql.NullString
	if err = tx.QueryRowContext(ctx, `SELECT max(identity) FROM
 (SELECT identity FROM network_entry_profiles WHERE identity>? ORDER BY identity LIMIT ?)`, cursor, networkFirstPage).Scan(&upper); err != nil {
		return false, err
	}
	next := "done"
	if upper.Valid {
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO network_entry_first_assessments(fingerprint,first_assessed)
 SELECT unhex(identity),parsed FROM network_entry_profiles WHERE identity>? AND identity<=? AND parsed>0`, cursor, upper.String); err != nil {
			return false, err
		}
		next = upper.String
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO metadata(key,value) VALUES(?,?)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value`, networkFirstCursor, next); err != nil {
		return false, err
	}
	return !upper.Valid, tx.Commit()
}

// The one-time migration has its own pressure-gated lane. Slow feed refreshes
// cannot hold it up. After completion a restart reads only the saved marker.
func (s *Store) runNetworkFirstBackfill(ctx context.Context) {
	for s.backgroundIO.wait(ctx, 5*time.Second) {
		done, err := s.backfillNetworkFirstPage(ctx)
		if done && err == nil {
			return
		}
		delay := 5 * time.Second
		if err != nil && ctx.Err() == nil {
			log.Print("datacenter first-assessment history will resume")
			delay = time.Minute
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
