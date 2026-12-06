package panel

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/protocolpolicy"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

// Preparation is cheap, deterministic and independent of connectivity. Never
// insert its output into conversion_results or treat it as a health receipt.
func (s *Store) migrateV43() error {
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var v int
	if e = tx.QueryRow("PRAGMA user_version").Scan(&v); e != nil {
		return e
	}
	if v >= 43 {
		return nil
	}
	_, e = tx.Exec(`CREATE TABLE IF NOT EXISTS template_preparations(hash TEXT PRIMARY KEY REFERENCES conversion_jobs(hash) ON DELETE CASCADE,version TEXT NOT NULL,candidate_hash TEXT NOT NULL,code TEXT NOT NULL,engine TEXT NOT NULL,rule TEXT NOT NULL,prepared INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS prepared_candidate ON template_preparations(candidate_hash);
 CREATE TABLE IF NOT EXISTS prepared_rotation(scope TEXT PRIMARY KEY,cursor TEXT NOT NULL);
 PRAGMA user_version=43;`)
	if e != nil {
		return e
	}
	return tx.Commit()
}

// Small steady-state batches only need ownership checks for the few hashes
// missing a current preparation. On bursts rank the complete ownership view.
const preparationJoins = ` LEFT JOIN template_preparations p ON p.hash=i.hash JOIN conversion_jobs j ON j.hash=i.hash LEFT JOIN conversion_results r ON r.hash=i.hash`
const preparationNeeded = `(r.connection='passed' AND r.valid_until>CAST(unixepoch('subsec')*1000 AS INTEGER) AND r.candidate_hash=r.runtime_hash AND coalesce(p.candidate_hash,'')!=r.candidate_hash) OR coalesce(p.version,'')!=?1 OR (p.code='original_blob_unavailable' AND p.prepared<?2) OR (j.token='' AND EXISTS(SELECT 1 FROM conversion_receipts c WHERE c.candidate_hash=p.candidate_hash AND c.version=p.version AND c.engine=p.engine AND c.valid_until>CAST(unixepoch('subsec')*1000 AS INTEGER) AND (coalesce(r.tested,0)<c.tested OR coalesce(r.version,'')!=c.version)))`

func currentPreparationOwner(hashExpr string) string {
	return conversionOwnershipScope(hashExpr) + " SELECT " + currentConversionMember +
		" OR EXISTS(SELECT 1 FROM egress_eligible e WHERE e.hash=(SELECT hash FROM target)))"
}

var preparationDueSQL = `WITH attributed(hash) AS MATERIALIZED (
	SELECT raw_hash FROM memberships UNION SELECT hash FROM egress_jobs WHERE state='RESIDENTIAL'
), needs(hash,prepared) AS MATERIALIZED (
	SELECT i.hash,coalesce(p.prepared,0) FROM attributed i ` + preparationJoins + `
	WHERE ` + preparationNeeded + ` LIMIT 17
)
SELECT hash FROM (
	SELECT n.hash,n.prepared FROM needs n
	WHERE (SELECT count(*) FROM needs)<17 AND ` + currentPreparationOwner("n.hash") + `
	UNION ALL SELECT i.hash,coalesce(p.prepared,0) FROM conversion_inputs i ` + preparationJoins + `
	WHERE (SELECT count(*) FROM needs)=17 AND (` + preparationNeeded + `)
) ORDER BY prepared,hash LIMIT 128`

// A bounded batch releases the DB reader before decrypting or formatting. Blob
// references are pinned until the ownership-checked insert commits, including GC.
func (s *Store) PrepareBatch(ctx context.Context) (int, error) {
	rows, e := s.workerReader().QueryContext(ctx, preparationDueSQL, convert.Version, time.Now().Add(-time.Minute).UnixMilli())
	if e != nil {
		return 0, e
	}
	var hashes []string
	for rows.Next() {
		var h string
		if e = rows.Scan(&h); e != nil {
			break
		}
		hashes = append(hashes, h)
	}
	e2 := rows.Err()
	rows.Close()
	if e != nil {
		return 0, e
	}
	if e2 != nil {
		return 0, e2
	}
	if len(hashes) == 0 {
		return 0, nil
	}
	type entry struct{ hash, candidate, code, engine, rule string }
	prepared := []entry{}
	defer func() {
		for _, v := range prepared {
			if v.candidate != "" {
				s.vault.Release(v.candidate)
			}
		}
	}()
	for _, h := range hashes {
		if e = ctx.Err(); e != nil {
			return 0, e
		}
		var raw []byte
		body, err := s.openExportBlob(h)
		if err == nil {
			raw, err = io.ReadAll(io.LimitReader(body, repair.MaxBytes+1))
			body.Close()
		}
		p := convert.Prepare(raw)
		if err != nil {
			p.Candidates = nil
			p.Code = "original_blob_unavailable"
		}
		if len(p.Candidates) > 0 && protocolpolicy.Disabled("", p.Candidates[0].Config) {
			p.Candidates = nil
			p.Code = protocolpolicy.Code
		}
		candidate := ""
		engine := "xray"
		rule := ""
		if len(p.Candidates) > 0 {
			c := p.Candidates[0]
			rule = c.Rule
			if c.Engine != "" {
				engine = c.Engine
			}
			ref, err := s.vault.PutBytes(ctx, c.Config)
			if err != nil {
				return 0, err
			}
			candidate = ref.Hash
		}

		prepared = append(prepared, entry{h, candidate, p.Code, engine, rule})
	}
	// Recheck current ownership once for the whole bounded batch, under a
	// reserved writer. Re-materializing the UNION view for every row is O(N²)
	// on a populated host and used to dominate preparation latency.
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
	if _, err = tx.ExecContext(ctx, "UPDATE conversion_settings SET enabled=enabled WHERE id=1"); err != nil {
		return 0, err
	}
	liveQuery := "SELECT i.hash FROM conversion_inputs i JOIN conversion_jobs j ON j.hash=i.hash"
	var liveArgs []any
	if len(hashes) <= 16 {
		raw, err := json.Marshal(hashes)
		if err != nil {
			return 0, err
		}
		liveQuery = "SELECT j.hash FROM json_each(?) selected CROSS JOIN conversion_jobs j ON j.hash=selected.value WHERE " + currentPreparationOwner("j.hash")
		liveArgs = []any{string(raw)}
	}
	liveRows, err := tx.QueryContext(ctx, liveQuery, liveArgs...)
	if err != nil {
		return 0, err
	}
	live := map[string]bool{}
	for liveRows.Next() {
		var h string
		if err = liveRows.Scan(&h); err != nil {
			break
		}
		live[h] = true
	}
	rowErr := liveRows.Err()
	liveRows.Close()
	if err != nil {
		return 0, err
	}
	if rowErr != nil {
		return 0, rowErr
	}
	statement, err := tx.PrepareContext(ctx, `INSERT INTO template_preparations VALUES(?,?,?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET version=excluded.version,candidate_hash=excluded.candidate_hash,code=excluded.code,engine=excluded.engine,rule=excluded.rule,prepared=excluded.prepared`)
	if err != nil {
		return 0, err
	}
	defer statement.Close()
	now := time.Now().UnixMilli()
	for _, v := range prepared {
		if !live[v.hash] {
			continue
		}
		// A concurrent successful probe owns the exact tested template.
		var verified int
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM conversion_results WHERE hash=? AND version=? AND connection='passed' AND core='passed' AND valid_until>? AND candidate_hash=runtime_hash)`, v.hash, convert.Version, now).Scan(&verified); err != nil {
			return 0, err
		}
		if verified != 0 {
			if _, err = tx.ExecContext(ctx, `INSERT INTO template_preparations SELECT r.hash,r.version,r.candidate_hash,r.code,coalesce(json_extract(e.metadata,'$.engine'),'xray'),r.rule,r.tested FROM conversion_results r JOIN conversion_evidence e ON e.hash=r.hash WHERE r.hash=? ON CONFLICT(hash) DO UPDATE SET version=excluded.version,candidate_hash=excluded.candidate_hash,code=excluded.code,engine=excluded.engine,rule=excluded.rule,prepared=excluded.prepared`, v.hash); err != nil {
				return 0, err
			}
			continue
		}
		if _, err = statement.ExecContext(ctx, v.hash, convert.Version, v.candidate, v.code, v.engine, v.rule, now); err != nil {
			return 0, err
		}
		if err = reuseConversionReceipt(ctx, tx, v.hash, v.candidate, v.engine, v.rule, now); err != nil {
			return 0, err
		}
		if v.candidate == "" && v.code != "original_blob_unavailable" {
			// No leased probe is superseded by structural preparation.
			_, err = tx.ExecContext(ctx, `INSERT INTO conversion_results SELECT hash,'',0,'preparation','not_run','not_run',?,?,0,'',?,0 FROM conversion_jobs WHERE hash=? AND token='' ON CONFLICT(hash) DO UPDATE SET candidate_hash='',candidate_size=0,rule='preparation',core='not_run',connection='not_run',code=excluded.code,tested=excluded.tested,valid_until=0,runtime_hash='',version=excluded.version,requires_connection=0`, v.code, now, convert.Version, v.hash)
			if err != nil {
				return 0, err
			}
			if _, err = tx.ExecContext(ctx, "UPDATE conversion_jobs SET state='blocked',version=?,next_run=? WHERE hash=? AND token=''", convert.Version, now+3600000, v.hash); err != nil {
				return 0, err
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}

	return len(hashes), nil
}

// The expiry index and a bounded index walk avoid a writer grant and sorting
// every receipt when both cleanup conditions are false. A due batch uses the
// same authoritative deletion, with the latest committed rows under the writer.
func (s *Store) prunePreparationReceipts(ctx context.Context, now int64) error {
	var due bool
	err := s.workerReader().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM conversion_receipts WHERE valid_until<=?1)
 OR EXISTS(SELECT 1 FROM conversion_receipts LIMIT 1 OFFSET 10000)`, now).Scan(&due)
	if err != nil || !due {
		return err
	}
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	_, err = s.db.ExecContext(ctx, "DELETE FROM conversion_receipts WHERE valid_until<=? OR rowid IN(SELECT rowid FROM conversion_receipts ORDER BY tested DESC LIMIT -1 OFFSET 10000)", now)
	return err
}

func (s *Store) RunPreparer(ctx context.Context) {
	lastCleanup := time.Time{}
	for s.backgroundIO.wait(ctx, time.Second) {
		if time.Since(lastCleanup) > time.Minute && s.prunePreparationReceipts(ctx, time.Now().UnixMilli()) == nil {
			lastCleanup = time.Now()
		}
		n, e := s.PrepareBatch(ctx)
		if e != nil && ctx.Err() == nil {
			log.Print("template preparation will retry")
		}
		delay := time.Second
		if n == 128 && e == nil {
			delay = 20 * time.Millisecond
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
