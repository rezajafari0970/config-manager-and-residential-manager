package panel

import (
	"context"
	"database/sql"
	"errors"
	"sync"
)

const egressReadySQL = egressClaimCandidates + `SELECT
    (SELECT enabled FROM egress_settings WHERE id=1)!=0 AND
    EXISTS(SELECT 1 FROM claim_scope c CROSS JOIN egress_jobs ON egress_jobs.hash=c.hash WHERE ` + egressClaimDue + `
    AND EXISTS(SELECT 1 FROM egress_work w WHERE w.hash=egress_jobs.hash))`

func egressRankSQL(lane string, turn uint64) string {
	ranked := egressRankedClaim(lane, turn)
	return egressClaimCandidates + `SELECT streak,
 EXISTS(SELECT 1 FROM egress_jobs WHERE token!='' AND NOT EXISTS(SELECT 1 FROM egress_inventory i WHERE i.hash=egress_jobs.hash))
 OR EXISTS(SELECT 1 FROM egress_run_members WHERE run=(SELECT max(id) FROM egress_runs) AND status='pending' AND NOT EXISTS(SELECT 1 FROM egress_inventory i WHERE i.hash=egress_run_members.hash)),
 CASE WHEN (SELECT enabled FROM egress_settings WHERE id=1)!=0 AND (SELECT count(*) FROM egress_jobs WHERE token!='' AND lease_until>:claim_now)<:worker_limit
 THEN coalesce((` + ranked + `),'') ELSE '' END FROM dispatch`
}

// Only the fixed priority variants of egressRankSQL and egressReadySQL reach this
// per-store cache. DB-level statements do not reserve a WAL connection. The
// pool prepares each handle on a connection when it is first needed there.
type egressReadStatements struct {
	mu       sync.Mutex
	prepared map[string]*sql.Stmt
	closed   bool
}

func (p *egressReadStatements) get(ctx context.Context, db *sql.DB, query string) (*sql.Stmt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	existing, closed := p.prepared[query], p.closed
	p.mu.Unlock()
	if closed {
		return nil, sql.ErrConnDone
	}
	if existing != nil {
		return existing, nil
	}
	// A cancelled caller waiting for a reader must neither hold the cache
	// lock nor leave a failed preparation for the next worker.
	fresh, err := db.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	existing = p.prepared[query]
	switch {
	case p.closed:
		err = sql.ErrConnDone
	case ctx.Err() != nil:
		err = ctx.Err()
	case existing == nil:
		if p.prepared == nil {
			p.prepared = make(map[string]*sql.Stmt)
		}
		p.prepared[query] = fresh
		p.mu.Unlock()
		return fresh, nil
	}
	p.mu.Unlock()
	fresh.Close()
	if err != nil {
		return nil, err
	}
	return existing, nil
}

func (p *egressReadStatements) close() error {
	p.mu.Lock()
	p.closed = true
	statements := p.prepared
	p.prepared = nil
	p.mu.Unlock()
	var err error
	for _, stmt := range statements {
		err = errors.Join(err, stmt.Close())
	}
	return err
}
