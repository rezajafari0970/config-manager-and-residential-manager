package panel

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

func TestEgressPreparedRanksCoverEverySchedulingTurn(t *testing.T) {
	s := testStore(t)
	newExportSource(t, s, "prepared-turns", sourceURI(733), sourceURI(734))
	ctx := context.Background()
	db := s.workerReader()
	args := []any{sql.Named("claim_now", egress.Now()), sql.Named("worker_limit", egress.MaxWorkers)}
	type result struct {
		streak  int
		cleanup bool
		hash    string
	}
	seen := make(map[string]*sql.Stmt)
	for _, lane := range []string{"", "initial", "followup"} {
		for turn := uint64(0); turn < 120; turn++ {
			query := egressRankSQL(lane, turn)
			stmt, err := s.egressQueries.get(ctx, db, query)
			if err != nil {
				t.Fatal(err)
			}
			if previous := seen[query]; previous != nil {
				if stmt != previous {
					t.Fatalf("repeated prepare for lane %q turn %d", lane, turn)
				}
				continue
			}
			seen[query] = stmt
			var direct, prepared result
			if err = db.QueryRowContext(ctx, query, args...).Scan(&direct.streak, &direct.cleanup, &direct.hash); err != nil {
				t.Fatal(err)
			}
			if err = stmt.QueryRowContext(ctx, args...).Scan(&prepared.streak, &prepared.cleanup, &prepared.hash); err != nil {
				t.Fatal(err)
			}
			if prepared != direct || prepared.hash == "" {
				t.Fatalf("wrong ranked row for %q turn %d", lane, turn)
			}
		}
	}
	if ready, err := s.egressReady(ctx); err != nil || !ready {
		t.Fatalf("ready: %v %v", ready, err)
	}
	// One default rank, four initial, four followup and one readiness query.
	if got := len(s.egressQueries.prepared); got != 10 {
		t.Fatalf("compiled %d SQL shapes", got)
	}
	if _, err := s.db.Exec("UPDATE egress_settings SET enabled=0 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if ready, err := s.egressReady(ctx); err != nil || ready {
		t.Fatalf("cached SQL returned stale rows: %v %v", ready, err)
	}
}

func TestEgressReadStatementRetriesAfterPreparationError(t *testing.T) {
	s := testStore(t)
	db := s.workerReader()
	ctx := context.Background()
	const query = "SELECT item FROM prepare_retry"
	if _, err := s.egressQueries.get(ctx, db, query); err == nil {
		t.Fatal("missing fixture table should fail to prepare")
	}
	if _, err := s.db.Exec("CREATE TABLE prepare_retry(item INTEGER); INSERT INTO prepare_retry VALUES(42)"); err != nil {
		t.Fatal(err)
	}
	stmt, err := s.egressQueries.get(ctx, db, query)
	if err != nil {
		t.Fatal(err)
	}
	var value int
	if err = stmt.QueryRowContext(ctx).Scan(&value); err != nil || value != 42 {
		t.Fatal(value, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if err = stmt.QueryRowContext(ctx).Scan(&value); err == nil {
		t.Fatal("statement survived store close")
	}
	if _, err = s.egressQueries.get(ctx, db, query); !errors.Is(err, sql.ErrConnDone) {
		t.Fatal(err)
	}
}

func TestEgressReadStatementCancellationReleasesReader(t *testing.T) {
	s := testStore(t)
	db := s.workerReader()
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	held, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	blocked, cancel := context.WithCancel(ctx)
	defer cancel()
	before := db.Stats().WaitCount
	done := make(chan error, 1)
	go func() { _, err := s.egressReady(blocked); done <- err }()
	until := time.Now().Add(2 * time.Second)
	for db.Stats().WaitCount == before && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if db.Stats().WaitCount == before {
		t.Fatal("preparation did not queue on the held reader")
	}
	cancel()
	select {
	case err = <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled caller stayed blocked on preparation")
	}
	held.Close()
	if ready, err := s.egressReady(ctx); err != nil || ready {
		t.Fatal(ready, err)
	}
	if busy := db.Stats().InUse; busy != 0 {
		t.Fatalf("prepared query pinned %d reader(s)", busy)
	}
}
