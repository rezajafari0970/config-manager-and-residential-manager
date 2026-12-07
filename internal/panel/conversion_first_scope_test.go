package panel

import (
	"context"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
	"strings"
	"testing"
)

func TestConversionFirstScopeUsesBacklogBeforeHistoricalJobs(t *testing.T) {
	s := testStore(t)
	rows, err := s.db.Query("EXPLAIN QUERY PLAN SELECT hash FROM conversion_first_inputs")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	backlog, jobLookup := false, false
	for rows.Next() {
		var id, parent, aux int
		var detail string
		if err := rows.Scan(&id, &parent, &aux, &detail); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, "SCAN b USING") {
			backlog = true
		}
		if strings.Contains(detail, "SEARCH e USING INDEX sqlite_autoindex_egress_jobs_1 (hash=?)") {
			jobLookup = true
		}
		if strings.Contains(detail, "SEARCH e USING INDEX egress_due") {
			t.Fatal("historical archive scanned", detail)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !backlog || !jobLookup {
		t.Fatalf("expected backlog-driven indexed hash lookup: backlog=%v job=%v", backlog, jobLookup)
	}
}

func TestConversionWorkInputsMaterializesOrdinaryOnce(t *testing.T) {
	s := testStore(t)
	var definition string
	if err := s.db.QueryRow("SELECT sql FROM sqlite_master WHERE type='view' AND name='conversion_work_inputs'").Scan(&definition); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(definition, "ordinary AS MATERIALIZED") {
		t.Fatal("ordinary ownership re-evaluated per alias")
	}
	if err := s.optimizeConversionWorkInputs(); err != nil {
		t.Fatal("idempotent view setup", err)
	}
}

func TestConversionScheduleCreatedAtomicallyWithJob(t *testing.T) {
	s := testStore(t)
	const h = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if _, err := s.db.Exec("INSERT INTO conversion_jobs(hash) VALUES(?)", h); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM conversion_schedule WHERE hash=?", h).Scan(&count); err != nil || count != 1 {
		t.Fatalf("schedule missing: count=%d err=%v", count, err)
	}
	if err := s.ensureConversionScheduleTrigger(); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT count(*) FROM conversion_schedule WHERE hash=?", h).Scan(&count); err != nil || count != 1 {
		t.Fatalf("duplicate schedule: count=%d err=%v", count, err)
	}
}

func TestConversionReadyQueueTracksSourceSyncAndDirectPolicy(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	raw := sourceURI(131)
	commitProbeInputs(t, s, id, raw)
	h := repair.Digest([]byte(raw))
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM conversion_ready_queue WHERE hash=?", h).Scan(&count); err != nil || count != 1 {
		t.Fatalf("ready insert count=%d err=%v", count, err)
	}
	job, err := s.ClaimProbe(ctx)
	if err != nil || job == nil || job.Hash != h {
		t.Fatalf("ready claim %+v %v", job, err)
	}
}
