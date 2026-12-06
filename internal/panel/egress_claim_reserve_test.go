package panel

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

func TestEgressClaimReserveLegacyReceiptAndLease(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "lease-storage", sourceURI(11721))
	initial, err := s.ClaimEgress(ctx)
	if err != nil || initial == nil {
		t.Fatal("initial grant", err)
	}
	if err = s.CompleteEgress(ctx, egress.Completion{Job: *initial, Report: syntheticEgress(*initial)}); err != nil {
		t.Fatal(err)
	}
	pendingCount(t, s.db, 49, "SELECT length(claim_reserve) FROM egress_jobs")
	// Build a schema61 row from before the additive optimization. Installing
	// it must not touch rows, receipt bytes, counters, or the schema fence.
	if _, err = s.db.Exec("ALTER TABLE egress_jobs DROP COLUMN claim_reserve"); err != nil {
		t.Fatal(err)
	}
	var before, after int
	if err = s.db.QueryRow("SELECT total_changes()").Scan(&before); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- s.ensureEgressClaimReserve() }()
	}
	for range 2 {
		if err = <-done; err != nil {
			t.Fatal(err)
		}
	}
	if err = s.db.QueryRow("SELECT total_changes()").Scan(&after); err != nil || before != after {
		t.Fatal("migration changed rows", before, after, err)
	}
	pendingCount(t, s.db, currentSchemaVersion, "PRAGMA user_version")
	pendingCount(t, s.db, 0, "SELECT length(claim_reserve) FROM egress_jobs")
	if _, err = s.db.Exec("UPDATE egress_jobs SET next_run=0 WHERE hash=?", initial.Hash); err != nil {
		t.Fatal(err)
	}
	var report, decision string
	var tested, until int64
	if err = s.db.QueryRow("SELECT report,decision,tested,valid_until FROM egress_export_eligible WHERE hash=?", initial.Hash).Scan(&report, &decision, &tested, &until); err != nil {
		t.Fatal(err)
	}
	job, err := s.ClaimEgress(ctx)
	if err != nil || job == nil || job.Token == initial.Token || job.Attempt != initial.Attempt+1 {
		t.Fatal("legacy receipt lost grant", err)
	}
	pendingCount(t, s.db, 1, "SELECT count(*) FROM egress_jobs WHERE token=? AND lease_until>claimed_at AND length(claim_reserve)=0 AND first_completed=1", job.Token)
	path := filepath.Join(filepath.Dir(s.vault.Directory()), "panel.db")
	key := s.key
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err = reopened.RenewEgress(ctx, *initial); err != ErrConflict {
		t.Fatal("retired token renewed", err)
	}
	if err = reopened.RenewEgress(ctx, *job); err != nil {
		t.Fatal("live lease lost after restart", err)
	}
	now := egress.Now()
	outage := egress.Completion{Job: *job, Report: egress.Report{Version: egress.Version, Hash: job.Hash, Started: now, Finished: now, Code: "driver_session_failed"}}
	if err = reopened.CompleteEgress(ctx, outage); err != nil {
		t.Fatal(err)
	}
	if err = reopened.CompleteEgress(ctx, outage); err != ErrConflict {
		t.Fatal("duplicate completion accepted", err)
	}
	pendingCount(t, reopened.db, 1, `SELECT count(*) FROM egress_export_eligible WHERE hash=? AND report=? AND decision=? AND tested=? AND valid_until=?
    AND token='' AND lease_until=0 AND claim_reserve=zeroblob(49)`, job.Hash, report, decision, tested, until)
	pendingCount(t, reopened.db, 1, "SELECT first_assessments FROM egress_metrics")
	pendingCount(t, reopened.db, 2, "SELECT completed FROM egress_metrics")
}

func TestEgressClaimReserveRejectsIncompatibleColumn(t *testing.T) {
	s := testStore(t)
	if _, err := s.db.Exec("ALTER TABLE egress_jobs DROP COLUMN claim_reserve; ALTER TABLE egress_jobs ADD COLUMN claim_reserve BLOB DEFAULT NULL"); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureEgressClaimReserve(); err == nil {
		t.Fatal("incompatible column accepted")
	}
}
