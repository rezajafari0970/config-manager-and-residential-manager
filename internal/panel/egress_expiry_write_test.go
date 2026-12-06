package panel

import (
	"context"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

// A real receipt has a large report and a separate decision, both immutable
// across a clock expiry. Include a future-deadline job and an older reason.
func TestEgressClusterExpiryPreservesEvidenceAndOwnership(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const count = 9
	raws := make([]string, count)
	for i := range raws {
		raws[i] = sourceURI(8760 + i)
	}
	newExportSource(t, s, "cluster-expiry", raws...)
	hashes := make([]string, 0, count)
	for range count {
		j, err := s.ClaimEgress(ctx)
		if err != nil || j == nil {
			t.Fatalf("claim %d: %v", len(hashes), err)
		}
		if err = s.CompleteEgress(ctx, egress.Completion{Job: *j, Report: syntheticEgress(*j)}); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, j.Hash)
	}
	future, legacy := hashes[0], hashes[1]
	if _, err := s.db.Exec("UPDATE egress_jobs SET reason='legacy_verdict' WHERE hash=?", legacy); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := s.db.Exec("UPDATE egress_jobs SET valid_until=? WHERE hash!=?", now.UnixMilli()-500, future); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("CREATE TEMP TABLE expiry_evidence AS SELECT hash,report,decision,candidate_hash,first_completed,attempts,first_seen,last_seen,tested,valid_until,claimed_at,next_run,revision FROM egress_jobs"); err != nil {
		t.Fatal(err)
	}
	var counters string
	const metricSignature = "SELECT json_array(since,registered,completed,first_assessments,definitive,lease_recoveries,unhealthy_deleted) FROM egress_metrics WHERE id=1"
	if err := s.db.QueryRow(metricSignature).Scan(&counters); err != nil {
		t.Fatal(err)
	}
	check := func(store *Store) {
		t.Helper()
		pendingCount(t, store.db, 1, "SELECT count(*) FROM egress_export_eligible WHERE hash=?", future)
		pendingCount(t, store.db, 1, "SELECT count(*) FROM egress_export_eligible")
		pendingCount(t, store.db, count-1, "SELECT count(*) FROM egress_jobs WHERE state='QUARANTINED'")
		pendingCount(t, store.db, count, "SELECT first_assessments FROM egress_metrics")
		var current string
		if err := store.db.QueryRow(metricSignature).Scan(&current); err != nil || current != counters {
			t.Fatalf("expiry altered counters: %v", err)
		}
		pendingCount(t, store.db, 0, `SELECT count(*) FROM (SELECT hash FROM conversion_jobs
 EXCEPT SELECT hash FROM conversion_work_inputs)`)
		pendingCount(t, store.db, 0, `SELECT count(*) FROM (SELECT hash FROM conversion_work_inputs
 EXCEPT SELECT hash FROM conversion_jobs)`)
		pendingCount(t, store.db, 0, `SELECT count(*) FROM (SELECT hash FROM conversion_ready_queue
 EXCEPT SELECT hash FROM conversion_work_inputs)`)
		for _, hash := range hashes[1:] {
			entries, _, err := readEgressEntries(ctx, store.db, url.Values{"view": {"diagnostics"}, "hash": {hash}})
			if err != nil || len(entries) != 1 {
				t.Fatalf("diagnostic entries=%d err=%v", len(entries), err)
			}
			row := entries[0]
			if row["state"] != "QUARANTINED" || row["reason"] != "evidence_expired" || row["published"] != false || row["residential_eligible"] != false {
				t.Fatal("expired row has wrong projection", row["state"], row["reason"], row["published"])
			}
		}
	}
	pendingCount(t, s.db, 1, "SELECT count(*) FROM egress_export_eligible")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Expire(canceled, now); err == nil {
		t.Fatal("cancelled sweep committed")
	}
	pendingCount(t, s.db, 0, "SELECT count(*) FROM egress_jobs WHERE state='QUARANTINED'")
	if err := s.Expire(ctx, now); err != nil {
		t.Fatal(err)
	}
	check(s)
	pendingCount(t, s.db, count, `SELECT count(*) FROM expiry_evidence a JOIN egress_jobs j USING(hash) WHERE
 a.report=j.report AND a.decision=j.decision AND a.candidate_hash=j.candidate_hash AND a.first_completed=j.first_completed AND a.attempts=j.attempts
 AND a.first_seen=j.first_seen AND a.last_seen=j.last_seen AND a.tested=j.tested AND a.valid_until=j.valid_until
 AND a.claimed_at=j.claimed_at AND a.next_run=j.next_run AND a.revision=j.revision`)
	pendingCount(t, s.db, 1, "SELECT count(*) FROM egress_jobs WHERE hash=? AND reason='evidence_expired'", legacy)
	// The direct state change is also a durable fence if the OS clock moves
	// backwards; a fresh process sees the same quarantine immediately.
	path := filepath.Join(filepath.Dir(s.vault.Directory()), "panel.db")
	key := s.key
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err = reopened.Expire(ctx, now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	check(reopened)
}
