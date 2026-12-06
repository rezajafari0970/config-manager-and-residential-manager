package panel

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestNetworkFirstAssessmentSurvivesNaturalExpiry(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "data", "panel.db")
	key := bytes.Repeat([]byte{7}, 32)
	open := func() *Store {
		t.Helper()
		s, err := Open(path, key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	defer func() { s.Close() }()
	source, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	receive := func(label string) {
		t.Helper()
		completeIntakeFixture(t, s, source, fixtureResult(t, s, intakeFirst+label), false, time.Now())
	}
	claim := func() networkEntryJob {
		t.Helper()
		jobs, err := s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("claim=%d, err=%v", len(jobs), err)
		}
		return jobs[0]
	}
	read := func(j networkEntryJob, want bool) {
		t.Helper()
		_, ok, err := s.readNetworkEntryEndpoints(ctx, j)
		if err != nil || ok != want {
			t.Fatalf("current=%t, want=%t, err=%v", ok, want, err)
		}
	}
	number := func(q string, args ...any) int64 {
		t.Helper()
		var n int64
		if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	const fact = "SELECT coalesce(max(first_assessed),0) FROM network_entry_first_assessments WHERE fingerprint=unhex(?)"
	receive("#original")
	j := claim()
	stale := j
	stale.token = "stale"
	read(stale, false)
	expires := number("SELECT expires FROM artifacts WHERE id=?", j.identity)
	exec("UPDATE artifacts SET expires=0 WHERE id=?", j.identity)
	exec("UPDATE network_entry_intake SET expires=0 WHERE identity=?", j.identity)
	read(j, false)
	if number(fact, j.identity) != 0 {
		t.Fatal("unowned or stale claim created a first fact")
	}
	exec("UPDATE artifacts SET expires=? WHERE id=?", expires, j.identity)
	read(j, true)
	first := number(fact, j.identity)
	if first <= 0 {
		t.Fatal("first extraction not recorded")
	}
	exec("UPDATE artifacts SET expires=0 WHERE id=?", j.identity)
	if err := s.Expire(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if number("SELECT count(*) FROM network_entry_profiles WHERE identity=?", j.identity) != 0 ||
		number("SELECT count(*) FROM network_entry_intake WHERE identity=?", j.identity) != 0 || number(fact, j.identity) != first {
		t.Fatal("natural expiry did not retain only the historical fact")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	receive("#return")
	snap := context.WithValue(ctx, readTimeKey{}, first+(5*time.Minute).Milliseconds())
	check := func(wantMetadata int) {
		t.Helper()
		p, err := networkIngressCoverage(snap, s.reader())
		if err != nil || p.Assessed != 1 || p.Pending != 0 || p.RecentFirstAssessments != 0 || p.MetadataPending != wantMetadata {
			t.Fatalf("returning identity: %+v %v", p, err)
		}
	}
	check(1)
	next := claim()
	if next.identity != j.identity || next.hash == j.hash || len(next.endpoints) != 0 {
		t.Fatal("returning identity restored an old receipt")
	}
	stale = next
	stale.token = j.token
	read(stale, false)
	if number("SELECT parsed FROM network_entry_profiles WHERE identity=?", j.identity) != 0 {
		t.Fatal("stale claim restored endpoints")
	}
	read(next, true)
	check(1)
	if number(fact, j.identity) != first {
		t.Fatal("returning identity counted twice")
	}
	// Explicit erasure may target a single fingerprint or the entire history.
	exec("INSERT INTO network_entry_first_assessments VALUES(zeroblob(32),1)")
	if _, err := s.ManageConfigs(ctx, ConfigBatch{Action: "delete", IDs: []string{j.identity}}); err != nil {
		t.Fatal(err)
	}
	if number(fact, j.identity) != 0 || number("SELECT count(*) FROM network_entry_first_assessments") != 1 {
		t.Fatal("selected reset retained or erased unrelated history")
	}
	if _, err := s.ManageConfigs(ctx, ConfigBatch{Action: "delete", All: true}); err != nil {
		t.Fatal(err)
	}
	if number("SELECT count(*) FROM network_entry_first_assessments") != 0 {
		t.Fatal("global reset left historical facts")
	}
}

func TestNetworkFirstAssessmentBoundedLegacyBackfill(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const seed = `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<?)
 INSERT INTO network_entry_profiles(identity,parsed) SELECT printf('%064x',i),i FROM n`
	total := 2*networkFirstPage + 1
	if _, err := s.db.Exec(seed, total); err != nil {
		t.Fatal(err)
	}
	count := func(want int) {
		t.Helper()
		var got int
		if err := s.db.QueryRow("SELECT count(*) FROM network_entry_first_assessments").Scan(&got); err != nil || got != want {
			t.Fatalf("facts %d, want %d, err %v", got, want, err)
		}
	}
	step := func(wantDone bool) {
		t.Helper()
		done, err := s.backfillNetworkFirstPage(ctx)
		if err != nil || done != wantDone {
			t.Fatalf("migration done=%t, err=%v", done, err)
		}
	}
	count(0)
	step(false)
	count(networkFirstPage)
	// A pre-upgrade legacy receipt can expire ahead of the migration cursor.
	if _, err := s.db.Exec("DELETE FROM network_entry_profiles WHERE identity=printf('%064x',?)", total); err != nil {
		t.Fatal(err)
	}
	count(networkFirstPage + 1)
	step(false)
	count(total)
	step(true)
	step(true)
	count(total)
	// An enclosing OR REPLACE retains the original clock even when its veto
	// trigger deletes a rehydrated profile carrying a later local parse time.
	if _, err := s.db.Exec(`UPDATE network_entry_profiles SET parsed=9000 WHERE identity=printf('%064x',1);
 INSERT OR REPLACE INTO config_controls(id,action,created,expires) VALUES(printf('%064x',1),'disabled',1,9999)`); err != nil {
		t.Fatal(err)
	}
	var correct int
	if err := s.db.QueryRow("SELECT count(*) FROM network_entry_first_assessments WHERE fingerprint=unhex(printf('%064x',first_assessed))").Scan(&correct); err != nil || correct != total {
		t.Fatal("backfill changed legacy clocks", correct, err)
	}
}
