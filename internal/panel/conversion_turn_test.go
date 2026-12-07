package panel

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestOrdinaryTemporaryFailureKeepsFirstLaneOverReturningAssessment(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	returned, fresh := sourceURI(41), sourceURI(42)
	id, _ := newExportSource(t, s, "returning", returned)
	commitProbeInputs(t, s, id, returned, fresh)
	j, err := s.ClaimProbe(ctx)
	if err != nil || j == nil || j.Hash != repair.Digest([]byte(fresh)) {
		t.Fatal("missing first attempt", err)
	}
	interrupted := conversionResult(*j, 0, true)
	interrupted.Core, interrupted.Connection, interrupted.Code = "blocked", "not_run", "probe_infrastructure_error"
	interrupted.Candidate = nil
	if err = s.CompleteProbe(ctx, interrupted); err != nil {
		t.Fatal(err)
	}
	// Reintroducing previously assessed bytes can recreate a job whose
	// scheduling clocks start at zero. A worker outage advances both clocks
	// for the outstanding first, although no assessment has been recorded.
	if _, err = s.db.Exec("UPDATE conversion_jobs SET next_run=CASE WHEN hash=? THEN 0 ELSE ? END", repair.Digest([]byte(returned)), time.Now().Add(-time.Second).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	j, err = s.ClaimProbe(ctx)
	if err != nil || j == nil || j.Hash != repair.Digest([]byte(fresh)) {
		t.Fatal("a renewal displaced the unmeasured first", err)
	}
}

func TestOrdinaryCommittedTurnsSurviveRestarts(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	raws := []string{sourceURI(81), sourceURI(82)}
	id, _ := newExportSource(t, s, "two-renewals", raws...)
	renewals := map[string]bool{repair.Digest([]byte(raws[0])): true, repair.Digest([]byte(raws[1])): true}
	for i := 83; i < 94; i++ {
		raws = append(raws, sourceURI(i))
	}
	commitProbeInputs(t, s, id, raws...)
	if _, err := s.db.Exec("UPDATE conversion_jobs SET next_run=0; DELETE FROM metadata WHERE key='conversion-first-grants'"); err != nil {
		t.Fatal(err)
	}
	path, key := filepath.Join(filepath.Dir(s.vault.Directory()), "panel.db"), s.key
	for grant := 1; grant <= 9; grant++ {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		var err error
		s, err = Open(path, key)
		if err != nil {
			t.Fatal(err)
		}
		j, err := s.ClaimProbe(ctx)
		if err != nil || j == nil || renewals[j.Hash] != (grant == 8) {
			t.Fatalf("unexpected ordinary work class on grant %d: %v", grant, err)
		}
		if err = s.CompleteProbe(ctx, conversionResult(*j, 0, true)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

// The scheduling contract considers a missing raw receipt to be first work,
// even when a canonical identity was already assessed by another raw alias.
func TestOrdinaryNeverTestedRawReceivesFirstTurn(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	raws := []string{sourceURI(331), sourceURI(332), sourceURI(333)}
	src, _ := newExportSource(t, s, "raw-priority", raws...)
	var chosen, old string
	if e := s.db.QueryRow("SELECT hash FROM conversion_jobs ORDER BY hash LIMIT 1").Scan(&chosen); e != nil {
		t.Fatal(e)
	}
	if e := s.db.QueryRow("SELECT hash FROM conversion_jobs WHERE hash!=? ORDER BY hash LIMIT 1", chosen).Scan(&old); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("DELETE FROM conversion_results WHERE hash=?; UPDATE conversion_jobs SET next_run=0,token='' WHERE hash IN (?,?); INSERT INTO metadata(key,value) VALUES('conversion-first-grants','0') ON CONFLICT(key) DO UPDATE SET value='0'", chosen, chosen, old); e != nil {
		t.Fatal(e)
	}
	// A previously assessed identity must not suppress a raw's first test.
	if _, e := s.db.Exec("INSERT OR IGNORE INTO conversion_first_assessed(identity,hash,version,tested) SELECT o.identity,?,r.version,r.tested FROM egress_owners o CROSS JOIN conversion_results r WHERE o.hash=? AND r.hash=? LIMIT 1", old, chosen, old); e != nil {
		t.Fatal(e)
	}
	// Keep unrelated rows out of the claim result without altering ownership.
	if _, e := s.db.Exec("UPDATE conversion_jobs SET next_run=9999999999999 WHERE hash NOT IN (?,?)", chosen, old); e != nil {
		t.Fatal(e)
	}
	j, e := s.ClaimProbe(ctx)
	if e != nil || j == nil || j.Hash != chosen {
		t.Fatal("first raw pending behind maintenance", j, e)
	}
	_ = src
}

// A current raw that has waited over ten minutes for its very first test must
// outrank newly arrived raw work, even if its source was recently served for
// a different configuration. Normal source rotation remains unchanged for
// entries below the overdue threshold.
func TestOrdinaryOverdueFirstRawCannotStarveBehindSourceTurns(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	oldSource, _ := newExportSource(t, s, "overdue-source", sourceURI(71))
	newSource, _ := newExportSource(t, s, "recent-source", sourceURI(73))
	commitProbeInputs(t, s, oldSource, sourceURI(71), sourceURI(72))
	commitProbeInputs(t, s, newSource, sourceURI(73), sourceURI(74))
	now := time.Now().UnixMilli()
	older := repair.Digest([]byte(sourceURI(72)))
	newer := repair.Digest([]byte(sourceURI(74)))
	if _, e := s.db.Exec("UPDATE conversion_schedule SET created=?,last_started=0 WHERE hash=?", now-int64(20*time.Minute/time.Millisecond), older); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE conversion_schedule SET created=?,last_started=0 WHERE hash=?", now-int64(time.Minute/time.Millisecond), newer); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE conversion_first_turns SET started=? WHERE source_id=?", now, oldSource); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE conversion_first_turns SET started=0 WHERE source_id=?", newSource); e != nil {
		t.Fatal(e)
	}
	var ageMs, priorMs int64
	if e := s.db.QueryRow("SELECT created FROM conversion_schedule WHERE hash=?", older).Scan(&ageMs); e != nil {
		t.Fatal(e)
	}
	if e := s.db.QueryRow("SELECT created FROM conversion_schedule WHERE hash=?", newer).Scan(&priorMs); e != nil {
		t.Fatal(e)
	}
	if !(ageMs+600000 < now && priorMs+600000 > now) {
		t.Fatal("invalid priority fixture", ageMs, priorMs)
	}
	j, e := s.ClaimProbe(ctx)
	if e != nil || j == nil || j.Hash != older {
		t.Fatal("overdue untested raw was starved", j, e)
	}
}
