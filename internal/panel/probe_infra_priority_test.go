package panel

import (
	"context"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestDueInfrastructureRecoveryClaimsStillOwnedRaw(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	rawInfra, rawOther := sourceURI(206), sourceURI(207)
	id, _ := newExportSource(t, s, "infrastructure-fairness", rawInfra, rawOther)
	infraHash := repair.Digest([]byte(rawInfra))
	otherHash := repair.Digest([]byte(rawOther))
	when := time.Now().Add(-3 * time.Minute).UnixMilli()
	if _, e := s.db.Exec("UPDATE conversion_results SET core='blocked',connection='not_run',code='probe_infrastructure_error',tested=? WHERE hash=?", when, infraHash); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE conversion_jobs SET state='queued',token='',next_run=0 WHERE hash IN (?,?)", infraHash, otherHash); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("INSERT INTO metadata(key,value) VALUES('conversion-first-grants','0') ON CONFLICT(key) DO UPDATE SET value='0'"); e != nil {
		t.Fatal(e)
	}
	var chosen string
	if e := s.db.QueryRow(ordinaryDueInfrastructure, time.Now().UnixMilli()).Scan(&chosen); e != nil || chosen != infraHash {
		t.Fatal("due infrastructure candidate not found", chosen, e)
	}
	j, e := s.ClaimProbe(ctx)
	if e != nil || j == nil || j.Hash != infraHash {
		t.Fatal("unstarted infrastructure was starved", j, e)
	}
	if _, e := s.db.Exec("UPDATE sources SET enabled=0 WHERE id=?", id); e != nil {
		t.Fatal(e)
	}
	var n int
	if e := s.db.QueryRow("SELECT count(*) FROM ("+ordinaryDueInfrastructure+")", time.Now().UnixMilli()).Scan(&n); e != nil || n != 0 {
		t.Fatal("disabled source still eligible", n, e)
	}
	_ = convert.Version
}

func TestInfrastructureLaneUsesClaimClockAndHistoricalAliasControls(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	raw := sourceURI(209)
	h := repair.Digest([]byte(raw))
	id, _ := newExportSource(t, s, "infrastructure-clock", raw)
	clock := time.Now().Add(time.Hour).UnixMilli()
	run := func(stmt string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	run("UPDATE conversion_results SET core='blocked',connection='not_run',code='probe_infrastructure_error',tested=? WHERE hash=?", clock-120000, h)
	run("UPDATE conversion_jobs SET state='queued',token='',next_run=? WHERE hash=?", clock, h)
	run("UPDATE artifacts SET expires=? WHERE id IN (SELECT artifact_id FROM memberships WHERE raw_hash=?)", clock+1000, h)
	run("INSERT INTO metadata(key,value) VALUES('conversion-first-grants','0') ON CONFLICT(key) DO UPDATE SET value='0'")
	check := func(at int64, want bool) {
		t.Helper()
		var matches int
		if err := s.db.QueryRow("SELECT count(*) FROM ("+ordinaryDueInfrastructure+") WHERE hash=?", at, h).Scan(&matches); err != nil || (matches == 1) != want {
			t.Fatalf("eligibility at %d = %d, want %v: %v", at, matches, want, err)
		}
	}
	check(clock-1, false)
	check(clock, true)
	check(clock+1000, false)
	// A historical owner of this same identity can veto its current raw.
	alias := repair.Digest([]byte(sourceURI(210)))
	newExportSource(t, s, "withdrawn-alias", sourceURI(210))
	run("INSERT INTO egress_owners(hash,identity,source) SELECT ?,artifact_id,? FROM memberships WHERE raw_hash=?", alias, id, h)
	check(clock, true)
	run("INSERT INTO egress_retirements(hash,reason,hits,at) VALUES(?,'fixture',1,1)", alias)
	check(clock, false)
}
