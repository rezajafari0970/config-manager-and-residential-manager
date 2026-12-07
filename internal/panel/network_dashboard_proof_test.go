package panel

import (
	"context"
	"testing"
	"time"
)

// Both current and privately retained identities use the public snapshot's time.
func TestNetworkDashboardCanonicalFirstWindow(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now()
	stamp := now.UnixMilli()
	ctx = context.WithValue(ctx, readTimeKey{}, stamp)
	add := func(name string) string {
		t.Helper()
		source := testSource()
		source.URL = "https://example.com/" + name
		id, err := s.Save(ctx, "", 0, source)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	source := add("one")
	held := fixtureResult(t, s, intakeFirst)
	current := fixtureResult(t, s, intakeSecond)
	completeIntakeFixture(t, s, source, held, false, now)
	completeIntakeFixture(t, s, source, current, false, now)
	second := add("two")
	completeIntakeFixture(t, s, second, fixtureResult(t, s, intakeSecond+"#alias"), false, now)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{held.Items[0].Identity, current.Items[0].Identity} {
		exec("INSERT INTO network_entry_profiles(identity,parsed) VALUES(?,?)", id, stamp)
	}
	check := func(recent, active, retained int) {
		t.Helper()
		p, err := networkIngressCoverage(ctx, s.reader())
		if err != nil || p.RecentFirstAssessments != recent || p.Assessed != active || p.RetainedAssessed != retained {
			t.Fatalf("window %+v %v", p, err)
		}
	}
	check(2, 1, 1)
	// Another live source may retain the same detached identity after it
	// withdraws its own alias. It must still contribute only once.
	exec(`INSERT INTO network_entry_intake(source_id,identity,raw_hash,created,expires)
		SELECT ?,identity,raw_hash,created,expires FROM network_entry_intake WHERE source_id=? AND identity=?`,
		second, source, held.Items[0].Identity)
	check(2, 1, 1)
	// Same policy and same active/retained members with either query plan.
	// These disabled-source rows account for old private data on an upgrade.
	assertPlan := func(want string) {
		t.Helper()
		got, err := networkCoverageQueryPrefix(ctx, s.reader(), stamp)
		if err != nil || got != want {
			t.Fatalf("unexpected coverage plan: %v", err)
		}
	}
	assertPlan(sparseNetworkCoverage)
	disabled := add("disabled")
	exec("UPDATE sources SET enabled=0 WHERE id=?", disabled)
	exec(`WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<2048)
	 INSERT INTO network_entry_intake(source_id,identity,raw_hash,created,expires)
	 SELECT ?,printf('%064x',n),printf('%064x',n),?,? FROM seq`, disabled, stamp, stamp+60000)
	assertPlan(denseNetworkCoverage)
	check(2, 1, 1)
	exec("UPDATE network_entry_profiles SET parsed=?, checked=? WHERE identity=?", stamp-(5*time.Minute).Milliseconds(), stamp, held.Items[0].Identity)
	check(1, 1, 1)
	exec("UPDATE network_entry_profiles SET parsed=? WHERE identity=?", stamp+1, current.Items[0].Identity)
	check(0, 1, 1)
}

func TestNetworkDirectVetoInPublicReads(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now()
	source, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	result := fixtureResult(t, s, intakeFirst)
	completeIntakeFixture(t, s, source, result, false, now)
	item := result.Items[0]
	if _, err = s.db.Exec("INSERT INTO network_entry_profiles(identity,cdn,reason,parsed,checked,expires) VALUES(?,'cloudflare','entry_network_snapshot',?,?,?)", item.Identity, now.UnixMilli(), now.UnixMilli(), now.Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("DELETE FROM egress_owners WHERE identity=?", item.Identity); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		for _, scope := range [][2]string{{"", ""}, {"cdn", "cloudflare"}} {
			for _, ids := range [][]string{nil, {item.Identity}} {
				rows, err := s.scopedNetworkEntries(ctx, s.reader(), scope[0], scope[1], ids, false)
				if err != nil || len(rows) != want {
					t.Fatalf("scope %q got %d want %d err %v", scope, len(rows), want, err)
				}
			}
		}
	}
	check(1)
	if _, err = s.db.Exec("INSERT INTO egress_iran_guard(identity,state,first_seen) VALUES(?,'QUARANTINED',?)", item.Identity, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	check(0)
}
