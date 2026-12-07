package panel

import (
	"context"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestNetworkEntryPointOwnership(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	src, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	first := fixtureResult(t, s, intakeFirst)
	second := fixtureResult(t, s, intakeSecond)
	held, live := first.Items[0], second.Items[0]
	completeIntakeFixture(t, s, src, first, false, now)
	completeIntakeFixture(t, s, src, second, false, now)
	sql := "SELECT " + networkEntryMayAssess("?1", "?2")
	check := func(id, hash string, want bool) {
		t.Helper()
		var allowed bool
		if e := s.db.QueryRowContext(ctx, sql, id, hash).Scan(&allowed); e != nil || allowed != want {
			t.Fatalf("point ownership = %t, want %t, err %v", allowed, want, e)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := s.db.ExecContext(ctx, sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	check(live.Identity, live.Hash, true)
	check(held.Identity, held.Hash, true)
	check(held.Identity, live.Hash, false)
	// A blocked alias need never appear in current memberships or in private
	// intake. Its historical owner excludes every raw of the same identity.
	sibling := repair.Digest([]byte("retired historical alias"))
	exec("INSERT INTO egress_jobs(hash,kind,size,first_seen,last_seen) VALUES(?,'vless',1,1,1)", sibling)
	for _, identity := range []string{live.Identity, held.Identity} {
		exec("INSERT INTO egress_owners(hash,identity,source) VALUES(?,?,?)", sibling, identity, src)
	}
	exec("INSERT INTO egress_retirements(hash,reason,hits,at) VALUES(?,'fixture',1,1)", sibling)
	check(live.Identity, live.Hash, false)
	check(held.Identity, held.Hash, false)
	// A historical sibling veto applies to the batch, dashboard and private
	// blob reference as well as a worker already holding a claim.
	coverage, err := networkIngressCoverage(ctx, s.reader())
	if err != nil || coverage != (networkEntryProgress{Total: 1, Excluded: 1}) {
		t.Fatal("retired historical alias counted as eligible", coverage, err)
	}
	jobs, err := s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
	if err != nil || len(jobs) != 0 {
		t.Fatal("retired historical alias admitted", len(jobs), err)
	}
	var pinned bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 WHERE 0 "+networkIntakePins+")", held.Hash).Scan(&pinned); err != nil || pinned {
		t.Fatal("retired historical alias retained a raw pin", pinned, err)
	}
	exec("DELETE FROM egress_retirements WHERE hash=?", sibling)
	check(live.Identity, live.Hash, true)
	check(held.Identity, held.Hash, true)
	exec("INSERT INTO config_controls(id,action,created,expires) VALUES(?,'disabled',1,?)", live.Identity, now.Add(time.Hour).UnixMilli())
	check(live.Identity, live.Hash, false)
	check(held.Identity, held.Hash, true)
	exec("UPDATE network_entry_intake SET expires=0 WHERE identity=?", held.Identity)
	check(held.Identity, held.Hash, false)
}
