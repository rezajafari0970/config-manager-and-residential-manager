package panel

import (
	"context"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

// Compare the correlated per-raw predicate to the authoritative view in the
// same snapshot. The alias is intentionally different from the membership
// hash: a retired sibling must also fence the current representative.
func TestConversionOwnedMatchesViewAcrossAliasPolicy(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	var raws []string
	for i := 0; i < 8; i++ {
		raws = append(raws, sourceURI(350+i))
	}
	commitProbeInputs(t, s, id, raws...)
	hash := func(i int) string { return repair.Digest([]byte(raws[i])) }
	check := func() {
		t.Helper()
		var evaluations, mismatches int
		err := s.db.QueryRow(`WITH owned AS MATERIALIZED (SELECT hash FROM conversion_work_inputs)
SELECT count(*),coalesce(sum((`+conversionOwnedSQL("r.hash")+`) != EXISTS(SELECT 1 FROM owned WHERE hash=r.hash)),0) FROM egress_jobs r`).Scan(&evaluations, &mismatches)
		if err != nil || evaluations < len(raws) || mismatches != 0 {
			t.Fatalf("ownership checked=%d mismatched=%d err=%v", evaluations, mismatches, err)
		}
	}
	check()
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	aliasRaw := raws[0] + "-renamed"
	commitProbeInputs(t, s, id, append([]string{aliasRaw}, raws[1:]...)...)
	alias := repair.Digest([]byte(aliasRaw))
	run("INSERT INTO egress_retirements(hash,reason,hits,at) VALUES(?,'fixture',1,1)", hash(0))
	run("UPDATE egress_jobs SET decision=json_set(decision,'$.country_conflict',1) WHERE hash=?", hash(1))
	run("UPDATE egress_jobs SET ever_accepted=1 WHERE hash=?", hash(2))
	run("INSERT INTO input_exclusions(identity,at,hash) VALUES('other',1,?)", hash(3))
	run("INSERT INTO egress_iran_guard(identity,state,first_seen) SELECT artifact_id,'QUARANTINED',1 FROM memberships WHERE raw_hash=?", hash(4))
	run("INSERT INTO config_controls(id,action,expires,created) SELECT artifact_id,'deleted',9999999999999,1 FROM memberships WHERE raw_hash=?", hash(5))
	check()
	var blocked int
	if err := s.db.QueryRow("SELECT "+conversionOwnedSQL("?1"), alias).Scan(&blocked); err != nil || blocked != 0 {
		t.Fatalf("retired sibling did not withhold its alias: %d, %v", blocked, err)
	}
	commitProbeInputs(t, s, id, raws[7])
	check()
}
