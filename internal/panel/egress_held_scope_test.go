package panel

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

func TestEgressHeldClaimScopePreservesFirstAndSafetyWork(t *testing.T) {
	s := testStore(t)
	const count = 16
	var raw []string
	for i := 0; i < count; i++ {
		raw = append(raw, sourceURI(150+i))
	}
	source, _ := newExportSource(t, s, "held-scope", raw...)
	now := egress.Now()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Actual source membership alone does not re-arm a previous first assessment.
	exec("DELETE FROM egress_first_arrivals")
	hash := func(i int) string { return egress.Hash([]byte(raw[i])) }
	exec("UPDATE egress_jobs SET ever_accepted=1,first_completed=1,tested=?,attempts=2,next_run=0 WHERE hash NOT IN (?,?,?)", now-60000, hash(6), hash(9), hash(10))
	// 0: missing network result. 1: not held. Others have a durable hold.
	for i := 1; i < count; i++ {
		// Give half the holds the old representative's hash. Holds follow identity.
		evidence := hash(i)
		if i%2 == 0 {
			evidence = hash(0)
		}
		exec("INSERT INTO egress_network_results SELECT identity,?,'','fixture','hosting','fixture',0,0,?,0,0,0,'{}','{}' FROM egress_unique WHERE hash=?", evidence, i != 1, hash(i))
	}
	// 2: withheld without confirmation. 3: live confirmation. 4: expired.
	// 5: attempts exhausted. 6: retained and still awaiting its first result.
	for _, c := range []struct {
		i, through int
		expiry     int64
	}{{3, 3, now + 60000}, {4, 3, now - 1}, {5, 2, now + 60000}} {
		exec("INSERT INTO egress_hosting_confirmations VALUES(?,?,?)", hash(c.i), c.through, c.expiry)
	}
	exec("UPDATE egress_jobs SET ever_accepted=1 WHERE hash=?", hash(6))
	// 7: quarantined and held. 8: blocked with an otherwise valid confirmation.
	for i, state := range map[int]string{7: "QUARANTINED", 8: "BLOCKED", 14: "QUARANTINED"} {
		exec("INSERT INTO egress_iran_guard(identity,state,first_seen) SELECT identity,?,? FROM egress_unique WHERE hash=?", state, now, hash(i))
	}
	exec("INSERT INTO egress_hosting_confirmations VALUES(?,3,?)", hash(8), now+60000)
	// 9: held fresh initial. 10: arrival exactly at retention cutoff. 11: fresh
	// already settled and held. All three use the unmodified arrival branch.
	var retention int64
	if err := tx.QueryRow("SELECT min(retention_seconds,86400)*1000 FROM settings WHERE id=1").Scan(&retention); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{9, 10, 11, 14} {
		received := now
		if i == 10 {
			received -= retention
		}
		exec("INSERT INTO egress_first_arrivals SELECT ?,identity,?,? FROM egress_unique WHERE hash=?", source, received, received, hash(i))
	}
	// 12: ordinary network review does not lift a hold. 13: live but leased.
	// 14: all three streams; exactly one grant opportunity. 15: paused.
	exec("INSERT INTO egress_network_review SELECT identity,0 FROM egress_unique WHERE hash=?", hash(12))
	for _, i := range []int{13, 14, 15} {
		exec("INSERT INTO egress_hosting_confirmations VALUES(?,3,?)", hash(i), now+60000)
	}
	exec("UPDATE egress_jobs SET token='leased',lease_until=? WHERE hash=?", now+60000, hash(13))
	exec("UPDATE egress_jobs SET paused=1 WHERE hash=?", hash(15))

	// The unfiltered reference is intentionally fixture-only. Rank every job
	// through the same authoritative work, lease, timing and priority rules.
	const all = "WITH claim_scope(hash) AS (SELECT hash FROM egress_jobs), dispatch(streak) AS (SELECT " + egressDispatchStreak + ") "
	read := func(prefix, rank string) []string {
		t.Helper()
		rows, err := tx.Query(prefix+"SELECT hash FROM ("+rank+")", sql.Named("claim_now", now))
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			out = append(out, id)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	expected := []string{hash(0), hash(1), hash(3), hash(6), hash(7), hash(9), hash(14)}
	slices.Sort(expected)
	for _, streak := range []int{-3, -2, 0, 2} {
		exec("INSERT OR REPLACE INTO metadata(key,value) VALUES('egress-dispatch-streak',?)", streak)
		for _, lane := range []string{"initial", "followup", ""} {
			for _, turn := range []uint64{1, 3, 4} {
				rank := strings.TrimSuffix(egressRankedClaim(lane, turn), " LIMIT 1")
				after, before := read(egressClaimCandidates, rank), read(all, rank)
				if !slices.Equal(after, before) {
					t.Fatalf("rank order changed for %q, turn %d, streak %d", lane, turn, streak)
				}
				slices.Sort(after)
				if !slices.Equal(after, expected) {
					var ids []string
					for i := range raw {
						if slices.Contains(after, hash(i)) {
							ids = append(ids, fmt.Sprint(i))
						}
					}
					t.Fatalf("unexpected eligible fixture indexes %v", ids)
				}
			}
		}
	}
}
