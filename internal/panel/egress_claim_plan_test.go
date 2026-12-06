package panel

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

func TestEgressClaimRankingLooksUpScopedHashes(t *testing.T) {
	s := testStore(t)
	// Keep this SQL on the same path as a real claim, including the nested
	// work view. SQLite can reorder the view's inner joins during flattening.
	query := "EXPLAIN QUERY PLAN " + egressClaimCandidates + "SELECT (" + egressRankedClaim("followup", 3) + ")"
	rows, err := s.db.Query(query, sql.Named("claim_now", egress.Now()))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	scopeScanned, jobLookup := false, false
	var plan []string
	for rows.Next() {
		var id, parent, aux int
		var detail string
		if err = rows.Scan(&id, &parent, &aux, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
		if strings.HasPrefix(detail, "SCAN c") && !strings.HasPrefix(detail, "SCAN claim_scope") {
			scopeScanned = true
		}
		if scopeScanned && strings.HasPrefix(detail, "SEARCH egress_jobs ") && strings.Contains(detail, "(hash=?)") {
			jobLookup = true
		}
		if strings.HasPrefix(detail, "SEARCH c USING AUTOMATIC") {
			t.Fatalf("claim ranking rebuilt an index for the already scoped candidate: %s", detail)
		}
		if strings.Contains(detail, "USING INDEX egress_due (paused=?)") {
			t.Fatalf("claim ranking scans the historical due index: %s", detail)
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !jobLookup {
		t.Fatalf("expected a scoped hash lookup on egress_jobs: %v", plan)
	}
}

// Evaluate the previous and current plans on the same frozen clock and WAL
// snapshot. Compare every eligible candidate in order, including ones that
// aren't first at the current lane/streak/turn.
func TestEgressRankPreservesScopedOrder(t *testing.T) {
	s := testStore(t)
	var raw []string
	for i := 0; i < 16; i++ {
		raw = append(raw, sourceURI(330+i))
	}
	source, _ := newExportSource(t, s, "scope-order", raw...)
	peer, _ := newExportSource(t, s, "overlapping-scope", raw[0])
	now := egress.Now()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for i := 6; i < len(raw); i++ {
		hash := egress.Hash([]byte(raw[i]))
		exec("UPDATE egress_jobs SET first_completed=1,tested=?,ever_accepted=1,valid_until=?,next_run=0 WHERE hash=?", now-1000, now+int64(i-7)*30000, hash)
		exec("INSERT INTO egress_residential_history(hash) VALUES(?)", hash)
	}
	// The same identity may arrive from multiple sources and may also be
	// retained or under Iran review. All three streams must still rank it once.
	for _, id := range []string{source, peer} {
		exec("INSERT INTO egress_first_arrivals SELECT ?,identity,?,? FROM egress_unique WHERE hash=?", id, now, now, egress.Hash([]byte(raw[8])))
	}
	exec("INSERT INTO egress_iran_guard(identity,state,first_seen) SELECT identity,'QUARANTINED',? FROM egress_unique WHERE hash=?", now, egress.Hash([]byte(raw[8])))
	exec("UPDATE egress_jobs SET token='held',lease_until=? WHERE hash=?", now+100000, egress.Hash([]byte(raw[1])))
	exec("UPDATE egress_jobs SET paused=1 WHERE hash=?", egress.Hash([]byte(raw[2])))
	exec("UPDATE egress_jobs SET next_run=? WHERE hash=?", now+100000, egress.Hash([]byte(raw[3])))
	exec("UPDATE egress_jobs SET reason='ads_iran_quarantined' WHERE hash=?", egress.Hash([]byte(raw[8])))
	exec("INSERT INTO input_exclusions VALUES((SELECT identity FROM egress_unique WHERE hash=?),?,?,1)", egress.Hash([]byte(raw[15])), now, egress.Hash([]byte(raw[15])))
	const originalScope = `WITH claim_scope(hash) AS MATERIALIZED (
 SELECT u.hash FROM egress_first_arrivals a CROSS JOIN egress_unique u ON u.identity=a.identity
 WHERE a.received_at>:claim_now-` + egressArrivalWindow + `
 UNION SELECT hash FROM egress_jobs WHERE ever_accepted=1
 UNION SELECT u.hash FROM egress_iran_guard g JOIN egress_unique u ON u.identity=g.identity WHERE g.state='QUARANTINED'
 ), work_scope(hash) AS NOT MATERIALIZED (SELECT w.hash FROM egress_work w JOIN claim_scope c ON c.hash=w.hash),
 dispatch(streak) AS MATERIALIZED (SELECT ` + egressDispatchStreak + `) `
	read := func(tx *sql.Tx, prefix, rank string) string {
		t.Helper()
		var result string
		if err := tx.QueryRow(prefix+"SELECT coalesce(group_concat(hash,','),'') FROM ("+rank+")", sql.Named("claim_now", now)).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	for _, streak := range []int{-3, -2, 0, 2} {
		exec("INSERT OR REPLACE INTO metadata(key,value) VALUES('egress-dispatch-streak',?)", streak)
		tx, err := s.reader().BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, lane := range []string{"initial", "followup", ""} {
			for _, turn := range []uint64{1, 3, 4} {
				current := strings.TrimSuffix(egressRankedClaim(lane, turn), " LIMIT 1")
				previous := strings.Replace(current, "FROM egress_work w WHERE w.hash=egress_jobs.hash", "FROM work_scope w WHERE w.hash=c.hash", 1)
				got, want := read(tx, egressClaimCandidates, current), read(tx, originalScope, previous)
				if got != want || strings.Count(got, ",") < 5 {
					tx.Rollback()
					t.Fatalf("rank membership or order changed for lane %q, turn %d, streak %d", lane, turn, streak)
				}
			}
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEgressRunSnapshotSkipsArchivedJobs(t *testing.T) {
	s := testStore(t)
	rows, err := s.db.Query("EXPLAIN QUERY PLAN "+insertEgressRunMembers, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, parent, unused int
		var op string
		if err = rows.Scan(&id, &parent, &unused, &op); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(op, "egress_tested (tested=?)") || strings.Contains(op, "egress_due (paused=?") || strings.HasPrefix(op, "SCAN j ") {
			t.Fatal("archive-wide job lookup inside cohort write", op)
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
}
