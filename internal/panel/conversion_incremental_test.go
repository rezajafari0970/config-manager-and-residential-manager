package panel

import (
	"context"
	"testing"
)

func TestSmallSourceDeltaMatchesAuthoritativeFullSync(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	generations := [][]string{{sourceURI(151)}, {sourceURI(151), sourceURI(152)}, {sourceURI(152)}, {sourceURI(153)}}
	many := make([]string, 0, 16)
	for i := 160; i < 176; i++ {
		many = append(many, sourceURI(i))
	}
	generations = append(generations, many, many[:8], []string{sourceURI(176)})
	wide := make([]string, 0, 64)
	for i := 200; i < 264; i++ {
		wide = append(wide, sourceURI(i))
	}
	generations = append(generations, wide, wide[:32], []string{sourceURI(177)})
	for index, raws := range generations {
		commitProbeInputs(t, s, id, raws...)
		before := map[string]string{}
		rows, err := s.db.Query(`SELECT hash,kind FROM conversion_ready_queue ORDER BY hash`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var h, k string
			if err = rows.Scan(&h, &k); err != nil {
				t.Fatal(err)
			}
			before[h] = k
		}
		if err = rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = syncConversions(ctx, tx); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		after := map[string]string{}
		rows, err = s.db.Query(`SELECT hash,kind FROM conversion_ready_queue ORDER BY hash`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var h, k string
			if err = rows.Scan(&h, &k); err != nil {
				t.Fatal(err)
			}
			after[h] = k
		}
		if err = rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		if len(before) != len(after) {
			t.Fatalf("generation %d: incremental=%v full=%v", index, before, after)
		}
		for h, k := range before {
			if after[h] != k {
				t.Fatalf("generation %d hash %s changed: %s to %s", index, h, k, after[h])
			}
		}
	}
}

func TestSourceDeltaVetoesEveryAliasOfBlockedRaw(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	a, b := sourceURI(351)+"-A", sourceURI(351)+"-B"
	sourceA, _ := newExportSource(t, s, "delta-a", a, sourceURI(352))
	sourceB, _ := newExportSource(t, s, "delta-b", b)
	if _, err := s.db.Exec(`INSERT INTO input_exclusions(identity,at,hash,manual)
 SELECT 'separate-fixture-identity',1,raw_hash,0 FROM memberships WHERE source_id=?`, sourceB); err != nil {
		t.Fatal(err)
	}
	for _, padding := range []int{0, 1100} {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer tx.Rollback()
			if err := conversionAffected(ctx, tx, sourceA); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `WITH RECURSIVE n(i) AS (
 SELECT 1 WHERE ?1>0 UNION ALL SELECT i+1 FROM n WHERE i<?1)
 INSERT INTO temp.conversion_affected SELECT printf('missing-%04d',i) FROM n`, padding); err != nil {
				t.Fatal(err)
			}
			ok, err := syncConversionAffected(ctx, tx, sourceA)
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
			var want, missing, extra int
			err = tx.QueryRowContext(ctx, `WITH reference AS MATERIALIZED (
 SELECT hash,kind,size FROM conversion_work_inputs WHERE hash IN (SELECT hash FROM temp.conversion_affected))
 SELECT (SELECT count(*) FROM reference),
 (SELECT count(*) FROM (SELECT * FROM reference EXCEPT SELECT * FROM temp.conversion_delta_live)),
 (SELECT count(*) FROM (SELECT * FROM temp.conversion_delta_live EXCEPT SELECT * FROM reference))`).Scan(&want, &missing, &extra)
			if err != nil || want != 1 || missing != 0 || extra != 0 {
				t.Fatal("scope mismatch", padding, want, missing, extra, err)
			}
		}()
	}
}
