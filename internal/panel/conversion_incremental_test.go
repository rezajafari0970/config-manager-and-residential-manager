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
