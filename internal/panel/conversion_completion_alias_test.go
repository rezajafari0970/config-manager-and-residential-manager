package panel

import (
	"context"
	"fmt"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestCompletionAliasesKeepOwnershipAcrossBatchSizes(t *testing.T) {
	for _, n := range []int{8, 40} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s := testStore(t)
			ctx := context.Background()
			id, err := s.Save(ctx, "", 0, testSource())
			if err != nil {
				t.Fatal(err)
			}
			raws := make([]string, n)
			for i := range raws {
				raws[i] = sourceURI(20 + i)
			}
			commitProbeInputs(t, s, id, raws...)
			tx, err := s.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			run := func(query string, args ...any) {
				t.Helper()
				if _, err := tx.Exec(query, args...); err != nil {
					t.Fatal(err)
				}
			}
			hash := func(i int) string { return repair.Digest([]byte(raws[i])) }
			run("INSERT INTO template_preparations SELECT hash,'v','same-bytes','ok','xray','same-rule',1 FROM conversion_jobs")
			run("UPDATE conversion_jobs SET token='leased' WHERE hash=?", hash(1))
			run("UPDATE template_preparations SET engine='sing-box' WHERE hash=?", hash(2))
			run("UPDATE template_preparations SET candidate_hash='different-bytes' WHERE hash=?", hash(3))
			run("DELETE FROM memberships WHERE raw_hash=?", hash(4))
			run("INSERT INTO egress_retirements(hash,reason,hits,at) VALUES(?,'fixture',1,1)", hash(5))
			got, err := completionAliases(ctx, tx, "same-bytes", "v", hash(0), "xray")
			if err != nil {
				t.Fatal(err)
			}
			want := make(map[string]bool)
			for i := 6; i < n; i++ {
				want[hash(i)] = true
			}
			for _, pair := range got {
				if !want[pair[0]] || pair[1] != "same-rule" {
					t.Fatal("unexpected or repeated receipt alias", pair)
				}
				delete(want, pair[0])
			}
			if len(want) != 0 {
				t.Fatal("omitted eligible receipt aliases", len(want))
			}
		})
	}
}
