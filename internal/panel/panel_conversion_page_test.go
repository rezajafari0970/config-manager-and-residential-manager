package panel

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
)

func TestPanelConversionPageFillsPastBlockedPrefix(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	source, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UnixMilli()
	const ids = `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<210) `
	exec(ids+`INSERT INTO artifacts(id,hash,kind,size,created,expires)
		SELECT printf('%064x',i),printf('%064x',i),'fixture',1,?,? FROM n`, now, now+60000)
	exec("INSERT INTO memberships SELECT ?,id,1,hash,kind,size FROM artifacts", source)
	exec("INSERT OR IGNORE INTO conversion_jobs(hash) SELECT raw_hash FROM memberships")
	exec(`INSERT INTO conversion_results
		SELECT raw_hash,raw_hash,1,'fixture','passed','passed','ok',?,?,raw_hash,?,1 FROM memberships`, now, now+60000, convert.Version)
	check := func(source string, page int, healthy bool, first, count int) {
		t.Helper()
		rows, err := s.panelConversionPage(ctx, source, page, healthy)
		if err != nil || len(rows) != count {
			t.Fatalf("page %d got %d rows, want %d: %v", page, len(rows), count, err)
		}
		for i, row := range rows {
			if row.ID != fmt.Sprintf("%064x", first+i) {
				t.Fatalf("page %d row %d has wrong identity", page, i)
			}
		}
	}
	check("", 0, true, 1, 100)
	check("absent", 0, true, 0, 0)
	exec(ids+`INSERT INTO input_exclusions(identity,at,hash)
		SELECT printf('%064x',i),?,printf('%064x',i) FROM n WHERE i<=65`, now)
	// These unavailable identities can appear on the diagnostic page only.
	exec("UPDATE conversion_results SET connection='failed' WHERE hash<=?", fmt.Sprintf("%064x", 75))
	for _, scope := range []string{"", source} {
		check(scope, 0, false, 66, 100)
		check(scope, 0, true, 76, 100)
		check(scope, 1, false, 166, 45)
		check(scope, 1, true, 176, 35)
	}
}
