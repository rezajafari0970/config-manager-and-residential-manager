package panel

import (
	"context"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

// Repairs to a receipt may keep its original probe time. Reinterpret only
// edited exit witnesses; neither a passive repair nor an unrelated service
// outcome may schedule a new connection.
func TestNetworkExitSameClockWitnessCorrection(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	hash := seedExitReceipts(t, s, 1)[0]
	classifier := networkclass.New(&countedExitOrigin{})
	refresh := func() {
		t.Helper()
		if err := s.refreshNetworkExit(ctx, classifier, hash); err != nil {
			t.Fatal(err)
		}
	}
	change := func(field, value string) {
		t.Helper()
		if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(metadata,?,?) WHERE hash=?", field, value, hash); err != nil {
			t.Fatal(err)
		}
	}
	assertDue := func(want bool) {
		t.Helper()
		now := time.Now().UnixMilli()
		page, err := s.networkExitPage(ctx, now, now, networkExitCursor{})
		if err != nil || (len(page) == 1) != want || (len(page) > 0 && page[0].hash != hash) {
			t.Fatal("correction due", page, err, want)
		}
	}
	var tested, jobClock int64
	if err := s.db.QueryRow("SELECT r.tested,j.next_run FROM conversion_results r JOIN conversion_jobs j USING(hash) WHERE r.hash=?", hash).Scan(&tested, &jobClock); err != nil {
		t.Fatal(err)
	}
	refresh()
	assertDue(false)
	change("$.checks.network_route_google", "failed")
	assertDue(false)
	pendingCount(t, s.db, 1, "SELECT count(*) FROM network_exit_results WHERE raw_hash=? AND status='verified' AND expires>?", hash, time.Now().UnixMilli())
	change("$.checks.network_exit_amazon_0", "v40a000001")
	assertDue(true)
	refresh()
	assertDue(false)
	pendingCount(t, s.db, 1, "SELECT count(*) FROM network_exit_results WHERE raw_hash=? AND status='insufficient'", hash)
	change("$.checks.network_exit_amazon_0", "v405090102")
	assertDue(true)
	refresh()
	assertDue(false)
	pendingCount(t, s.db, 1, "SELECT count(*) FROM network_exit_results x JOIN conversion_jobs j ON j.hash=x.raw_hash WHERE x.raw_hash=? AND x.status='verified' AND x.tested=? AND j.next_run=?", hash, tested, jobClock)
}
