package panel

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

// Replay the exact same four observations through an outage and a routing
// change. Soft retries must not invalidate confirmed routes or touch a probe.
func TestNetworkExitPartialMetadataSoftRetry(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	h := seedExitReceipts(t, s, 1)[0]
	if _, err := s.db.Exec(`UPDATE conversion_evidence SET metadata=json_set(metadata,
 '$.checks.network_exit_amazon_1','v409090909','$.checks.network_exit_ipify_1','v409090909') WHERE hash=?`, h); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	soft := now.Add(time.Minute).UnixMilli()
	fresh := now.Add(2 * time.Hour).UnixMilli()
	cache := networkCache{s}
	put := func(key string, data string, expires, refresh int64) {
		t.Helper()
		if err := cache.Put(ctx, key, networkclass.Record{Data: json.RawMessage(data), Expires: expires, Refresh: refresh}); err != nil {
			t.Fatal(err)
		}
	}
	const a = "asn/5.9.1.2"
	const b = "asn/9.9.9.9"
	put(a, `{"ip":"5.9.1.2","asns":[63949],"prefix":"5.9.1.0/24"}`, fresh, 0)
	put(b, "", soft, 0)
	check := func(status, labels string, retry int64) {
		t.Helper()
		if err := s.refreshNetworkExit(ctx, networkclass.New(cache), h); err != nil {
			t.Fatal(err)
		}
		pendingCount(t, s.db, 1, `SELECT count(*) FROM network_exit_results x JOIN conversion_results r ON r.hash=x.raw_hash
 WHERE x.raw_hash=? AND x.status=? AND x.labels=? AND x.tested=r.tested AND x.expires=r.valid_until
 AND coalesce(json_extract(x.evidence,'$[0]._metadata_retry'),0)=?`, h, status, labels, retry)
		got, err := s.networkExitPage(ctx, now.UnixMilli(), now.UnixMilli(), networkExitCursor{})
		if err != nil || len(got) != 0 {
			t.Fatal("scheduled work before its metadata deadline", got, err)
		}
	}
	makeDue := func() {
		t.Helper()
		if _, err := s.db.Exec(`UPDATE network_exit_results SET evidence=json_set(evidence,'$[0]._metadata_retry',1) WHERE raw_hash=?`, h); err != nil {
			t.Fatal(err)
		}
		got, err := s.networkExitPage(ctx, now.UnixMilli(), now.UnixMilli(), networkExitCursor{})
		if err != nil || len(got) != 1 || got[0].hash != h {
			t.Fatal("missed partial result with a live hard deadline", got, err)
		}
	}
	check("verified", `["linode"]`, soft)
	makeDue()
	// Even a full external outage must preserve the still-valid Linode origin.
	put(a, "", soft, 0)
	check("verified", `["linode"]`, soft)
	makeDue()
	// Current origin data supersedes the earlier one. The new origin for B
	// needs a feed, whose independent backoff determines its next lookup.
	put(a, `{"ip":"5.9.1.2","asns":[2914],"prefix":"5.9.1.0/24"}`, fresh, 0)
	put(b, `{"ip":"9.9.9.9","asns":[24940],"prefix":"9.9.9.0/24"}`, fresh, 0)
	feedRetry := now.Add(3 * time.Minute).UnixMilli()
	put(networkclass.InventoryCacheKey("asn-bgp-24940"), "", 0, feedRetry)
	check("unknown", `["unknown"]`, feedRetry)
	makeDue()
	put(networkclass.InventoryCacheKey("asn-bgp-24940"), `["9.9.9.0/24"]`, fresh, 0)
	check("multi", `["hetzner","unknown"]`, 0)
	pendingCount(t, s.db, 1, "SELECT count(*) FROM conversion_jobs WHERE hash=? AND next_run=0", h)
	// Legacy or damaged evidence does not abort scans for unrelated results.
	if _, err := s.db.Exec("UPDATE network_exit_results SET evidence=? WHERE raw_hash=?", `[{"_metadata_retry":`, h); err != nil {
		t.Fatal(err)
	}
	if _, err := s.networkExitPage(ctx, now.UnixMilli(), now.UnixMilli(), networkExitCursor{}); err != nil {
		t.Fatal(err)
	}
}
