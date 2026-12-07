package panel

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

// Replace a historical RIPE prefix, add a witnessed Cloudflare egress range,
// and keep an independently valid origin. No input or tunnel clock may move.
func TestInventoryReplaysOnlyAffectedSavedEvidence(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	hashes := seedExitReceipts(t, s, 4)
	cache := networkCache{s}
	until := time.Now().Add(time.Hour).UnixMilli()
	put := func(key, data string) {
		t.Helper()
		if err := cache.Put(ctx, key, networkclass.Record{Data: json.RawMessage(data), Expires: until, Refresh: until}); err != nil {
			t.Fatal(err)
		}
	}
	put(networkclass.InventoryCacheKey("asn-bgp-24940"), "[]")
	put(networkclass.InventoryCacheKey("asn-bgp-16276"), `["5.9.1.0/24"]`)
	put(networkclass.InventoryCacheKey("cloudflare-egress"), `["5.9.1.0/24"]`)
	put(networkclass.InventoryCacheKey("cloudfront"), `["8.8.8.0/24"]`)
	const observed = `[{"provider":"ipify","ip":"5.9.1.2","wave":0},{"provider":"amazon","ip":"5.9.1.2","wave":0}]`
	const withdrawn = `[{"ip":"5.9.1.2","prefix":"5.9.1.0/24","asns":[24940],"bgp_match":"5.9.1.0/24"}]`
	const kept = `[{"ip":"5.9.1.2","prefix":"5.9.1.0/24","asns":[16276],"bgp_match":"5.9.1.0/24"}]`
	const edge = `[{"ip":"5.9.1.2","cdn":"cloudfront","cdn_prefix":"5.9.1.0/24"}]`
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for i, h := range hashes {
		status, ev := "verified", withdrawn
		if i == 1 {
			status, ev = "pending", "[]"
		}
		if i == 2 {
			ev = kept
		}
		exec(`INSERT INTO network_exit_results SELECT hash,candidate_hash,tested,?,?,'[]',?,?,0,123,? FROM conversion_results WHERE hash=?`, networkclass.ExitAnalysisVersion, status, ev, observed, until, h)
	}
	exec("UPDATE artifacts SET expires=0 WHERE id=?", hashes[3])
	exec(`INSERT INTO network_entry_profiles(identity,last_raw,endpoints,parsed,cdn,evidence,checked,expires,next_run,token,lease_until)
 VALUES(?,?,X'0809',17,'cloudfront',?,23,?,?,'older',?)`, hashes[0], hashes[0], edge, until, until, until)
	exec(`INSERT INTO network_classifications VALUES(?,'unknown','cloudfront','fixture',?,23,?,?)`, hashes[0], edge, until, until)
	exec(`UPDATE conversion_jobs SET next_run=951`)
	c := networkclass.New(cache)
	generation, err := s.reconcileInventory(ctx, c, "")
	if err != nil || generation == "" {
		t.Fatal(generation, err)
	}
	pendingCount(t, s.db, 2, `SELECT count(*) FROM network_exit_results WHERE expires=0 AND raw_hash IN (?,?)`, hashes[0], hashes[1])
	pendingCount(t, s.db, 2, `SELECT count(*) FROM network_exit_results WHERE expires=? AND raw_hash IN (?,?)`, until, hashes[2], hashes[3])
	pendingCount(t, s.db, 1, `SELECT count(*) FROM network_entry_profiles WHERE parsed=17 AND checked=23 AND endpoints=X'0809' AND token='' AND expires=0 AND next_run=0`)
	pendingCount(t, s.db, 1, `SELECT count(*) FROM network_classifications WHERE checked=23 AND expires=0`)
	pendingCount(t, s.db, 4, `SELECT count(*) FROM network_exit_results x JOIN conversion_results r ON r.hash=x.raw_hash JOIN conversion_jobs j ON j.hash=x.raw_hash WHERE x.tested=r.tested AND j.next_run=951`)
	if signature, err := s.reconcileInventory(ctx, c, generation); err != nil || signature != generation {
		t.Fatal(signature, err)
	}
	// A stale read cannot invalidate a more recent interpretation.
	stale := inventoryRow{id: hashes[2], candidate: hashes[2], evidence: withdrawn, observations: observed, checked: 123, expires: until}
	if err := s.applyInventoryReplay(ctx, inventoryTables[2], stale, false); err != nil {
		t.Fatal(err)
	}
	pendingCount(t, s.db, 1, "SELECT count(*) FROM network_exit_results WHERE raw_hash=? AND expires=?", hashes[2], until)
	// Reuse existing bound receipt to publish newly covered exits.
	put("asn/5.9.1.2", `{"ip":"5.9.1.2","prefix":"5.9.1.0/24","asns":[13335]}`)
	if err := s.refreshNetworkExit(ctx, c, hashes[1]); err != nil {
		t.Fatal(err)
	}
	pendingCount(t, s.db, 1, `SELECT count(*) FROM network_exit_results WHERE raw_hash=? AND status='verified' AND labels='["cloudflare-exit"]'`, hashes[1])
	pendingCount(t, s.db, 4, "SELECT count(*) FROM conversion_jobs WHERE next_run=951")
}

func TestInventorySameClockCorrectionAndCloudflareWithdrawal(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	cache := networkCache{s}
	until := time.Now().Add(time.Hour).UnixMilli()
	put := func(key, data string) {
		t.Helper()
		if err := cache.Put(ctx, key, networkclass.Record{Data: json.RawMessage(data), Expires: until, Refresh: until}); err != nil {
			t.Fatal(err)
		}
	}
	const obs = `[{"provider":"ipify","ip":"5.9.1.2","wave":0},{"provider":"amazon","ip":"5.9.1.2","wave":0}]`
	const proof = `[{"ip":"5.9.1.2","asns":[13335],"prefix":"5.9.1.0/24","bgp_match":"5.9.1.0/24","inventory_key":"feed/cloudflare-egress"}]`
	put("feed/cloudflare-egress", `["5.9.1.0/24"]`)
	c := networkclass.New(cache)
	sig, err := s.reconcileInventory(ctx, c, "")
	if err != nil {
		t.Fatal(err)
	}
	if withdrawn, _ := inventoryReplay(ctx, c, proof, obs); withdrawn {
		t.Fatal("valid current geofeed lost")
	}
	put("feed/cloudflare-egress", `["5.9.2.0/24"]`)
	c = networkclass.New(cache)
	next, err := s.reconcileInventory(ctx, c, sig)
	if err != nil || next == sig {
		t.Fatal("same-size correction with same timestamps missed", err)
	}
	if withdrawn, _ := inventoryReplay(ctx, c, proof, obs); !withdrawn {
		t.Fatal("withdrawn geofeed proof retained on an unavailable alternate feed")
	}
	put("feed/cloudflare", `["5.9.1.0/24"]`)
	if withdrawn, _ := inventoryReplay(ctx, networkclass.New(cache), proof, obs); withdrawn {
		t.Fatal("lost alternate positive Cloudflare provider proof")
	}
}

func TestInventoryReplaysNewlyRecognizedExitASN(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	h := seedExitReceipts(t, s, 1)[0]
	cache := networkCache{s}
	until := time.Now().Add(time.Hour).UnixMilli()
	put := func(key, data string) {
		t.Helper()
		if err := cache.Put(ctx, key, networkclass.Record{Data: json.RawMessage(data), Expires: until, Refresh: until}); err != nil {
			t.Fatal(err)
		}
	}
	const obs = `[{"provider":"ipify","ip":"5.9.1.2","wave":0},{"provider":"amazon","ip":"5.9.1.2","wave":0}]`
	const old = `[{"ip":"5.9.1.2","prefix":"5.9.1.0/24","asns":[16125]}]`
	put("asn/5.9.1.2", `{"ip":"5.9.1.2","prefix":"5.9.1.0/24","asns":[16125]}`)
	if _, addition := inventoryReplay(ctx, networkclass.New(cache), old, obs); addition {
		t.Fatal("scheduled without a fresh matching inventory")
	}
	if _, err := s.db.Exec(`INSERT INTO network_exit_results SELECT hash,candidate_hash,tested,?,'unknown','["unknown"]',?,?,0,123,? FROM conversion_results WHERE hash=?`, networkclass.ExitAnalysisVersion, old, obs, until, h); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE conversion_jobs SET next_run=951"); err != nil {
		t.Fatal(err)
	}
	put(networkclass.InventoryCacheKey("asn-bgp-16125"), `["5.9.1.0/24"]`)
	c := networkclass.New(cache)
	if _, err := s.reconcileInventory(ctx, c, ""); err != nil {
		t.Fatal(err)
	}
	pendingCount(t, s.db, 1, `SELECT count(*) FROM network_exit_results WHERE status='unknown' AND checked=123 AND expires=? AND json_extract(evidence,'$[0]._metadata_retry')=1`, until)
	if err := s.refreshNetworkExit(ctx, c, h); err != nil {
		t.Fatal(err)
	}
	pendingCount(t, s.db, 1, `SELECT count(*) FROM network_exit_results x JOIN conversion_results r ON r.hash=x.raw_hash JOIN conversion_jobs j ON j.hash=x.raw_hash WHERE x.tested=r.tested AND j.next_run=951 AND x.status='verified' AND x.labels='["cherryservers"]'`)
	var proof string
	if err := s.db.QueryRow("SELECT evidence FROM network_exit_results WHERE raw_hash=?", h).Scan(&proof); err != nil {
		t.Fatal(err)
	}
	if _, addition := inventoryReplay(ctx, c, proof, obs); addition {
		t.Fatal("already classified receipt requested replay again")
	}

	const split = `[{"provider":"ipify","ip":"5.9.1.2","wave":0},{"provider":"amazon","ip":"5.9.2.3","wave":0}]`
	const separate = `[{"ip":"5.9.1.2","asns":[16125],"prefix":"5.9.1.0/24"},{"ip":"5.9.2.3","asns":[30058],"prefix":"5.9.2.0/24"}]`
	put(networkclass.InventoryCacheKey("asn-bgp-30058"), `["5.9.2.0/24"]`)
	if _, addition := inventoryReplay(ctx, networkclass.New(cache), separate, split); addition {
		t.Fatal("combined witnesses for different providers")
	}
	const siblings = `[{"ip":"5.9.1.2","asns":[16125],"prefix":"5.9.1.0/24"},{"ip":"5.9.2.3","asns":[213896],"prefix":"5.9.2.0/24","bgp_match":"5.9.2.0/24"}]`
	put(networkclass.InventoryCacheKey("asn-bgp-213896"), `["5.9.2.0/24"]`)
	if withdrawn, addition := inventoryReplay(ctx, networkclass.New(cache), siblings, split); withdrawn || !addition {
		t.Fatal("missed matching witnesses from sibling Cherry Servers ASNs")
	}
}
