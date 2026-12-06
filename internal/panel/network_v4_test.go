package panel

import (
	"context"
	"encoding/json"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
	"slices"
	"testing"
	"time"
)

func TestV4CloudflareIngressHetznerEgressMultiLabel(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "dual", sourceURI(410))
	cs, e := s.Conversions(ctx, 0, true)
	if e != nil || len(cs) != 1 {
		t.Fatal(e, cs)
	}
	c := cs[0]
	// A CDN relay can conceal the entry origin without concealing the verified
	// egress. Both memberships must resolve to the exact same raw bytes.
	if e = s.saveNetwork(ctx, c.Hash, networkclass.Result{Datacenter: "unknown", CDN: "cloudflare", Reason: "cdn_origin_hidden", Checked: time.Now().UnixMilli(), Expires: time.Now().Add(time.Hour).UnixMilli()}); e != nil {
		t.Fatal(e)
	}
	fixtureExit(t, s, c, "hetzner", "ovh")
	app, _ := NewServer(s, "http://127.0.0.1:18191")
	h := app.Handler()
	for _, group := range []struct{ axis, id string }{{"cdn", "cloudflare"}, {"datacenter", "hetzner"}, {"datacenter", "ovh"}} {
		r := exportRequest(t, h, "GET", app.networkURL(group.axis, group.id, "raw.txt"))
		if r.Code != 200 || r.Header().Get("X-Config-Count") != "1" {
			t.Fatalf("missing independent membership %s/%s: %d", group.axis, group.id, r.Code)
		}
	}
	r := exportRequest(t, h, "GET", app.origin+"/api/datacenter")
	var body struct {
		Total       int            `json:"total"`
		Datacenters []networkGroup `json:"datacenters"`
		CDNs        []networkGroup `json:"cdns"`
	}
	if json.Unmarshal(r.Body.Bytes(), &body) != nil || body.Total != 1 {
		t.Fatal("global duplicates", body.Total)
	}
	// A replacement witness at the same timestamp invalidates the stored
	// attribution even when all route and transfer checks are still qualified.
	if _, e = s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.checks.network_exit_amazon_0','v408080808') WHERE hash=?", c.Hash); e != nil {
		t.Fatal(e)
	}
	if r = exportRequest(t, h, "GET", app.networkURL("datacenter", "hetzner", "raw.txt")); r.Code != 204 {
		t.Fatal("replaced witnesses still published", r.Code)
	}
	if r = exportRequest(t, h, "GET", app.networkURL("cdn", "cloudflare", "raw.txt")); r.Code != 200 {
		t.Fatal("unrelated CDN receipt lost", r.Code)
	}
	if _, e = s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.checks.network_exit_amazon_0','v405090102') WHERE hash=?", c.Hash); e != nil {
		t.Fatal(e)
	}
	// Removing one exit provider must not remove a valid ingress CDN.
	if _, e = s.db.Exec(`UPDATE network_exit_results SET labels='["hetzner"]' WHERE raw_hash=?`, c.Hash); e != nil {
		t.Fatal(e)
	}
	if r = exportRequest(t, h, "GET", app.networkURL("datacenter", "ovh", "raw.txt")); r.Code != 204 {
		t.Fatal("revoked exit still published", r.Code)
	}
	if r = exportRequest(t, h, "GET", app.networkURL("cdn", "cloudflare", "raw.txt")); r.Code != 200 {
		t.Fatal("CDN lost after exit change", r.Code)
	}
	// No old receipt may be reused after a retest with the same candidate.
	if _, e = s.db.Exec(`UPDATE network_exit_results SET tested=tested-1 WHERE raw_hash=?`, c.Hash); e != nil {
		t.Fatal(e)
	}
	if r = exportRequest(t, h, "GET", app.networkURL("datacenter", "hetzner", "raw.txt")); r.Code != 204 {
		t.Fatal("stale test published", r.Code)
	}
	if r = exportRequest(t, h, "GET", app.networkURL("cdn", "cloudflare", "raw.txt")); r.Code != 200 {
		t.Fatal("CDN should remain independent", r.Code)
	}
}

func TestV4UnknownPendingAndExitIPv6(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "v4", sourceURI(411))
	cs, e := s.Conversions(ctx, 0, true)
	if e != nil || len(cs) != 1 {
		t.Fatal(e)
	}
	c := cs[0]
	if e = s.saveNetwork(ctx, c.Hash, networkclass.Result{Datacenter: "unknown", CDN: "none", Reason: "entry_network_snapshot", Checked: time.Now().UnixMilli(), Expires: time.Now().Add(time.Hour).UnixMilli()}); e != nil {
		t.Fatal(e)
	}
	fixtureExit(t, s, c, "unknown")
	if _, e = s.db.Exec("UPDATE network_exit_results SET ipv6=1 WHERE raw_hash=?", c.Hash); e != nil {
		t.Fatal(e)
	}
	app, _ := NewServer(s, "http://127.0.0.1:18191")
	h := app.Handler()
	for _, tc := range []struct{ axis, id string }{{"datacenter", "unknown"}, {"address", "ipv6-exit"}} {
		if r := exportRequest(t, h, "GET", app.networkURL(tc.axis, tc.id, "raw.txt")); r.Code != 200 {
			t.Fatal(tc, r.Code)
		}
	}
	if _, e = s.db.Exec("UPDATE network_exit_results SET status='pending' WHERE raw_hash=?", c.Hash); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct{ axis, id string }{{"datacenter", "unknown"}, {"address", "ipv6-exit"}} {
		if r := exportRequest(t, h, "GET", app.networkURL(tc.axis, tc.id, "raw.txt")); r.Code != 204 {
			t.Fatal("pending promoted", tc, r.Code)
		}
	}
}

func TestV4LiveReceiptFlowsIntoExactExitCategory(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	_, job := addConversion(t, s, conversionSample)
	r := conversionResult(job, 0, true)
	r.Evidence["network_exit_version"] = "v4"
	r.Evidence["network_exit_status"] = "observed"
	r.Evidence["network_exit_ipify_0"] = "v405090102"
	r.Evidence["network_exit_amazon_0"] = "v405090102"
	if e := s.CompleteProbe(ctx, r); e != nil {
		t.Fatal(e)
	}
	if e := s.saveNetwork(ctx, job.Hash, networkclass.Result{Datacenter: "unknown", CDN: "cloudflare", Reason: "cdn_origin_hidden", Checked: time.Now().UnixMilli(), Expires: time.Now().Add(time.Hour).UnixMilli()}); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Hour).UnixMilli()
	ev, _ := json.Marshal(networkclass.Evidence{IP: "5.9.1.2", ASNs: []int{24940}, Prefix: "5.0.0.0/8"})
	feed, _ := json.Marshal([]string{"5.0.0.0/8"})
	for _, row := range [][2]string{{"asn/5.9.1.2", string(ev)}, {networkclass.InventoryCacheKey("asn-bgp-24940"), string(feed)}} {
		if _, e := s.db.Exec("INSERT INTO network_cache(key,data,expires,refresh) VALUES(?,?,?,?)", row[0], []byte(row[1]), until, until); e != nil {
			t.Fatal(e)
		}
	}
	classifier := networkclass.New(networkCache{s})
	if e := s.refreshNetworkExit(ctx, classifier, job.Hash); e != nil {
		t.Fatal(e)
	}
	vals, e := s.networkEntries(ctx, s.reader(), "datacenter", "hetzner")
	if e != nil || len(vals) != 1 || !vals[0].Healthy(readStamp(ctx)) {
		t.Fatal("verified V4 exit not published", vals, e)
	}
	cdn, e := s.networkEntries(ctx, s.reader(), "cdn", "cloudflare")
	if e != nil || len(cdn) != 1 || !cdn[0].Healthy(readStamp(ctx)) {
		t.Fatal("independent ingress CDN lost", e)
	}
	if _, e = s.db.Exec("UPDATE conversion_results SET tested=tested+1 WHERE hash=?", job.Hash); e != nil {
		t.Fatal(e)
	}
	vals, e = s.networkEntries(ctx, s.reader(), "datacenter", "hetzner")
	if e != nil || len(vals) != 0 {
		t.Fatal("stale exit reused after retest", len(vals), e)
	}
}

// The V4 output worker must not wait for an unrelated ingress/CDN refresh.
// Its queue selects just the unclassified exact-candidate successful receipt.
func TestV4ExitIndependentClassificationQueue(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	_, job := addConversion(t, s, conversionSample)
	r := conversionResult(job, 0, true)
	r.Evidence["network_exit_version"] = "v4"
	r.Evidence["network_exit_status"] = "observed"
	r.Evidence["network_exit_ipify_0"] = "v405090102"
	r.Evidence["network_exit_amazon_0"] = "v405090102"
	if e := s.CompleteProbe(ctx, r); e != nil {
		t.Fatal(e)
	}
	// Make the next ingress classification extremely far away: the independent
	// worker should still be able to classify the existing V4 receipt.
	if _, e := s.db.Exec("UPDATE network_classifications SET next_run=9999999999999 WHERE raw_hash=?", job.Hash); e != nil {
		t.Fatal(e)
	}
	due := func() []string {
		now := time.Now().UnixMilli()
		rows, e := s.networkExitPage(ctx, now, now, networkExitCursor{})
		if e != nil {
			t.Fatal(e)
		}
		var out []string
		for _, row := range rows {
			out = append(out, row.hash)
		}
		return out
	}
	if !slices.Contains(due(), job.Hash) {
		t.Fatal("fresh receipt stuck behind ingress clock")
	}
	until := time.Now().Add(time.Hour).UnixMilli()
	ev, _ := json.Marshal(networkclass.Evidence{IP: "5.9.1.2", ASNs: []int{24940}, Prefix: "5.0.0.0/8"})
	feed, _ := json.Marshal([]string{"5.0.0.0/8"})
	for _, row := range [][2]string{{"asn/5.9.1.2", string(ev)}, {networkclass.InventoryCacheKey("asn-bgp-24940"), string(feed)}} {
		if _, e := s.db.Exec("INSERT INTO network_cache(key,data,expires,refresh) VALUES(?,?,?,?)", row[0], []byte(row[1]), until, until); e != nil {
			t.Fatal(e)
		}
	}
	if e := s.refreshNetworkExit(ctx, networkclass.New(networkCache{s}), job.Hash); e != nil {
		t.Fatal(e)
	}
	if slices.Contains(due(), job.Hash) {
		t.Fatal("unchanged already-classified receipt retested")
	}
	// Revalidate expired network-only results without repeating a healthy tunnel test.
	if _, e := s.db.Exec("UPDATE network_exit_results SET expires=? WHERE raw_hash=?", time.Now().Add(-time.Second).UnixMilli(), job.Hash); e != nil {
		t.Fatal(e)
	}
	if !slices.Contains(due(), job.Hash) {
		t.Fatal("expired network exit receipt not scheduled for renewal")
	}
	if e := s.refreshNetworkExit(ctx, networkclass.New(networkCache{s}), job.Hash); e != nil {
		t.Fatal(e)
	}
	if slices.Contains(due(), job.Hash) {
		t.Fatal("renewed network exit receipt scheduled again")
	}
	// A receipt older than ten minutes can be interpreted without inventing a
	// new measurement or scheduling another connection. Its own health TTL
	// and the routing datasets still bound the publication lifetime.
	measured := time.Now().Add(-20 * time.Minute).UnixMilli()
	if _, e := s.db.Exec("UPDATE conversion_results SET tested=? WHERE hash=?", measured, job.Hash); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.tested',?) WHERE hash=?", measured, job.Hash); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("DELETE FROM network_exit_results WHERE raw_hash=?", job.Hash); e != nil {
		t.Fatal(e)
	}
	deferUntil := time.Now().Add(time.Hour).UnixMilli()
	if _, e := s.db.Exec("UPDATE conversion_jobs SET next_run=? WHERE hash=?", deferUntil, job.Hash); e != nil {
		t.Fatal(e)
	}
	if !slices.Contains(due(), job.Hash) {
		t.Fatal("unexpired measured receipt skipped")
	}
	if e := s.refreshNetworkExit(ctx, networkclass.New(networkCache{s}), job.Hash); e != nil {
		t.Fatal(e)
	}
	pendingCount(t, s.db, 1, "SELECT count(*) FROM network_exit_results WHERE raw_hash=? AND tested=? AND version=? AND status='verified' AND expires>?", job.Hash, measured, networkclass.ExitAnalysisVersion, time.Now().UnixMilli())
	pendingCount(t, s.db, 1, "SELECT count(*) FROM conversion_jobs WHERE hash=? AND next_run=?", job.Hash, deferUntil)
	if slices.Contains(due(), job.Hash) {
		t.Fatal("current analysis requeued")
	}
	if _, e := s.db.Exec("UPDATE network_exit_results SET tested=tested-1 WHERE raw_hash=?", job.Hash); e != nil {
		t.Fatal(e)
	}
	if !slices.Contains(due(), job.Hash) {
		t.Fatal("superseded classification not replaced")
	}
}
