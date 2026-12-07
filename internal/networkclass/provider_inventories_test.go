package networkclass

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func bgpExample(asn string, routes ...string) []byte {
	const at = "2026-01-02T16:00:00"
	rows := make([]string, 0, len(routes))
	for _, route := range routes {
		rows = append(rows, fmt.Sprintf(`{"prefix":%q,"timelines":[{"starttime":"2026-01-01T00:00:00","endtime":%q}]}`, route, at))
	}
	return []byte(fmt.Sprintf(`{"status":"ok","data":{"resource":%q,"query_endtime":%q,"latest_time":%q,"prefixes":[%s]}}`, asn, at, at, strings.Join(rows, ",")))
}

func TestAnnouncementsEndWithLastAvailableRISObservation(t *testing.T) {
	b := bgpExample("AS24940", "5.9.0.0/16", "5.8.0.0/16")
	b = []byte(strings.Replace(string(b), `"endtime":"2026-01-02T16:00:00"`, `"endtime":"2026-01-02T08:00:00"`, 1))
	b = []byte(strings.Replace(string(b), `"query_endtime":"2026-01-02T16:00:00"`, `"query_endtime":"2026-01-03T00:00:00"`, 1))
	got, snapshot, err := currentAnnouncements("24940", b)
	if err != nil || !slices.Equal(got, []string{"5.8.0.0/16"}) || snapshot.Format(time.RFC3339) != "2026-01-02T16:00:00Z" {
		t.Fatal(got, snapshot, err)
	}
	for _, bad := range []string{
		strings.Replace(string(b), "AS24940", "AS24941", 1),
		strings.Replace(string(b), `"latest_time"`, `"ignored"`, 1),
		strings.Replace(string(b), `"timelines"`, `"missing"`, 1),
		strings.Replace(string(b), "2026-01-01T00:00:00", "2026-01-04T00:00:00", 1),
	} {
		if _, _, err := currentAnnouncements("24940", []byte(bad)); err == nil {
			t.Fatal("invalid routing evidence accepted")
		}
	}
}

func TestCloudflareOperatorEgressRequiresOriginAndTwoWitnesses(t *testing.T) {
	rawFeed := "# RFC 8805\n104.28.0.4/31,DE,,,\n104.28.0.1/32,FR,,,\n104.28.0.0/32,DE,,,\n104.28.0.1/32,DE,,,\n104.28.0.2/31,DE,,,\n104.28.0.8/32,DE,,,\n2a09:bac0::/64,DE,,,\n"
	routes, err := ParseFeed("cloudflare-egress", []byte(rawFeed))
	want := []string{"104.28.0.0/30", "104.28.0.4/31", "104.28.0.8/32", "2a09:bac0::/64"}
	if err != nil || !slices.Equal(routes, want) {
		t.Fatal(routes, err)
	}
	for _, invalid := range []string{rawFeed + "127.0.0.1/32,US,,,\n", rawFeed + "invalid,DE,,,\n", "104.28.0.0/24,DE,,,\n", rawFeed + "8.8.8.0/24,US,\n"} {
		if _, err := ParseFeed("cloudflare-egress", []byte(invalid)); err == nil {
			t.Fatal("invalid or partial geofeed accepted")
		}
	}
	ctx := context.Background()
	c, _ := fixture()
	data, _ := json.Marshal(routes)
	c.put(ctx, "feed/cloudflare-egress", Record{Data: data, Expires: time.Now().Add(time.Hour).UnixMilli()})
	for _, tc := range []struct {
		ip, route, status string
		asn               int
	}{
		{"104.28.0.1", "104.28.0.0/24", "verified", 13335},
		{"2a09:bac0::9", "2a09:bac0::/32", "verified", 13335},
		{"104.28.0.6", "104.28.0.0/24", "pending", 13335},
		{"104.28.0.8", "104.28.0.0/24", "unknown", 64000},
	} {
		seedASN(t, c, tc.ip, tc.route, tc.asn)
		obs := []ExitObservation{witness("amazon", tc.ip, 0), witness("ipify", tc.ip, 0)}
		got := c.ClassifyExit(ctx, obs)
		if got.Status != tc.status || (got.Status == "verified" && (!slices.Equal(got.Providers, []string{"cloudflare-exit"}) || got.Evidence[0].BGPMatch == "")) {
			t.Fatal(got)
		}
		if entry := c.ClassifyEndpoints(ctx, []string{tc.ip}); entry.CDN == "cloudflare" {
			t.Fatal("egress inventory granted CDN membership", entry)
		}
		if one := c.ClassifyExit(ctx, obs[:1]); one.Status != "pending" {
			t.Fatal("lone observation promoted", one)
		}
	}
}

func TestCloudFrontGlobalViewerAndCanonicalBYOIP(t *testing.T) {
	const payload = `{"prefixes":[{"ip_prefix":"13.32.0.0/15","service":"CLOUDFRONT","region":"GLOBAL"},{"ip_prefix":"3.1.0.0/16","service":"CLOUDFRONT","region":"eu-west-1"},{"ip_prefix":"5.0.0.0/8","service":"CLOUDFRONT_ORIGIN_FACING","region":"GLOBAL"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:9000::/28","service":"CLOUDFRONT","region":"GLOBAL"}]}`
	p, err := ParseFeed("aws", []byte(payload))
	if err != nil || !slices.Equal(p, []string{"13.32.0.0/15", "2600:9000::/28"}) {
		t.Fatal(p, err)
	}
	for _, bad := range []string{strings.Replace(payload, "ipv6_prefixes", "other", 1), strings.Replace(payload, "2600:9000::/28", "1.1.0.0/16", 1)} {
		if _, err := ParseFeed("aws", []byte(bad)); err == nil {
			t.Fatal("incomplete or wrong-family AWS inventory accepted")
		}
	}
	c, _ := fixture()
	ctx := context.Background()
	ips := []netip.Addr{netip.MustParseAddr("3.1.2.3")}
	c.Resolver = canonicalResolver{resolver{"entry.test": ips, "dist.cloudfront.net": ips}, map[string]string{"entry.test": "dist.cloudfront.net."}}
	r := c.ClassifyEndpoints(ctx, []string{"entry.test"})
	if r.CDN != "cloudfront" || r.Datacenter != "unknown" || len(r.Evidence) != 1 || r.Evidence[0].CanonicalZone != "cloudfront.net" {
		t.Fatal(r)
	}
}

func TestCurrentEmptyBGPWithdrawsPriorAndOnlyAppliesToASNFeeds(t *testing.T) {
	empty := bgpExample("16265")
	p, at, err := currentAnnouncements("16265", empty)
	if err != nil || p == nil || len(p) != 0 || at.IsZero() {
		t.Fatal(p, at, err)
	}
	for _, bad := range []string{strings.Replace(string(empty), `"prefixes":[]`, `"prefixes":null`, 1), strings.Replace(string(empty), `"prefixes":[]`, `"missing":[]`, 1)} {
		if _, _, err := currentAnnouncements("16265", []byte(bad)); err == nil {
			t.Fatal("missing source data accepted as a withdrawal")
		}
	}
	withdrawn := strings.Replace(string(bgpExample("16265", "8.9.0.0/16")), `"endtime":"2026-01-02T16:00:00"`, `"endtime":"2026-01-02T08:00:00"`, 1)
	if p, err := ParseFeed("asn-bgp-16265", []byte(withdrawn)); err != nil || p == nil || len(p) != 0 {
		t.Fatal(p, err)
	}
	c, _ := fixture()
	ctx := context.Background()
	now := time.Now()
	ip := netip.MustParseAddr("8.9.1.1")
	seedBGP(t, c, "16265", "8.9.0.0/16")
	if _, yes, _ := c.matchFeedPrefix(ctx, "asn-bgp-16265", ip); !yes {
		t.Fatal("missing fixture route")
	}
	c.put(ctx, "feed/asn-bgp-16265", Record{Data: []byte("[]"), Expires: now.Add(time.Hour).UnixMilli()})
	idx, _ := c.feedIndex(ctx, "asn-bgp-16265")
	if idx == nil {
		t.Fatal("fresh withdrawal treated as a provider outage")
	}
	if _, yes := idx.match(ip); yes {
		t.Fatal("withdrawn route survived empty replacement")
	}
	c.put(ctx, "feed/fastly", Record{Data: []byte("[]"), Expires: now.Add(time.Hour).UnixMilli()})
	if idx, _ := c.feedIndex(ctx, "fastly"); idx != nil {
		t.Fatal("empty CDN feed became authoritative")
	}
}

func TestRISReannouncementGapDoesNotProveContinuity(t *testing.T) {
	b := `{"status":"ok","data":{"resource":"AS24940","query_endtime":"2026-01-02T08:00:00","latest_time":"2026-01-02T16:00:00","prefixes":[{"prefix":"5.8.0.0/16","timelines":[{"starttime":"2026-01-01T00:00:00","endtime":"2026-01-02T00:00:00"},{"starttime":"2026-01-02T16:00:00","endtime":"2026-01-02T16:00:00"}]}]}}`
	inGap, _, err := currentAnnouncements("24940", []byte(b))
	if err != nil || len(inGap) != 0 {
		t.Fatal("withdrawal gap counted as continuous", inGap, err)
	}
	current, _, err := currentAnnouncements("24940", []byte(strings.Replace(b, "08:00:00", "16:00:00", 1)))
	if err != nil || !slices.Equal(current, []string{"5.8.0.0/16"}) {
		t.Fatal(current, err)
	}
}

func TestExitPriorCannotRepublishWithdrawnOrUnmigratedProof(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	ttl := now.Add(time.Hour).UnixMilli()
	c, _ := fixture()
	ip := "5.9.1.2"
	obs := []ExitObservation{witness("ipify", ip, 0), witness("amazon", ip, 0)}
	prior := c.ClassifyExit(ctx, obs)
	if prior.Status != "verified" || prior.Evidence[0].InventoryKey != InventoryCacheKey("asn-bgp-24940") {
		t.Fatal(prior)
	}
	c.put(ctx, "asn/"+ip, Record{Expires: ttl})
	c.put(ctx, "feed/asn-bgp-24940", Record{Data: []byte("[]"), Expires: ttl})
	if r := c.ClassifyExitWithPrior(ctx, obs, prior.Evidence, prior.Expires); r.Status != "pending" {
		t.Fatal("current withdrawal ignored on ASN lookup outage", r)
	}
	c.put(ctx, "feed/asn-bgp-24940", Record{})
	if r := c.ClassifyExitWithPrior(ctx, obs, prior.Evidence, prior.Expires); r.Status != "verified" || r.Expires > prior.Expires {
		t.Fatal("bounded validated same-generation proof lost", r)
	}
	prior.Evidence[0].InventoryKey = ""
	if r := c.ClassifyExitWithPrior(ctx, obs, prior.Evidence, prior.Expires); r.Status != "pending" {
		t.Fatal("legacy routing evidence renewed without corrected source", r)
	}
}

type storedInventory map[string]Record

func (s storedInventory) Get(_ context.Context, k string) (Record, error) { return s[k], nil }
func (s storedInventory) Put(_ context.Context, k string, r Record) error { s[k] = r; return nil }
func TestInventoryGenerationUpgradeAndRestart(t *testing.T) {
	ctx := context.Background()
	t0 := time.Now()
	previous := Record{Data: []byte(`["8.8.0.0/16"]`), Expires: t0.Add(24 * time.Hour).UnixMilli(), Refresh: t0.Add(6 * time.Hour).UnixMilli()}
	db := storedInventory{"feed/cloudfront": previous, "feed/asn-bgp-24940": previous, "feed/cloudflare": previous}
	c := New(db)
	ip := netip.MustParseAddr("8.8.1.1")
	for _, id := range []string{"cloudfront", "asn-bgp-24940"} {
		if _, _, _, available := c.InventoryPrefix(ctx, id, ip); available {
			t.Fatal("unmigrated proof reused", id)
		}
	}
	if _, matched, _, _ := c.InventoryPrefix(ctx, "cloudflare", ip); !matched {
		t.Fatal("unrelated inventory reset")
	}
	next := t0.Add(5 * time.Minute).UnixMilli()
	c.put(ctx, "feed/cloudfront", Record{Refresh: next})
	restart := New(db)
	if rec := restart.get(ctx, "feed/cloudfront"); rec.Refresh != next || rec.Expires != 0 || len(rec.Data) != 0 {
		t.Fatal("failed upgrade revived old data", rec)
	}
	corrected := Record{Data: []byte(`["8.8.1.0/24"]`), Expires: t0.Add(time.Hour).UnixMilli()}
	restart.put(ctx, "feed/cloudfront", corrected)
	again := New(db)
	pref, match, _, available := again.InventoryPrefix(ctx, "cloudfront", ip)
	if pref != "8.8.1.0/24" || !match || !available || string(db["feed/cloudfront"].Data) != string(previous.Data) {
		t.Fatal(pref, match, available)
	}
}

func TestRefreshUpgradesOnlyChangedGenerationAndBoundsSnapshotLife(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	later := now.Add(6 * time.Hour).UnixMilli()
	db := storedInventory{}
	for _, f := range AllFeeds() {
		db[InventoryCacheKey(f.ID)] = Record{Expires: later, Refresh: later}
	}
	const id = "asn-bgp-16265"
	delete(db, InventoryCacheKey(id))
	old := Record{Data: []byte(`["8.8.0.0/16"]`), Expires: later, Refresh: later}
	db["feed/"+id] = old
	c := New(db)
	calls := 0
	body := string(bgpExample("AS16265"))
	current := strings.ReplaceAll(body, "2026-01-02T16:00:00", now.Add(-4*time.Hour).UTC().Format(time.RFC3339))
	c.HTTP = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Query().Get("resource") != "AS16265" {
			t.Fatal("unrelated inventory refreshed", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(current))}, nil
	})}
	c.Refresh(ctx)
	x := db[InventoryCacheKey(id)]
	if calls != 1 || string(x.Data) != "[]" || x.Refresh != x.Expires || x.Expires <= now.UnixMilli() || x.Expires > now.Add(time.Hour+time.Second).UnixMilli() {
		t.Fatal(calls, x)
	}
	restart := New(db)
	restart.HTTP = c.HTTP
	restart.Refresh(ctx)
	if calls != 1 || string(db["feed/"+id].Data) != string(old.Data) {
		t.Fatal(calls, db["feed/"+id])
	}
	// The provider can replay a stale timestamp even with a successful HTTP
	// response. Keep the bounded last good result and persist the retry.
	current = strings.ReplaceAll(body, "2026-01-02T16:00:00", now.Add(-30*time.Hour).UTC().Format(time.RFC3339))
	db[InventoryCacheKey(id)] = Record{Data: x.Data, Expires: x.Expires, Refresh: 0}
	restart = New(db)
	restart.HTTP = c.HTTP
	restart.Refresh(ctx)
	y := db[InventoryCacheKey(id)]
	if calls != 2 || x.Expires != y.Expires || y.Refresh > now.Add(5*time.Minute+time.Second).UnixMilli() || y.Refresh < now.Add(4*time.Minute).UnixMilli() {
		t.Fatal(calls, y)
	}
}
