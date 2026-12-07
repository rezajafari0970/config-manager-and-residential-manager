package networkclass

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type canonicalResolver struct {
	resolver
	cnames map[string]string
}

func (r canonicalResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	n, ok := r.cnames[host]
	if !ok {
		return "", fmt.Errorf("canonical name unavailable")
	}
	return n, nil
}

func seedASN(t *testing.T, c *Classifier, ip, prefix string, asns ...int) {
	t.Helper()
	data, _ := json.Marshal(Evidence{IP: ip, Prefix: prefix, ASNs: asns})
	c.put(context.Background(), "asn/"+ip, Record{Data: data, Expires: time.Now().Add(time.Hour).UnixMilli()})
}

func TestCanonicalIngressBindsEveryEndpointToOriginAndDNS(t *testing.T) {
	ctx := context.Background()
	ip := netip.MustParseAddr("23.45.12.3")
	alt := netip.MustParseAddr("23.45.12.4")
	for _, tc := range []struct {
		name, canonical, cdn string
		asns                 []int
		answer               netip.Addr
	}{
		{"verified", "a123.akamaiedge.net.", "akamai", []int{20940}, ip},
		{"shared origin alone", "customer.example.", "unknown", []int{16625}, ip},
		{"lookalike zone", "customer.edgekey.net.example.", "unknown", []int{20940}, ip},
		{"unbound canonical address", "a123.akamaiedge.net.", "unknown", []int{20940}, alt},
		{"other origin", "a123.akamaiedge.net.", "none", []int{20473}, ip},
		{"ambiguous origin", "a123.akamaiedge.net.", "unknown", []int{20940, 20473}, ip},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := fixture()
			seedASN(t, c, ip.String(), "23.45.12.0/24", tc.asns...)
			dns := resolver{strings.TrimSuffix(tc.canonical, "."): {tc.answer}, "entry.example": {ip}}
			c.Resolver = canonicalResolver{dns, map[string]string{"entry.example": tc.canonical}}
			result := c.ClassifyEndpoints(ctx, []string{"Entry.EXAMPLE."})
			if result.CDN != tc.cdn {
				t.Fatalf("%+v", result)
			}
			if tc.cdn == "akamai" && (len(result.Evidence) != 1 || result.Evidence[0].CanonicalZone != "akamaiedge.net" || result.Datacenter != "unknown") {
				t.Fatalf("missing route evidence %+v", result)
			}
		})
	}
	c, _ := fixture()
	seedASN(t, c, ip.String(), "23.45.12.0/24", 20940)
	c.Resolver = canonicalResolver{resolver{"alias.example": {ip}, "other.example": {ip}, "x.akamaiedge.net": {ip}}, map[string]string{"alias.example": "x.akamaiedge.net.", "other.example": "neutral.example."}}
	if r := c.ClassifyEndpoints(ctx, []string{"alias.example", "other.example"}); r.CDN != "unknown" {
		t.Fatal("shared IP masked ambiguous aliases", r)
	}
	if r := c.Classify(ctx, []byte("vless://11111111-1111-4111-8111-111111111111@23.45.12.3:443?security=tls&sni=x.edgekey.net&host=x.akamaiedge.net#Akamai")); r.CDN != "unknown" {
		t.Fatal("spoofed label", r)
	}
}

func TestMissingCDNIsIndependentAndExpiredProviderDoesNotPromote(t *testing.T) {
	ctx := context.Background()
	c, _ := fixture()
	c.put(ctx, "feed/bunny", Record{})
	r := c.ClassifyEndpoints(ctx, []string{"3.1.2.3"})
	if r.Datacenter != "amazon" || r.CDN != "unknown" || r.Evidence[0].BGPMatch == "" {
		t.Fatal(r)
	}
	c.put(ctx, "feed/asn-bgp-16509", Record{})
	if r := c.ClassifyEndpoints(ctx, []string{"3.1.2.3"}); r.Datacenter != "unknown" {
		t.Fatal("unconfirmed origin promoted", r)
	}
}

func TestUnknownExitNeedsAgreementOnTheSameOrigin(t *testing.T) {
	ctx := context.Background()
	c, _ := fixture()
	seedASN(t, c, "11.1.0.1", "11.1.0.0/24", 64500)
	seedASN(t, c, "12.1.0.1", "12.1.0.0/24", 64499)
	rows := []ExitObservation{witness("ipify", "11.1.0.1", 0), witness("amazon", "12.1.0.1", 0)}
	if r := c.ClassifyExit(ctx, rows); r.Status != "pending" {
		t.Fatal("distinct unknown networks counted as one", r)
	}
	seedASN(t, c, "12.1.0.1", "12.1.0.0/24", 64500)
	if r := c.ClassifyExit(ctx, rows); r.Status != "unknown" {
		t.Fatal(r)
	}
	rows[1].Provider = "untrusted"
	if r := c.ClassifyExit(ctx, rows); r.Status != "pending" {
		t.Fatal("invalid provider accepted", r)
	}
}

func TestGoogleExitRequiresServiceSpecificInventory(t *testing.T) {
	ctx := context.Background()
	c, _ := fixture()
	for _, tc := range []struct {
		ip, route, group string
		asn              int
	}{
		{"34.0.0.1", "34.0.0.0/24", "google", 15169}, {"8.8.8.8", "8.8.8.0/24", "unknown", 396982},
	} {
		seedASN(t, c, tc.ip, tc.route, tc.asn)
		r := c.ClassifyExit(ctx, []ExitObservation{witness("ipify", tc.ip, 0), witness("amazon", tc.ip, 0)})
		if !slices.Equal(r.Providers, []string{tc.group}) || len(r.Evidence) != 1 || ExitEvidenceProvider(r.Evidence[0]) != tc.group {
			t.Fatal(r)
		}
	}
}

func TestConnectedEndpointExtractionFromEnvelopesAndNativePeers(t *testing.T) {
	profile := `{"endpoints":[{"type":"wireguard","address":["10.1.0.10/32"],"peers":[{"address":"DNS.Example.","port":1024}]}]}`
	for _, raw := range []string{profile, "custom://" + base64.RawURLEncoding.EncodeToString([]byte(profile)) + "#untrusted", base64.StdEncoding.EncodeToString([]byte(profile))} {
		hosts, err := Endpoints([]byte(raw))
		if err != nil || !slices.Equal(hosts, []string{"dns.example"}) {
			t.Fatal(err, hosts)
		}
	}
}

func TestIndexPerGenerationAndCoalescedASNLookup(t *testing.T) {
	ctx := context.Background()
	c, _ := fixture()
	now := time.Now().Add(time.Hour).UnixMilli()
	ip := netip.MustParseAddr("11.2.3.4")
	c.put(ctx, "feed/cloudflare", Record{Data: []byte(`["11.2.0.0/16"]`), Expires: now})
	if r := c.ClassifyEndpoints(ctx, []string{ip.String()}); r.CDN != "cloudflare" {
		t.Fatal(r)
	}
	// Equal timestamps are possible in fixture imports or after replacing a
	// feed within a millisecond; the compiled bytes must also match.
	c.put(ctx, "feed/cloudflare", Record{Data: []byte(`["11.3.0.0/16"]`), Expires: now})
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	c.HTTP = &http.Client{Transport: transport(func(_ *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"ok","data":{"asns":["20473"],"prefix":"11.2.3.0/24"}}`))}, nil
	})}
	const count = 16
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := c.ClassifyEndpoints(ctx, []string{ip.String()}); r.CDN != "none" || r.Datacenter != "vultr" {
				t.Errorf("%+v", r)
			}
		}()
	}
	<-started
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("%d origin lookups for one shared address", calls.Load())
	}
}

func TestIngressTransientMetadataDistinguishedFromUnknown(t *testing.T) {
	ctx := context.Background()
	c, _ := fixture()
	c.HTTP = &http.Client{Transport: transport(func(_ *http.Request) (*http.Response, error) { return nil, fmt.Errorf("temporarily unavailable") })}
	failure := c.ClassifyEndpoints(ctx, []string{"11.22.33.44"})
	if failure.Reason != "lookup_incomplete" || failure.Datacenter != "unknown" || failure.Expires-failure.Checked > 61000 {
		t.Fatal(failure)
	}
	seedASN(t, c, "11.22.33.44", "11.22.33.0/24", 64500)
	unknown := c.ClassifyEndpoints(ctx, []string{"11.22.33.44"})
	if unknown.Reason != "entry_network_snapshot" || unknown.Datacenter != "unknown" {
		t.Fatal(unknown)
	}
	c.put(ctx, "feed/bunny", Record{})
	seedASN(t, c, "3.1.2.3", "3.0.0.0/8", 16509)
	partial := c.ClassifyEndpoints(ctx, []string{"3.1.2.3"})
	if partial.Reason != "feed_unavailable" || partial.Datacenter != "amazon" || partial.CDN != "unknown" {
		t.Fatal(partial)
	}
	edge := c.ClassifyEndpoints(ctx, []string{"104.16.1.1"})
	if edge.Reason != "cdn_origin_hidden" || edge.CDN != "cloudflare" {
		t.Fatal(edge)
	}
	c.put(ctx, "feed/asn-bgp-16509", Record{})
	missing := c.ClassifyEndpoints(ctx, []string{"3.1.2.3"})
	if missing.Reason != "feed_unavailable" || missing.Datacenter != "unknown" || missing.Expires-missing.Checked > 61000 {
		t.Fatal(missing)
	}
}
