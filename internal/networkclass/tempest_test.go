package networkclass

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestTempestOriginAndWitnesses(t *testing.T) {
	// Use a synthetic host inside the /24. Simulate a covering inventory entry
	// as well: the per-address route can instead belong to an upstream or peer.
	const ip = "163.123.193.101"
	const prefix = "163.123.193.0/24"
	const feed = "asn-bgp-36231"
	ctx := context.Background()
	index := slices.IndexFunc(AllFeeds(), func(f Feed) bool { return f.ID == feed })
	if index < 0 {
		t.Fatal("Tempest route inventory is not scheduled")
	}
	if !ValidGroup("datacenter", "tempest") || ValidGroup("cdn", "tempest") {
		t.Fatal("invalid Tempest group registration")
	}
	for _, tc := range []struct {
		name       string
		asns       []int
		entry      string
		exitStatus string
	}{
		{"Tempest origin", []int{36231}, "tempest", "verified"},
		{"Path Network origin", []int{396998}, "unknown", "unknown"},
		{"ambiguous origins", []int{36231, 396998}, "unknown", "pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := fixture()
			until := time.Now().Add(time.Hour).UnixMilli()
			origin, _ := json.Marshal(Evidence{IP: ip, Prefix: prefix, ASNs: tc.asns})
			c.put(ctx, "asn/"+ip, Record{Data: origin, Expires: until})
			c.put(ctx, "feed/"+feed, Record{Data: []byte(`["163.123.192.0/23","163.123.193.0/24"]`), Expires: until})
			entry := c.Classify(ctx, raw(ip))
			witnesses := []ExitObservation{witness("ipify", ip, 0), witness("amazon", ip, 0)}
			exit := c.ClassifyExit(ctx, witnesses)
			if entry.Datacenter != tc.entry || exit.Status != tc.exitStatus {
				t.Fatalf("entry=%+v exit=%+v", entry, exit)
			}
			if tc.entry != "tempest" {
				if slices.Contains(exit.Providers, "tempest") {
					t.Fatalf("covering inventory overrode actual route: %+v", exit)
				}
				return
			}
			if len(entry.Evidence) != 1 || entry.Evidence[0].BGPMatch != prefix ||
				!slices.Equal(exit.Providers, []string{"tempest"}) || len(exit.Evidence) != 1 || exit.Evidence[0].BGPMatch != prefix {
				t.Fatalf("missing specific route: entry=%+v exit=%+v", entry, exit)
			}
			witnesses[1] = witness("ipify", ip, 1)
			if only := c.ClassifyExit(ctx, witnesses); only.Status != "pending" {
				t.Fatalf("single witness promoted: %+v", only)
			}
			witnesses[1] = witness("amazon", ip, 0)
			c.put(ctx, "feed/"+feed, Record{})
			if stale := c.ClassifyExit(ctx, witnesses); stale.Status != "pending" {
				t.Fatalf("uncorroborated exit promoted: %+v", stale)
			}
		})
	}
}

func TestTempestDualStackInventory(t *testing.T) {
	const feed = "asn-bgp-36231"
	const prefix = "2001:4860:1234::/48" // Synthetic IPv6 route for this fixture.
	const ip = "2001:4860:1234::7"
	data := bgpExample("AS36231", "163.123.193.0/24", prefix)
	routes, err := ParseFeed(feed, data)
	if err != nil || !slices.Equal(routes, []string{"163.123.193.0/24", prefix}) {
		t.Fatalf("route inventory: %v, %v", routes, err)
	}
	if _, err := ParseFeed("asn-bgp-396998", data); err == nil {
		t.Fatal("wrong ASN in route inventory accepted")
	}
	ctx := context.Background()
	c, _ := fixture()
	until := time.Now().Add(time.Hour).UnixMilli()
	encoded, _ := json.Marshal(routes)
	c.put(ctx, "feed/"+feed, Record{Data: encoded, Expires: until})
	origin, _ := json.Marshal(Evidence{IP: ip, Prefix: prefix, ASNs: []int{36231}})
	c.put(ctx, "asn/"+ip, Record{Data: origin, Expires: until})
	c.Resolver = resolver{"tempest-endpoint.test": {netip.MustParseAddr(ip)}}
	if entry := c.Classify(ctx, raw("tempest-endpoint.test")); entry.Datacenter != "tempest" {
		t.Fatalf("IPv6 endpoint: %+v", entry)
	}
	exit := c.ClassifyExit(ctx, []ExitObservation{witness("ipify", ip, 0), witness("amazon", ip, 0)})
	if exit.Status != "verified" || !slices.Equal(exit.Providers, []string{"tempest"}) || !exit.IPv6 {
		t.Fatalf("IPv6 exit: %+v", exit)
	}
}
