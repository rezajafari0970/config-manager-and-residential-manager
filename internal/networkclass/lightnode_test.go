package networkclass

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func TestLightNodeRouteEvidence(t *testing.T) {
	const ip = "130.94.48.101"
	const route = "130.94.48.0/24"
	const feed = "asn-bgp-154177"
	if !slices.ContainsFunc(AllFeeds(), func(f Feed) bool { return f.ID == feed && f.Format == feed }) {
		t.Fatal("missing Light Node ASN prefix inventory")
	}
	ctx := context.Background()
	fresh := time.Now().Add(time.Hour).UnixMilli()
	stale := time.Now().Add(-time.Minute).UnixMilli()
	for _, tc := range []struct {
		name                             string
		origin                           []int
		prefix, inventory, secondWitness string
		expires                          int64
		entry, exit                      string
	}{
		{"observed address", []int{154177}, route, route, "amazon", fresh, "lightnode", "verified"},
		{"NTT covering route", []int{2914}, "130.94.0.0/16", route, "amazon", fresh, "unknown", "unknown"},
		{"multiple origin ASNs", []int{2914, 154177}, route, route, "amazon", fresh, "unknown", "pending"},
		{"one witness in two waves", []int{154177}, route, route, "ipify", fresh, "lightnode", "pending"},
		{"expired inventory", []int{154177}, route, route, "amazon", stale, "unknown", "pending"},
		{"unrelated live prefix", []int{154177}, route, "130.94.49.0/24", "amazon", fresh, "unknown", "pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := fixture()
			origin, err := json.Marshal(Evidence{IP: ip, Prefix: tc.prefix, ASNs: tc.origin})
			if err != nil {
				t.Fatal(err)
			}
			c.put(ctx, "asn/"+ip, Record{Data: origin, Expires: fresh})
			prefixes, err := json.Marshal([]string{tc.inventory})
			if err != nil {
				t.Fatal(err)
			}
			c.put(ctx, "feed/"+feed, Record{Data: prefixes, Expires: tc.expires})
			entry := c.Classify(ctx, raw(ip))
			exit := c.ClassifyExit(ctx, []ExitObservation{witness("ipify", ip, 0), witness(tc.secondWitness, ip, 1)})
			if entry.Datacenter != tc.entry || exit.Status != tc.exit {
				t.Fatalf("entry=%+v exit=%+v", entry, exit)
			}
			if tc.exit == "verified" {
				if !slices.Equal(exit.Providers, []string{"lightnode"}) || len(exit.Evidence) != 1 || exit.Evidence[0].BGPMatch != route || len(entry.Evidence) != 1 || entry.Evidence[0].BGPMatch != route {
					t.Fatalf("missing Light Node route proof: entry=%+v exit=%+v", entry, exit)
				}
			} else if slices.Contains(exit.Providers, "lightnode") {
				t.Fatalf("unverified Light Node export: %+v", exit)
			}
		})
	}
}
