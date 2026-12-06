package networkclass

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestAnnouncedProviderRouteEvidence(t *testing.T) {
	ctx := context.Background()
	fresh := time.Now().Add(time.Hour).UnixMilli()
	for _, sample := range []struct {
		group, ip, route string
		asn              int
	}{
		{"pipenetworks", "192.88.181.101", "192.88.181.0/24", 49592},
		{"servaone", "87.229.34.101", "87.229.34.0/24", 209260},
		{"cherryservers", "84.32.214.101", "84.32.214.0/24", 16125},
		{"fdcservers", "50.7.41.101", "50.7.40.0/23", 30058},
		{"colocatel", "89.144.38.101", "89.144.38.0/24", 213438},
	} {
		t.Run(sample.group, func(t *testing.T) {
			feed := fmt.Sprintf("asn-bgp-%d", sample.asn)
			if !ValidGroup("datacenter", sample.group) || ValidGroup("cdn", sample.group) ||
				!slices.ContainsFunc(AllFeeds(), func(f Feed) bool { return f.ID == feed && f.Format == feed }) {
				t.Fatal("datacenter or ASN inventory missing")
			}
			data := bgpExample(fmt.Sprintf("AS%d", sample.asn), sample.route)
			prefixes, err := ParseFeed(feed, data)
			if err != nil || !slices.Equal(prefixes, []string{sample.route}) {
				t.Fatalf("provider inventory: %v, %v", prefixes, err)
			}
			encoded, err := json.Marshal(prefixes)
			if err != nil {
				t.Fatal(err)
			}
			good := Record{Data: encoded, Expires: fresh}
			for _, tc := range []struct {
				name          string
				asns          []int
				inventory     Record
				second        string
				entry, status string
			}{
				{"agreed", []int{sample.asn}, good, "amazon", sample.group, "verified"},
				{"missing inventory", []int{sample.asn}, Record{}, "amazon", "unknown", "pending"},
				{"expired inventory", []int{sample.asn}, Record{Data: encoded, Expires: time.Now().Add(-time.Minute).UnixMilli()}, "amazon", "unknown", "pending"},
				{"other announced prefix", []int{sample.asn}, Record{Data: []byte(`["9.9.9.0/24"]`), Expires: fresh}, "amazon", "unknown", "pending"},
				{"other origin", []int{2914}, good, "amazon", "unknown", "unknown"},
				{"ambiguous origin", []int{2914, sample.asn}, good, "amazon", "unknown", "pending"},
				{"one witness repeated", []int{sample.asn}, good, "ipify", sample.group, "pending"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					c, _ := fixture()
					origin, err := json.Marshal(Evidence{IP: sample.ip, Prefix: sample.route, ASNs: tc.asns})
					if err != nil {
						t.Fatal(err)
					}
					c.put(ctx, "asn/"+sample.ip, Record{Data: origin, Expires: fresh})
					c.put(ctx, "feed/"+feed, tc.inventory)
					entry := c.Classify(ctx, raw(sample.ip))
					exit := c.ClassifyExit(ctx, []ExitObservation{witness("ipify", sample.ip, 0), witness(tc.second, sample.ip, 1)})
					if entry.Datacenter != tc.entry || exit.Status != tc.status {
						t.Fatalf("entry=%+v exit=%+v", entry, exit)
					}
					switch tc.status {
					case "verified":
						if !slices.Equal(exit.Providers, []string{sample.group}) || len(exit.Evidence) != 1 || exit.Evidence[0].BGPMatch != sample.route || len(entry.Evidence) != 1 || entry.Evidence[0].BGPMatch != sample.route {
							t.Fatalf("missing route proof: entry=%+v exit=%+v", entry, exit)
						}
					case "unknown":
						if !slices.Equal(exit.Providers, []string{"unknown"}) {
							t.Fatalf("incorrect unknown export: %+v", exit)
						}
					default:
						if len(exit.Providers) != 0 {
							t.Fatalf("unverified provider exported: %+v", exit)
						}
					}
				})
			}
		})
	}
}
