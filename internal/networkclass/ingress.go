package networkclass

import (
	"context"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A CDN group's evidence comes from the network-facing transport endpoint.
// A tunnel-exit group is computed separately from its witnessed egress IPs.
type edgeFeed struct {
	id    string
	index *prefixIndex
}
type edgeInventories struct {
	feeds       []edgeFeed
	unavailable map[string]bool
	until       int64
}

func (c *Classifier) edgeInventories(ctx context.Context, now time.Time) edgeInventories {
	out := edgeInventories{until: now.Add(time.Hour).UnixMilli()}
	for _, f := range Feeds {
		idx, expiry := c.feedIndex(ctx, f.ID)
		if idx == nil {
			if out.unavailable == nil {
				out.unavailable = make(map[string]bool)
			}
			out.unavailable[f.ID] = true
			out.until = min(out.until, now.Add(time.Minute).UnixMilli())
			continue
		}
		out.until = min(out.until, expiry)
		out.feeds = append(out.feeds, edgeFeed{f.ID, idx})
	}
	return out
}

// OriginInventory identifies the evidence feed associated with a routed ASN.
func OriginInventory(asn int) string {
	switch asn {
	case 49981, 47172:
		return providers[asn] + "-bgp"
	case 13335:
		return "cloudflare"
	case 396982, 19527, 139070, 15169:
		return "google-cloud"
	}
	if additionalBGP[asn] {
		return "asn-bgp-" + strconv.Itoa(asn)
	}
	return ""
}

func isGoogleASN(asn int) bool { return asn == 396982 || asn == 19527 || asn == 139070 || asn == 15169 }

// A Google transit ASN alone cannot establish that the address belongs to
// Google Cloud. Only a service-specific prefix recorded during lookup may.
func ExitEvidenceProvider(ev Evidence) string {
	if len(ev.ASNs) != 1 {
		return "unknown"
	}
	asn := ev.ASNs[0]
	if isGoogleASN(asn) {
		ip, ie := netip.ParseAddr(ev.IP)
		p, pe := netip.ParsePrefix(ev.BGPMatch)
		if ie != nil || pe != nil || !p.Contains(ip) {
			return "unknown"
		}
		return "google"
	}
	return ExitASNProvider(asn)
}

type addressResult struct {
	dc, cdn  string
	evidence Evidence
	until    int64
	pending  string
	conflict bool
}

// These are operator-controlled edge DNS zones, evaluated at a label
// boundary on the resolver's canonical answer. Akamai commonly terminates
// the chain in akamaiedge.net or akamai.net. Shared cloud ASNs alone do
// not establish that the endpoint is a CDN.
var canonicalEdges = map[int]struct {
	id    string
	zones []string
}{
	20940: {"akamai", []string{"edgekey.net", "edgesuite.net", "akamaiedge.net", "akamai.net", "akamaized.net"}},
	16625: {"akamai", []string{"edgekey.net", "edgesuite.net", "akamaiedge.net", "akamai.net", "akamaized.net"}},
	54113: {"fastly", []string{"fastly.net", "fastlylb.net"}},
	16509: {"cloudfront", []string{"cloudfront.net"}},
}

func (c *Classifier) ingressAddress(ctx context.Context, host string, ip netip.Addr, feeds edgeInventories) addressResult {
	result := addressResult{dc: "unknown", cdn: "unknown", evidence: Evidence{IP: ip.String()}, until: feeds.until}
	for _, f := range feeds.feeds {
		if matched, ok := f.index.match(ip); ok {
			if result.evidence.CDN != "" {
				result.conflict = true
				return result
			}
			result.cdn = f.id
			result.evidence.CDN = f.id
			result.evidence.CDNPrefix = matched
			result.evidence.InventoryKey = InventoryCacheKey(f.id)
		}
	}
	if result.evidence.CDN != "" {
		return result
	}

	ev, expiry, err := c.asn(ctx, ip)
	if expiry > 0 {
		result.until = min(result.until, expiry)
	}
	if err != nil {
		result.pending = "lookup_incomplete"
		result.until = min(result.until, time.Now().Add(time.Minute).UnixMilli())
		return result
	}
	result.evidence = ev
	if len(feeds.unavailable) > 0 {
		result.pending = "feed_unavailable"
	}
	if len(ev.ASNs) != 1 {
		return result
	}
	asn := ev.ASNs[0]
	if rule, ok := canonicalEdges[asn]; ok {
		name, ttl := c.canonical(ctx, host)
		if ttl > 0 {
			result.until = min(result.until, ttl)
			if name == "" {
				result.pending = "lookup_incomplete"
			}
		}
		for _, zone := range rule.zones {
			if strings.HasSuffix(name, "."+zone) {
				// Canonical and address lookups are separate DNS responses.
				// A rotating or changed CNAME must still resolve to this IP.
				targets, until, err := c.addresses(ctx, name)
				if until > 0 {
					result.until = min(result.until, until)
				}
				bound := false
				for _, target := range targets {
					if target.Unmap() == ip {
						bound = true
						break
					}
				}
				if err != nil || !bound {
					result.pending = "lookup_incomplete"
					result.until = min(result.until, time.Now().Add(time.Minute).UnixMilli())
					return result
				}
				result.pending = ""
				result.cdn = rule.id
				result.evidence.CDN = rule.id
				result.evidence.CanonicalZone = zone
				return result
			}
		}
	}
	provider := providers[asn]
	if isGoogleASN(asn) {
		provider = "google"
	}
	if provider == "" {
		return result
	}
	if feed := OriginInventory(asn); feed != "" {
		index, ttl := c.feedIndex(ctx, feed)
		if index == nil {
			result.pending = "feed_unavailable"
			result.until = min(result.until, time.Now().Add(time.Minute).UnixMilli())
			return result
		}
		result.until = min(result.until, ttl)
		prefix, matched := index.match(ip)
		if !matched {
			return result
		}
		result.evidence.BGPMatch = prefix
		result.evidence.InventoryKey = InventoryCacheKey(feed)
	}
	// ASNs that also host unenumerated edge traffic cannot establish a direct
	// origin here. An unrelated provider's stale CDN feed cannot invalidate this
	// ASN and its positive, service-specific routing evidence.
	if !cdnASNs[asn] {
		result.dc = provider
		if len(feeds.unavailable) == 0 && result.pending == "" {
			result.cdn = "none"
		}
	}
	return result
}

func (c *Classifier) Classify(ctx context.Context, raw []byte) Result {
	hosts, _ := Endpoints(raw)
	return c.ClassifyEndpoints(ctx, hosts)
}

func (c *Classifier) ClassifyEndpoints(ctx context.Context, hosts []string) Result {
	now := time.Now()
	result := Result{Datacenter: "unknown", CDN: "unknown", Reason: "endpoint_unresolved", Checked: now.UnixMilli(), Expires: now.Add(time.Minute).UnixMilli(), Evidence: []Evidence{}}
	if len(hosts) == 0 || len(hosts) > 16 {
		return result
	}
	feeds := c.edgeInventories(ctx, now)
	evidence := make(map[netip.Addr]Evidence)
	dc, cdn := "", ""
	pending := ""
	until := feeds.until
	for _, original := range hosts {
		host := normalizeHost(original)
		if host == "" {
			return result
		}
		ips, expiry, err := c.addresses(ctx, host)
		if err != nil {
			result.Reason = "dns_unresolved"
			return result
		}
		until = min(until, expiry)
		for _, ip := range ips {
			ip = ip.Unmap()
			if !Public(ip) {
				result.Reason = "nonpublic_or_complex_endpoint"
				return result
			}
			matched := c.ingressAddress(ctx, host, ip, feeds)
			if matched.conflict {
				result.Reason = "conflicting_cdn_evidence"
				return result
			}
			until = min(until, matched.until)
			if matched.pending != "" {
				pending = matched.pending
			}
			if dc == "" {
				dc = matched.dc
			} else if dc != matched.dc {
				dc = "unknown"
			}
			if cdn == "" {
				cdn = matched.cdn
			} else if cdn != matched.cdn {
				cdn = "unknown"
			}
			if prior, ok := evidence[ip]; !ok {
				evidence[ip] = matched.evidence
			} else if prior.CDN != matched.evidence.CDN {
				prior.CDN, prior.CDNPrefix, prior.CanonicalZone, prior.InventoryKey = "", "", "", ""
				evidence[ip] = prior
			}
			if len(evidence) > 64 {
				result.Reason = "nonpublic_or_complex_endpoint"
				return result
			}
		}
	}
	if len(evidence) == 0 {
		return result
	}
	result.Datacenter, result.CDN, result.Expires = dc, cdn, until
	result.Reason = "entry_network_snapshot"
	if pending != "" {
		result.Reason = pending
	}
	if cdn != "none" && cdn != "unknown" {
		result.Datacenter = "unknown"
		result.Reason = "cdn_origin_hidden"
	}
	for _, ev := range evidence {
		result.Evidence = append(result.Evidence, ev)
	}
	sort.Slice(result.Evidence, func(i, j int) bool { return result.Evidence[i].IP < result.Evidence[j].IP })
	return result
}
