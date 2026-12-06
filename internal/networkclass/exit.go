package networkclass

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"time"
)

// ExitVersion identifies the witness format recorded by the tunnel test.
const ExitVersion = "v4"

// ExitAnalysisVersion identifies the interpretation of saved witnesses.
const ExitAnalysisVersion = "v4-dc2"

// ExitResult is independent of ingress classification. Unknown is a verified
// observation with no recognized provider; pending never grants membership.
type ExitResult struct {
	Status    string     `json:"status"`
	Providers []string   `json:"providers"`
	Evidence  []Evidence `json:"evidence"`
	IPv6      bool       `json:"ipv6"`
	Checked   int64      `json:"checked"`
	Expires   int64      `json:"expires"`
	RetryAt   int64      `json:"-"` // Soft deadline for incomplete routing metadata.
}

type ExitObservation struct {
	Provider string `json:"provider"`
	IP       string `json:"ip"`
	Wave     int    `json:"wave"`
}

// Keep ingress CDN separate from exit identity. Cloudflare's exit is a
// provider category, not evidence that the ingress is hosted there.
var exitOnlyProviders = map[int]string{13335: "cloudflare-exit", 197574: "expresshost", 218568: "shabalov", 62240: "clouvider"}

// ExitASNProvider identifies a previously proven exit ASN using the same
// registry as the tunnel classifier. Unknown origins remain a distinct group.
func ExitASNProvider(asn int) string {
	if p := exitOnlyProviders[asn]; p != "" {
		return p
	}
	if p := providers[asn]; p != "" {
		return p
	}
	return "unknown"
}

func ValidExitObservations(version, status, encoded string) ([]ExitObservation, bool) {
	if version != ExitVersion || status != "observed" || len(encoded) > 2048 || len(encoded) == 0 {
		return nil, false
	}
	var rows []ExitObservation
	if json.Unmarshal([]byte(encoded), &rows) != nil || !validWitnesses(rows) {
		return nil, false
	}
	return rows, true
}
func validWitnesses(rows []ExitObservation) bool {
	if len(rows) < 2 || len(rows) > 6 {
		return false
	}
	seen := map[string]bool{}
	witnesses := map[string]bool{}
	for _, row := range rows {
		if row.Provider != "ipify" && row.Provider != "amazon" && row.Provider != "ifconfig" {
			return false
		}
		if row.Wave < 0 || row.Wave > 1 {
			return false
		}
		ip, e := netip.ParseAddr(row.IP)
		if e != nil || !Public(ip) || ip.Unmap().String() != row.IP {
			return false
		}
		key := row.Provider + "/" + strconv.Itoa(row.Wave)
		if seen[key] {
			return false
		}
		seen[key] = true
		witnesses[row.Provider] = true
	}
	if len(witnesses) < 2 {
		return false
	}
	return true
}

// ParseExitChecks reconstructs the bounded, receipt-safe witness fields.
// Arbitrary hostnames, client-provided labels and loose JSON are not accepted.
func ParseExitChecks(checks map[string]string) ([]ExitObservation, bool) {
	if checks["network_exit_version"] != ExitVersion || checks["network_exit_status"] != "observed" {
		return nil, false
	}
	observations := []ExitObservation{}
	for _, name := range []string{"ipify", "amazon", "ifconfig"} {
		for wave := 0; wave <= 1; wave++ {
			encoded := checks[fmt.Sprintf("network_exit_%s_%d", name, wave)]
			if encoded == "" {
				continue
			}
			if len(encoded) != 10 && len(encoded) != 34 {
				return nil, false
			}
			family := encoded[:2]
			if family != "v4" && family != "v6" {
				return nil, false
			}
			payload, e := hex.DecodeString(encoded[2:])
			if e != nil || family == "v4" && len(payload) != 4 || family == "v6" && len(payload) != 16 {
				return nil, false
			}
			var ip netip.Addr
			if family == "v4" {
				var a [4]byte
				copy(a[:], payload)
				ip = netip.AddrFrom4(a)
			} else {
				var a [16]byte
				copy(a[:], payload)
				ip = netip.AddrFrom16(a)
			}
			if !Public(ip) {
				return nil, false
			}
			observations = append(observations, ExitObservation{Provider: name, IP: ip.String(), Wave: wave})
		}
	}
	if !validWitnesses(observations) {
		return nil, false
	}
	return observations, true
}

// Cloudflare publishes separate address space for user egress. Keep the
// existing proxy-pool proof when applicable and require the operator's own
// geofeed elsewhere. Its country columns do not establish physical location.
func (c *Classifier) exitOriginFeed(ctx context.Context, asn int, ip netip.Addr) string {
	if asn == 13335 {
		if _, ok, _ := c.matchFeedPrefix(ctx, "cloudflare", ip); !ok {
			return "cloudflare-egress"
		}
	}
	return OriginInventory(asn)
}

// ClassifyExit confirms a *specific* HTTPS egress ASN using two independent
// authenticated witness endpoints. A lone outlier is not a second provider.
// Routes are attributed at metadata assessment time. The stored observations
// describe the exit IP at tunnel-test time, not its historical routing origin.
func (c *Classifier) ClassifyExit(ctx context.Context, observations []ExitObservation) ExitResult {
	return c.ClassifyExitWithPrior(ctx, observations, nil, 0)
}

// ClassifyExitWithPrior can retain a still-valid origin from the same exact
// observations when its metadata source is temporarily unavailable.
func (c *Classifier) ClassifyExitWithPrior(ctx context.Context, observations []ExitObservation, previous []Evidence, previousUntil int64) ExitResult {
	now := time.Now()
	result := ExitResult{Status: "pending", Providers: []string{}, Evidence: []Evidence{}, Checked: now.UnixMilli(), Expires: now.Add(2 * time.Minute).UnixMilli()}
	if !validWitnesses(observations) {
		return result
	}
	ips := map[netip.Addr]bool{}
	for _, row := range observations {
		ip, e := netip.ParseAddr(row.IP)
		if e != nil || !Public(ip) {
			return result
		}
		ips[ip.Unmap()] = true
	}
	// validWitnesses already bounds this set to six public IPs.
	type voteKey struct {
		provider   string
		unknownASN int
	}
	type votes struct {
		all map[string]bool
		v6  map[string]bool
	}
	groups := map[voteKey]*votes{}
	evidence := []Evidence{}
	// This expiry describes routing metadata, not a new tunnel observation.
	// Each contributing provider snapshot imposes its own shorter deadline.
	ttl := now.Add(24 * time.Hour).UnixMilli()
	var retryAt int64
	retry := func(at int64) {
		if at <= now.UnixMilli() {
			at = result.Expires
		}
		if retryAt == 0 || at < retryAt {
			retryAt = at
		}
	}
	for ip := range ips {
		ev, until, err := c.asn(ctx, ip)
		if err != nil {
			retry(until)
			ev, _ = retainedExitOrigin(ip, previous, previousUntil, now.UnixMilli())
			until = previousUntil
		}
		// A saved per-IP origin can bridge a lookup outage, but a current
		// inventory withdrawal must still override its old route match.
		if len(ev.ASNs) == 1 {
			if feed := c.exitOriginFeed(ctx, ev.ASNs[0], ip); feed != "" {
				idx, expires := c.feedIndex(ctx, feed)
				if idx == nil {
					retry(c.get(ctx, "feed/"+feed).Refresh)
					prior, ok := retainedExitOrigin(ip, previous, previousUntil, now.UnixMilli())
					if !ok || prior.ASNs[0] != ev.ASNs[0] || prior.Prefix != ev.Prefix {
						continue
					}
					if (bgpFormatASN(feed) != "" || feed == "cloudflare-egress") && prior.InventoryKey != InventoryCacheKey(feed) {
						continue
					}
					ev = prior
					until = min(until, previousUntil)
				} else {
					ttl = min(ttl, expires)
					prefix, match := idx.match(ip)
					if !match && !isGoogleASN(ev.ASNs[0]) {
						ttl = min(ttl, until)
						continue
					}
					ev.BGPMatch = prefix
					ev.InventoryKey = InventoryCacheKey(feed)
				}
			}
		}
		if len(ev.ASNs) != 1 {
			if until > now.UnixMilli() {
				ttl = min(ttl, until)
			}
			continue
		}
		ttl = min(ttl, until)
		evidence = append(evidence, ev)
		key := voteKey{provider: ExitEvidenceProvider(ev)}
		if key.provider == "unknown" {
			key.unknownASN = ev.ASNs[0]
		}
		if groups[key] == nil {
			groups[key] = &votes{all: make(map[string]bool), v6: make(map[string]bool)}
		}
		for _, row := range observations {
			if row.IP == ev.IP {
				groups[key].all[row.Provider] = true
				if ip.Is6() {
					groups[key].v6[row.Provider] = true
				}
			}
		}
	}
	// Failed or contradictory evidence never publishes a group. Retry failed
	// lookups when the negative cache is due, and keep definitive outcomes
	// until the contributing routing metadata can actually change.
	result.Expires = ttl
	if retryAt > 0 {
		result.Expires = min(ttl, retryAt)
	}
	if len(evidence) == 0 {
		return result
	}
	sort.Slice(evidence, func(i, j int) bool { return evidence[i].IP < evidence[j].IP })
	result.Evidence = evidence
	confirmed := []string{}
	unique := map[string]bool{}
	for key, votes := range groups {
		if len(votes.all) < 2 {
			continue
		}
		if !unique[key.provider] {
			confirmed = append(confirmed, key.provider)
			unique[key.provider] = true
		}
		result.IPv6 = result.IPv6 || len(votes.v6) >= 2
	}
	if len(confirmed) == 0 {
		return result
	}
	sort.Strings(confirmed)
	if len(confirmed) > 1 {
		result.Status = "multi"
	} else if confirmed[0] == "unknown" {
		result.Status = "unknown"
	} else {
		result.Status = "verified"
	}
	result.Providers = confirmed
	result.Expires = ttl
	if retryAt > 0 && retryAt < ttl {
		result.RetryAt = retryAt
	}
	return result
}

// The persisted origin is usable only for this address and a live, internally
// consistent provider proof. A successful current lookup always supersedes it.
func retainedExitOrigin(ip netip.Addr, origins []Evidence, until, now int64) (Evidence, bool) {
	if until <= now {
		return Evidence{}, false
	}
	for _, ev := range origins {
		if ev.IP != ip.String() || len(ev.ASNs) != 1 || ev.ASNs[0] <= 0 {
			continue
		}
		prefix, err := netip.ParsePrefix(ev.Prefix)
		if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() || !prefix.Contains(ip) {
			continue
		}
		asn := ev.ASNs[0]
		if ev.BGPMatch != "" {
			bgp, err := netip.ParsePrefix(ev.BGPMatch)
			if err != nil || bgp.Bits() < 8 || bgp != bgp.Masked() || !bgp.Contains(ip) {
				continue
			}
		} else if OriginInventory(asn) != "" && !isGoogleASN(asn) {
			continue
		}
		return ev, true
	}
	return Evidence{}, false
}
