// Package networkclass classifies the observable entry network, never a hidden
// origin or proxy exit. Drivers are replaceable and failures fail to unknown.
package networkclass

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

var Datacenters = []Group{{"amazon", "Amazon AWS"}, {"hetzner", "Hetzner"}, {"worldstream", "WorldStream B.V."}, {"greenhost", "Greenhost B.V."}, {"digitalocean", "DigitalOcean"}, {"ovh", "OVHcloud"}, {"google", "Google Cloud"}, {"microsoft", "Microsoft Azure"}, {"oracle", "Oracle Cloud"}, {"vultr", "Vultr"}, {"linode", "Akamai Linode"}, {"scaleway", "Scaleway"}, {"leaseweb", "Leaseweb"}, {"m247", "M247"}, {"gcore", "G-Core"}, {"contabo", "Contabo"}, {"kamatera", "Kamatera"}, {"upcloud", "UpCloud"}, {"datacamp", "Datacamp"}, {"hostinger", "Hostinger"}, {"alibaba", "Alibaba Cloud"}, {"ibm", "IBM Cloud"}, {"gthost", "GTHost"}, {"cherryservers", "Cherry Servers"}, {"h2nexus", "H2nexus Cloud"}, {"zenlayer", "Zenlayer"}, {"cloudflare-exit", "Cloudflare Exit"}, {"expresshost", "ExpressHost"}, {"shabalov", "SGP22 / Shabalov"}, {"clouvider", "Clouvider"}, {"tempest", "Tempest Hosting, LLC"}, {"lightnode", "Light Node Limited"}, {"pipenetworks", "Pipe Networks"}, {"servaone", "Serva One LTD"}, {"fdcservers", "FDCservers.net"}, {"colocatel", "ColocaTel Inc."}, {"unknown", "ناشناس"}}
var CDNs = []Group{{"cloudflare", "Cloudflare"}, {"cloudfront", "Amazon CloudFront"}, {"fastly", "Fastly"}, {"bunny", "Bunny.net"}, {"arvan", "ArvanCloud"}, {"akamai", "Akamai CDN"}, {"none", "Non-CDN — CDN شناخته‌شده یافت نشد"}, {"unknown", "CDN نامشخص"}}
var providers = map[int]string{49592: "pipenetworks", 209260: "servaone", 154177: "lightnode", 36231: "tempest", 63023: "gthost", 213896: "cherryservers", 16125: "cherryservers", 30058: "fdcservers", 213438: "colocatel", 215730: "h2nexus", 62610: "zenlayer", 16265: "leaseweb", 60781: "leaseweb", 9009: "m247", 199524: "gcore", 51167: "contabo", 36007: "kamatera", 202053: "upcloud", 212238: "datacamp", 47583: "hostinger", 45102: "alibaba", 36351: "ibm", 16509: "amazon", 14618: "amazon", 8987: "amazon", 24940: "hetzner", 49981: "worldstream", 47172: "greenhost", 213230: "hetzner", 212317: "hetzner", 215859: "hetzner", 14061: "digitalocean", 16276: "ovh", 396982: "google", 8075: "microsoft", 31898: "oracle", 20473: "vultr", 63949: "linode", 12876: "scaleway"}

// Networks that may host CDN edges outside the five positive-match feeds.
// They cannot be positively labeled Non-CDN just because a feed did not match.
var cdnASNs = map[int]bool{13335: true, 54113: true, 20940: true, 16625: true, 199524: true, 202306: true, 205718: true, 203020: true, 60068: true, 209242: true}

func ValidGroup(axis, id string) bool {
	// Unknown datacenter is a separate category; CDN diagnostic states stay hidden.
	if axis == "cdn" && (id == "unknown" || id == "none") {
		return false
	}
	if axis == "address" {
		return id == IPv6.ID || id == "ipv6-exit"
	}
	list := Datacenters
	if axis == "cdn" {
		list = CDNs
	} else if axis != "datacenter" {
		return false
	}
	for _, g := range list {
		if g.ID == id {
			return true
		}
	}
	return false
}

type Result struct {
	Datacenter string     `json:"datacenter"`
	CDN        string     `json:"cdn"`
	Reason     string     `json:"reason"`
	Evidence   []Evidence `json:"evidence"`
	Checked    int64      `json:"checked"`
	Expires    int64      `json:"expires"`
}
type Evidence struct {
	IP            string `json:"ip"`
	Prefix        string `json:"prefix,omitempty"`
	ASNs          []int  `json:"asns,omitempty"`
	CDN           string `json:"cdn,omitempty"`
	CDNPrefix     string `json:"cdn_prefix,omitempty"`
	CanonicalZone string `json:"canonical_zone,omitempty"`
	BGPMatch      string `json:"bgp_match,omitempty"`
	InventoryKey  string `json:"inventory_key,omitempty"`
}
type Record struct {
	Data    json.RawMessage `json:"data"`
	Expires int64           `json:"expires"`
	Refresh int64           `json:"refresh"`
}
type Cache interface {
	Get(context.Context, string) (Record, error)
	Put(context.Context, string, Record) error
}
type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type Classifier struct {
	Cache       Cache
	HTTP        *http.Client
	Resolver    Resolver
	mu          sync.Mutex
	memory      map[string]Record
	previous    map[string]Record
	pending     map[string]*pendingLookup
	exitLookups chan struct{}
	prefixCache sync.Map
}

func New(cache Cache) *Classifier {
	return &Classifier{Cache: cache, HTTP: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 2 || r.URL.Scheme != "https" || r.URL.Host != via[0].URL.Host {
			return errors.New("untrusted redirect")
		}
		return nil
	}}, Resolver: net.DefaultResolver, memory: map[string]Record{}, pending: map[string]*pendingLookup{}, exitLookups: make(chan struct{}, ExitLookupWorkers)}
}
func (c *Classifier) fetch(ctx context.Context, url string) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("User-Agent", "ConfigManager-Network/1")
	res, e := c.HTTP.Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errors.New("feed unavailable")
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 16<<20+1))
	if len(b) > 16<<20 {
		return nil, errors.New("feed size limit")
	}
	return b, e
}

type Feed struct {
	ID     string
	URLs   []string
	Format string
}

var Feeds = []Feed{
	{"cloudflare", []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"}, "text"},
	{"cloudfront", []string{"https://ip-ranges.amazonaws.com/ip-ranges.json"}, "aws"},
	{"fastly", []string{"https://api.fastly.com/public-ip-list"}, "fastly"},
	{"bunny", []string{"https://api.bunny.net/system/edgeserverlist", "https://api.bunny.net/system/edgeserverlist/ipv6"}, "array"},
	{"arvan", []string{"https://www.arvancloud.ir/fa/ips.txt"}, "text"},
}

var CloudFeeds = []Feed{{"cloudflare-egress", []string{"https://api.cloudflare.com/local-ip-ranges.csv"}, "cloudflare-egress"}, {"google-cloud", []string{"https://www.gstatic.com/ipranges/cloud.json"}, "google"}, {"worldstream-bgp", []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS49981"}, "worldstream-bgp"}, {"greenhost-bgp", []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS47172"}, "greenhost-bgp"}}

var additionalBGP = map[int]bool{49592: true, 209260: true, 154177: true, 36231: true, 24940: true, 16276: true, 16509: true, 197574: true, 218568: true, 62240: true, 63023: true, 213896: true, 16125: true, 30058: true, 213438: true, 215730: true, 62610: true, 16265: true, 60781: true, 9009: true, 199524: true, 51167: true, 36007: true, 202053: true, 212238: true, 47583: true, 45102: true, 36351: true}

func AllFeeds() []Feed {
	out := append(append([]Feed{}, Feeds...), CloudFeeds...)
	for a := range additionalBGP {
		id := strconv.Itoa(a)
		out = append(out, Feed{"asn-bgp-" + id, []string{"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS" + id}, "asn-bgp-" + id})
	}
	return out
}

func ParseFeed(format string, b []byte) ([]string, error) {
	if asn := bgpFormatASN(format); asn != "" {
		prefixes, _, err := currentAnnouncements(asn, b)
		return prefixes, err
	}
	if format == "cloudflare-egress" {
		return cloudflareEgressRanges(b)
	}
	var values []string
	switch format {
	case "text":
		values = strings.Fields(string(b))
	case "array":
		if e := json.Unmarshal(b, &values); e != nil {
			return nil, e
		}
	case "fastly":
		var v struct {
			V4 []string `json:"addresses"`
			V6 []string `json:"ipv6_addresses"`
		}
		if e := json.Unmarshal(b, &v); e != nil {
			return nil, e
		}
		// A truncated API response containing only one address family must
		// never replace the last-good Fastly snapshot. Both families are
		// required for complete dual-stack edge classification.
		if len(v.V4) == 0 || len(v.V6) == 0 {
			return nil, errors.New("incomplete fastly dual-stack feed")
		}
		for _, prefix := range v.V4 {
			p, e := netip.ParsePrefix(prefix)
			if e != nil || !p.Addr().Is4() {
				return nil, errors.New("invalid fastly IPv4 prefix")
			}
		}
		for _, prefix := range v.V6 {
			p, e := netip.ParsePrefix(prefix)
			if e != nil || !p.Addr().Is6() {
				return nil, errors.New("invalid fastly IPv6 prefix")
			}
		}
		values = append(v.V4, v.V6...)
	case "google":
		var v struct {
			Prefixes []struct {
				V4      string `json:"ipv4Prefix"`
				V6      string `json:"ipv6Prefix"`
				Service string `json:"service"`
			} `json:"prefixes"`
		}
		if e := json.Unmarshal(b, &v); e != nil {
			return nil, e
		}
		for _, p := range v.Prefixes {
			if p.Service == "Google Cloud" {
				if p.V4 != "" {
					values = append(values, p.V4)
				}
				if p.V6 != "" {
					values = append(values, p.V6)
				}
			}
		}
	case "aws":
		var v struct {
			V4 []struct {
				Prefix  string `json:"ip_prefix"`
				Region  string `json:"region"`
				Service string `json:"service"`
			} `json:"prefixes"`
			V6 []struct {
				Prefix  string `json:"ipv6_prefix"`
				Region  string `json:"region"`
				Service string `json:"service"`
			} `json:"ipv6_prefixes"`
		}
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, err
		}
		// AWS identifies viewer edges by both the global region and service.
		// Regional edge caches and origin-facing ranges cannot prove ingress.
		for _, p := range v.V4 {
			if p.Service == "CLOUDFRONT" && p.Region == "GLOBAL" {
				route, err := netip.ParsePrefix(p.Prefix)
				if err != nil || !route.Addr().Is4() {
					return nil, errors.New("invalid CloudFront IPv4 prefix")
				}
				values = append(values, p.Prefix)
			}
		}
		v4 := len(values)
		for _, p := range v.V6 {
			if p.Service == "CLOUDFRONT" && p.Region == "GLOBAL" {
				route, err := netip.ParsePrefix(p.Prefix)
				if err != nil || !route.Addr().Is6() || route.Addr().Is4In6() {
					return nil, errors.New("invalid CloudFront IPv6 prefix")
				}
				values = append(values, p.Prefix)
			}
		}
		if v4 == 0 || len(values) == v4 {
			return nil, errors.New("incomplete CloudFront edge inventory")
		}
	default:
		return nil, errors.New("unknown feed driver")
	}
	return normalizedPrefixes(values)
}

func normalizedPrefixes(values []string) ([]string, error) {
	if len(values) == 0 || len(values) > 100000 {
		return nil, errors.New("empty or oversized feed")
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		p, e := netip.ParsePrefix(v)
		if e != nil {
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return nil, errors.New("invalid edge prefix")
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Bits() < 8 || !Public(p.Addr()) {
			return nil, errors.New("unsafe edge prefix")
		}
		out = append(out, p.Masked().String())
	}
	return out, nil
}

// Refresh keeps a bounded last-good snapshot on transient failures. Failed or
// expired feeds never turn into an authoritative empty list.
func (c *Classifier) Refresh(ctx context.Context) {
	for _, f := range AllFeeds() {
		if ctx.Err() != nil {
			return
		}
		key := "feed/" + f.ID
		r := c.get(ctx, key)
		now := time.Now()
		if r.Refresh > now.UnixMilli() {
			continue
		}
		values := []string{}
		deadline := now.Add(24 * time.Hour)
		ok := true
		for _, url := range f.URLs {
			b, e := c.fetch(ctx, url)
			if e != nil {
				ok = false
				break
			}
			var v []string
			if asn := bgpFormatASN(f.Format); asn != "" {
				var observed time.Time
				v, observed, e = currentAnnouncements(asn, b)
				// Replaying an old RIS snapshot must never renew its proof.
				deadline = observed.Add(24 * time.Hour)
				if e == nil && len(v) == 0 {
					if hour := now.Add(time.Hour); hour.Before(deadline) {
						deadline = hour
					}
				}
				if !deadline.After(now) || observed.After(now.Add(5*time.Minute)) {
					ok = false
					break
				}
			} else {
				v, e = ParseFeed(f.Format, b)
			}
			if e != nil {
				ok = false
				break
			}
			values = append(values, v...)
		}
		r.Refresh = now.Add(5 * time.Minute).UnixMilli()
		if ok {
			r.Data, _ = json.Marshal(values)
			r.Expires = deadline.UnixMilli()
			r.Refresh = min(now.Add(6*time.Hour).UnixMilli(), deadline.UnixMilli())
		}
		c.put(ctx, key, r)
	}
}

var excludedPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("64:ff9b::/96"),
}

func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.Zone() != "" {
		return false
	}
	for _, prefix := range excludedPublicPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
