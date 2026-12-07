package networkclass

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"net/url"
	"strings"
)

var IPv6 = Group{"ipv6", "IPv6 — آدرس مستقیم"}

// LiteralIPv6 examines configured server addresses only. It performs no DNS,
// ASN or connectivity request, and never infers IPv6 from a name or SNI.
func LiteralIPv6(raw []byte) bool {
	if admitEndpointProfile(raw) != nil {
		return false
	}
	return literalIPv6(raw, nil, false)
}

// ConfiguredEndpoints extracts the transport hosts and the existing literal
// IPv6 membership together, so JSON/envelopes need only one transport decode.
func ConfiguredEndpoints(raw []byte) ([]string, bool) {
	if admitEndpointProfile(raw) != nil {
		return nil, false
	}
	hosts, _ := admittedEndpoints(raw)
	return hosts, literalIPv6(raw, hosts, true)
}

func literalIPv6(raw []byte, hosts []string, extracted bool) bool {
	trim := bytes.TrimSpace(raw)
	// Only direct share schemes have a URI-specific literal rule.
	if bytes.Contains(trim[:min(len(trim), len("wireguard://"))], []byte("://")) {
		s := string(trim)
		u, err := url.Parse(s)
		if err == nil {
			switch strings.ToLower(u.Scheme) {
			case "vless", "trojan", "wireguard", "wg", "ss":
				if u.Scheme == "ss" && u.User == nil && !strings.ContainsAny(u.Host, ":[") {
					break // Legacy whole-URI base64 uses the existing SS decoder below.
				}
				if u.Hostname() != "" {
					return literal6(u.Hostname())
				}
			case "vmess":
				payload := strings.SplitN(s, "://", 2)[1]
				for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
					b, e := enc.DecodeString(payload)
					if e != nil {
						continue
					}
					var v struct {
						Address string `json:"add"`
					}
					if json.Unmarshal(b, &v) == nil {
						return literal6(v.Address)
					}
				}
			}
		}
	}
	// JSON/json:// and remaining supported envelopes use the existing endpoint
	// drivers. A mixed profile belongs to IPv6 when at least one configured
	// proxy endpoint is a literal IPv6 address; IPv4-only destinations do not
	// hide its IPv6 membership. Chained/unsupported profiles still fail closed.
	if !extracted {
		hosts, _ = admittedEndpoints(raw)
	}
	for _, host := range hosts {
		if literal6(host) {
			return true
		}
	}
	return false
}

func literal6(host string) bool {
	ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
	return err == nil && ip.Is6() && !ip.Is4In6() && ip.Zone() == ""
}
