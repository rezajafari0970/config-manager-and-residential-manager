package networkclass

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/protocolpolicy"
)

// Endpoints reads transport destinations, never display names, TLS SNI, Host,
// DNS or routing destinations. Chained/unsupported transports fail closed.
func Endpoints(raw []byte) ([]string, error) {
	if err := admitEndpointProfile(raw); err != nil {
		return nil, err
	}
	return admittedEndpoints(raw)
}

func admitEndpointProfile(raw []byte) error {
	if len(raw) > 4<<20 {
		return errors.New("oversized endpoint")
	}
	if protocolpolicy.Disabled("", raw) {
		return errors.New(protocolpolicy.Code)
	}
	return nil
}

func admittedEndpoints(raw []byte) ([]string, error) {
	// Use the same JSON-envelope decoding rules as the transport driver, including
	// base64/percent-wrapped JSON. Do not treat URI labels as endpoints.
	decoded, err := probe.DecodeEnvelope(raw)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if !bytes.HasPrefix(decoded, []byte("{")) || json.Unmarshal(decoded, &root) != nil {
		p := probe.Prepare(decoded)
		if len(p.Candidates) == 0 {
			return nil, errors.New("unsupported endpoint")
		}
		if err := json.Unmarshal(p.Candidates[0].Config, &root); err != nil {
			return nil, err
		}
	}
	endpoints := map[string]bool{}
	bad := false
	add := func(v any) {
		h, ok := v.(string)
		host := normalizeHost(h)
		if !ok || host == "" {
			bad = true
			return
		}
		endpoints[host] = true
	}
	obs, ok := root["outbounds"].([]any)
	if native, yes := root["endpoints"].([]any); yes {
		obs = append(append([]any{}, obs...), native...)
		ok = true
	}
	if !ok {
		if _, ok := root["server"].(string); ok {
			obs = []any{root}
		} else {
			return nil, errors.New("missing outbounds")
		}
	}
	for _, v := range obs {
		ob, ok := v.(map[string]any)
		if !ok {
			bad = true
			continue
		}
		proto, _ := ob["protocol"].(string)
		if proto == "" {
			proto, _ = ob["type"].(string)
		}
		switch proto {
		case "freedom", "blackhole", "dns", "direct", "block":
			continue
		}
		if !protocolpolicy.AllowedProtocol(proto) {
			bad = true
			continue
		}
		if ob["proxySettings"] != nil || ob["detour"] != nil {
			bad = true
			continue
		}
		st, _ := ob["streamSettings"].(map[string]any)
		sock, _ := st["sockopt"].(map[string]any)
		if sock["dialerProxy"] != nil {
			bad = true
			continue
		}
		for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
			x, _ := st[key].(map[string]any)
			extra, _ := x["extra"].(map[string]any)
			if x["downloadSettings"] != nil || extra["downloadSettings"] != nil {
				bad = true
			}
		}
		if server, ok := ob["server"]; ok {
			add(server)
			continue
		}
		if proto == "wireguard" && ob["type"] == "wireguard" {
			peers, ok := ob["peers"].([]any)
			if !ok || len(peers) == 0 {
				bad = true
			}
			for _, peer := range peers {
				p, _ := peer.(map[string]any)
				host := p["address"]
				if host == nil {
					host = p["server"]
				}
				add(host)
			}
			continue
		}
		settings, _ := ob["settings"].(map[string]any)
		found := false
		if address, ok := settings["address"]; ok && proto != "wireguard" {
			add(address)
			found = true
		}
		for _, key := range []string{"vnext", "servers"} {
			items, _ := settings[key].([]any)
			for _, item := range items {
				m, _ := item.(map[string]any)
				add(m["address"])
				found = true
			}
		}
		peers, _ := settings["peers"].([]any)
		for _, item := range peers {
			m, _ := item.(map[string]any)
			ep, _ := m["endpoint"].(string)
			h, _, e := net.SplitHostPort(ep)
			if e != nil {
				bad = true
			} else {
				add(h)
			}
			found = true
		}
		if !found {
			bad = true
		}
	}
	if bad || len(endpoints) == 0 || len(endpoints) > 16 {
		return nil, errors.New("ambiguous transport")
	}
	out := []string{}
	for h := range endpoints {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

// Normalize only the transport's DNS/IP destination. Reject search-list names,
// malformed address literals and scoped interface addresses before DNS lookup.
func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
		if ip, e := netip.ParseAddr(h); e != nil || !ip.Is6() {
			return ""
		}
	}
	if ip, e := netip.ParseAddr(h); e == nil {
		if ip.Zone() != "" {
			return ""
		}
		return ip.Unmap().String()
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if len(h) > 253 || !strings.Contains(h, ".") || strings.HasSuffix(h, ".localhost") {
		return ""
	}
	for _, s := range strings.Split(h, ".") {
		if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
			return ""
		}
		for _, c := range s {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return h
}
