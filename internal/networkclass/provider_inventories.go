package networkclass

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

func bgpFormatASN(format string) string {
	switch format {
	case "worldstream-bgp":
		return "49981"
	case "greenhost-bgp":
		return "47172"
	}
	value, ok := strings.CutPrefix(format, "asn-bgp-")
	if !ok {
		return ""
	}
	asn, err := strconv.ParseUint(value, 10, 32)
	if err != nil || asn == 0 || strconv.FormatUint(asn, 10) != value {
		return ""
	}
	return value
}

func risTime(s string) (time.Time, error) {
	if len(s) == len("2006-01-02T15:04:05") {
		return time.Parse("2006-01-02T15:04:05", s)
	}
	return time.Parse(time.RFC3339, s)
}

// The default RIPEstat response spans two weeks of routing history. Only a
// visibility interval covering the most recent available point is current.
func currentAnnouncements(asn string, payload []byte) ([]string, time.Time, error) {
	var v struct {
		Status string `json:"status"`
		Data   struct {
			Resource string `json:"resource"`
			QueryEnd string `json:"query_endtime"`
			Latest   string `json:"latest_time"`
			Prefixes []struct {
				Prefix    string `json:"prefix"`
				Timelines []struct {
					Start string `json:"starttime"`
					End   string `json:"endtime"`
				} `json:"timelines"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payload, &v); err != nil || v.Status != "ok" || strings.TrimPrefix(v.Data.Resource, "AS") != asn || v.Data.Prefixes == nil || len(v.Data.Prefixes) > 100000 {
		return nil, time.Time{}, errors.New("invalid ASN inventory")
	}
	at, err := risTime(v.Data.QueryEnd)
	if err != nil {
		return nil, time.Time{}, err
	}
	latest, err := risTime(v.Data.Latest)
	if err != nil {
		return nil, time.Time{}, err
	}
	if latest.Before(at) {
		at = latest
	}
	prefixes := make([]string, 0, len(v.Data.Prefixes))
	for _, row := range v.Data.Prefixes {
		route, err := netip.ParsePrefix(row.Prefix)
		if err != nil || route != route.Masked() || route.Bits() < 8 || !Public(route.Addr()) || route.Addr().Is4In6() {
			return nil, time.Time{}, errors.New("invalid announced route")
		}
		if len(row.Timelines) == 0 {
			return nil, time.Time{}, errors.New("missing announcement history")
		}
		active := false
		for _, span := range row.Timelines {
			start, e1 := risTime(span.Start)
			end, e2 := risTime(span.End)
			if e1 != nil || e2 != nil || end.Before(start) {
				return nil, time.Time{}, errors.New("invalid announcement history")
			}
			if !at.Before(start) && !at.After(end) {
				active = true
			}
		}
		if active {
			prefixes = append(prefixes, row.Prefix)
		}
	}
	return prefixes, at, nil
}

// Only the first field of the operator's RFC 8805 geofeed is used. It
// asserts address space, not a particular proxy product or physical region.
func cloudflareEgressRanges(payload []byte) ([]string, error) {
	reader := csv.NewReader(bytes.NewReader(payload))
	reader.Comment = '#'
	reader.FieldsPerRecord = 5
	reader.ReuseRecord = true
	routes := make([]netip.Prefix, 0)
	v4, v6 := false, false
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		route, err := netip.ParsePrefix(strings.TrimSpace(row[0]))
		if err != nil || route != route.Masked() || route.Bits() < 8 || !Public(route.Addr()) || route.Addr().Is4In6() || len(routes) >= 300000 {
			return nil, errors.New("invalid Cloudflare egress prefix")
		}
		routes = append(routes, route)
		if route.Addr().Is4() {
			v4 = true
		} else {
			v6 = true
		}
	}
	if !v4 || !v6 {
		return nil, errors.New("incomplete Cloudflare egress inventory")
	}
	// Adjacent exact siblings can be represented by their parent. Never
	// widen across an unlisted address, even when two rows are very close.
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
			return cmp
		}
		return a.Bits() - b.Bits()
	})
	union := routes[:0]
	for _, route := range routes {
		if n := len(union); n > 0 && union[n-1].Contains(route.Addr()) {
			continue
		}
		union = append(union, route)
		for len(union) >= 2 {
			n := len(union)
			a, b := union[n-2], union[n-1]
			if a.Bits() != b.Bits() || a.Bits() <= 8 {
				break
			}
			parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
			if !parent.Contains(b.Addr()) {
				break
			}
			union = append(union[:n-2], parent)
		}
	}
	if len(union) > 100000 {
		return nil, errors.New("oversized Cloudflare egress inventory")
	}
	out := make([]string, len(union))
	for i, p := range union {
		out[i] = p.String()
	}
	return out, nil
}
