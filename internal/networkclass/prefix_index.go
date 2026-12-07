package networkclass

import (
	"context"
	"encoding/json"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Compiled BGP inventories are immutable snapshots keyed to the feed expiry.
// A trie-like prefix-length lookup avoids reparsing tens of thousands of
// prefixes for every AWS/OVH/Hetzner candidate.
type prefixIndex struct {
	Expires   int64
	V4        map[int]map[netip.Addr]string
	V6        map[int]map[netip.Addr]string
	V4Lengths []int
	V6Lengths []int
}

func buildPrefixIndex(data []byte, expires int64) (prefixIndex, bool) {
	idx := prefixIndex{Expires: expires, V4: map[int]map[netip.Addr]string{}, V6: map[int]map[netip.Addr]string{}}
	var values []string
	if json.Unmarshal(data, &values) != nil || len(values) == 0 || len(values) > 100000 {
		return idx, false
	}
	for _, raw := range values {
		prefix, e := netip.ParsePrefix(raw)
		if e != nil || prefix.Bits() < 8 || !Public(prefix.Addr()) {
			return idx, false
		}
		prefix = prefix.Masked()
		dest := idx.V4
		if prefix.Addr().Is6() {
			dest = idx.V6
		}
		bits := prefix.Bits()
		if dest[bits] == nil {
			dest[bits] = map[netip.Addr]string{}
		}
		dest[bits][prefix.Addr()] = prefix.String()
	}
	for n := range idx.V4 {
		idx.V4Lengths = append(idx.V4Lengths, n)
	}
	for n := range idx.V6 {
		idx.V6Lengths = append(idx.V6Lengths, n)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(idx.V4Lengths)))
	sort.Sort(sort.Reverse(sort.IntSlice(idx.V6Lengths)))
	return idx, true
}
func (idx prefixIndex) match(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	dest, lengths := idx.V4, idx.V4Lengths
	if ip.Is6() {
		dest, lengths = idx.V6, idx.V6Lengths
	}
	for _, bits := range lengths {
		masked := netip.PrefixFrom(ip, bits).Masked().Addr()
		if prefix, ok := dest[bits][masked]; ok {
			return prefix, true
		}
	}
	return "", false
}

type feedIndexSlot struct {
	mu      sync.Mutex
	source  *byte
	expires int64
	index   *prefixIndex
}

// Reuse the compiled snapshot for both ingress and exit, including
// concurrent readers. An invalid replacement never inherits a prior match.
func (c *Classifier) feedIndex(ctx context.Context, id string) (*prefixIndex, int64) {
	rec := c.get(ctx, "feed/"+id)
	if rec.Expires <= time.Now().UnixMilli() || len(rec.Data) == 0 {
		return nil, rec.Expires
	}
	entry, ok := c.prefixCache.Load(id)
	if !ok {
		entry, _ = c.prefixCache.LoadOrStore(id, new(feedIndexSlot))
	}
	slot := entry.(*feedIndexSlot)
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.source != &rec.Data[0] || slot.expires != rec.Expires {
		slot.source, slot.expires, slot.index = &rec.Data[0], rec.Expires, nil
		// An explicit current zero-route RIS observation supersedes older
		// positive routes. Other feeds still require a nonempty snapshot.
		if bgpFormatASN(id) != "" && string(rec.Data) == "[]" {
			slot.index = &prefixIndex{Expires: rec.Expires}
		} else if index, valid := buildPrefixIndex(rec.Data, rec.Expires); valid {
			slot.index = &index
		}
	}
	return slot.index, rec.Expires
}

func (c *Classifier) matchFeedPrefix(ctx context.Context, id string, ip netip.Addr) (string, bool, int64) {
	index, expires := c.feedIndex(ctx, id)
	if index == nil {
		return "", false, expires
	}
	prefix, matched := index.match(ip)
	return prefix, matched, expires
}

// InventoryPrefix reads the validated local snapshot without network I/O.
// An authoritative empty routing inventory is available with matched=false.
func (c *Classifier) InventoryPrefix(ctx context.Context, id string, ip netip.Addr) (prefix string, matched bool, expires int64, available bool) {
	index, expires := c.feedIndex(ctx, id)
	if index == nil {
		return "", false, expires, false
	}
	prefix, matched = index.match(ip)
	return prefix, matched, expires, true
}
