package networkclass

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// InventoryCacheKey distinguishes incompatible proof rules on disk. Existing
// deployments refresh only the affected inventories, while rollback still sees
// the previous generation. Public feed IDs and their JSON payload stay stable.
func InventoryCacheKey(id string) string {
	if id == "cloudfront" || bgpFormatASN(id) != "" {
		return "feed/v2/" + id
	}
	return "feed/" + id
}

func persistentCacheKey(key string) string {
	if id, ok := strings.CutPrefix(key, "feed/"); ok {
		return InventoryCacheKey(id)
	}
	return key
}

// Two bounded generations avoid flushing every hot DNS, ASN and feed entry
// at once. Records are immutable after publication.
func (c *Classifier) remember(key string, r Record) {
	if len(c.memory) >= 2048 {
		c.previous = c.memory
		c.memory = make(map[string]Record)
	}
	c.memory[key] = r
}

func (c *Classifier) memoryRecord(key string) (Record, bool) {
	c.mu.Lock()
	r, ok := c.memory[key]
	if !ok {
		if r, ok = c.previous[key]; ok {
			c.remember(key, r)
		}
	}
	c.mu.Unlock()
	return r, ok
}

func (c *Classifier) get(ctx context.Context, key string) Record {
	r, ok := c.memoryRecord(key)
	if ok || c.Cache == nil {
		return r
	}
	r, err := c.Cache.Get(ctx, persistentCacheKey(key))
	if err != nil {
		return Record{}
	}
	c.mu.Lock()
	// A completed lookup may have updated memory while SQLite was being read.
	if newer, found := c.memory[key]; found {
		r = newer
	} else if newer, found := c.previous[key]; found {
		r = newer
	} else {
		c.remember(key, r)
	}
	c.mu.Unlock()
	return r
}

func (c *Classifier) put(ctx context.Context, key string, r Record) {
	c.mu.Lock()
	c.remember(key, r)
	c.mu.Unlock()
	if c.Cache != nil {
		_ = c.Cache.Put(ctx, persistentCacheKey(key), r)
	}
}

type pendingLookup struct {
	done   chan struct{}
	result Record
}

// Join concurrent misses for the same key. A cancelled caller does not cache
// a negative observation; a live waiter can take over once it is released.
func (c *Classifier) lookup(ctx context.Context, key string, fetch func() Record) Record {
	for ctx.Err() == nil {
		if r := c.get(ctx, key); r.Expires > time.Now().UnixMilli() {
			return r
		}
		c.mu.Lock()
		if flight := c.pending[key]; flight != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return Record{}
			case <-flight.done:
				if flight.result.Expires > 0 {
					return flight.result
				}
				continue
			}
		}
		// Another request may have finished between the cache read and the lock.
		if r := c.memory[key]; r.Expires > time.Now().UnixMilli() {
			c.mu.Unlock()
			return r
		}
		flight := &pendingLookup{done: make(chan struct{})}
		c.pending[key] = flight
		c.mu.Unlock()
		r := fetch()
		if ctx.Err() == nil {
			c.put(ctx, key, r)
		} else {
			r = Record{}
		}
		c.mu.Lock()
		flight.result = r
		delete(c.pending, key)
		close(flight.done)
		c.mu.Unlock()
		return r
	}
	return Record{}
}

func (c *Classifier) addresses(ctx context.Context, host string) ([]netip.Addr, int64, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, time.Now().Add(time.Hour).UnixMilli(), nil
	}
	r := c.lookup(ctx, "dns/"+host, func() Record {
		sub, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ips, err := c.Resolver.LookupNetIP(sub, "ip", host)
		if err != nil || len(ips) == 0 || len(ips) > 32 {
			return Record{Expires: time.Now().Add(30 * time.Second).UnixMilli()}
		}
		data, _ := json.Marshal(ips)
		return Record{Data: data, Expires: time.Now().Add(5 * time.Minute).UnixMilli()}
	})
	var ips []netip.Addr
	if json.Unmarshal(r.Data, &ips) != nil || len(ips) == 0 || len(ips) > 32 {
		return nil, r.Expires, errors.New("DNS unavailable")
	}
	return ips, r.Expires, nil
}

func (c *Classifier) asn(ctx context.Context, ip netip.Addr) (Evidence, int64, error) {
	ip = ip.Unmap()
	r := c.lookup(ctx, "asn/"+ip.String(), func() Record {
		invalid := Record{Expires: time.Now().Add(time.Minute).UnixMilli()}
		b, err := c.fetch(ctx, "https://stat.ripe.net/data/network-info/data.json?resource="+ip.String())
		var body struct {
			Status string
			Data   struct {
				ASNs   []string
				Prefix string
			}
		}
		if err != nil || json.Unmarshal(b, &body) != nil || body.Status != "ok" || len(body.Data.ASNs) == 0 || len(body.Data.ASNs) > 16 {
			return invalid
		}
		p, err := netip.ParsePrefix(body.Data.Prefix)
		if err != nil || !p.Contains(ip) || p.Bits() == 0 || p != p.Masked() {
			return invalid
		}
		ev := Evidence{IP: ip.String(), Prefix: p.String()}
		for _, v := range body.Data.ASNs {
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil || n == 0 || n >= 4294967295 {
				return invalid
			}
			ev.ASNs = append(ev.ASNs, int(n))
		}
		data, _ := json.Marshal(ev)
		return Record{Data: data, Expires: time.Now().Add(6 * time.Hour).UnixMilli()}
	})
	return decodeASN(ip, r)
}

func decodeASN(ip netip.Addr, r Record) (Evidence, int64, error) {
	var ev Evidence
	if json.Unmarshal(r.Data, &ev) != nil || ev.IP != ip.String() || len(ev.ASNs) == 0 || len(ev.ASNs) > 16 {
		return Evidence{}, r.Expires, errors.New("ASN unavailable")
	}
	p, err := netip.ParsePrefix(ev.Prefix)
	if err != nil || p.Bits() == 0 || !p.Contains(ip) || p != p.Masked() {
		return Evidence{}, r.Expires, errors.New("invalid origin prefix")
	}
	return ev, r.Expires, nil
}

// Canonical names are consulted only for an address on a candidate CDN
// origin. Address literals and TLS/Host/display metadata never enter here.
func (c *Classifier) canonical(ctx context.Context, host string) (string, int64) {
	resolver, ok := c.Resolver.(interface {
		LookupCNAME(context.Context, string) (string, error)
	})
	if !ok {
		return "", 0
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", 0
	}
	r := c.lookup(ctx, "cname/"+host, func() Record {
		sub, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		value, err := resolver.LookupCNAME(sub, host)
		if err != nil {
			return Record{Expires: time.Now().Add(30 * time.Second).UnixMilli()}
		}
		canonical := strings.TrimSuffix(strings.ToLower(value), ".")
		data, _ := json.Marshal(canonical)
		return Record{Data: data, Expires: time.Now().Add(5 * time.Minute).UnixMilli()}
	})
	var name string
	_ = json.Unmarshal(r.Data, &name)
	return name, r.Expires
}
