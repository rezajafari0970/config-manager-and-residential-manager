package panel

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

// Only corrected public inventories can invalidate a persisted route. A
// replacement covering the same address keeps the existing measurement live.
func inventoryReplay(ctx context.Context, c *networkclass.Classifier, evidence, observed string) (withdrawn, newlyCovered bool) {
	var origins []networkclass.Evidence
	if json.Unmarshal([]byte(evidence), &origins) != nil {
		return false, false
	}
	old := make(map[string]networkclass.Evidence, len(origins))
	for _, ev := range origins {
		ip, err := netip.ParseAddr(ev.IP)
		if err != nil {
			continue
		}
		old[ev.IP] = ev
		feed := ""
		switch {
		case observed == "" && ev.CDN == "cloudfront" && ev.CDNPrefix != "":
			feed = "cloudfront"
		case len(ev.ASNs) == 1 && ev.BGPMatch != "":
			feed = networkclass.OriginInventory(ev.ASNs[0])
		}
		if observed != "" && feed == "cloudflare" && ev.InventoryKey == networkclass.InventoryCacheKey("cloudflare-egress") {
			_, edgeMatch, _, _ := c.InventoryPrefix(ctx, "cloudflare", ip)
			_, egressMatch, _, current := c.InventoryPrefix(ctx, "cloudflare-egress", ip)
			if current && !edgeMatch && !egressMatch {
				withdrawn = true
			}
			continue
		}
		if feed == "" || networkclass.InventoryCacheKey(feed) == "feed/"+feed {
			continue
		}
		_, matched, _, available := c.InventoryPrefix(ctx, feed, ip)
		if available && !matched {
			withdrawn = true
		}
	}
	if observed == "" {
		return withdrawn, false
	}
	witnesses, valid := networkclass.ValidExitObservations(networkclass.ExitVersion, "observed", observed)
	if !valid {
		return withdrawn, false
	}
	// A provider can publish multiple ASNs. Count independent witnesses for
	// the same output group, including an already-proven sibling ASN. A new
	// range requests only a metadata replay; the normal classifier verifies
	// the current per-IP origin before it can grant membership.
	type support struct {
		witnesses map[string]bool
		newRange  bool
	}
	groups := map[string]*support{}
	for _, w := range witnesses {
		ev, exists := old[w.IP]
		provider, feed := "cloudflare-exit", "cloudflare-egress"
		if exists {
			if len(ev.ASNs) != 1 {
				continue
			}
			asn := ev.ASNs[0]
			if asn != 13335 {
				feed = networkclass.OriginInventory(asn)
				if feed == "" || networkclass.InventoryCacheKey(feed) == "feed/"+feed {
					continue
				}
				provider = networkclass.ExitASNProvider(asn)
				if provider == "unknown" {
					continue
				}
			}
		}
		addition := !exists || ev.BGPMatch == ""
		if addition {
			_, matched, _, _ := c.InventoryPrefix(ctx, feed, netip.MustParseAddr(w.IP))
			if !matched {
				continue
			}
		}
		g := groups[provider]
		if g == nil {
			g = &support{witnesses: map[string]bool{}}
			groups[provider] = g
		}
		g.witnesses[w.Provider] = true
		g.newRange = g.newRange || addition
		if g.newRange && len(g.witnesses) >= 2 {
			return withdrawn, true
		}
	}
	return withdrawn, false
}

type inventoryRow struct {
	id, candidate, evidence, observations string
	checked, expires                      int64
}

type inventoryTable struct{ read, update string }

var inventoryTables = []inventoryTable{
	{`SELECT identity,'',evidence,'',checked,expires FROM network_entry_profiles
 WHERE identity>?1 AND expires>?2 AND parsed>0 AND endpoints IS NOT NULL AND
 (cdn='cloudfront' OR instr(evidence,'"bgp_match"')>0) ORDER BY identity LIMIT 96`,
		`UPDATE network_entry_profiles AS p SET expires=0,next_run=0,reason='feed_unavailable',token='',lease_until=0
 WHERE identity=?1 AND checked=?2 AND expires=?3 AND evidence=?4 AND EXISTS(SELECT 1 FROM
 (SELECT raw_hash FROM memberships WHERE artifact_id=p.identity UNION ALL SELECT raw_hash FROM network_entry_intake WHERE identity=p.identity) owner
 WHERE ` + networkEntryMayAssess("p.identity", "owner.raw_hash") + `)`},
	{`SELECT raw_hash,'',evidence,'',checked,expires FROM network_classifications
 WHERE raw_hash>?1 AND expires>?2 AND (cdn='cloudfront' OR instr(evidence,'"bgp_match"')>0) ORDER BY raw_hash LIMIT 96`,
		`UPDATE network_classifications AS n SET expires=0,next_run=0 WHERE raw_hash=?1 AND checked=?2 AND expires=?3 AND evidence=?4 AND ` + networkExitOwnedSQL("n.raw_hash")},
	{`SELECT x.raw_hash,x.candidate_hash,x.evidence,x.observations,x.checked,x.expires FROM network_exit_results x
 JOIN conversion_results r ON r.hash=x.raw_hash AND r.candidate_hash=x.candidate_hash AND r.tested=x.tested
 WHERE x.raw_hash>?1 AND x.expires>?2 AND r.valid_until>?2 AND r.core='passed' AND r.connection='passed' AND x.observations!='[]'
 AND x.status IN ('pending','verified','unknown','multi') ORDER BY x.raw_hash LIMIT 96`,
		`UPDATE network_exit_results AS x SET
 expires=CASE WHEN ?5 AND status IN ('verified','unknown','multi') AND json_array_length(evidence)>0 THEN expires ELSE 0 END,
 evidence=CASE WHEN ?5 AND status IN ('verified','unknown','multi') AND json_array_length(evidence)>0 THEN json_set(evidence,'$[0]._metadata_retry',1) ELSE evidence END
 WHERE raw_hash=?1 AND checked=?2 AND expires=?3 AND evidence=?4 AND observations=?6 AND candidate_hash=?7
 AND EXISTS(SELECT 1 FROM conversion_results r WHERE r.hash=x.raw_hash AND r.tested=x.tested AND r.candidate_hash=x.candidate_hash
 AND r.valid_until>CAST(unixepoch('subsec')*1000 AS INTEGER) AND r.core='passed' AND r.connection='passed') AND ` + networkExitOwnedSQL("x.raw_hash")},
}

// Compare on the reader and write only affected, still-owned proofs. Pagination
// releases the read snapshot before competing with live receipt writers.
func (s *Store) reconcileInventory(ctx context.Context, c *networkclass.Classifier, previous string) (string, error) {
	var generation string
	err := s.workerReader().QueryRowContext(ctx, `SELECT coalesce((SELECT CAST(value AS TEXT) FROM metadata WHERE key='network-inventory-revision'),'0')
 ||'/'||coalesce(group_concat(key||':'||expires,';'),'') FROM
 (SELECT key,expires,refresh FROM network_cache WHERE (key GLOB 'feed/v2/*' OR key='feed/cloudflare-egress')
 AND expires>? AND length(data)>0 ORDER BY key)`, time.Now().UnixMilli()).Scan(&generation)
	if err != nil || generation == previous || generation == "0/" {
		return previous, err
	}
	for _, table := range inventoryTables {
		after := ""
		for {
			rows, err := s.workerReader().QueryContext(ctx, table.read, after, time.Now().UnixMilli())
			if err != nil {
				return previous, err
			}
			var page []inventoryRow
			for rows.Next() {
				var row inventoryRow
				if err = rows.Scan(&row.id, &row.candidate, &row.evidence, &row.observations, &row.checked, &row.expires); err != nil {
					rows.Close()
					return previous, err
				}
				page = append(page, row)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return previous, err
			}
			for _, row := range page {
				withdrawn, newRange := inventoryReplay(ctx, c, row.evidence, row.observations)
				if !withdrawn && !newRange {
					continue
				}
				if err = s.applyInventoryReplay(ctx, table, row, !withdrawn); err != nil {
					return previous, err
				}
			}
			if len(page) < 96 {
				break
			}
			after = page[len(page)-1].id
		}
	}
	return generation, nil
}

func (s *Store) applyInventoryReplay(ctx context.Context, table inventoryTable, row inventoryRow, addition bool) error {
	args := []any{row.id, row.checked, row.expires, row.evidence}
	if row.candidate != "" {
		unlock, err := s.lockRotation(ctx, "dc-exit/"+row.candidate)
		if err != nil {
			return err
		}
		defer unlock()
		args = append(args, addition, row.observations, row.candidate)
	}
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	_, err = s.db.ExecContext(ctx, table.update, args...)
	return err
}
