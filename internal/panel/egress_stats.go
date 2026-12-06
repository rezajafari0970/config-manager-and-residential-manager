package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

// Each response reads one SQLite snapshot and evaluates expiring proofs at its
// timestamp. Encode before sending success so damaged evidence cannot produce a
// successful response with an empty or truncated JSON document.
func (m egressModule) serveEgressSnapshot(w http.ResponseWriter, r *http.Request, read func(context.Context, databaseQuery) (map[string]any, error)) {
	w.Header().Set("Cache-Control", "private, no-store")
	data, err := m.s.store.egressResponseSnapshot(r.Context(), read)
	if err != nil {
		failure(w, err)
		return
	}
	payload, err := json.Marshal(data)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(append(payload, '\n'))
}

// Release the read transaction before serializing or serving a slow client.
func (s *Store) egressResponseSnapshot(ctx context.Context, read func(context.Context, databaseQuery) (map[string]any, error)) (map[string]any, error) {
	ctx, finish, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	db, err := freezeEgress(ctx, s.read(ctx))
	if err != nil {
		return nil, err
	}
	data, err := read(ctx, db)
	if err != nil {
		return nil, err
	}
	data["snapshot_version"] = 1
	data["as_of_ms"] = readStamp(ctx)
	data["now"] = readStamp(ctx)
	return data, nil
}

func (m egressModule) stats(w http.ResponseWriter, r *http.Request) {
	m.serveEgressSnapshot(w, r, readEgressStats)
}

func (m egressModule) evidence(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("hash")
	if !validDigest(hash) {
		failure(w, ErrInvalid)
		return
	}
	m.serveEgressSnapshot(w, r, func(ctx context.Context, db databaseQuery) (map[string]any, error) {
		entries, _, err := readEgressEntries(ctx, db, url.Values{"view": {"diagnostics"}, "hash": {hash}})
		if err != nil {
			return nil, err
		}
		return map[string]any{"entries": entries}, nil
	})
}

func (m egressModule) state(w http.ResponseWriter, r *http.Request) {
	m.serveEgressSnapshot(w, r, func(ctx context.Context, db databaseQuery) (map[string]any, error) {
		entries, offset, err := readEgressEntries(ctx, db, r.URL.Query())
		if err != nil {
			return nil, err
		}
		stats, err := readEgressStats(ctx, db)
		if err != nil {
			return nil, err
		}
		stats["entries"] = entries
		stats["offset"] = offset
		stats["profiles"] = egress.Profiles()
		stats["domains"] = egress.Domains
		stats["targets"] = egress.Targets()
		stats["links"] = m.links()
		stats["datacenter_rejections"].(map[string]any)["raw_url"] = m.datacenterRejectedURL()
		stats["classification"] = "At least one complete Ads profile must pass the route and delivery checks in raw and template. A hosting exit blocks publication when two waves independently separate that Ads flow from same-family ordinary Google and independent controls. Shared hosting and observations with insufficient comparisons are reported separately. An unresolved hosting observation withholds the affected profile. Unknown network ownership alone does not block it."
		stats["scope"] = "TCP HTTP/1.1 / versioned Ads profiles / same-family stable controls including ordinary Google / raw and template; source-unobservable controls and QUIC remain unknown"
		return stats, nil
	})
}

func readEgressStats(ctx context.Context, db databaseQuery) (map[string]any, error) {
	inventory, e := readEgressInventoryCounts(ctx, db)
	if e != nil {
		return nil, e
	}
	counts := inventory.states
	var status, code string
	var heartbeat int64
	var active int
	if e = db.QueryRowContext(ctx, "SELECT status,code,heartbeat,active FROM egress_worker").Scan(&status, &code, &heartbeat, &active); e != nil {
		return nil, e
	}
	var completed, definitive, completed10, definitive10, unique5, unique10, conclusive5, conclusive10, firstSettled5, previouslySettled5 int
	now := readStamp(ctx)
	start5 := now - 300000
	if e = db.QueryRowContext(ctx, `SELECT coalesce(sum(e.at>?),0),coalesce(sum(e.at>? AND e.definitive=1),0),count(*),coalesce(sum(e.definitive),0),
 count(DISTINCT CASE WHEN e.at>? THEN e.hash END),count(DISTINCT e.hash),
 count(DISTINCT CASE WHEN e.at>? AND e.definitive=1 THEN e.hash END),count(DISTINCT CASE WHEN e.definitive=1 THEN e.hash END),
 count(DISTINCT CASE WHEN e.at>? AND e.definitive=1 AND s.at>? AND s.at<=? THEN e.hash END),
 count(DISTINCT CASE WHEN e.at>? AND e.definitive=1 AND s.at<=? THEN e.hash END)
 FROM egress_events e LEFT JOIN egress_settlements s ON s.hash=e.hash WHERE e.at>? AND e.at<=?`, start5, start5, start5, start5, start5, start5, now, start5, start5, now-600000, now).
		Scan(&completed, &definitive, &completed10, &definitive10, &unique5, &unique10, &conclusive5, &conclusive10, &firstSettled5, &previouslySettled5); e != nil {
		return nil, e
	}
	metrics, err := egressMetricState(ctx, db)
	if err != nil {
		return nil, err
	}
	lifecycle, err := lifecycleState(ctx, db)
	if err != nil {
		return nil, err
	}
	accounting, err := inventory.accounting(ctx, db)
	if err != nil {
		return nil, err
	}
	queue := accounting["queue"].(map[string]int)
	due, activeLeases := queue["due"], queue["running"]
	run, err := egressRunState(ctx, db)
	if err != nil {
		return nil, err
	}
	missing := accounting["coverage_missing"]
	pub := accounting["publication"].(map[string]int)
	retained, eligible := pub["retained"], pub["eligible"]
	countryInfo, err := countryStateWithTotals(ctx, db, countryTotals{eligible: eligible, known: eligible - pub["country_unknown"], published: pub["published"]})
	if err != nil {
		return nil, err
	}
	if eligible > counts["RESIDENTIAL"] {
		return nil, fmt.Errorf("residential eligible count exceeds inventory")
	}
	counts["ADS_SPLIT"] += counts["RESIDENTIAL"] - eligible
	counts["RESIDENTIAL"] = eligible
	iran, err := iranState(ctx, db, readStamp(ctx))
	if err != nil {
		return nil, err
	}
	profileStats, err := egressProfileSummary(ctx, db, pub["published"])
	if err != nil {
		return nil, err
	}
	var reviewPending, reviewInconclusive int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE pending),count(*) FILTER(WHERE NOT pending) FROM (SELECT v.attempts<2 OR (j.token!='' AND j.lease_until>?) AS pending FROM egress_network_review v JOIN egress_unique u ON u.identity=v.identity JOIN egress_inventory j ON j.hash=u.hash)`, readStamp(ctx)).Scan(&reviewPending, &reviewInconclusive); e != nil {
		return nil, e
	}
	var dcRejected int
	if e = db.QueryRowContext(ctx, "SELECT count(*) "+datacenterRejectedFrom).Scan(&dcRejected); e != nil {
		return nil, e
	}
	return map[string]any{
		"datacenter_rejections": map[string]any{"count": dcRejected, "review_pending": reviewPending, "review_inconclusive": reviewInconclusive},
		"profile_stats":         profileStats, "rescan": run, "accounting": accounting, "iran_guard": iran, "metrics": metrics,
		"queue":     map[string]any{"due": due, "recoverable_leases": inventory.recoverable, "active_leases": activeLeases},
		"lifecycle": lifecycle, "coverage_missing": missing, "retained": retained, "country": countryInfo,
		"throughput": map[string]any{
			"target_5m": 500, "target_10m": 1000, "max_workers": egress.MaxWorkers,
			"first_settled_5m": firstSettled5, "previously_settled_5m": previouslySettled5, "settlement_unknown_5m": conclusive5 - firstSettled5 - previouslySettled5,
			"unique_definitive_5m": conclusive5, "unique_definitive_10m": conclusive10, "unique_5m": unique5, "unique_10m": unique10,
			"completed_5m": completed, "definitive_5m": definitive, "completed_10m": completed10, "definitive_10m": definitive10,
		},
		"version": egress.Version, "total": inventory.total, "pending": inventory.first, "partial": inventory.partial, "eligible": eligible, "counts": counts,
		"worker": map[string]any{"status": status, "heartbeat": heartbeat, "active": active, "code": code},
	}, nil
}

func readEgressEntries(ctx context.Context, db databaseQuery, params url.Values) ([]map[string]any, int, error) {
	offset, _ := strconv.Atoi(params.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	if offset > 1000000 {
		offset = 1000000
	}
	table := "egress_export_eligible"
	filter := ""
	publicationFlags := "1,1"
	if params.Get("view") == "diagnostics" {
		table = "egress_inventory"
		publicationFlags = `EXISTS(SELECT 1 FROM egress_network_eligible e WHERE e.hash=j.hash),
 EXISTS(SELECT 1 FROM egress_export_eligible e WHERE e.hash=j.hash)`
	}
	reportColumn := "report"
	if params.Get("brief") == "1" {
		reportColumn = "CASE WHEN json_type(report)='object' THEN json_object('code',coalesce(json_extract(report,'$.code'),'')) END"
	}
	args := []any{readStamp(ctx), readStamp(ctx) - egress.CountryWindow}
	if hash := params.Get("hash"); hash != "" {
		if !validDigest(hash) {
			return nil, 0, ErrInvalid
		}
		filter += " AND hash=?"
		args = append(args, hash)
		offset = 0
	}
	args = append(args, offset)
	// Limit before joining private network receipts. A hold belongs to the
	// identity, while the latest assessment belongs to the exact tested bytes.
	query := `SELECT j.hash,j.kind,j.state,j.reason,j.revision,j.tested,j.valid_until,j.format,j.decision,j.proof,
 CASE WHEN n.hash=j.hash AND n.candidate_hash=j.candidate_hash AND n.checked_at=j.tested THEN n.summary ELSE '{}' END,
 coalesce(n.held,0),coalesce(n.clean_rounds,0),CASE WHEN n.held=1 THEN n.last_adverse ELSE '{}' END,
 CASE WHEN v.identity IS NULL THEN '' WHEN v.attempts<2 OR (j.token!='' AND j.lease_until>?) THEN 'pending' ELSE 'inconclusive' END,` + publicationFlags + `,
 (SELECT json_group_array(name) FROM (SELECT DISTINCT s.name FROM memberships m JOIN sources s ON s.id=m.source_id WHERE m.artifact_id=u.identity ORDER BY s.name)),
 (SELECT json_group_array(country) FROM (SELECT c.country FROM egress_countries c WHERE c.hash=j.hash AND c.last_seen>? ORDER BY c.country)),
 coalesce(h.status,''),coalesce(h.checked_at,0),coalesce(h.valid_until,0)
 FROM (SELECT hash,candidate_hash,kind,state,reason,revision,tested,valid_until,format,token,lease_until,decision,` + reportColumn + ` AS proof
 FROM ` + table + ` WHERE state!='DELETED'` + filter + ` ORDER BY tested DESC,hash LIMIT 50 OFFSET ?) j
 LEFT JOIN egress_unique u ON u.hash=j.hash LEFT JOIN egress_network_results n ON n.identity=u.identity LEFT JOIN egress_network_review v ON v.identity=u.identity
 LEFT JOIN egress_health h ON h.hash=j.hash ORDER BY j.tested DESC,j.hash`
	rows, e := db.QueryContext(ctx, query, args...)
	if e != nil {
		return nil, 0, e
	}
	entries := []map[string]any{}
	for rows.Next() {
		var h, kind, state, reason, format, decision, report, network, adverse, review string
		var held, eligible, published bool
		var cleanRounds int
		var rev, tested, until, checked, valid int64
		var sources, countries, health string
		if e = rows.Scan(&h, &kind, &state, &reason, &rev, &tested, &until, &format, &decision, &report, &network, &held, &cleanRounds, &adverse, &review, &eligible, &published, &sources, &countries, &health, &checked, &valid); e != nil {
			rows.Close()
			return nil, 0, e
		}
		var assessment map[string]json.RawMessage
		var lastAdverse egress.NetworkVerdict
		if e = json.Unmarshal([]byte(decision), &assessment); e == nil && held {
			e = json.Unmarshal([]byte(adverse), &lastAdverse)
		}
		// All evidence documents are objects, including the empty object for an
		// untested job. The final JSON encoder also validates their syntax.
		if e != nil || assessment == nil || !strings.HasPrefix(strings.TrimSpace(network), "{") ||
			!strings.HasPrefix(strings.TrimSpace(report), "{") || (held && !strings.HasPrefix(strings.TrimSpace(adverse), "{")) {
			rows.Close()
			return nil, 0, fmt.Errorf("invalid stored Ads evidence for %s", h)
		}
		// Save the route-only verdict that older workers called RESIDENTIAL.
		// The projection retains all domain/transport details and unknown fields.
		route := map[string]json.RawMessage{
			"state": assessment["state"], "reason": assessment["reason"], "route": assessment["route"],
			"qualified_at_test": assessment["eligible"], "valid_until": assessment["until"],
		}
		if string(route["state"]) == `"RESIDENTIAL"` {
			route["state"] = json.RawMessage(`"ADS_SPLIT"`)
		}
		if state == "RESIDENTIAL" && !eligible {
			state = "ADS_SPLIT"
			switch {
			case held:
				reason = "ads_hosting_exit"
				if lastAdverse.State == "mixed" {
					reason = "ads_mixed_exit"
				}
			case review != "":
				reason = "ads_network_under_review"
			case until <= readStamp(ctx):
				reason = "ads_proof_expired"
			default:
				reason = "ads_route_ineligible"
			}
		}
		if reason == expiredAdsReason {
			reason = "evidence_expired"
		}
		if !eligible {
			until = 0
		}
		assessment["network"] = json.RawMessage(network)
		assessment["state"], _ = json.Marshal(state)
		assessment["reason"], _ = json.Marshal(reason)
		assessment["eligible"], _ = json.Marshal(eligible)
		assessment["until"], _ = json.Marshal(until)
		assessment["published"], _ = json.Marshal(published)
		entry := map[string]any{"hash": h, "kind": kind, "state": state, "route_assessment": route,
			"network": json.RawMessage(network), "network_held": held, "network_review": review, "network_clean_rounds": cleanRounds, "last_adverse": json.RawMessage(adverse),
			"residential_eligible": eligible, "published": published, "reason": reason, "revision": rev, "tested": tested, "valid_until": until, "format": format, "decision": assessment, "report": json.RawMessage(report),
			"sources": json.RawMessage(sources), "countries": json.RawMessage(countries)}
		if health != "" {
			entry["health"] = map[string]any{"status": health, "checked_at": checked, "valid_until": valid, "fresh": valid > readStamp(ctx)}
		}
		entries = append(entries, entry)
	}
	if e = rows.Err(); e != nil {
		rows.Close()
		return nil, 0, e
	}
	rows.Close()
	return entries, offset, nil
}
