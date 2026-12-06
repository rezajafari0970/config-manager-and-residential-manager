package panel

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

// MULTI requires independent witnesses for every country. An outlier or a
// disagreement between geolocation datasets is unknown, never a rotating exit.
const exportCountryMultiple = "MULTI"

type exportCountryScope struct {
	datacenter string
	ipv6       bool
}

func (sc exportCountryScope) observations(rows []networkclass.ExitObservation, evidence, labels, status string, ipv6 bool) []networkclass.ExitObservation {
	if sc.datacenter == "" && !sc.ipv6 {
		return rows
	}
	if status != "verified" && status != "unknown" && status != "multi" {
		return nil
	}
	var providers []string
	var origins []networkclass.Evidence
	if json.Unmarshal([]byte(labels), &providers) != nil || json.Unmarshal([]byte(evidence), &origins) != nil {
		return nil
	}
	if sc.datacenter != "" && !slices.Contains(providers, sc.datacenter) || sc.ipv6 && !ipv6 {
		return nil
	}
	allowed := make(map[string]bool)
	for _, origin := range origins {
		addr, err := netip.ParseAddr(origin.IP)
		prefix, perr := netip.ParsePrefix(origin.Prefix)
		if err != nil || perr != nil || !prefix.Contains(addr) || len(origin.ASNs) != 1 {
			continue
		}
		provider := networkclass.ExitEvidenceProvider(origin)
		if sc.datacenter != "" && provider != sc.datacenter {
			continue
		}
		if sc.ipv6 && (!addr.Is6() || !slices.Contains(providers, provider)) {
			continue
		}
		allowed[origin.IP] = true
	}
	filtered := make([]networkclass.ExitObservation, 0, len(rows))
	for _, row := range rows {
		if allowed[row.IP] {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

func witnessedExportCountry(rows []networkclass.ExitObservation, countries map[netip.Addr]string) string {
	witnesses := map[string]map[string]bool{}
	for _, row := range rows {
		addr, err := netip.ParseAddr(row.IP)
		if err != nil {
			return ""
		}
		code := countries[addr]
		if code == "" {
			return ""
		}
		if witnesses[code] == nil {
			witnesses[code] = map[string]bool{}
		}
		witnesses[code][row.Provider] = true
	}
	var country string
	for code, sources := range witnesses {
		if len(sources) < 2 {
			return ""
		}
		country = code
	}
	if len(witnesses) > 1 {
		return exportCountryMultiple
	}
	return country
}

// The input has already passed its export's ownership and health policy. Read
// observations from exactly the tested candidate that the caller will emit.
func (s *Store) exportExitCountries(ctx context.Context, q readQuerier, candidates map[string]string, axis, group string) (map[string]string, error) {
	out := map[string]string{}
	if len(candidates) == 0 {
		return out, nil
	}
	scope := exportCountryScope{ipv6: axis == "address" && group == "ipv6-exit"}
	if axis == "datacenter" {
		scope.datacenter = group
	}
	keys := make([]string, 0, len(candidates))
	for h := range candidates {
		keys = append(keys, h)
	}
	batch, _ := json.Marshal(keys)
	now := readStamp(ctx)
	stmt := "SELECT r.hash,r.candidate_hash,r.tested,r.valid_until,e.metadata"
	if scope.datacenter != "" || scope.ipv6 {
		stmt += ",x.evidence,x.labels,x.status,x.ipv6"
	}
	stmt += ` FROM conversion_results r JOIN conversion_evidence e ON e.hash=r.hash`
	args := []any{}
	scoped := scope.datacenter != "" || scope.ipv6
	if scoped {
		stmt += ` JOIN network_exit_results x ON x.raw_hash=r.hash AND x.candidate_hash=r.candidate_hash AND x.tested=r.tested AND x.version IN (?,?) AND x.expires>?`
		args = append(args, networkclass.ExitVersion, networkclass.ExitAnalysisVersion, now)
	}
	stmt += ` WHERE r.hash IN (SELECT value FROM json_each(?)) AND r.version=? AND r.core='passed' AND r.connection='passed'
 AND r.code='https_payload_verified' AND r.runtime_hash=r.candidate_hash AND r.valid_until>? AND r.tested>0 AND r.tested<=?`
	args = append(args, string(batch), convert.Version, now, now)
	rows, err := q.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := map[string][]networkclass.ExitObservation{}
	ips := map[netip.Addr]bool{}
	for rows.Next() {
		var h, candidate, metadata, evidence, labels, status string
		var ipv6 bool
		var tested, until int64
		target := []any{&h, &candidate, &tested, &until, &metadata}
		if scoped {
			target = append(target, &evidence, &labels, &status, &ipv6)
		}
		if err := rows.Scan(target...); err != nil {
			return nil, err
		}
		if candidate == "" || candidate != candidates[h] {
			continue
		}
		var receipt struct {
			Pipeline  string            `json:"pipeline"`
			Tested    int64             `json:"tested"`
			Raw       string            `json:"raw_sha256"`
			Candidate string            `json:"candidate_sha256"`
			Runtime   string            `json:"runtime_sha256"`
			Checks    map[string]string `json:"checks"`
		}
		if json.Unmarshal([]byte(metadata), &receipt) != nil || receipt.Raw != h || receipt.Candidate != candidate || receipt.Runtime != candidate ||
			receipt.Pipeline != convert.Version || receipt.Tested < tested || receipt.Tested >= until {
			continue
		}
		observed, ok := networkclass.ParseExitChecks(receipt.Checks)
		if !ok {
			continue
		}
		observed = scope.observations(observed, evidence, labels, status, ipv6)
		if len(observed) < 2 {
			continue
		}
		records[h] = observed
		for _, row := range observed {
			if ip, err := netip.ParseAddr(row.IP); err == nil {
				ips[ip] = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	countries, err := panelExportGeo.Load().countries(ctx, ips, now)
	if err != nil {
		return nil, err
	}
	for h, observed := range records {
		if code := witnessedExportCountry(observed, countries); code != "" {
			out[h] = code
		}
	}
	return out, nil
}
