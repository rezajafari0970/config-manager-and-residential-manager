package panel

import (
	"context"
	"net/http"
	"net/url"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
)

func (s *Store) panelConversionPage(ctx context.Context, source string, page int, healthyOnly bool) ([]Conversion, error) {
	ctx, closeSnapshot, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer closeSnapshot()
	q := s.read(ctx)
	entries, err := panelConversionRows(ctx, q, source, page, healthyOnly)
	if err != nil {
		return nil, err
	}
	candidates := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.Current && entry.Core == "passed" && entry.Connection == "passed" && entry.ValidUntil > readStamp(ctx) && validDigest(entry.CandidateHash) {
			candidates[entry.Hash] = entry.CandidateHash
		}
	}
	countries, err := s.exportExitCountries(ctx, q, candidates, "", "")
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if _, ok := candidates[entries[i].Hash]; ok {
			entries[i].ExportName = countryExportLabel(countries[entries[i].Hash])
		}
	}
	return entries, nil
}

// The common first-page poll only needs 100 winners. Visit an ordered prefix
// of possible identities and apply the full policy and alias ranking to it.
// If vetoes consume too many, use the same snapshot to read the complete page.
func panelConversionRows(ctx context.Context, q readQuerier, source string, page int, healthyOnly bool) ([]Conversion, error) {
	if page <= 0 {
		const prefix = 128
		stmt := `SELECT DISTINCT m.artifact_id FROM memberships m
		 JOIN sources s ON s.id=m.source_id AND s.enabled=1
		 JOIN artifacts a ON a.id=m.artifact_id AND a.expires>?
		 WHERE NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.expires>?)`
		now := readStamp(ctx)
		args := []any{now, now}
		if source != "" {
			stmt += " AND m.source_id=?"
			args = append(args, source)
		}
		if healthyOnly {
			stmt += ` AND EXISTS(SELECT 1 FROM conversion_results r WHERE r.hash=m.raw_hash AND
			 r.core='passed' AND r.connection='passed' AND r.version=? AND r.valid_until>?)`
			args = append(args, convert.Version, now)
		}
		rows, err := q.QueryContext(ctx, stmt+" ORDER BY m.artifact_id LIMIT ?", append(args, prefix+1)...)
		if err != nil {
			return nil, err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil || len(ids) == 0 {
			return []Conversion{}, err
		}
		bounded, err := queryScopedConversions(ctx, q, source, ids, "", 0, false, healthyOnly)
		if err != nil || len(bounded) == 100 || len(ids) <= prefix {
			return bounded, err
		}
	}
	return queryScopedConversions(ctx, q, source, nil, "", page, false, healthyOnly)
}

// Native clients fetch profiles independently of the browser session. Bind
// each import URL to one identity and its source, then apply the same live
// eligibility and receipt checks as the existing prepared download.
func (s *Server) nativeProfileURL(source, id string) string {
	token := s.store.digest("native-profile", source+"\x00"+id)
	path := s.origin + "/subscription/native/" + token + "/" + url.PathEscape(id) + "/profile.json"
	if source != "" {
		path += "?" + url.Values{"source": {source}}.Encode()
	}
	return path
}

func (s *Server) nativeProfile(w http.ResponseWriter, r *http.Request) {
	source, id := r.URL.Query().Get("source"), r.PathValue("id")
	if !equal(r.PathValue("token"), s.store.digest("native-profile", source+"\x00"+id)) {
		http.NotFound(w, r)
		return
	}
	request := r.Clone(r.Context())
	request.URL.RawQuery = url.Values{"source": {source}, "id": {id}, "engine": {"sing-box"}, "single": {"1"}}.Encode()
	s.preparedExport(w, request)
}
