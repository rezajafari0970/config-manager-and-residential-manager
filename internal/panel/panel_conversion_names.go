package panel

import (
	"context"
	"net/http"
	"net/url"
)

func (s *Store) panelConversionPage(ctx context.Context, source string, page int, healthyOnly bool) ([]Conversion, error) {
	ctx, closeSnapshot, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer closeSnapshot()
	q := s.read(ctx)
	entries, err := queryScopedConversions(ctx, q, source, nil, "", page, false, healthyOnly)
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
