package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

func (s *Store) registerPrivateEgress(mux *http.ServeMux) {
	mux.HandleFunc("POST /egress/ready", func(w http.ResponseWriter, r *http.Request) {
		ready, err := s.egressReadyCached(r.Context())
		if err != nil {
			failure(w, err)
			return
		}
		respond(w, 200, ready)
	})
	mux.HandleFunc("POST /egress/claim", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Lane string `json:"lane"`
		}
		if decode(r, &request) != nil || (request.Lane != "" && request.Lane != "initial" && request.Lane != "followup") {
			failure(w, ErrInvalid)
			return
		}
		j, e := s.ClaimEgressLane(r.Context(), request.Lane)
		if e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, j)
	})
	mux.HandleFunc("POST /egress/renew", func(w http.ResponseWriter, r *http.Request) {
		var j egress.Job
		if decode(r, &j) != nil {
			failure(w, ErrInvalid)
			return
		}
		if e := s.RenewEgress(r.Context(), j); e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, true)
	})
	mux.HandleFunc("POST /egress/complete", func(w http.ResponseWriter, r *http.Request) {
		if e := s.readEgressCompletion(w, r); e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, true)
	})
	mux.HandleFunc("POST /egress/status", func(w http.ResponseWriter, r *http.Request) {
		var x struct {
			Status string `json:"status"`
			Code   string `json:"code"`
			Active int    `json:"active"`
		}
		if decode(r, &x) != nil || !safeCode(x.Status) || x.Active < 0 || x.Active > egress.MaxWorkers || x.Code != "" && !safeCode(x.Code) {
			failure(w, ErrInvalid)
			return
		}
		_, e := s.db.ExecContext(r.Context(), "UPDATE egress_worker SET status=?,heartbeat=?,active=?,code=? WHERE id=1", x.Status, egress.Now(), x.Active, x.Code)
		if e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, true)
	})
}

// Admit before reading the body so waiting workers never accumulate decoded
// four-megabyte reports. A slow worker uses no database admission until its
// receipt and candidate are ready, and releases the slot before writing its ACK.
func (s *Store) readEgressCompletion(w http.ResponseWriter, r *http.Request) error {
	select {
	case s.egressCompletions <- struct{}{}:
		defer func() { <-s.egressCompletions }()
	case <-r.Context().Done():
		return r.Context().Err()
	}
	if err := r.Context().Err(); err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, egress.MaxCompletionBytes)
	var c egress.Completion
	if err := decode(r, &c); err != nil {
		return err
	}
	return s.CompleteEgress(r.Context(), c)
}

type egressModule struct{ s *Server }

func (m egressModule) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /residential", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/egress", 303) })
	for _, path := range []string{"/api/residential", "/residential-subscription/", "/ads-different-subscription/"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "retired feature; use the new Residential Ads page", 410)
		})
	}
	mux.HandleFunc("GET /api/egress", m.state)
	mux.HandleFunc("GET /api/egress/stats", m.stats)
	mux.HandleFunc("GET /api/egress/evidence/{hash}", m.evidence)
	mux.HandleFunc("GET /api/egress/source-coverage", m.sourceCoverage)
	// Residential execution is automatic; no public manual queue mutation.

	mux.HandleFunc("POST /api/egress/countries", m.countries)
	mux.HandleFunc("POST /api/egress/lifecycle", m.lifecycle)
	mux.HandleFunc("GET /egress-subscription/datacenter-rejected/{token}/raw.txt", m.datacenterRejectedRaw)
	mux.HandleFunc("GET /egress-subscription/{token}/{format}", m.export)
}
func (m egressModule) links() map[string]string {
	out := map[string]string{}
	for _, f := range []string{"configs.json", "configs.jsonl", "next.json", "raw.txt"} {
		out[f] = m.s.origin + "/egress-subscription/" + m.s.store.digest("egress-export-v2", "all") + "/" + f
	}
	return out
}

type egressExportEntry struct {
	Hash          string
	Candidate     string
	Until         int64 `json:"-"`
	Turn          int64 `json:"-"`
	Format        string
	Countries     []string
	ExportCountry string
	Coverage      string
	Profiles      []string
	SharedHosting []egressSharedHost
}

// Only the current Ads geolocation receipt describes the exported route.
// egress_countries is a rolling history used separately by the country filter.
const egressExportCountriesSQL = `CASE WHEN g.complete=1 AND g.status='located'
 AND g.valid_until>CAST(unixepoch('subsec')*1000 AS INTEGER) AND json_valid(g.summary)
 THEN coalesce(json_extract(g.summary,'$.countries'),'[]') ELSE '[]' END`

func egressExportCountry(countries string) string {
	var codes []string
	if json.Unmarshal([]byte(countries), &codes) != nil || len(codes) == 0 {
		return ""
	}
	result := codes[0]
	for _, code := range codes {
		if !egress.ValidCountry(code) {
			return ""
		}
		if code != codes[0] {
			result = exportCountryMultiple
		}
	}
	return result
}

func egressSnapshot(ctx context.Context, q databaseQuery) ([]egressExportEntry, string, error) {
	// Read membership and country history in one statement. The final check runs
	// under the writer reservation, so a query per config would delay renewals.
	rows, e := q.QueryContext(ctx, `SELECT e.hash,e.candidate_hash,min(e.valid_until,e.network_valid_until,g.valid_until,h.valid_until,c.last_seen+?),e.format,c.country,
 CASE WHEN g.checked_at=e.tested THEN `+egressExportCountriesSQL+` ELSE '[]' END,
 coalesce(json_extract(e.decision,'$.ads_coverage'),''),coalesce(json_extract(e.decision,'$.qualified_profiles'),'[]'),
 coalesce(json_extract(n.summary,'$.shared_hosting'),'[]'),coalesce(t.turn,0)
 FROM egress_export_eligible e JOIN egress_geo_results g ON g.hash=e.hash JOIN egress_health h ON h.hash=e.hash
 LEFT JOIN egress_turns t ON t.hash=e.hash
 JOIN egress_unique u ON u.hash=e.hash LEFT JOIN egress_network_results n
 ON n.identity=u.identity AND n.hash=e.hash AND n.candidate_hash=e.candidate_hash AND n.checked_at=e.tested
 JOIN egress_countries c ON c.hash=e.hash AND c.last_seen>? ORDER BY e.hash,c.country`, egress.CountryWindow, readStamp(ctx)-egress.CountryWindow)
	if e != nil {
		return nil, "", e
	}
	defer rows.Close()
	out := []egressExportEntry{}
	for rows.Next() {
		var x egressExportEntry
		var country, currentCountries, profiles, shared string
		if e = rows.Scan(&x.Hash, &x.Candidate, &x.Until, &x.Format, &country, &currentCountries, &x.Coverage, &profiles, &shared, &x.Turn); e != nil {
			return nil, "", e
		}
		if len(out) == 0 || out[len(out)-1].Hash != x.Hash {
			x.ExportCountry = egressExportCountry(currentCountries)
			if e = json.Unmarshal([]byte(profiles), &x.Profiles); e != nil {
				return nil, "", e
			}
			if e = json.Unmarshal([]byte(shared), &x.SharedHosting); e != nil {
				return nil, "", e
			}
			out = append(out, x)
		}
		entry := &out[len(out)-1]
		entry.Until = min(entry.Until, x.Until)
		entry.Countries = append(entry.Countries, country)
	}
	if e = rows.Err(); e != nil {
		return nil, "", e
	}
	rows.Close()
	var revision int64
	if e = q.QueryRowContext(ctx, "SELECT revision FROM egress_country_policy WHERE id=1").Scan(&revision); e != nil {
		return nil, "", e
	}
	b, _ := json.Marshal(struct {
		Revision int64
		Entries  []egressExportEntry
	}{revision, out})
	return out, egress.Hash(b), nil
}

// The snapshot is ordered by hash, which breaks ties between unserved entries.
func nextEgressHash(entries []egressExportEntry) string {
	chosen := entries[0]
	for _, entry := range entries[1:] {
		if entry.Turn < chosen.Turn {
			chosen = entry
		}
	}
	return chosen.Hash
}

func (m egressModule) export(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Ads-Iran-Guard", egress.IranVersion+"; IR-veto; observed-only")
	if !equal(r.PathValue("token"), m.s.store.digest("egress-export-v2", "all")) {
		http.NotFound(w, r)
		return
	}
	format := r.PathValue("format")
	if format != "configs.json" && format != "configs.jsonl" && format != "next.json" && format != "raw.txt" {
		http.NotFound(w, r)
		return
	}
	// A slow client can keep reading its chosen bytes after the next turn
	// is committed. Only the selection and commit need serialization.
	release := func() {}
	if format == "next.json" {
		unlock, err := m.s.store.lockRotation(r.Context(), "residential/next")
		if err != nil {
			failure(w, err)
			return
		}
		release = sync.OnceFunc(unlock)
		defer release()
	}
	m.exportAttempt(w, r, format, 0, release)
}

func (m egressModule) exportAttempt(w http.ResponseWriter, r *http.Request, format string, attempt int, release func()) {
	entries, generation, e := egressSnapshot(r.Context(), m.s.store.reader())
	if e != nil {
		failure(w, e)
		return
	}
	if len(entries) == 0 {
		http.Error(w, "no eligible Ads configuration for the current route, datacenter and country policy", 503)
		return
	}
	if g := r.URL.Query().Get("generation"); g != "" && g != generation {
		http.Error(w, "generation changed", 409)
		return
	}
	var chosen string
	if format == "next.json" {
		chosen = nextEgressHash(entries)
	}
	spool, e := newExportSpool()
	if e != nil {
		failure(w, e)
		return
	}
	defer spool.Close()
	spool.array = format == "configs.json"
	count := 0
	size := int64(0)
	var singleLabel string
	formats := map[string]bool{}
	for _, x := range entries {
		if chosen != "" && chosen != x.Hash {
			continue
		}
		hash := x.Candidate
		if format == "raw.txt" {
			hash = x.Hash
		}
		b, e := m.s.store.openExportBlob(hash)
		if e != nil {
			http.Error(w, "publication bytes unavailable", 503)
			return
		}
		body, e := io.ReadAll(io.LimitReader(b, 8<<20))
		b.Close()
		if e != nil || egress.Hash(body) != hash {
			http.Error(w, "publication bytes invalid", 503)
			return
		}
		if format != "raw.txt" && !json.Valid(body) {
			http.Error(w, "invalid export structure", 503)
			return
		}
		body, e = renderCountryExport(body, x.ExportCountry)
		if e != nil {
			http.Error(w, "unable to label verified output", http.StatusServiceUnavailable)
			return
		}
		if chosen != "" {
			singleLabel = countryExportLabel(x.ExportCountry)
		}
		size += int64(len(body))
		if size > 256<<20 {
			http.Error(w, "export too large", 503)
			return
		}
		if e = spool.Line(body); e != nil {
			failure(w, e)
			return
		}
		count++
		formats[x.Format] = true
	}
	if e = spool.Rewind(); e != nil {
		failure(w, e)
		return
	}
	info, e := spool.file.Stat()
	if e != nil {
		failure(w, e)
		return
	}
	tx, e := m.s.store.outputTransaction(r.Context())
	if e != nil {
		failure(w, e)
		return
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(r.Context(), "UPDATE egress_settings SET generation=generation WHERE id=1"); e != nil {
		failure(w, e)
		return
	}
	finalEntries, current, e := egressSnapshot(r.Context(), tx)
	if e != nil {
		failure(w, e)
		return
	}
	var deadline int64
	for _, entry := range finalEntries {
		if deadline == 0 || entry.Until < deadline {
			deadline = entry.Until
		}
	}
	if current != generation || deadline <= egress.Now() {
		if attempt < 2 && r.URL.Query().Get("generation") == "" {
			tx.Rollback()
			spool.Close()
			m.exportAttempt(w, r, format, attempt+1, release)
			return
		}
		http.Error(w, "eligibility changed", 409)
		return
	}
	if chosen != "" && nextEgressHash(finalEntries) != chosen {
		if attempt < 2 {
			tx.Rollback()
			spool.Close()
			m.exportAttempt(w, r, format, attempt+1, release)
			return
		}
		http.Error(w, "rotation advanced; retry", http.StatusConflict)
		return
	}

	if chosen != "" && r.Method != http.MethodHead {
		_, e = tx.ExecContext(r.Context(), "INSERT INTO egress_turns VALUES(?,(SELECT coalesce(max(turn),0)+1 FROM egress_turns)) ON CONFLICT(hash) DO UPDATE SET turn=excluded.turn", chosen)
		if e != nil {
			failure(w, e)
			return
		}
	}
	if deadline <= egress.Now() {
		http.Error(w, "eligibility expired", http.StatusServiceUnavailable)
		return
	}
	if e = tx.Commit(); e != nil {
		failure(w, e)
		return
	}
	release()
	// A delayed commit cannot extend a proof to the start of delivery.
	if deadline <= egress.Now() {
		http.Error(w, "eligibility expired", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if format == "configs.json" || format == "next.json" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Content-Disposition", "inline")
	if chosen != "" {
		setSingleExportTitle(w, singleLabel, ".json")
	}
	w.Header().Set("X-Egress-Generation", generation)
	w.Header().Set("X-Country-Policy", "any-observed-country-selected; 24h; GeoIP-estimate")
	w.Header().Set("X-Config-Count", strconv.Itoa(count))
	w.Header().Set("X-Residential-Definition", "verified-ads-profile-split")
	w.Header().Set("X-Egress-Profile-Policy", "any-complete-profile; partial-Ads-coverage-explicit")
	w.Header().Set("X-Egress-Network-Policy", "datacenter-veto; proven-shared-control-flow-reported-separately")
	setEgressScopeHeaders(w.Header(), finalEntries, chosen)
	w.Header().Set("X-Egress-Evidence", "authenticated-Ads-peer-reported; finite TCP scope")
	w.Header().Set("X-Config-Formats", fmt.Sprint(formats))
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("X-Content-SHA256", spool.Hash())
	if r.Method != http.MethodHead {
		spool.WriteTo(w)
	}
}
