package panel

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Conversion struct {
	NativeProfileURL string `json:"native_profile_url,omitempty"`
	ExportName       string `json:"export_name,omitempty"`
	Prepared         bool   `json:"prepared"`
	Engine           string `json:"engine"`
	PreparationCode  string `json:"preparation_code"`
	NextRetry        int64  `json:"next_retry"`
	Family           string `json:"family"`
	Current          bool   `json:"current"`
	ID               string `json:"id"`
	Hash             string `json:"hash"`
	Kind             string `json:"kind"`
	CandidateHash    string `json:"candidate_hash"`
	State            string `json:"state"`
	Code             string `json:"code"`
	Core             string `json:"core"`
	Connection       string `json:"connection"`
	Tested           int64  `json:"tested"`
	Expires          int64  `json:"expires"`
	ValidUntil       int64  `json:"valid_until"`
	Available        bool   `json:"available"`
}

// Pick one conversion per canonical source identity. A candidate's connection
// evidence belongs only to its exact bytes; changed bytes require a fresh test.
const conversionQuery = `WITH choices AS (
 SELECT coalesce(json_extract(e.metadata,'$.family'),m.kind) AS family,coalesce(r.version='` + convert.Version + `',0) AS current,a.id,m.raw_hash,m.kind,a.expires,
 CASE WHEN j.state='running' AND (j.token='' OR j.lease_until<=?) THEN 'queued' ELSE j.state END AS state,
 coalesce(p.candidate_hash!='' AND p.version='` + convert.Version + `',0) AS prepared,coalesce(p.engine,json_extract(e.metadata,'$.engine'),'xray') AS engine,coalesce(p.code,'') AS preparation_code,j.next_run,r.candidate_hash,r.code,r.core,r.connection,r.tested,r.valid_until,
 (coalesce(json_extract(e.metadata,'$.engine'),'xray')='xray' AND r.core='passed' AND r.candidate_hash!='' AND r.version=? AND (r.connection='passed' AND r.valid_until>?)) AS available,
 row_number() OVER(PARTITION BY a.id ORDER BY (r.core='passed' AND r.version=? AND (r.connection='passed' AND r.valid_until>?)) DESC,(r.connection='passed') DESC,r.tested DESC,m.raw_hash) AS choice
 FROM memberships m JOIN artifacts a ON a.id=m.artifact_id JOIN sources s ON s.id=m.source_id
 LEFT JOIN conversion_jobs j ON j.hash=m.raw_hash LEFT JOIN conversion_results r ON r.hash=m.raw_hash LEFT JOIN conversion_evidence e ON e.hash=m.raw_hash LEFT JOIN template_preparations p ON p.hash=m.raw_hash
 WHERE a.expires>? AND s.enabled=1 AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.expires>?)` + inputOutputGate + `/* source filter */)
 SELECT family,current,id,raw_hash,kind,expires,coalesce(state,'queued'),coalesce(candidate_hash,''),coalesce(code,''),coalesce(core,'not_run'),coalesce(connection,'not_run'),coalesce(tested,0),coalesce(valid_until,0),coalesce(available,0),prepared,engine,preparation_code,coalesce(next_run,0) FROM choices WHERE choice=1`

// The small revalidation batch includes every current raw alias before
// ranking and every owner alias that can exclude one of its identities.
const exportIdentityScope = `WITH ident(id) AS MATERIALIZED (SELECT value FROM json_each(?)),
relevant(hash) AS MATERIALIZED (
 SELECT m.raw_hash FROM ident x CROSS JOIN memberships m ON m.artifact_id=x.id
 UNION SELECT o.hash FROM ident x CROSS JOIN egress_owners o ON o.identity=x.id
),` + conversionScopedExclusions + `, choices AS`

// Freeze lease activity, proof expiry and visibility to the same read clock
// for both the identity list and its per-source summary.
func conversionQueryArgs(now int64) []any {
	return []any{now, convert.Version, now, convert.Version, now, now, now}
}

type conversionQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *Store) Conversions(ctx context.Context, page int, all bool) ([]Conversion, error) {
	return queryConversions(ctx, s.reader(), page, all)
}

func queryConversions(ctx context.Context, db conversionQuerier, page int, all bool) ([]Conversion, error) {
	return querySourceConversions(ctx, db, "", page, all)
}

func querySourceConversions(ctx context.Context, db conversionQuerier, source string, page int, all bool) ([]Conversion, error) {
	return querySourceIdentityConversions(ctx, db, source, "", page, all)
}

func querySourceIdentityConversions(ctx context.Context, db conversionQuerier, source, identity string, page int, all bool) ([]Conversion, error) {
	var ids []string
	if identity != "" {
		ids = []string{identity}
	}
	return queryScopedConversions(ctx, db, source, ids, "", page, all, false)
}

func querySourceCandidateConversions(ctx context.Context, db conversionQuerier, source, candidate string) ([]Conversion, error) {
	return queryScopedConversions(ctx, db, source, nil, candidate, 0, true, false)
}

func queryScopedConversions(ctx context.Context, db conversionQuerier, source string, identities []string, candidate string, page int, all, healthyOnly bool) ([]Conversion, error) {
	now := readStamp(ctx)
	q := conversionQuery
	args := conversionQueryArgs(now)
	filter := ""
	if source != "" {
		filter += " AND m.source_id=?"
		args = append(args, source)
	}
	// Restrict by the partition key, never the candidate hash: all raw aliases
	// of this identity must still participate in the exact same winner ranking.
	if len(identities) > 0 {
		list, err := json.Marshal(identities)
		if err != nil {
			return nil, err
		}
		if len(identities) <= 64 {
			q = strings.Replace(q, "WITH choices AS", exportIdentityScope, 1)
			q = strings.Replace(q, inputOutputGate, " AND m.raw_hash NOT IN (SELECT hash FROM blocked) AND a.id NOT IN (SELECT id FROM blocked_id) ", 1)
			filter += " AND m.artifact_id IN (SELECT id FROM ident)"
			args = append([]any{string(list)}, args...)
		} else {
			filter += " AND m.artifact_id IN (SELECT value FROM json_each(?))"
			args = append(args, string(list))
		}
	} else if healthyOnly {
		// Rank every alias of each potentially healthy identity. The final
		// predicate below still applies to the winner of the full partition.
		filter += " AND m.artifact_id IN (SELECT member.artifact_id FROM conversion_results result JOIN memberships member ON member.raw_hash=result.hash WHERE result.core='passed' AND result.connection='passed' AND result.version=? AND result.valid_until>?)"
		args = append(args, convert.Version, now)
	}
	// Restrict whole identity partitions using the indexed candidate lookup.
	// Filtering raw aliases before ranking would incorrectly promote stale bytes.
	if candidate != "" {
		filter += " AND a.id IN (SELECT cm.artifact_id FROM conversion_results cr JOIN memberships cm ON cm.raw_hash=cr.hash WHERE cr.candidate_hash=?)"
		args = append(args, candidate)
		q = strings.Replace(q, "WHERE choice=1", "WHERE choice=1 AND candidate_hash=?", 1)
	}
	q = strings.Replace(q, "/* source filter */", filter, 1)
	if candidate != "" {
		args = append(args, candidate)
	}
	if healthyOnly {
		q += " AND current=1 AND core='passed' AND connection='passed' AND valid_until>? AND length(candidate_hash)=64 AND candidate_hash NOT GLOB '*[^0-9a-f]*'"
		args = append(args, now)
	}
	q += " ORDER BY id"
	if !all {
		q += " LIMIT 100 OFFSET ?"
		args = append(args, max(0, page)*100)
	}
	rows, e := db.QueryContext(ctx, q, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Conversion{}
	for rows.Next() {
		var c Conversion
		if e = rows.Scan(&c.Family, &c.Current, &c.ID, &c.Hash, &c.Kind, &c.Expires, &c.State, &c.CandidateHash, &c.Code, &c.Core, &c.Connection, &c.Tested, &c.ValidUntil, &c.Available, &c.Prepared, &c.Engine, &c.PreparationCode, &c.NextRetry); e != nil {
			return nil, e
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
func (s *Store) conversionBytes(c Conversion) ([]byte, error) {
	if !c.Available || !validDigest(c.CandidateHash) {
		return nil, ErrNotFound
	}
	body, e := s.openExportBlob(c.CandidateHash)
	if e != nil {
		return nil, e
	}
	defer body.Close()
	b, e := io.ReadAll(io.LimitReader(body, repair.MaxBytes+1))
	if e != nil {
		return nil, e
	}
	var compact bytes.Buffer
	if len(b) > repair.MaxBytes || repair.Digest(b) != c.CandidateHash || json.Compact(&compact, b) != nil || !bytes.HasPrefix(b, []byte("{")) || !bytes.Equal(b, compact.Bytes()) {
		return nil, ErrInvalid
	}
	return b, nil
}

type conversionModule struct{ s *Server }

func (m conversionModule) Register(mux *http.ServeMux) {
	s := m.s
	mux.HandleFunc("GET /api/prepared/export", s.preparedExport)
	mux.HandleFunc("GET /subscription/native/{token}/{id}/profile.json", s.nativeProfile)
	mux.HandleFunc("GET /api/conversion/families", func(w http.ResponseWriter, r *http.Request) {
		entries, e := s.store.Conversions(r.Context(), 0, true)
		if e != nil {
			failure(w, e)
			return
		}
		type family struct {
			Name       string `json:"family"`
			Total      int    `json:"total"`
			Accepted   int    `json:"accepted"`
			Rejected   int    `json:"rejected"`
			Connected  int    `json:"connected"`
			Pending    int    `json:"pending"`
			Unresolved int    `json:"unresolved"`
		}
		counts := map[string]*family{}
		now := time.Now().UnixMilli()
		for _, entry := range entries {
			name := entry.Family
			if name == "" {
				name = entry.Kind
			}
			f := counts[name]
			if f == nil {
				f = &family{Name: name}
				counts[name] = f
			}
			f.Total++
			if !entry.Current {
				f.Pending++
				continue
			}
			switch entry.Core {
			case "passed":
				f.Accepted++
			case "failed":
				f.Rejected++
			default:
				if entry.State == "queued" || entry.State == "running" {
					f.Pending++
				} else {
					f.Unresolved++
				}
			}
			if entry.Connection == "passed" && entry.ValidUntil > now {
				f.Connected++
			}
		}
		respond(w, 200, map[string]any{"version": convert.Version, "families": counts, "android_apk": "not_run", "sample_success_is_not_family_health": true})
	})
	mux.HandleFunc("GET /api/conversion/evidence/{hash}", func(w http.ResponseWriter, r *http.Request) {
		if !validDigest(r.PathValue("hash")) {
			failure(w, ErrInvalid)
			return
		}
		var metadata string
		if e := s.store.reader().QueryRowContext(r.Context(), `SELECT json_set(e.metadata,'$.record_tested',r.tested) FROM conversion_evidence e JOIN conversion_results r ON r.hash=e.hash WHERE e.hash=? AND json_extract(e.metadata,'$.raw_sha256')=r.hash AND json_extract(e.metadata,'$.candidate_sha256')=r.candidate_hash AND json_extract(e.metadata,'$.runtime_sha256')=r.runtime_hash AND json_extract(e.metadata,'$.pipeline')=r.version`, r.PathValue("hash")).Scan(&metadata); e != nil {
			failure(w, ErrNotFound)
			return
		}
		respond(w, 200, json.RawMessage(metadata))
	})
	mux.HandleFunc("GET /api/conversion/settings", func(w http.ResponseWriter, r *http.Request) {
		settings, e := s.store.ProbeSettings(r.Context())
		if e != nil {
			failure(w, e)
			return
		}
		worker, e := s.store.ProbeWorker(r.Context())
		if e != nil {
			failure(w, e)
			return
		}
		if time.Now().UnixMilli()-worker.Heartbeat > 30000 {
			worker.Status = "offline"
		}
		respond(w, 200, map[string]any{"settings": settings, "worker": worker})
	})
	mux.HandleFunc("GET /api/conversions", func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		source := r.URL.Query().Get("source")
		name, e := s.store.exportSourceName(r.Context(), source)
		if e != nil {
			failure(w, e)
			return
		}
		entries, e := s.store.panelConversionPage(r.Context(), source, page, r.URL.Query().Get("healthy") == "1")
		if e != nil {
			failure(w, e)
			return
		}
		settings, e := s.store.ProbeSettings(r.Context())
		if e != nil {
			failure(w, e)
			return
		}
		worker, e := s.store.ProbeWorker(r.Context())
		if e != nil {
			failure(w, e)
			return
		}
		if time.Now().UnixMilli()-worker.Heartbeat > 30000 {
			worker.Status = "offline"
		}
		for i := range entries {
			row := &entries[i]
			if row.Engine == "sing-box" && row.ExportName != "" {
				row.NativeProfileURL = s.nativeProfileURL(source, row.ID)
			}
		}
		respond(w, 200, map[string]any{"entries": entries, "settings": settings, "worker": worker, "source": source, "source_name": name, "export_url": s.exportURL(source, false), "single_export_url": s.exportURL(source, true), "version": convert.Version, "android_import": "not_run"})
	})
	mux.HandleFunc("POST /api/conversion/settings", func(w http.ResponseWriter, r *http.Request) {
		var v probe.Settings
		if e := decode(r, &v); e != nil {
			failure(w, e)
			return
		}
		if e := s.store.SaveProbeSettings(r.Context(), v); e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, true)
	})
	mux.HandleFunc("GET /output/json/{id}", func(w http.ResponseWriter, r *http.Request) {
		source := r.URL.Query().Get("source")
		if _, e := s.store.exportSourceName(r.Context(), source); e != nil {
			failure(w, e)
			return
		}
		scope := rawScope{source: source, id: r.PathValue("id")}
		rows, e := s.store.verifiedRawEntries(r.Context(), s.store.reader(), scope)
		if e != nil {
			failure(w, e)
			return
		}
		for _, entry := range rows {
			c := entry.Conversion
			if !c.Available {
				continue
			}
			b, e := s.store.conversionBytes(c)
			if e != nil {
				_ = s.store.retryConversionBlob(r.Context(), c)
				failure(w, ErrNotFound)
				return
			}
			b, err := renderCountryExport(b, entry.ExportCountry)
			if err != nil {
				failure(w, err)
				return
			}
			current, err := s.store.verifiedSnapshotCurrent(r.Context(), scope, []networkEntry{entry})
			if err != nil {
				failure(w, err)
				return
			}
			if !current {
				failure(w, ErrNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			setSingleExportTitle(w, countryExportLabel(entry.ExportCountry), ".json")
			w.Header().Set("X-Content-SHA256", repair.Digest(b))
			w.Header().Set("X-Candidate-SHA256", c.CandidateHash)
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("GET /subscription/{token}/configs.jsonl", s.jsonLines)
	mux.HandleFunc("GET /subscription/{token}/configs.json", s.jsonLines)
}
func (s *Server) jsonLines(w http.ResponseWriter, r *http.Request) {
	mode := "template-jsonl-v1"
	if strings.HasSuffix(r.URL.Path, "/configs.json") {
		mode = "template-array-v1"
	}
	if !equal(r.PathValue("token"), s.store.digest("subscription", mode)) {
		http.NotFound(w, r)
		return
	}
	s.writeJSONLines(w, r, "")
}

func (s *Server) writeJSONLines(w http.ResponseWriter, r *http.Request, source string) {
	for range 2 {
		if s.tryWriteJSONLines(w, r, source) || r.Context().Err() != nil {
			return
		}
	}
	w.Header().Set("Retry-After", "1")
	failure(w, ErrConflict)
}

// A source withdrawal during blob reads invalidates the entire prepared body.
// Rebuild once from a fresh snapshot before asking subscription clients to retry.
func (s *Server) tryWriteJSONLines(w http.ResponseWriter, r *http.Request, source string) bool {
	ctx, done, e := s.store.readSnapshot(r.Context())
	if e != nil {
		failure(w, e)
		return true
	}
	rows, e := s.store.verifiedRawEntries(ctx, s.store.read(ctx), rawScope{source: source})
	done()
	if e != nil {
		failure(w, e)
		return true
	}
	// Prepare complete validated lines before headers with bounded working RAM.
	out, e := newExportSpool()
	if e != nil {
		failure(w, e)
		return true
	}
	defer out.Close()
	out.array = strings.HasSuffix(r.URL.Path, "/configs.json")
	var delivered []networkEntry
	for _, entry := range rows {
		c := entry.Conversion
		if r.Context().Err() != nil {
			return true
		}
		if !c.Available {
			continue
		}
		b, e := s.store.conversionBytes(c)
		if e != nil {
			_ = s.store.retryConversionBlob(r.Context(), c)
			continue
		}
		b, e = renderCountryExport(b, entry.ExportCountry)
		if e != nil {
			failure(w, e)
			return true
		}
		if e = out.Line(b); e != nil {
			failure(w, e)
			return true
		}
		delivered = append(delivered, entry)
	}
	current, e := s.store.verifiedSnapshotCurrent(r.Context(), rawScope{source: source}, delivered)
	if e != nil {
		failure(w, e)
		return true
	}
	if !current {
		return false
	}
	if e = out.Rewind(); e != nil {
		failure(w, e)
		return true
	}
	// Keep JSONL bytes intact while letting browsers render the export as text.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if out.array {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.Header().Set("Content-Disposition", "inline")
	w.Header().Set("X-Config-Count", strconv.Itoa(len(delivered)))
	w.Header().Set("X-Content-SHA256", out.Hash())
	w.Header().Set("X-Android-Import", "not-run")
	w.Header().Set("X-Verification-Scope", "exact-target-core; https-dns-tcp-udp-verified; android-not-run")
	_, _ = out.WriteTo(w)
	return true
}

// This handler is served ONLY on a protected Unix socket, never public TCP.
func (s *Store) PrivateProbeHandler() http.Handler {
	mux := http.NewServeMux()
	s.registerPrivateEgress(mux)
	mux.HandleFunc("POST /claim", func(w http.ResponseWriter, r *http.Request) {
		j, e := s.ClaimProbe(r.Context())
		if e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, j)
	})
	mux.HandleFunc("POST /renew", func(w http.ResponseWriter, r *http.Request) {
		var j probe.Job
		if e := decode(r, &j); e != nil {
			failure(w, e)
			return
		}
		if e := s.RenewProbe(r.Context(), j); e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, true)
	})
	mux.HandleFunc("POST /complete", func(w http.ResponseWriter, r *http.Request) {
		var v probe.Result
		if e := decode(r, &v); e != nil {
			failure(w, e)
			return
		}
		if e := s.CompleteProbe(r.Context(), v); e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, true)
	})
	mux.HandleFunc("POST /status", func(w http.ResponseWriter, r *http.Request) {
		var v probe.WorkerStatus
		if e := decode(r, &v); e != nil {
			failure(w, e)
			return
		}
		if e := s.SetProbeWorker(r.Context(), v); e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, true)
	})
	// Claims acquire the shared claim slot before writer admission, and egress
	// ranks on its WAL reader first. Egress completion bounds request decoding
	// before acquiring its own transaction admission. Match the pattern so an
	// equivalent escaped route cannot acquire the writer admission twice.
	other := s.admitWorker(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		if pattern == "POST /claim" || pattern == "POST /egress/claim" || pattern == "POST /egress/ready" || pattern == "POST /egress/complete" {
			mux.ServeHTTP(w, r)
			return
		}
		other.ServeHTTP(w, r)
	})
}

// A source/expiry/GC change between list and blob open must not break every
// other exported config. Requeue only the exact still-current broken result;
// a newer worker result must not be invalidated by this stale snapshot.
func (s *Store) retryConversionBlob(ctx context.Context, c Conversion) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	res, e := tx.ExecContext(ctx, `UPDATE conversion_results SET candidate_hash='',candidate_size=0,core='blocked',connection='not_run',valid_until=0,code='candidate_blob_unavailable' WHERE hash=? AND candidate_hash=? AND EXISTS(SELECT 1 FROM conversion_inputs i WHERE i.hash=conversion_results.hash)`, c.Hash, c.CandidateHash)
	if e != nil {
		return e
	}
	n, e := res.RowsAffected()
	if e != nil {
		return e
	}
	if n > 0 {
		if _, e = tx.ExecContext(ctx, "UPDATE conversion_jobs SET state='queued',next_run=0,token='',lease_until=0 WHERE hash=?", c.Hash); e != nil {
			return e
		}
	}
	return tx.Commit()
}
