package panel

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/collect"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func (s *Store) migrateV4() error {
	var v int
	if e := s.db.QueryRow("PRAGMA user_version").Scan(&v); e != nil {
		return e
	}
	if v >= 4 {
		return nil
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	_, e = tx.Exec(`CREATE TABLE repairs(raw_hash TEXT PRIMARY KEY,candidate_hash TEXT NOT NULL,size INTEGER NOT NULL,status TEXT NOT NULL,report TEXT NOT NULL,version TEXT NOT NULL);
 CREATE INDEX repairs_candidate ON repairs(candidate_hash);
 CREATE INDEX memberships_raw_hash ON memberships(raw_hash);
 UPDATE sources SET etag='',modified='',next_run=0;
 PRAGMA user_version=4;`)
	if e != nil {
		return e
	}
	return tx.Commit()
}
func saveRepairs(ctx context.Context, tx *sql.Tx, items []collect.Item) error {
	args := make([]any, 0, 6*len(items))
	for _, item := range items {
		if item.Repair.Version == "" {
			continue
		}
		report, err := json.Marshal(item.Repair)
		if err != nil {
			return err
		}
		args = append(args, item.Hash, item.Candidate.Hash, item.Candidate.Size, item.Repair.Status, string(report), item.Repair.Version)
	}
	if len(args) == 0 {
		return nil
	}
	values := strings.TrimSuffix(strings.Repeat("(?,?,?,?,?,?),", len(args)/6), ",")
	_, err := tx.ExecContext(ctx, `INSERT INTO repairs VALUES `+values+` ON CONFLICT(raw_hash) DO UPDATE SET candidate_hash=excluded.candidate_hash,size=excluded.size,status=excluded.status,report=excluded.report,version=excluded.version
 WHERE repairs.candidate_hash IS NOT excluded.candidate_hash
 OR repairs.size IS NOT excluded.size OR repairs.status IS NOT excluded.status
 OR repairs.report IS NOT excluded.report OR repairs.version IS NOT excluded.version`, args...)
	return err
}

// A derived file lives only while its exact original span is still referenced.
const repairReferences = `EXISTS(SELECT 1 FROM memberships WHERE raw_hash=repairs.raw_hash UNION ALL SELECT 1 FROM staged WHERE hash=repairs.raw_hash)`

type RepairSummary struct {
	Outputs map[string]string         `json:"outputs"`
	Sources map[string]map[string]int `json:"sources"`
	Counts  map[string]int            `json:"counts"`
}

func (s *Store) RepairSummary(ctx context.Context, outputs []Artifact) (RepairSummary, error) {
	result := RepairSummary{Outputs: map[string]string{}, Sources: map[string]map[string]int{}, Counts: map[string]int{}}
	// Bound output metadata by the current UI page; do not expose raw data in state.
	for _, a := range outputs {
		var status string
		e := s.read(ctx).QueryRowContext(ctx, "SELECT status FROM repairs WHERE raw_hash=?", a.Hash).Scan(&status)
		if e == sql.ErrNoRows {
			continue
		}
		if e != nil {
			return result, e
		}
		result.Outputs[a.Hash] = status
	}
	rows, e := s.read(ctx).QueryContext(ctx, `SELECT m.source_id,r.status,count(*) FROM memberships m JOIN artifacts a ON a.id=m.artifact_id JOIN repairs r ON r.raw_hash=m.raw_hash WHERE a.expires>? GROUP BY m.source_id,r.status`, readStamp(ctx))
	if e != nil {
		return result, e
	}
	for rows.Next() {
		var id, status string
		var n int
		if e = rows.Scan(&id, &status, &n); e != nil {
			rows.Close()
			return result, e
		}
		if result.Sources[id] == nil {
			result.Sources[id] = map[string]int{}
		}
		result.Sources[id][status] = n
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return result, e
	}
	rows, e = s.read(ctx).QueryContext(ctx, `SELECT r.status,count(*)`+representativeJoin+`JOIN repairs r ON r.raw_hash=m.raw_hash WHERE a.expires>? GROUP BY r.status`, readStamp(ctx))
	if e != nil {
		return result, e
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var n int
		if e = rows.Scan(&status, &n); e != nil {
			return result, e
		}
		result.Counts[status] = n
	}
	return result, rows.Err()
}
func (s *Server) repairReport(w http.ResponseWriter, r *http.Request) {
	a, e := s.store.Output(r.Context(), r.PathValue("id"))
	if e != nil {
		failure(w, e)
		return
	}
	var report string
	e = s.store.db.QueryRowContext(r.Context(), "SELECT report FROM repairs WHERE raw_hash=?", a.Hash).Scan(&report)
	if e != nil {
		failure(w, ErrNotFound)
		return
	}
	var d repair.Diagnostic
	if json.Unmarshal([]byte(report), &d) != nil {
		failure(w, ErrInvalid)
		return
	}
	respond(w, 200, d)
}
func (s *Server) repaired(w http.ResponseWriter, r *http.Request) {
	a, e := s.store.Output(r.Context(), r.PathValue("id"))
	if e != nil {
		failure(w, e)
		return
	}
	if a.Disabled {
		respond(w, 409, map[string]string{"error": "این کانفیگ غیرفعال است."})
		return
	}
	// The structural repair may have different bytes from the candidate that
	// passed the worker. Publish the actual tested candidate for this identity.
	rows, err := querySourceIdentityConversions(r.Context(), s.store.reader(), "", a.ID, 0, true)
	if err != nil {
		failure(w, err)
		return
	}
	if len(rows) != 1 || !rows[0].Healthy(readStamp(r.Context())) {
		failure(w, ErrNotFound)
		return
	}
	var repaired bool
	err = s.store.reader().QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM repairs WHERE raw_hash=? AND status='repaired')", rows[0].Hash).Scan(&repaired)
	if err != nil {
		failure(w, err)
		return
	}
	if !repaired {
		failure(w, ErrNotFound)
		return
	}
	verified := r.Clone(r.Context())
	query := verified.URL.Query()
	query.Set("source", "")
	query.Set("id", a.ID)
	query.Set("engine", rows[0].Engine)
	query.Set("single", "1")
	verified.URL.RawQuery = query.Encode()
	s.preparedExport(w, verified)
}
