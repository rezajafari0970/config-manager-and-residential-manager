package panel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
	"net/http"
	"sort"
)

func (s *Store) migrateV27() error {
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var v int
	if e = tx.QueryRow("PRAGMA user_version").Scan(&v); e != nil {
		return e
	}
	if v >= 27 {
		return nil
	}
	_, e = tx.Exec(`
 CREATE TABLE IF NOT EXISTS egress_country_policy(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,allowed TEXT NOT NULL,updated INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS egress_geo_results(hash TEXT PRIMARY KEY REFERENCES egress_jobs(hash) ON DELETE CASCADE,complete INTEGER NOT NULL,status TEXT NOT NULL,checked_at INTEGER NOT NULL,valid_until INTEGER NOT NULL,summary TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS egress_countries(hash TEXT NOT NULL REFERENCES egress_jobs(hash) ON DELETE CASCADE,country TEXT NOT NULL,first_seen INTEGER NOT NULL,last_seen INTEGER NOT NULL,PRIMARY KEY(hash,country));
 CREATE INDEX IF NOT EXISTS egress_country_recent ON egress_countries(hash,last_seen,country);
 CREATE VIEW IF NOT EXISTS egress_geo_eligible AS SELECT e.* FROM egress_eligible e JOIN egress_geo_results g ON g.hash=e.hash WHERE g.complete=1 AND g.valid_until>CAST(unixepoch('subsec')*1000 AS INTEGER) AND EXISTS(SELECT 1 FROM egress_countries c WHERE c.hash=e.hash AND c.last_seen>CAST(unixepoch('subsec')*1000 AS INTEGER)-86400000);
 CREATE VIEW IF NOT EXISTS egress_export_eligible AS SELECT e.* FROM egress_geo_eligible e WHERE NOT EXISTS(SELECT 1 FROM egress_countries c WHERE c.hash=e.hash AND c.last_seen>CAST(unixepoch('subsec')*1000 AS INTEGER)-86400000 AND c.country NOT IN(SELECT value FROM json_each((SELECT allowed FROM egress_country_policy WHERE id=1))));

 UPDATE egress_jobs SET next_run=0 WHERE ever_accepted=1 AND state!='DELETED';
 PRAGMA user_version=27;`)
	if e != nil {
		return e
	}
	var column int
	if e = tx.QueryRow("SELECT count(*) FROM pragma_table_info('egress_jobs') WHERE name='deep_completed'").Scan(&column); e != nil {
		return e
	}
	if column == 0 {
		if _, e = tx.Exec("ALTER TABLE egress_jobs ADD COLUMN deep_completed INTEGER NOT NULL DEFAULT 0"); e != nil {
			return e
		}
	}
	allowed, _ := json.Marshal(egress.CountryCodes())
	if _, e = tx.Exec("INSERT OR IGNORE INTO egress_country_policy VALUES(1,1,?,?)", string(allowed), egress.Now()); e != nil {
		return e
	}
	return tx.Commit()
}

// migrateV29 changes publication matching only. Stored observations, selected
// countries, policy revision, health receipts and queue state remain untouched.
func (s *Store) migrateV29() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version >= 29 {
		return nil
	}
	_, err = tx.Exec(`
 DROP VIEW egress_export_eligible;
 CREATE VIEW egress_export_eligible AS
 SELECT e.* FROM egress_geo_eligible e
 WHERE EXISTS (
   SELECT 1 FROM egress_countries c
   WHERE c.hash=e.hash
     AND c.last_seen>CAST(unixepoch('subsec')*1000 AS INTEGER)-86400000
     AND c.country IN (
       SELECT value FROM json_each((SELECT allowed FROM egress_country_policy WHERE id=1))
     )
 );
 PRAGMA user_version=29;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func saveEgressCountries(ctx context.Context, tx *sql.Tx, hash string, r egress.Report, d egress.Decision, now int64) error {
	g := egress.Countries(r, d, now)

	// Preserve the profile key through temporary uncertainty; a successful
	// change of qualified profile cannot reuse the former profile's countries.
	var previous string
	err := tx.QueryRowContext(ctx, "SELECT coalesce(json_extract(summary,'$.profile_key'),'') FROM egress_geo_results WHERE hash=?", hash).Scan(&previous)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if d.Eligible && g.ProfileKey != "" && previous != g.ProfileKey {
		if _, err = tx.ExecContext(ctx, "DELETE FROM egress_countries WHERE hash=?", hash); err != nil {
			return err
		}
	} else if !d.Eligible || !g.Complete {
		g.ProfileKey = previous
	}

	b, _ := json.Marshal(g)
	if _, e := tx.ExecContext(ctx, `INSERT INTO egress_geo_results VALUES(?,?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET complete=excluded.complete,status=excluded.status,checked_at=excluded.checked_at,valid_until=excluded.valid_until,summary=excluded.summary`, hash, g.Complete, g.Status, now, g.ValidUntil, string(b)); e != nil {
		return e
	}
	for _, country := range g.Countries {
		if _, e := tx.ExecContext(ctx, `INSERT INTO egress_countries VALUES(?,?,?,?) ON CONFLICT(hash,country) DO UPDATE SET last_seen=excluded.last_seen`, hash, country, now, now); e != nil {
			return e
		}
	}
	_, e := tx.ExecContext(ctx, "DELETE FROM egress_countries WHERE hash=? AND last_seen<=?", hash, now-egress.CountryWindow)
	return e
}

type countryPolicy struct {
	Revision  int64    `json:"revision"`
	Countries []string `json:"countries"`
}

func (m egressModule) countries(w http.ResponseWriter, r *http.Request) {
	var b countryPolicy
	if decode(r, &b) != nil || len(b.Countries) > 250 {
		failure(w, ErrInvalid)
		return
	}
	seen := map[string]bool{}
	for _, c := range b.Countries {
		if !egress.ValidCountry(c) || seen[c] {
			failure(w, ErrInvalid)
			return
		}
		seen[c] = true
	}
	sort.Strings(b.Countries)
	if b.Countries == nil {
		b.Countries = []string{}
	}
	raw, _ := json.Marshal(b.Countries)
	tx, e := m.s.store.db.BeginTx(r.Context(), nil)
	if e != nil {
		failure(w, e)
		return
	}
	defer tx.Rollback()
	result, e := tx.ExecContext(r.Context(), "UPDATE egress_country_policy SET allowed=?,revision=revision+1,updated=? WHERE id=1 AND revision=?", string(raw), egress.Now(), b.Revision)
	if e != nil {
		failure(w, e)
		return
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		failure(w, ErrConflict)
		return
	}
	info, e := countryState(r.Context(), tx)
	if e != nil {
		failure(w, e)
		return
	}
	if e = tx.Commit(); e != nil {
		failure(w, e)
		return
	}
	b.Revision++
	respond(w, 200, map[string]any{"revision": b.Revision, "countries": b.Countries, "published": info["published"], "country": info, "saved_at": egress.Now()})

}

type countryTotals struct {
	eligible, known, published int
}

func countryState(ctx context.Context, q databaseQuery) (map[string]any, error) {
	var totals countryTotals
	if err := q.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM egress_network_eligible),(SELECT count(*) FROM egress_geo_eligible),(SELECT count(*) FROM egress_export_eligible)").Scan(&totals.eligible, &totals.known, &totals.published); err != nil {
		return nil, err
	}
	return countryStateWithTotals(ctx, q, totals)
}

// The aggregate response has already counted each identity at these three
// gates in its read transaction. Standalone policy reads obtain their own totals.
func countryStateWithTotals(ctx context.Context, q databaseQuery, totals countryTotals) (map[string]any, error) {
	var p countryPolicy
	var raw string
	if e := q.QueryRowContext(ctx, "SELECT revision,allowed FROM egress_country_policy WHERE id=1").Scan(&p.Revision, &raw); e != nil {
		return nil, e
	}
	if e := json.Unmarshal([]byte(raw), &p.Countries); e != nil {
		return nil, e
	}
	// The stored representation of no selected countries is an empty array.
	// JSON null and unsupported codes must not turn damaged policy into a
	// plausible publication count of zero.
	if p.Countries == nil {
		return nil, errors.New("missing residential country selection")
	}
	for _, c := range p.Countries {
		if !egress.ValidCountry(c) {
			return nil, errors.New("invalid stored residential country selection")
		}
	}
	// Each (hash,country) pair is unique. Count a multi-country identity once,
	// on its first country, while aggregating the same eligible observations.
	counts := map[string]int{}
	var shared int
	rows, e := q.QueryContext(ctx, `SELECT country,count(*),sum(countries>1 AND country=first_country)
 FROM (SELECT c.country, count(*) OVER each_hash AS countries, min(c.country) OVER each_hash AS first_country
 FROM egress_geo_eligible g CROSS JOIN egress_countries c ON c.hash=g.hash
 WHERE c.last_seen>? WINDOW each_hash AS (PARTITION BY g.hash)) GROUP BY country`, readStamp(ctx)-egress.CountryWindow)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		var n, multiple int
		if e = rows.Scan(&c, &n, &multiple); e != nil {
			return nil, e
		}
		counts[c] = n
		shared += multiple
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return map[string]any{"policy": p, "match_mode": "any", "codes": egress.CountryCodes(), "counts": counts, "known": totals.known, "shared": shared, "published": totals.published, "unknown": totals.eligible - totals.known, "window_ms": egress.CountryWindow}, nil
}
