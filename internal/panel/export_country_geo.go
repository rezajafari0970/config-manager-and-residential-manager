package panel

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

type exportGeoSource struct {
	Lineage string `json:"lineage"`
	File    string `json:"file"`
	Digest  string `json:"sha256"`
	Release int64  `json:"released_at"`
}

type exportGeoManifest struct {
	Version   string            `json:"version"`
	Providers []exportGeoSource `json:"providers"`
}

func (m exportGeoManifest) valid(now int64) bool {
	if m.Version != "export-country.v1" || len(m.Providers) != 2 || m.Providers[0].Lineage == m.Providers[1].Lineage {
		return false
	}
	for _, p := range m.Providers {
		if p.Lineage != "dbip" && p.Lineage != "iplocate" || len(p.Digest) != 64 || p.File != p.Lineage+"-"+p.Digest+".sqlite" {
			return false
		}
		if _, e := hex.DecodeString(p.Digest); e != nil || p.Release <= 0 || p.Release > now+86400000 || p.Release+egress.CountryDataAge <= now {
			return false
		}
	}
	return true
}

type exportGeoRegistry struct {
	directory  string
	mu         sync.Mutex
	generation string
	cache      map[netip.Addr]string
}

var panelExportGeo atomic.Pointer[exportGeoRegistry]

func init() {
	panelExportGeo.Store(&exportGeoRegistry{directory: "/var/lib/config-repair-export-country"})
}

func (g *exportGeoRegistry) countries(ctx context.Context, ips map[netip.Addr]bool, now int64) (map[netip.Addr]string, error) {
	out := map[netip.Addr]string{}
	if len(ips) == 0 {
		return out, nil
	}
	f, err := os.Open(filepath.Join(g.directory, "manifest.json"))
	if err != nil {
		return out, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	f.Close()
	var manifest exportGeoManifest
	if err != nil || len(data) > 8192 || json.Unmarshal(data, &manifest) != nil || !manifest.valid(now) {
		return out, nil
	}
	gen := string(data)
	g.mu.Lock()
	if g.generation != gen {
		g.generation = gen
		g.cache = make(map[netip.Addr]string)
	}
	missing := make(map[netip.Addr]string)
	for ip := range ips {
		if country, ok := g.cache[ip]; ok {
			out[ip] = country
		} else {
			missing[ip] = ""
		}
	}
	g.mu.Unlock()
	if len(missing) == 0 {
		return out, nil
	}
	// Look up each distinct exit once per immutable dataset. Short-lived handles
	// can safely finish even if the daily publisher switches generations.
	for i, source := range manifest.Providers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		uri := url.URL{Scheme: "file", Path: filepath.Join(g.directory, source.File), RawQuery: "mode=ro&immutable=1"}
		db, err := sql.Open("sqlite", uri.String())
		if err != nil {
			return out, nil
		}
		err = readExportGeoRanges(ctx, db, missing, i == 0)
		db.Close()
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// Transient I/O failures must not populate the negative cache.
			return out, nil
		}
	}
	g.mu.Lock()
	if g.generation == gen {
		if len(g.cache)+len(missing) > 8192 {
			g.cache = make(map[netip.Addr]string)
		}
		for ip, code := range missing {
			if len(g.cache) < 8192 {
				g.cache[ip] = code
			}
		}
	}
	g.mu.Unlock()
	for ip, code := range missing {
		out[ip] = code
	}
	return out, nil
}

func readExportGeoRanges(ctx context.Context, db *sql.DB, results map[netip.Addr]string, first bool) error {
	stmt, err := db.PrepareContext(ctx, "SELECT finish,country FROM ranges WHERE family=? AND start<=? ORDER BY start DESC LIMIT 1")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for ip, previous := range results {
		b := ip.AsSlice()
		family := 6
		if ip.Is4() {
			family = 4
		}
		var finish []byte
		var code string
		err := stmt.QueryRowContext(ctx, family, b).Scan(&finish, &code)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if len(finish) != len(b) || bytes.Compare(finish, b) < 0 || !egress.ValidCountry(code) || !first && code != previous {
			code = ""
		}
		results[ip] = code
	}
	return nil
}
