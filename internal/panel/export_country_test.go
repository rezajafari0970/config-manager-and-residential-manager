package panel

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func makeExportGeo(t *testing.T, directory string, perProvider []map[string]string, released int64) *exportGeoRegistry {
	t.Helper()
	manifest := exportGeoManifest{Version: "export-country.v1"}
	for i, lineage := range []string{"dbip", "iplocate"} {
		temp := filepath.Join(directory, lineage+".tmp")
		db, err := sql.Open("sqlite", temp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("CREATE TABLE ranges(family INTEGER,start BLOB,finish BLOB,country TEXT, PRIMARY KEY(family,start)) WITHOUT ROWID"); err != nil {
			t.Fatal(err)
		}
		for text, code := range perProvider[i] {
			ip := netip.MustParseAddr(text)
			family := 6
			if ip.Is4() {
				family = 4
			}
			if _, err := db.Exec("INSERT INTO ranges VALUES(?,?,?,?)", family, ip.AsSlice(), ip.AsSlice(), code); err != nil {
				t.Fatal(err)
			}
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(temp)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(raw)
		digest := hex.EncodeToString(hash[:])
		file := lineage + "-" + digest + ".sqlite"
		if err := os.Rename(temp, filepath.Join(directory, file)); err != nil {
			t.Fatal(err)
		}
		manifest.Providers = append(manifest.Providers, exportGeoSource{Lineage: lineage, File: file, Digest: digest, Release: released})
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return &exportGeoRegistry{directory: directory}
}

func testExportGeo(t *testing.T, ranges map[string]string) {
	t.Helper()
	geo := makeExportGeo(t, t.TempDir(), []map[string]string{ranges, ranges}, time.Now().UnixMilli())
	saved := panelExportGeo.Swap(geo)
	t.Cleanup(func() { panelExportGeo.Store(saved) })
}

func TestExportGeoConsensusRangeGapExpiryAndRefresh(t *testing.T) {
	now := time.Now().UnixMilli()
	a := map[string]string{"8.8.8.8": "US", "1.1.1.1": "DE", "2001:4860:4860::8888": "DE"}
	b := map[string]string{"8.8.8.8": "US", "1.1.1.1": "NL", "2001:4860:4860::8888": "DE"}
	dir := t.TempDir()
	geo := makeExportGeo(t, dir, []map[string]string{a, b}, now)
	check := func(stamp int64, ip, want string) {
		t.Helper()
		addr := netip.MustParseAddr(ip)
		got, err := geo.countries(context.Background(), map[netip.Addr]bool{addr: true}, stamp)
		if err != nil || got[addr] != want {
			t.Fatalf("%s: got %q err=%v, want %q", ip, got[addr], err, want)
		}
	}
	check(now, "8.8.8.8", "US")
	check(now, "8.8.8.9", "")
	check(now, "1.1.1.1", "")
	check(now, "2001:4860:4860::8888", "DE")
	check(now+46*86400000, "8.8.8.8", "")
	a["8.8.8.8"] = "JP"
	b["8.8.8.8"] = "JP"
	makeExportGeo(t, dir, []map[string]string{a, b}, now)
	check(now, "8.8.8.8", "JP")
}

func TestWitnessedExportCountry(t *testing.T) {
	countries := map[netip.Addr]string{netip.MustParseAddr("8.8.8.8"): "US", netip.MustParseAddr("1.1.1.1"): "AU"}
	rows := []networkclass.ExitObservation{{Provider: "ipify", IP: "8.8.8.8"}, {Provider: "amazon", IP: "8.8.8.8"}, {Provider: "ipify", IP: "1.1.1.1", Wave: 1}, {Provider: "ifconfig", IP: "1.1.1.1", Wave: 1}}
	for _, tc := range []struct {
		n    int
		want string
	}{{0, ""}, {1, ""}, {2, "US"}, {3, ""}, {4, exportCountryMultiple}} {
		if got := witnessedExportCountry(rows[:tc.n], countries); got != tc.want {
			t.Fatalf("first %d: got %s, want %s", tc.n, got, tc.want)
		}
	}
}

func TestExportCountryScope(t *testing.T) {
	rows := []networkclass.ExitObservation{{Provider: "ipify", IP: "8.8.8.8"}, {Provider: "amazon", IP: "8.8.8.8"}, {Provider: "ipify", IP: "2606:4700::1111", Wave: 1}, {Provider: "ifconfig", IP: "2606:4700::1111", Wave: 1}}
	origins := `[{"ip":"8.8.8.8","prefix":"8.8.8.0/24","asns":[16509]},{"ip":"2606:4700::1111","prefix":"2606:4700::/32","asns":[13335]}]`
	labels := `["amazon","cloudflare-exit"]`
	for _, tc := range []struct {
		scope  exportCountryScope
		status string
		want   string
	}{{exportCountryScope{datacenter: "amazon"}, "multi", "8.8.8.8"}, {exportCountryScope{ipv6: true}, "multi", "2606:4700::1111"}, {exportCountryScope{datacenter: "cloudflare-exit"}, "pending", ""}, {exportCountryScope{datacenter: "hetzner"}, "multi", ""}} {
		got := tc.scope.observations(rows, origins, labels, tc.status, true)
		if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 2 || got[0].IP != tc.want || got[1].IP != tc.want) {
			t.Fatalf("scope %+v: %#v", tc, got)
		}
	}
}

func TestExportExitCountryBoundToReceiptAndValidity(t *testing.T) {
	testExportGeo(t, map[string]string{"5.9.1.2": "DE"})
	s := testStore(t)
	ctx := context.Background()
	_, job := addConversion(t, s, conversionSample)
	alias := conversionSample + "-renamed-source"
	src := testSource()
	src.URL = "https://example.com/renamed-export"
	id, err := s.Save(ctx, "", 0, src)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Complete(ctx, claimOne(t, s, id), fixtureResult(t, s, alias), time.Now()); err != nil {
		t.Fatal(err)
	}
	prepareAll(t, s)
	res := conversionResult(job, 0, true)
	res.Evidence["network_exit_version"] = "v4"
	res.Evidence["network_exit_status"] = "observed"
	res.Evidence["network_exit_ipify_0"] = "v405090102"
	res.Evidence["network_exit_amazon_0"] = "v405090102"
	if err := s.CompleteProbe(ctx, res); err != nil {
		t.Fatal(err)
	}
	candidates := map[string]string{job.Hash: res.SHA256}
	check := func(want string) {
		t.Helper()
		got, err := s.exportExitCountries(ctx, s.reader(), candidates, "", "")
		if err != nil || got[job.Hash] != want {
			t.Fatalf("country=%q, want=%q, error=%v", got[job.Hash], want, err)
		}
	}
	check("DE")
	aliasHash := repair.Digest([]byte(alias))
	named, err := s.exportExitCountries(ctx, s.reader(), map[string]string{aliasHash: res.SHA256}, "", "")
	if err != nil || named[aliasHash] != "DE" {
		t.Fatal("byte-identical candidate alias lost its measured country", err)
	}
	var original string
	var tested, until int64
	if err := s.db.QueryRow("SELECT e.metadata,r.tested,r.valid_until FROM conversion_evidence e JOIN conversion_results r ON r.hash=e.hash WHERE r.hash=?", job.Hash).Scan(&original, &tested, &until); err != nil {
		t.Fatal(err)
	}
	// The SQL result binds the export to the passing code even when older
	// receipt metadata lacks a service code. Datacenter service proof also
	// requires that code inside its evidence; sharing a cache cannot grant it.
	hashes, _ := json.Marshal([]string{job.Hash})
	for _, code := range []any{nil, "legacy", 7} {
		if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(?, '$.code', ?) WHERE hash=?", original, code, job.Hash); err != nil {
			t.Fatal(err)
		}
		check("DE")
		receipts, err := s.networkReceipts(ctx, s.reader(), string(hashes))
		if err != nil || len(receipts) != 0 {
			t.Fatal("legacy country evidence admitted as service proof", err)
		}
	}
	for _, tc := range []struct {
		field string
		value any
		want  string
	}{
		{"$.pipeline", "old-pipeline", ""}, {"$.tested", tested - 1, ""}, {"$.tested", until, ""}, {"$.tested", tested, "DE"}, {"$.tested", tested + 1, "DE"},
	} {
		if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(?,?,?) WHERE hash=?", original, tc.field, tc.value, job.Hash); err != nil {
			t.Fatal(err)
		}
		check(tc.want)
	}
	if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata=? WHERE hash=?", original, job.Hash); err != nil {
		t.Fatal(err)
	}
	candidates[job.Hash] = "unrelated-candidate"
	check("")
	candidates[job.Hash] = res.SHA256
	if _, err := s.db.Exec("UPDATE conversion_results SET tested=tested-3600000 WHERE hash=?", job.Hash); err != nil {
		t.Fatal(err)
	}
	check("DE") // A still-healthy ordinary receipt can outlive a network-classification proof.
	if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.runtime_sha256','unrelated') WHERE hash=?", job.Hash); err != nil {
		t.Fatal(err)
	}
	check("")
	if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.runtime_sha256',?) WHERE hash=?", res.SHA256, job.Hash); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE conversion_results SET valid_until=1 WHERE hash=?", job.Hash); err != nil {
		t.Fatal(err)
	}
	check("")
}
