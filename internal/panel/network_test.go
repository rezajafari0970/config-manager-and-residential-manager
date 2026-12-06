package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"
)

func fixtureExit(t *testing.T, s *Store, c Conversion, providers ...string) {
	t.Helper()
	// Give the synthetic classification the same two independent observations
	// as its current receipt. Preserve custom observations of country fixtures.
	var metadata []byte
	if err := s.db.QueryRow("SELECT metadata FROM conversion_evidence WHERE hash=?", c.Hash).Scan(&metadata); err != nil {
		t.Fatal(err)
	}
	var evidence struct {
		Checks map[string]string `json:"checks"`
	}
	if err := json.Unmarshal(metadata, &evidence); err != nil {
		t.Fatal(err)
	}
	observed, ok := networkclass.ParseExitChecks(evidence.Checks)
	if !ok {
		_, err := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.checks.network_exit_version','v4','$.checks.network_exit_status','observed','$.checks.network_exit_ipify_0','v405090102','$.checks.network_exit_amazon_0','v405090102') WHERE hash=?", c.Hash)
		if err != nil {
			t.Fatal(err)
		}
		observed = []networkclass.ExitObservation{{Provider: "ipify", IP: "5.9.1.2"}, {Provider: "amazon", IP: "5.9.1.2"}}
	}
	observations, _ := json.Marshal(observed)
	labels, _ := json.Marshal(providers)
	now := time.Now().UnixMilli()
	_, e := s.db.Exec(`INSERT INTO network_exit_results VALUES(?,?,?,?,?,?,?,?,?,?,?)
 ON CONFLICT(raw_hash) DO UPDATE SET candidate_hash=excluded.candidate_hash,tested=excluded.tested,status=excluded.status,labels=excluded.labels,observations=excluded.observations,expires=excluded.expires`,
		c.Hash, c.CandidateHash, c.Tested, networkclass.ExitAnalysisVersion, "verified", string(labels), "[]", string(observations), false, now, now+int64(time.Hour/time.Millisecond))
	if e != nil {
		t.Fatal(e)
	}
}

func classifyFixture(t *testing.T, s *Store) {
	t.Helper()
	entries, e := s.Conversions(context.Background(), 0, true)
	if e != nil {
		t.Fatal(e)
	}
	for i, c := range entries {
		dc := "amazon"
		if i == len(entries)-1 {
			dc = "hetzner"
		}
		if e = s.saveNetwork(context.Background(), c.Hash, networkclass.Result{Datacenter: dc, CDN: "none", Reason: "fixture", Checked: time.Now().UnixMilli(), Expires: time.Now().Add(time.Hour).UnixMilli()}); e != nil {
			t.Fatal(e)
		}
		fixtureExit(t, s, c, dc)
	}
}
func TestNetworkExportsIsolationRoundsAndRevocation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "network", sourceURI(10), sourceURI(11), sourceURI(12))
	classifyFixture(t, s)
	app, _ := NewServer(s, "http://127.0.0.1:18191")
	h := app.Handler()
	aURL := app.networkURL("datacenter", "amazon", "next.json")
	bURL := app.networkURL("datacenter", "hetzner", "next.json")
	noneURL := app.networkURL("cdn", "none", "next.json")
	for _, u := range []string{aURL, bURL} {
		if r := exportRequest(t, h, "HEAD", u); r.Code != 200 {
			t.Fatal(r.Code)
		}
	}
	var count int
	s.db.QueryRow("SELECT count(*) FROM network_rotation_state").Scan(&count)
	if count != 0 {
		t.Fatal("HEAD consumed round")
	}
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		r := exportRequest(t, h, "GET", aURL)
		hash := r.Header().Get("X-Content-SHA256")
		if r.Code != 200 || seen[hash] {
			t.Fatal(r.Code, hash)
		}
		seen[hash] = true
	}
	b := exportRequest(t, h, "GET", bURL)
	if b.Code != 200 || seen[b.Header().Get("X-Content-SHA256")] {
		t.Fatal("cross provider", b.Code)
	}
	if r := exportRequest(t, h, "GET", noneURL); r.Code != 404 {
		t.Fatal("non-CDN output still exposed", r.Code)
	}
	var global int64
	s.db.QueryRow("SELECT cycle FROM export_rotation_state WHERE scope='' ").Scan(&global)
	if global != 0 {
		t.Fatal("global rotation changed")
	}
	wrong := app.origin + "/subscription/network/datacenter/hetzner/" + s.digest("network-export-v1", "datacenter\x00amazon\x00next.json") + "/next.json"
	if exportRequest(t, h, "GET", wrong).Code != 404 {
		t.Fatal("cross-group token accepted")
	}
	item, e := s.prepareNetwork(ctx, "datacenter", "amazon")
	if e != nil || item == nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec(`UPDATE network_exit_results SET labels='["hetzner"]' WHERE raw_hash=?`, item.Conversion.Hash); e != nil {
		t.Fatal(e)
	}
	if ok, e := s.claimNetwork(ctx, "datacenter", "amazon", item); e != nil || ok {
		t.Fatal("reclassification race", ok, e)
	}
	item, e = s.prepareNetwork(ctx, "datacenter", "hetzner")
	if e != nil || item == nil {
		t.Fatal(e)
	}
	if _, e = s.ManageConfigs(ctx, ConfigBatch{Action: "disable", IDs: []string{item.Conversion.ID}}); e != nil {
		t.Fatal(e)
	}
	if ok, e := s.claimNetwork(ctx, "datacenter", "hetzner", item); e != nil || ok {
		t.Fatal("disabled export", ok, e)
	}
	if _, e = s.db.Exec("UPDATE network_exit_results SET expires=0"); e != nil {
		t.Fatal(e)
	}
	if exportRequest(t, h, "GET", aURL).Code != 204 {
		t.Fatal("stale group exported")
	}
	r := exportRequest(t, h, "GET", app.networkURL("datacenter", "unknown", "raw.txt"))
	if r.Code != 204 {
		t.Fatal("expired exit proof exposed as unknown", r.Code)
	}
}
func TestNetworkConcurrentRoundAndRawBytes(t *testing.T) {
	s := testStore(t)
	newExportSource(t, s, "network", sourceURI(21), sourceURI(22), sourceURI(23))
	classifyFixture(t, s)
	app, _ := NewServer(s, "http://127.0.0.1:18191")
	h := app.Handler()
	ctx, done, e := s.readSnapshot(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	entries, e := s.networkEntries(ctx, s.read(ctx), "datacenter", "amazon")
	done()
	if e != nil {
		t.Fatal(e)
	}
	want := []byte{}
	for _, n := range entries {
		r, _ := s.vault.Open(n.Hash)
		var b bytes.Buffer
		b.ReadFrom(r)
		r.Close()
		want = append(want, expectedUnknownExport(t, b.Bytes())...)
		want = append(want, '\n')
	}
	r := exportRequest(t, h, "GET", app.networkURL("datacenter", "amazon", "raw.txt"))
	if r.Code != 200 || !bytes.Equal(want, r.Body.Bytes()) {
		t.Fatal("raw changed", r.Code)
	}
	var wg sync.WaitGroup
	hashes := make(chan string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest("GET", app.networkURL("datacenter", "amazon", "next.json"), nil))
			if rr.Code != 200 {
				hashes <- ""
				return
			}
			hashes <- rr.Header().Get("X-Content-SHA256")
		}()
	}
	wg.Wait()
	close(hashes)
	seen := map[string]bool{}
	for hash := range hashes {
		if hash == "" || seen[hash] {
			t.Fatal("duplicate concurrent claim", hash)
		}
		seen[hash] = true
	}
	var summary struct {
		Datacenters []networkGroup `json:"datacenters"`
		CDNs        []networkGroup `json:"cdns"`
		Total       int            `json:"total"`
	}
	r = exportRequest(t, h, "GET", app.origin+"/api/datacenter")
	if json.Unmarshal(r.Body.Bytes(), &summary) != nil || len(summary.Datacenters) != len(networkclass.Datacenters) || len(summary.CDNs) != 6 || summary.Total != 3 {
		t.Fatal(r.Body.String())
	}
}
func TestNetworkMigrationPreservesAllExistingData(t *testing.T) {
	s := testStore(t)
	newExportSource(t, s, "migration", sourceURI(30))
	if _, e := s.db.Exec(`DROP TABLE network_rotation_queue;DROP TABLE network_rotation_state;DROP TABLE network_cache;DROP TABLE network_classifications;PRAGMA user_version=41`); e != nil {
		t.Fatal(e)
	}
	before := retainedSnapshot(t, s)
	for i := 0; i < 2; i++ {
		if e := s.migrateV42(); e != nil {
			t.Fatal(e)
		}
	}
	after := retainedSnapshot(t, s)
	for k, v := range before {
		if !reflect.DeepEqual(v, after[k]) {
			t.Fatal("changed existing table", k)
		}
	}
}

func TestNetworkRawAdmissionAllowsArrivalsButRejectsRevokedMembers(t *testing.T) {
	a := networkEntry{Conversion: Conversion{ID: "a", Hash: "raw-a"}}
	b := networkEntry{Conversion: Conversion{ID: "b", Hash: "raw-b"}}
	if !networkSnapshotCurrent([]networkEntry{a}, []networkEntry{a, b}) {
		t.Fatal("new arrival invalidated captured group")
	}
	if networkSnapshotCurrent([]networkEntry{a, b}, []networkEntry{b}) {
		t.Fatal("revoked member remained exportable")
	}
	changed := a
	changed.ExportCountry = "DE"
	if networkSnapshotCurrent([]networkEntry{a}, []networkEntry{changed}) {
		t.Fatal("changed output country was not revalidated")
	}
	changed = a
	changed.Hash = "replacement"
	if networkSnapshotCurrent([]networkEntry{a}, []networkEntry{changed}) {
		t.Fatal("raw replacement was not revalidated")
	}
}

func TestNetworkUnknownReclassification(t *testing.T) {
	s := testStore(t)
	newExportSource(t, s, "unknown", sourceURI(71))
	classifyFixture(t, s)
	if _, e := s.db.Exec(`UPDATE network_exit_results SET labels='["unknown"]'`); e != nil {
		t.Fatal(e)
	}
	app, _ := NewServer(s, "http://127.0.0.1:18191")
	h := app.Handler()
	for _, f := range []string{"raw.txt", "configs.json", "next.json"} {
		if r := exportRequest(t, h, "GET", app.networkURL("datacenter", "unknown", f)); r.Code != 200 {
			t.Fatal(f, r.Code)
		}
	}
	if _, e := s.db.Exec(`UPDATE network_exit_results SET labels='["amazon"]'`); e != nil {
		t.Fatal(e)
	}
	if r := exportRequest(t, h, "GET", app.networkURL("datacenter", "unknown", "next.json")); r.Code != 204 {
		t.Fatal("stale unknown rotation", r.Code)
	}
	if r := exportRequest(t, h, "GET", app.networkURL("datacenter", "amazon", "raw.txt")); r.Code != 200 {
		t.Fatal("missing reclassified raw", r.Code)
	}
}
