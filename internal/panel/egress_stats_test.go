package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

func TestResidentialStatsAndEvidenceFailIndependently(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "independent-read", sourceURI(872))
	j, err := s.ClaimEgress(ctx)
	if err != nil || j == nil {
		t.Fatal("missing fixture job", err)
	}
	if err := s.CompleteEgress(ctx, egress.Completion{Job: *j, Report: syntheticEgress(*j)}); err != nil {
		t.Fatal(err)
	}
	app, err := NewServer(s, "http://127.0.0.1:18191")
	if err != nil {
		t.Fatal(err)
	}
	h := app.Handler()
	get := func(path string, status int) map[string]any {
		t.Helper()
		rr := exportRequest(t, h, http.MethodGet, app.origin+path)
		var data map[string]any
		if rr.Code != status || json.Unmarshal(rr.Body.Bytes(), &data) != nil {
			t.Fatalf("%s status=%d expected=%d bytes=%d", path, rr.Code, status, rr.Body.Len())
		}
		if status == 200 {
			if data["snapshot_version"] != float64(1) || data["now"] == nil || data["now"] != data["as_of_ms"] {
				t.Fatalf("missing snapshot metadata on %s", path)
			}
		} else if data["error"] == nil || len(data) != 1 {
			t.Fatalf("failed %s published a partial result", path)
		}
		return data
	}
	statsPath := "/api/egress/stats"
	detailPath := "/api/egress/evidence/" + j.Hash
	verifyStats := func() {
		t.Helper()
		stats := get(statsPath, 200)
		p := stats["accounting"].(map[string]any)["publication"].(map[string]any)
		if stats["total"] != float64(1) || p["published"] != float64(1) || stats["metrics"].(map[string]any)["completed"] != float64(1) {
			t.Fatal("missing measured inventory or lifetime count", p)
		}
		for _, field := range []string{"entries", "links", "offset", "targets", "domains", "profiles"} {
			if _, ok := stats[field]; ok {
				t.Fatal("detail field returned by summary", field)
			}
		}
		if stats["datacenter_rejections"].(map[string]any)["raw_url"] != nil {
			t.Fatal("subscription URL in summary")
		}
	}
	verifyStats()
	entries := get(detailPath, 200)["entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["hash"] != j.Hash {
		t.Fatal("requested evidence missing")
	}
	if rows := get("/api/egress/evidence/"+strings.Repeat("0", 64), 200)["entries"].([]any); len(rows) != 0 {
		t.Fatal("unknown hash returned evidence")
	}
	get("/api/egress/evidence/invalid", 422)
	for _, invalid := range []string{"{", "null"} {
		if _, err = s.db.Exec("UPDATE egress_jobs SET report=? WHERE hash=?", invalid, j.Hash); err != nil {
			t.Fatal(err)
		}
		get(detailPath, 500)
		get("/api/egress", 500)
		get("/api/egress?brief=1", 500)
		verifyStats()
	}
	if _, err = s.db.Exec("UPDATE egress_jobs SET report='{}' WHERE hash=?", j.Hash); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE egress_country_policy SET allowed='null'"); err != nil {
		t.Fatal(err)
	}
	get(statsPath, 500)
	get(detailPath, 200)
	if _, err = s.db.Exec("UPDATE egress_country_policy SET allowed='[]'"); err != nil {
		t.Fatal(err)
	}
	empty := get(statsPath, 200)
	if empty["eligible"] != float64(1) || empty["country"].(map[string]any)["published"] != float64(0) {
		t.Fatal("valid empty country selection lost")
	}
	if _, err = s.db.Exec("DELETE FROM egress_worker"); err != nil {
		t.Fatal(err)
	}
	get(statsPath, 500)
	get("/api/egress", 500)
	get(detailPath, 200)
}

func TestResidentialInventoryDueMirrorsNetworkHoldAtProofDeadline(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "hold-due", sourceURI(876))
	j, err := s.ClaimEgress(ctx)
	if err != nil || j == nil {
		t.Fatal("missing fixture job", err)
	}
	if err = s.CompleteEgress(ctx, egress.Completion{Job: *j, Report: syntheticEgress(*j)}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE egress_jobs SET next_run=0 WHERE hash=?", j.Hash); err != nil {
		t.Fatal(err)
	}
	j, err = s.ClaimEgressLane(ctx, "followup")
	if err != nil || j == nil {
		t.Fatal("missing retained fixture job", err)
	}
	report := syntheticEgress(*j)
	for i := range report.Samples {
		x := &report.Samples[i]
		if x.ActualAds {
			x.Network.Kind, x.Network.Provider, x.Network.ASN = "hosting", "vultr", 20473
		}
	}
	if err = s.CompleteEgress(ctx, egress.Completion{Job: *j, Report: report}); err != nil {
		t.Fatal(err)
	}
	now := egress.Now()
	if _, err = s.db.Exec("UPDATE egress_jobs SET next_run=?,valid_until=?,retry_streak=0 WHERE hash=?", now+180000, now+60000, j.Hash); err != nil {
		t.Fatal(err)
	}
	ctx = context.WithValue(ctx, readTimeKey{}, now)
	q, err := freezeEgress(ctx, s.db)
	if err != nil {
		t.Fatal(err)
	}
	check := func(due, scheduled int) {
		t.Helper()
		c, err := readEgressInventoryCounts(ctx, q)
		if err != nil || c.queue["due"] != due || c.queue["scheduled"] != scheduled {
			t.Fatal(c.queue, err)
		}
	}
	check(0, 1)
	if _, err = s.db.Exec("UPDATE egress_jobs SET next_run=? WHERE hash=?", now, j.Hash); err != nil {
		t.Fatal(err)
	}
	check(1, 0)
}
