package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

func TestNetworkRoutesGateIsolated(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	_, j := addConversion(t, s, conversionSample)
	r := conversionResult(j, 0, true)
	r.Evidence["network_route_telegram"] = "failed"
	if err := s.CompleteProbe(ctx, r); err != nil {
		t.Fatal(err)
	}
	classifyFixture(t, s)
	app, err := NewServer(s, "http://127.0.0.1:18191")
	if err != nil {
		t.Fatal(err)
	}
	h := app.Handler()
	check := func(t *testing.T, pending, insufficient, ready int) {
		t.Helper()
		rows, err := s.Conversions(ctx, 0, true)
		if err != nil || len(rows) != 1 || !rows[0].Healthy(readStamp(ctx)) {
			t.Fatal("ordinary health changed", err)
		}
		ns, err := s.networkEntries(ctx, s.reader(), "datacenter", "hetzner")
		if err != nil || len(ns) != 1 || ns[0].Connection != "passed" || ns[0].Healthy(readStamp(ctx)) != (ready == 1) {
			t.Fatal("group health or general receipt changed", err)
		}
		w := exportRequest(t, h, http.MethodGet, app.origin+"/api/datacenter")
		var data struct {
			Datacenters []networkGroup `json:"datacenters"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &data) != nil {
			t.Fatal("invalid datacenter summary", w.Code)
		}
		var group *networkGroup
		for i := range data.Datacenters {
			if data.Datacenters[i].ID == "hetzner" {
				group = &data.Datacenters[i]
				break
			}
		}
		if group == nil {
			t.Fatal("missing group")
		}
		c := group.Coverage
		if c.Total != 1 || c.ConnectionPassed != 1 || c.ConnectionTested != 1 || c.ConnectionFailedTest != 0 || c.ConnectionFailed != 0 ||
			c.Ready != ready || group.Ready != ready || group.Raw != ready || group.RoutePending != pending || group.RouteInsufficient != insufficient ||
			group.Inventory != ready+pending+insufficient || c.Running+c.Queued != 0 || group.HistoricalPending != 0 {
			t.Fatalf("incorrect partition or connection counters: coverage=%+v pending=%d insufficient=%d ready=%d", c, group.RoutePending, group.RouteInsufficient, group.Ready)
		}
		expected := http.StatusNoContent
		if ready == 1 {
			expected = http.StatusOK
		}
		for _, name := range []string{"raw.txt", "configs.json", "next.json"} {
			resp := exportRequest(t, h, http.MethodGet, app.networkURL("datacenter", "hetzner", name))
			if name == "configs.json" {
				var configs []json.RawMessage
				if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &configs) != nil || len(configs) != ready {
					t.Errorf("configs.json returned status %d and %d entries, want %d entries", resp.Code, len(configs), ready)
				}
			} else if resp.Code != expected {
				t.Errorf("%s returned %d, want %d", name, resp.Code, expected)
			}
		}
	}
	check(t, 0, 1, 0)
	if _, err := s.db.Exec(`UPDATE conversion_evidence SET metadata=json_remove(metadata,'$.checks.network_route_version')`); err != nil {
		t.Fatal(err)
	}
	check(t, 1, 0, 0)
	if _, err := s.db.Exec(`UPDATE conversion_evidence SET metadata=json_set(metadata,'$.checks.network_route_telegram','passed','$.checks.network_route_version','v32')`); err != nil {
		t.Fatal(err)
	}
	check(t, 0, 0, 1)
}
