package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNetworkPendingReasonSeparatesGeneralAndExitTests(t *testing.T) {
	now := time.Now().UnixMilli()
	valid := Conversion{Current: true, Tested: now - 1000, Core: "passed", Connection: "passed", ValidUntil: now + 60000, CandidateHash: strings.Repeat("a", 64)}
	observed := networkReceipt{candidate: valid.CandidateHash, witness: "observed"}
	for _, tc := range []struct {
		reason  string
		change  func(*Conversion)
		receipt networkReceipt
		lookup  bool
	}{
		{"awaiting_general", func(c *Conversion) { c.Tested = 0 }, observed, false},
		{"general_not_passed", func(c *Conversion) { c.Connection = "failed" }, observed, false},
		{"general_unavailable", func(c *Conversion) { c.ValidUntil = now }, observed, false},
		{"lookup_unresolved", func(c *Conversion) { c.Tested = now - 600000 }, observed, true},
		{"witness_missing", nil, networkReceipt{candidate: strings.Repeat("b", 64), witness: "observed"}, false},
		{"witness_insufficient", nil, networkReceipt{candidate: valid.CandidateHash, witness: "insufficient"}, false},
		{"awaiting_lookup", nil, observed, false},
		{"lookup_unresolved", nil, observed, true},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			c := valid
			if tc.change != nil {
				tc.change(&c)
			}
			if got := pendingNetworkReason(c, now, tc.receipt, tc.lookup); got != tc.reason {
				t.Fatal(got)
			}
		})
	}
}

func TestNetworkSummaryPartitionsAllIdentitiesAndBoundServiceFailures(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "coverage", sourceURI(431), sourceURI(432), sourceURI(433))
	cs, err := s.Conversions(ctx, 0, true)
	if err != nil || len(cs) != 3 {
		t.Fatal(err, len(cs))
	}
	fixtureExit(t, s, cs[0], "hetzner", "ovh")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.checks.network_route_telegram','failed','$.checks.network_route_google','failed') WHERE hash=?", cs[0].Hash)
	exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.checks.network_exit_version','v4','$.checks.network_exit_status','insufficient') WHERE hash=?", cs[1].Hash)
	exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.checks.network_exit_version','v4','$.checks.network_exit_status','observed','$.checks.network_exit_ipify_0','v408080808','$.checks.network_exit_amazon_0','v408080808') WHERE hash=?", cs[2].Hash)
	app, err := NewServer(s, "http://127.0.0.1:18191")
	if err != nil {
		t.Fatal(err)
	}
	type summary struct {
		Total   int                `json:"total"`
		Input   ConversionCoverage `json:"input_coverage"`
		Exit    map[string]int     `json:"exit_summary"`
		Pending map[string]int     `json:"exit_pending_reasons"`
		Groups  []networkGroup     `json:"datacenters"`
		CDNs    []networkGroup     `json:"cdns"`
	}
	read := func() summary {
		t.Helper()
		w := exportRequest(t, app.Handler(), http.MethodGet, app.origin+"/api/datacenter")
		var d summary
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &d) != nil {
			t.Fatal(w.Code)
		}
		return d
	}
	data := read()
	if data.Total != 3 || data.Input.Tested != 3 || data.Input.ConnectionPassed != 3 || data.Exit["pending"] != 2 || !reflect.DeepEqual(data.Pending, map[string]int{"witness_insufficient": 1, "awaiting_lookup": 1}) {
		t.Fatal(data.Total, data.Input, data.Exit, data.Pending)
	}
	groups := 0
	for _, g := range data.Groups {
		if g.ID == "ovh" || g.ID == "hetzner" {
			groups++
			if g.RouteInsufficient != 1 || g.Ready != 0 || !reflect.DeepEqual(g.RouteFailures, map[string]int{"telegram": 1, "google": 1}) {
				t.Fatal(g.ID, g.RouteInsufficient, g.RouteFailures)
			}
		}
	}
	if groups != 2 {
		t.Fatal(groups)
	}
	for _, g := range data.CDNs {
		if g.RouteFailures != nil {
			t.Fatal("CDN returned DC-only summary", g.ID)
		}
	}
	exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.candidate_sha256',?) WHERE hash IN (?,?)", strings.Repeat("b", 64), cs[0].Hash, cs[2].Hash)
	data = read()
	if data.Pending["witness_missing"] != 2 {
		t.Fatal(data.Pending)
	}
	for _, g := range data.Groups {
		if g.ID == "hetzner" && (g.HistoricalPending != 1 || len(g.RouteFailures) != 0) {
			t.Fatal("unbound previous service receipt counted", g.RoutePending, g.RouteFailures)
		}
	}
}
