package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

func partialProfileReport(j egress.Job) egress.Report {
	r := syntheticEgress(j)
	for i := range r.Samples {
		s := &r.Samples[i]
		if s.ActualAds && !strings.HasSuffix(s.Domain, "doubleclick.net") {
			s.Source = egress.Hash([]byte("1.1.1.1"))
			s.Geo.Country = "IE"
			for k := range s.Geo.Providers {
				s.Geo.Providers[k].Country = "IE"
			}
		}
	}
	return r
}
func TestPartialProfileCountsAndFourExactExports(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	raw := sourceURI(231)
	newExportSource(t, s, "partial-profile", raw, raw)
	j, err := s.ClaimEgress(ctx)
	if err != nil || j == nil {
		t.Fatal(err)
	}
	r := partialProfileReport(*j)
	for i := range r.Samples {
		sample := &r.Samples[i]
		if !sample.ActualAds {
			continue
		}
		if strings.HasSuffix(sample.Domain, "doubleclick.net") {
			sample.Network = nil
		} else {
			sample.Network.Kind, sample.Network.Provider, sample.Network.ASN = "hosting", "aws", 16509
			sample.Network.Source = sample.Source
		}
	}
	if err = s.CompleteEgress(ctx, egress.Completion{Job: *j, Report: r}); err != nil {
		t.Fatal(err)
	}
	app, err := NewServer(s, "http://127.0.0.1:18191")
	if err != nil {
		t.Fatal(err)
	}
	asset := exportRequest(t, app.Handler(), "GET", app.origin+"/assets/egress-profiles.js")
	if asset.Code != 200 || !strings.Contains(asset.Body.String(), "export function profileDetails") {
		t.Fatal("profile UI module unavailable", asset.Code)
	}
	statsAsset := exportRequest(t, app.Handler(), http.MethodGet, app.origin+"/assets/egress-stats.js")
	if statsAsset.Code != http.StatusOK || !strings.Contains(statsAsset.Header().Get("Content-Type"), "javascript") || !strings.Contains(statsAsset.Body.String(), "export function aggregateSnapshot") {
		t.Fatal("residential statistics UI module unavailable", statsAsset.Code)
	}
	base := app.origin + "/egress-subscription/" + s.digest("egress-export-v2", "all") + "/"
	// A single qualifying profile still admits the exact raw and template.
	partial := exportRequest(t, app.Handler(), "GET", app.origin+"/api/egress?brief=1&view=diagnostics")
	var state struct {
		ProfileStats struct {
			Partial   int `json:"partial_tested_ads"`
			Complete  int `json:"complete_tested_ads"`
			Published int
			Profiles  map[string]int
		} `json:"profile_stats"`
		Eligible   int
		Accounting struct{ Publication map[string]int }
		Counts     map[string]int
		Entries    []struct {
			State               string
			ResidentialEligible bool `json:"residential_eligible"`
			Published           bool
			Network             struct {
				Shared []egressSharedHost `json:"shared_hosting"`
			}
			Decision struct {
				Profiles []string `json:"qualified_profiles"`
				Network  struct {
					Shared []egressSharedHost `json:"shared_hosting"`
				}
			}
		}
	}
	if partial.Code != 200 || json.Unmarshal(partial.Body.Bytes(), &state) != nil || len(state.Entries) != 1 ||
		state.Eligible != 1 || state.Counts["RESIDENTIAL"] != 1 || state.Counts["ADS_SPLIT"] != 0 ||
		state.Entries[0].State != "RESIDENTIAL" || !state.Entries[0].ResidentialEligible || !state.Entries[0].Published {
		t.Fatal("qualifying partial split missing from Residential", state, partial.Code)
	}
	if counts := state.ProfileStats; counts.Partial != 1 || counts.Complete != 0 || counts.Published != 1 || counts.Profiles["doubleclick.v1"] != 1 {
		t.Fatal(counts)
	}
	entry := state.Entries[0]
	shared := entry.Network.Shared
	if state.Accounting.Publication["eligible_with_shared_hosting"] != 1 || state.Accounting.Publication["eligible_network_unattributed"] != 1 ||
		!slices.Equal(entry.Decision.Profiles, []string{"doubleclick.v1"}) || !slices.Equal(shared, entry.Decision.Network.Shared) ||
		!slices.Contains(shared, egressSharedHost{Domain: "adservice.google.com", Provider: "aws"}) {
		t.Fatal("expected DoubleClick scope and the AWS evidence for the ordinary route", entry, state.Accounting)
	}
	var template []byte
	for _, v := range egress.Prepare(j.Raw).Variants {
		if v.Name == "template" {
			template = v.Config
		}
	}
	for _, f := range []string{"configs.json", "configs.jsonl", "raw.txt", "next.json"} {
		rr := exportRequest(t, app.Handler(), "GET", base+f)
		if rr.Code != 200 || rr.Header().Get("X-Config-Count") != "1" || rr.Header().Get("X-Residential-Definition") != "verified-ads-profile-split" ||
			rr.Header().Get("X-Egress-Profile-Policy") != "any-complete-profile; partial-Ads-coverage-explicit" || rr.Header().Get("X-Egress-Network-Policy") != "datacenter-veto; proven-shared-control-flow-reported-separately" ||
			rr.Header().Get("X-Egress-Qualified-Profile-Counts") != "doubleclick.v1=1" || rr.Header().Get("X-Egress-Partial-Profile-Count") != "1" ||
			rr.Header().Get("X-Egress-Shared-Hosting") != "adservice.google.com=aws, pagead2.googlesyndication.com=aws, www.googleadservices.com=aws" {
			t.Fatal(f, rr.Code, rr.Body.String())
		}
		if rr.Header().Get("X-Content-SHA256") != egress.Hash(rr.Body.Bytes()) || rr.Header().Get("Content-Length") != strconv.Itoa(rr.Body.Len()) {
			t.Fatal(f, "delivery headers must describe the named body")
		}
		if f == "raw.txt" {
			got := strings.TrimSpace(rr.Body.String())
			u, err := url.Parse(got)
			if err != nil || u.Fragment != "🇹🇷 Türkiye" || strings.SplitN(got, "#", 2)[0] != strings.SplitN(string(j.Raw), "#", 2)[0] {
				t.Fatal("wrong URI country name or changed connection")
			}
			continue
		}
		b := rr.Body.Bytes()
		if f == "configs.json" {
			var values []json.RawMessage
			if json.Unmarshal(b, &values) != nil || len(values) != 1 {
				t.Fatal("array")
			}
			b = values[0]
		}
		var got, expected map[string]json.RawMessage
		if json.Unmarshal(b, &got) != nil || json.Unmarshal(template, &expected) != nil || string(got["remarks"]) != `"🇹🇷 Türkiye"` {
			t.Fatal(f, "template country name")
		}
		delete(got, "remarks")
		delete(expected, "remarks")
		gb, _ := json.Marshal(got)
		eb, _ := json.Marshal(expected)
		if string(gb) != string(eb) {
			t.Fatal(f, "connection settings changed")
		}
	}
	// A still-recent former route is valid policy history, but cannot rename
	// the current profile. Replacing only the current country must invalidate
	// the generation even though membership and all historical rows stay fixed.
	if _, err := s.db.Exec("INSERT INTO egress_countries SELECT hash,'DE',tested,tested FROM egress_jobs WHERE hash=?", j.Hash); err != nil {
		t.Fatal(err)
	}
	valid := exportRequest(t, app.Handler(), "GET", base+"raw.txt")
	current, err := url.Parse(strings.TrimSpace(valid.Body.String()))
	if valid.Code != 200 || err != nil || current.Fragment != "🇹🇷 Türkiye" {
		t.Fatal("historical country superseded the current route")
	}
	pinned := valid.Header().Get("X-Egress-Generation")
	if _, err := s.db.Exec("UPDATE egress_geo_results SET summary=json_set(summary,'$.countries',json_array('DE')) WHERE hash=?", j.Hash); err != nil {
		t.Fatal(err)
	}
	if changed := exportRequest(t, app.Handler(), "GET", base+"raw.txt?generation="+pinned); changed.Code != http.StatusConflict {
		t.Fatal("stale named generation was served", changed.Code)
	}
	fresh := exportRequest(t, app.Handler(), "GET", base+"raw.txt")
	current, err = url.Parse(strings.TrimSpace(fresh.Body.String()))
	if fresh.Code != 200 || err != nil || current.Fragment != "🇩🇪 Germany" {
		t.Fatal("replacement country not published")
	}
	if _, err := s.db.Exec("UPDATE egress_geo_results SET checked_at=checked_at-1 WHERE hash=?", j.Hash); err != nil {
		t.Fatal(err)
	}
	unbound := exportRequest(t, app.Handler(), "GET", base+"raw.txt")
	current, err = url.Parse(strings.TrimSpace(unbound.Body.String()))
	if unbound.Code != 200 || err != nil || current.Fragment != "🌐 Unknown" {
		t.Fatal("geolocation from a different route inspection was reused")
	}
	// A country observed only on a shared Ads path cannot select this profile.
	if _, err = s.db.Exec(`UPDATE egress_country_policy SET allowed='["IE"]',revision=revision+1`); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"configs.json", "configs.jsonl", "raw.txt", "next.json"} {
		if rr := exportRequest(t, app.Handler(), "GET", base+f); rr.Code != 503 {
			t.Fatal(f, rr.Code)
		}
	}
}

func TestProfileCountryHistorySurvivesUnknownButNotProfileChange(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "country-profile", sourceURI(232))
	j, err := s.ClaimEgress(ctx)
	if err != nil || j == nil {
		t.Fatal(err)
	}
	r := partialProfileReport(*j)
	p := egress.Prepare(j.Raw)
	now := egress.Now()
	d := egress.Evaluate(r, p, j.Hash, now)
	save := func(r egress.Report, d egress.Decision) {
		t.Helper()
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err = saveEgressCountries(ctx, tx, j.Hash, r, d, now); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	save(r, d)
	if _, err = s.db.Exec(`INSERT INTO egress_countries VALUES(?,?,?,?)`, j.Hash, "TW", now, now); err != nil {
		t.Fatal(err)
	}
	save(egress.Report{}, egress.Decision{})
	save(egress.Report{}, d) // GeoIP outage with the route still qualified.
	save(r, d)
	var n int
	if err = s.db.QueryRow("SELECT count(*) FROM egress_countries WHERE hash=? AND country='TW'", j.Hash).Scan(&n); err != nil || n != 1 {
		t.Fatal("unknown erased rolling history", err, n)
	}
	// Both complete profiles now qualify; previous profile scope must not leak.
	r = syntheticEgress(*j)
	d = egress.Evaluate(r, p, j.Hash, now)
	save(r, d)
	if err = s.db.QueryRow("SELECT count(*) FROM egress_countries WHERE hash=? AND country='TW'", j.Hash).Scan(&n); err != nil || n != 0 {
		t.Fatal("profile change reused former countries", err, n)
	}
}

func TestRotatingScopeHeadersDescribeOnlySelectedConfig(t *testing.T) {
	entries := []egressExportEntry{
		{Hash: "partial", Coverage: "PARTIAL", Profiles: []string{"doubleclick.v1"}, SharedHosting: []egressSharedHost{{Domain: "adservice.google.com", Provider: "aws"}}},
		{Hash: "full", Coverage: "ALL_TESTED", Profiles: []string{"doubleclick.v1", "ads-serving.v1"}},
	}
	headers := make(http.Header)
	setEgressScopeHeaders(headers, entries, "full")
	if headers.Get("X-Egress-Shared-Hosting") != "" || headers.Get("X-Egress-Partial-Profile-Count") != "0" || headers.Get("X-Egress-Qualified-Profile-Counts") != "ads-serving.v1=1, doubleclick.v1=1" {
		t.Fatal("rotation leaked coverage from another config", headers)
	}
	setEgressScopeHeaders(headers, entries, "")
	if headers.Get("X-Egress-Shared-Hosting") != "adservice.google.com=aws" || headers.Get("X-Egress-Partial-Profile-Count") != "1" || headers.Get("X-Egress-Qualified-Profile-Counts") != "ads-serving.v1=1, doubleclick.v1=2" {
		t.Fatal("bulk coverage did not account for each returned config", headers)
	}
}
