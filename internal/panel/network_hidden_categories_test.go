package panel

import (
	"encoding/json"
	"testing"
)

func TestNetworkUnknownDatacenterPublishedButCDNDiagnosticsHidden(t *testing.T) {
	s := testStore(t)
	app, err := NewServer(s, "http://127.0.0.1:18191")
	if err != nil {
		t.Fatal(err)
	}
	r := exportRequest(t, app.Handler(), "GET", app.origin+"/api/datacenter")
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	var out struct {
		Datacenters []networkGroup `json:"datacenters"`
		CDNs        []networkGroup `json:"cdns"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	counts := make(map[string]int)
	for _, g := range out.Datacenters {
		counts[g.ID]++
	}
	for _, id := range []string{"unknown", "cherryservers", "fdcservers", "colocatel"} {
		if counts[id] != 1 {
			t.Fatalf("expected one datacenter group %q, got %d", id, counts[id])
		}
	}
	for _, g := range out.CDNs {
		if g.ID == "unknown" || g.ID == "none" {
			t.Fatalf("nonpositive CDN category published: %s", g.ID)
		}
	}
	for _, path := range []string{app.networkURL("cdn", "unknown", "raw.txt"), app.networkURL("cdn", "none", "raw.txt")} {
		if got := exportRequest(t, app.Handler(), "GET", path); got.Code != 404 {
			t.Fatalf("diagnostic category still exportable: %d", got.Code)
		}
	}
	if len(out.Datacenters) != 37 || len(out.CDNs) != 6 {
		t.Fatalf("unexpected visible categories: %d/%d", len(out.Datacenters), len(out.CDNs))
	}
}
