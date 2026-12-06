package panel

import (
	"context"
	"encoding/json"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
	"testing"
	"time"
)

func TestWorldStreamHasSameDatacenterExportsAndIsolationAsAWS(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "worldstream", sourceURI(651), sourceURI(652), sourceURI(653))
	entries, err := s.Conversions(ctx, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 unique configs, got %d", len(entries))
	}
	for i, c := range entries {
		provider := "worldstream"
		if i == 1 {
			provider = "amazon"
		}
		if i == 2 {
			provider = "hetzner"
		}
		err = s.saveNetwork(ctx, c.Hash, networkclass.Result{Datacenter: provider, CDN: "none", Reason: "test_asn_receipt", Checked: time.Now().UnixMilli(), Expires: time.Now().Add(time.Hour).UnixMilli()})
		if err != nil {
			t.Fatal(err)
		}
		fixtureExit(t, s, c, provider)
	}
	app, err := NewServer(s, "http://127.0.0.1:18191")
	if err != nil {
		t.Fatal(err)
	}
	h := app.Handler()
	var summary struct {
		Datacenters []networkGroup `json:"datacenters"`
	}
	res := exportRequest(t, h, "GET", app.origin+"/api/datacenter")
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &summary) != nil {
		t.Fatalf("summary %d: %s", res.Code, res.Body.String())
	}
	var world *networkGroup
	for i := range summary.Datacenters {
		if summary.Datacenters[i].ID == "worldstream" {
			world = &summary.Datacenters[i]
		}
	}
	if world == nil || world.Name != "WorldStream B.V." || world.Inventory != 1 {
		t.Fatalf("worldstream group missing or mixed: %+v", world)
	}
	for _, url := range []string{world.RawURL, world.AllURL, world.SingleURL, world.ReceivedURL} {
		if url == "" {
			t.Fatal("missing WorldStream output link")
		}
		r := exportRequest(t, h, "HEAD", url)
		if r.Code != 200 {
			t.Fatalf("worldstream export %s: %d", url, r.Code)
		}
	}
	for _, provider := range []string{"amazon", "hetzner"} {
		r := exportRequest(t, h, "GET", app.networkURL("datacenter", provider, "raw.txt"))
		if r.Code != 200 || r.Header().Get("X-Config-Count") != "1" {
			t.Fatalf("provider %s contaminated %d %s", provider, r.Code, r.Header())
		}
	}
	bad := app.origin + "/subscription/network/datacenter/worldstream/" + s.digest("network-export-v1", "datacenter\x00amazon\x00raw.txt") + "/raw.txt"
	if r := exportRequest(t, h, "GET", bad); r.Code != 404 {
		t.Fatalf("cross-group token accepted: %d", r.Code)
	}
}
