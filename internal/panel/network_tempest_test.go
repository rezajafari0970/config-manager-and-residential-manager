package panel

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/native"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

func TestTempestWitnessToDatacenterExports(t *testing.T) {
	checkWitnessToDatacenterExports(t, "tempest", "Tempest Hosting, LLC", "163.123.193.101", "163.123.193.0/24", 36231, "DE", "🇩🇪 Germany")
}

func TestLightNodeWitnessToDatacenterExports(t *testing.T) {
	checkWitnessToDatacenterExports(t, "lightnode", "Light Node Limited", "130.94.48.101", "130.94.48.0/24", 154177, "AE", "🇦🇪 United Arab Emirates")
}

func TestPipeNetworksWitnessToDatacenterExports(t *testing.T) {
	checkWitnessToDatacenterExports(t, "pipenetworks", "Pipe Networks", "192.88.181.101", "192.88.181.0/24", 49592, "NL", "🇳🇱 Netherlands")
}

func TestServaOneWitnessToDatacenterExports(t *testing.T) {
	checkWitnessToDatacenterExports(t, "servaone", "Serva One LTD", "87.229.34.101", "87.229.34.0/24", 209260, "BG", "🇧🇬 Bulgaria")
}

func TestCherryServersLithuaniaWitnessToDatacenterExports(t *testing.T) {
	checkWitnessToDatacenterExports(t, "cherryservers", "Cherry Servers", "84.32.214.101", "84.32.214.0/24", 16125, "LT", "🇱🇹 Lithuania")
}

func TestFDCserversWitnessToDatacenterExports(t *testing.T) {
	checkWitnessToDatacenterExports(t, "fdcservers", "FDCservers.net", "50.7.41.101", "50.7.40.0/23", 30058, "NL", "🇳🇱 Netherlands")
}

func TestColocaTelWitnessToDatacenterExports(t *testing.T) {
	checkWitnessToDatacenterExports(t, "colocatel", "ColocaTel Inc.", "89.144.38.101", "89.144.38.0/24", 213438, "DE", "🇩🇪 Germany")
}

func checkWitnessToDatacenterExports(t *testing.T, group, name, exitIP, prefix string, asn int, code, label string) {
	t.Helper()
	ctx := context.Background()
	testExportGeo(t, map[string]string{exitIP: code})
	s := testStore(t)
	cache := networkCache{s}
	until := time.Now().Add(time.Hour).UnixMilli()
	witnessIP := "v4" + hex.EncodeToString(netip.MustParseAddr(exitIP).AsSlice())
	for key, value := range map[string]any{
		"asn/" + exitIP: networkclass.Evidence{IP: exitIP, ASNs: []int{asn}, Prefix: prefix},
		networkclass.InventoryCacheKey("asn-bgp-" + strconv.Itoa(asn)): []string{prefix},
	} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := cache.Put(ctx, key, networkclass.Record{Data: data, Expires: until, Refresh: until}); err != nil {
			t.Fatal(err)
		}
	}
	classifier := networkclass.New(cache)
	xrayRaw := sourceURI(31)
	const nativeRaw = "wireguard://AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=@[2001:db8::55]:51820?publickey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=&address=10.0.0.2%2F32"
	entryOnly := sourceURI(32)
	var xrayConfigs, nativeConfigs map[string][]byte
	var xraySource string
	for _, raw := range []string{xrayRaw, nativeRaw, entryOnly} {
		source, job := addConversion(t, s, raw)
		result := conversionResult(job, 0, true)
		if raw == nativeRaw {
			result.Engine = "sing-box"
			result.CoreSHA256 = native.NativeSHA
			result.Evidence["native_core"] = "passed"
			result.Evidence["runtime_core"] = "sing_box_1_14_4"
			nativeConfigs = map[string][]byte{result.SHA256: result.Candidate}
		} else if raw == xrayRaw {
			xraySource = source
			xrayConfigs = map[string][]byte{result.SHA256: result.Candidate}
		}
		entry := networkclass.Result{Datacenter: "unknown", CDN: "cloudflare", Reason: "fixture", Checked: time.Now().UnixMilli(), Expires: until}
		if raw == entryOnly {
			entry.Datacenter, entry.CDN = group, "none"
		} else {
			result.Evidence["network_exit_version"] = networkclass.ExitVersion
			result.Evidence["network_exit_status"] = "observed"
			result.Evidence["network_exit_ipify_0"] = witnessIP
			result.Evidence["network_exit_amazon_0"] = witnessIP
		}
		if err := s.CompleteProbe(ctx, result); err != nil {
			t.Fatal(err)
		}
		if err := s.saveNetwork(ctx, job.Hash, entry); err != nil {
			t.Fatal(err)
		}
		if err := s.refreshNetworkExit(ctx, classifier, job.Hash); err != nil {
			t.Fatal(err)
		}
	}
	prepareAll(t, s)

	server, err := NewServer(s, "http://127.0.0.1:18191")
	if err != nil {
		t.Fatal(err)
	}
	handler := server.Handler()
	var summary struct {
		Datacenters []networkGroup
		CDNs        []networkGroup
		Total       int
	}
	response := exportRequest(t, handler, http.MethodGet, server.origin+"/api/datacenter")
	if response.Code != http.StatusOK {
		t.Fatal("summary status", response.Code)
	}
	if err := json.Unmarshal(response.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	groupIndex := slices.IndexFunc(summary.Datacenters, func(g networkGroup) bool { return g.ID == group })
	cdnIndex := slices.IndexFunc(summary.CDNs, func(g networkGroup) bool { return g.ID == "cloudflare" })
	if groupIndex < 0 || cdnIndex < 0 || summary.Total != 3 || summary.CDNs[cdnIndex].Ready != 2 {
		t.Fatal("expected three unique inputs with two independently confirmed Cloudflare entries")
	}
	g := summary.Datacenters[groupIndex]
	if g.Name != name || g.Inventory != 2 || g.Ready != 2 || g.XrayReady != 1 || g.NativeReady != 1 {
		t.Fatalf("unexpected %s group: %+v", group, g)
	}
	wantRaw := []string{string(expectedCountryExport(t, []byte(xrayRaw), label)), string(expectedCountryExport(t, []byte(nativeRaw), label))}
	slices.Sort(wantRaw)
	for _, url := range []string{g.RawURL, g.ReceivedURL} {
		res := exportRequest(t, handler, http.MethodGet, url)
		got := strings.Split(strings.TrimSuffix(res.Body.String(), "\n"), "\n")
		slices.Sort(got)
		if res.Code != http.StatusOK || res.Header().Get("X-Network-Group") != group || !slices.Equal(got, wantRaw) {
			t.Fatalf("%s raw export did not contain the two expected labeled profiles: status %d", group, res.Code)
		}
	}
	for _, url := range []string{g.AllURL, g.SingleURL, server.exportURL(xraySource, false), server.exportURL(xraySource, true)} {
		assertNamedExportLines(t, handler, url, xrayConfigs, label)
	}
	for _, url := range []string{g.NativeURL, g.NativeSingleURL} {
		assertNamedExportLines(t, handler, url, nativeConfigs, label)
	}
	list := exportRequest(t, handler, http.MethodGet, server.origin+"/api/conversions?healthy=1")
	var page struct{ Entries []Conversion }
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, row := range page.Entries {
		if row.Engine != "sing-box" {
			if row.NativeProfileURL != "" {
				t.Fatal("unexpected native import link")
			}
			continue
		}
		if row.NativeProfileURL == "" || row.ExportName != label {
			t.Fatal("missing named native profile")
		}
		seen = true
		assertNamedExportLines(t, handler, row.NativeProfileURL, nativeConfigs, label)
		for _, path := range []string{strings.Replace(row.NativeProfileURL, "/native/", "/native/bad-", 1), row.NativeProfileURL + "?source=another"} {
			if denied := exportRequest(t, handler, http.MethodGet, path); denied.Code != http.StatusNotFound {
				t.Fatal("native profile signature did not bind source and identity")
			}
		}
	}
	if !seen {
		t.Fatal("missing native profile entry")
	}
}
