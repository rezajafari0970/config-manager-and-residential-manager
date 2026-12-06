package panel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/url"
	"strings"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/exportname"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func expectedUnknownExport(t testing.TB, b []byte) []byte {
	t.Helper()
	return expectedCountryExport(t, b, "🌐 Unknown")
}

func expectedCountryExport(t testing.TB, b []byte, label string) []byte {
	t.Helper()
	named, err := exportname.Render(b, label)
	if err != nil {
		t.Fatal(err)
	}
	return named
}

func TestCountryNameEveryOrdinaryExport(t *testing.T) {
	testExportGeo(t, map[string]string{"8.8.8.8": "DE"})
	s := testStore(t)
	source, job := addConversion(t, s, conversionSample)
	result := conversionResult(job, 0, true)
	result.Evidence["network_exit_version"] = "v4"
	result.Evidence["network_exit_status"] = "observed"
	result.Evidence["network_exit_amazon_0"] = "v408080808"
	result.Evidence["network_exit_ipify_0"] = "v408080808"
	if err := s.CompleteProbe(context.Background(), result); err != nil {
		t.Fatal(err)
	}
	list, err := s.Conversions(context.Background(), 0, true)
	if err != nil || len(list) != 1 {
		t.Fatal(err, len(list))
	}
	row := list[0]
	fixtureExit(t, s, row, "amazon")
	_, err = s.db.Exec("UPDATE network_exit_results SET evidence=? WHERE raw_hash=?", `[{"ip":"8.8.8.8","prefix":"8.8.8.0/24","asns":[16509]}]`, row.Hash)
	if err != nil {
		t.Fatal(err)
	}
	app, err := NewServer(s, "http://127.0.0.1:18191")
	if err != nil {
		t.Fatal(err)
	}
	type endpoint struct {
		path   string
		format string
		single bool
	}
	endpoints := []endpoint{
		{app.origin + "/output/raw/" + row.ID, "raw", true},
		{app.origin + "/output/raw.txt", "raw", false},
		{app.origin + "/input/raw/" + source, "raw", false},
		{app.networkURL("datacenter", "amazon", "raw.txt"), "raw", false},
		{app.networkURL("datacenter", "amazon", "received.txt"), "raw", false},
		{app.origin + "/output/json/" + row.ID, "json", true},
		{app.origin + "/api/prepared/export?single=1&id=" + row.ID, "json", true},
		{app.exportURL(source, true), "json", true},
		{app.exportURL("", true), "json", true},
		{app.exportURL(source, false), "bulk", false},
		{app.exportURL("", false), "bulk", false},
		{app.origin + "/subscription/" + s.digest("subscription", "template-jsonl-v1") + "/configs.jsonl", "bulk", false},
		{app.networkURL("datacenter", "amazon", "configs.json"), "bulk", false},
		{app.networkURL("datacenter", "amazon", "next.json"), "json", true},
	}
	const label = "🇩🇪 Germany"
	for _, ep := range endpoints {
		t.Run(ep.format, func(t *testing.T) {
			rr := exportRequest(t, app.Handler(), "GET", ep.path)
			body := rr.Body.Bytes()
			if rr.Code != 200 || rr.Header().Get("X-Content-SHA256") != repair.Digest(body) {
				t.Fatal("status or digest", rr.Code)
			}
			if ep.single {
				_, params, err := mime.ParseMediaType(rr.Header().Get("Content-Disposition"))
				if err != nil || !strings.HasPrefix(params["filename"], label+".") || rr.Header().Get("Profile-Title") != "base64:"+base64.StdEncoding.EncodeToString([]byte(label)) {
					t.Fatal("incorrect single title", rr.Header())
				}
			}
			if ep.format == "raw" {
				if ep.single && rr.Header().Get("X-Raw-SHA256") != row.Hash {
					t.Fatal("verified raw identity")
				}
				link, err := url.Parse(strings.TrimSpace(string(body)))
				if err != nil || link.Fragment != label || strings.Contains(string(body), "synthetic") {
					t.Fatal("raw label", err)
				}
				return
			}
			if ep.single && rr.Header().Get("X-Candidate-SHA256") != row.CandidateHash {
				t.Fatal("verified candidate identity")
			}
			candidates := exportObjects(t, body)
			named, err := exportname.Render(result.Candidate, label)
			if err != nil || len(candidates) != 1 || !bytes.Equal(candidates[0], named) {
				t.Fatal("incorrect published candidate", err)
			}
			var v struct{ Remarks string }
			if err := json.Unmarshal(candidates[0], &v); err != nil || v.Remarks != label {
				t.Fatal("incorrect remarks")
			}
		})
	}
}
