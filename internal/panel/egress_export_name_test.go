package panel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

func TestNativeResidentialExportNamesKeepProofBlobs(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	raw := `{"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":10808}],"outbounds":[{"tag":"upstream","type":"trojan","server":"192.0.2.1","server_port":443,"password":"synthetic","tls":{"enabled":true,"server_name":"example.com"}}],"route":{"final":"upstream"}}`
	commitProbeInputs(t, s, id, raw)
	j, err := s.ClaimEgress(ctx)
	if err != nil || j == nil {
		t.Fatal("first grant", err)
	}
	report := syntheticEgress(*j)
	report.Core, report.CoreSHA = egress.NativeID, egress.NativeSHA
	if err = s.CompleteEgress(ctx, egress.Completion{Job: *j, Report: report}); err != nil {
		t.Fatal(err)
	}
	app, err := NewServer(s, "http://127.0.0.1:18191")
	if err != nil {
		t.Fatal(err)
	}
	for file, path := range (egressModule{app}).links() {
		response := exportRequest(t, app.Handler(), "GET", path)
		payload := response.Body.Bytes()
		if response.Code != http.StatusOK || response.Header().Get("X-Content-SHA256") != egress.Hash(payload) {
			t.Fatal(file, "named output or checksum unavailable", response.Code)
		}
		if file == "configs.json" {
			var values []json.RawMessage
			if json.Unmarshal(payload, &values) != nil || len(values) != 1 {
				t.Fatal("native array membership")
			}
			payload = values[0]
		}
		var native struct {
			Remarks   json.RawMessage
			Outbounds []struct{ Tag, Server, Password string }
			Route     struct{ Final string }
		}
		if err := json.Unmarshal(payload, &native); err != nil || len(native.Outbounds) != 1 || len(native.Remarks) != 0 {
			t.Fatal(file, "invalid native profile", err)
		}
		out := native.Outbounds[0]
		if out.Tag != "🇹🇷 Türkiye" || out.Server != "192.0.2.1" || out.Password != "synthetic" || native.Route.Final != out.Tag {
			t.Fatal(file, "native name or routing changed")
		}
		if file == "next.json" && !strings.HasPrefix(response.Header().Get("Profile-Title"), "base64:") {
			t.Fatal("rotating download lacks a profile title")
		}
	}
	for _, variant := range egress.Prepare(j.Raw).Variants {
		blob, err := s.openExportBlob(variant.Hash)
		if err != nil {
			t.Fatal("missing original proof blob", variant.Name, err)
		}
		data, err := io.ReadAll(blob)
		blob.Close()
		if err != nil || egress.Hash(data) != variant.Hash {
			t.Fatal("stored proof blob changed", variant.Name, err)
		}
	}
}
