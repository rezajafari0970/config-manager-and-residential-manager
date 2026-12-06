package probe

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestSideTrojanWSTLSPinnedCertificateRegression(t *testing.T) {
	path := "/fixture-@path/fixture-@path"
	raw := "trojan://fixture-password@edge.example.test:443?pcs=" + strings.Repeat("ab", 32) + "&path=" + url.QueryEscape(path) + "&security=tls&insecure=0&host=ws.example.test.&type=ws&allowInsecure=0&sni=sni.example.test#sample"
	p := Prepare([]byte(raw))
	if p.Code != "prepared" || len(p.Candidates) == 0 {
		t.Fatalf("valid Trojan share rejected: %s", p.Code)
	}
	var obj map[string]any
	if err := json.Unmarshal(p.Candidates[0].Config, &obj); err != nil {
		t.Fatal(err)
	}
	b := string(p.Candidates[0].Config)
	for _, want := range []string{"edge.example.test", "pinnedPeerCertSha256", "sni.example.test", "wsSettings", "fixture-@path"} {
		if !strings.Contains(b, want) {
			t.Fatalf("lost %s", want)
		}
	}
}
