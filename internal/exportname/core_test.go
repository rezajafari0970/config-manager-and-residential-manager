package exportname

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/native"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
)

func TestCountryTitleWithProjectImportersAndCores(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	wg := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = " + key + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0"
	prepared, supported := native.Prepare([]byte(wg))
	namedINI := named(t, wg, germany)
	again, imported := native.Prepare([]byte(namedINI))
	if !supported || !imported || len(prepared.Candidates) != 1 || len(again.Candidates) != 1 || !bytes.Equal(prepared.Candidates[0].Config, again.Candidates[0].Config) {
		t.Fatal("named WireGuard INI changed the generated native tunnel")
	}
	type sample struct {
		name string
		raw  string
		env  string
		args []string
	}
	samples := []sample{
		{"WireGuard endpoint", string(prepared.Candidates[0].Config), "SING_BOX_TEST_BINARY", []string{"check", "-c"}},
		{"sing-box outbound", `{"outbounds":[{"type":"trojan","tag":"proxy","server":"192.0.2.1","server_port":443,"password":"sample","tls":{"enabled":true,"server_name":"example.com"}}],"route":{"final":"proxy"}}`, "SING_BOX_TEST_BINARY", []string{"check", "-c"}},
	}
	link := "vless://00000000-0000-4000-a000-000000000001@192.0.2.1:443?security=tls&sni=example.com#old"
	xray := probe.Prepare([]byte(link))
	if len(xray.Candidates) == 0 {
		t.Fatal("Xray synthetic fixture has no candidate")
	}
	samples = append(samples, sample{"Xray outbound", string(xray.Candidates[0].Config), "XRAY_TEST_BINARY", []string{"run", "-test", "-c"}})
	for _, sample := range samples {
		t.Run(sample.name, func(t *testing.T) {
			rendered := named(t, sample.raw, germany)
			if !bytes.Contains([]byte(rendered), []byte(germany)) {
				t.Fatal("profile missing country title")
			}
			if core := os.Getenv(sample.env); core != "" {
				file := filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(file, []byte(rendered), 0600); err != nil {
					t.Fatal(err)
				}
				if out, err := exec.Command(core, append(sample.args, file)...).CombinedOutput(); err != nil {
					t.Fatalf("named profile failed pinned core: %v: %s", err, out)
				}
			}
		})
	}
}
