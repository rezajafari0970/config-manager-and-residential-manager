package exportname

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
)

func TestCountryLabels(t *testing.T) {
	for code, want := range map[string]string{
		"de": "🇩🇪 Germany", " RU ": "🇷🇺 Russia", "US": "🇺🇸 United States",
		"AE": "🇦🇪 United Arab Emirates", "XK": "🇽🇰 Kosovo", "AX": "🇦🇽 Åland Islands",
		"": "", "ZZ": "", "EU": "", "UK": "", "USA": "",
	} {
		got, ok := CountryLabel(code)
		if got != want || ok != (want != "") {
			t.Errorf("CountryLabel(%q) = %q, %v; want %q", code, got, ok, want)
		}
	}
	if len(countryNames) != 250 {
		t.Fatalf("country table contains %d entries", len(countryNames))
	}
	for code := range countryNames {
		got, ok := CountryLabel(code)
		runes := []rune(got)
		if !ok || len(runes) < 4 || runes[0] != '🇦'+rune(code[0]-'A') || runes[1] != '🇦'+rune(code[1]-'A') || runes[2] != ' ' {
			t.Errorf("invalid flag or separator for %q", code)
		}
	}
}

const germany = "🇩🇪 Germany"

func named(t *testing.T, raw, label string) string {
	t.Helper()
	b := []byte(raw)
	got, err := Render(b, label)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if string(b) != raw {
		t.Fatal("Render mutated its input")
	}
	again, err := Render(got, label)
	if err != nil || !bytes.Equal(again, got) {
		t.Fatalf("repeat Render changed the result: %v", err)
	}
	return string(got)
}

func TestURIFragmentsPreservePayload(t *testing.T) {
	for _, scheme := range []string{"vless", "trojan", "ss", "wg", "wireguard", "vmess"} {
		body := scheme + "://u%23n@node.example:443/a%2Fb?path=%2Fx%23z&k=v%20x&k=y"
		for _, original := range []string{body, body + "#old%20name"} {
			for _, label := range []string{germany, "🌐 Unknown", "🌐 Multiple Countries", "🇦🇬 Antigua & Barbuda"} {
				got := named(t, original, label)
				head, fragment, ok := strings.Cut(got, "#")
				decoded, err := url.PathUnescape(fragment)
				if !ok || head != body || err != nil || decoded != label {
					t.Errorf("changed payload or incorrect fragment for %s", scheme)
				}
			}
		}
	}
}

func TestVMessPayloadAndOptionalFragment(t *testing.T) {
	original := `{"ps":"old","add":"host.invalid","path":"/old","precise":9007199254740993,"next":{"ps":"old"}}`
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		for _, fragment := range []string{"", "#old"} {
			raw := "vmess://" + url.PathEscape(enc.EncodeToString([]byte(original))) + fragment
			got := named(t, raw, germany)
			body, frag, _ := strings.Cut(strings.TrimPrefix(got, "vmess://"), "#")
			var decoded []byte
			for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
				if b, err := encoding.DecodeString(body); err == nil {
					decoded = b
					break
				}
			}
			if string(decoded) != strings.Replace(original, `"old"`, `"`+germany+`"`, 1) || (fragment != "" && frag != url.PathEscape(germany)) || (fragment == "" && frag != "") {
				t.Error("VMess has incorrect metadata or changed connection settings")
			}
		}
	}
}

func TestXrayAndWrappedJSON(t *testing.T) {
	doc := `{ "outbounds":[{"protocol":"vless","tag":"proxy","remarks":"nested"}], "routing":{"rules":[{"outboundTag":"proxy"}]}, "remarks" : "old" }`
	want := strings.Replace(doc, `"old"`, `"`+germany+`"`, 1)
	if got := named(t, doc, germany); got != want {
		t.Errorf("unexpected JSON: %s", got)
	}
	if got := named(t, `{"routing":{"rules":[]}}`, germany); got != `{"remarks":"`+germany+`","routing":{"rules":[]}}` {
		t.Errorf("missing remarks: %s", got)
	}
	for _, scheme := range []string{"json", "custom", "httpcustom", "napsternet"} {
		raw := scheme + "://" + url.PathEscape(doc) + "#old"
		got := named(t, raw, germany)
		decoded, err := probe.DecodeEnvelope([]byte(got))
		if err != nil || string(decoded) != want || !strings.HasSuffix(got, "#"+url.PathEscape(germany)) {
			t.Errorf("wrong %s envelope", scheme)
		}
	}
	encoded := base64.RawStdEncoding.EncodeToString([]byte(doc))
	if got := named(t, encoded, germany); got != base64.RawStdEncoding.EncodeToString([]byte(want)) && got != base64.StdEncoding.EncodeToString([]byte(want)) {
		t.Error("standalone base64 envelope lost original serialization")
	}
	quoted, _ := json.Marshal("json://" + url.PathEscape(doc) + "#old")
	got := named(t, string(quoted), germany)
	var uri string
	if json.Unmarshal([]byte(got), &uri) != nil || !strings.HasPrefix(uri, "json://%7B") {
		t.Error("nested string/percent envelope lost source representation")
	}
}

func TestNativePreservesGraphAndUnrelatedTags(t *testing.T) {
	doc := `{"dns":{"rules":[{"rules":[{"outbound":["proxy"],"server":"dns"}]}],"servers":[{"type":"udp","tag":"dns","detour":"proxy"}]},"endpoints":[{"type":"wireguard","tag":"proxy","workers":1}],"route":{"rules":[{"action":"route","outbound":"proxy"}],"final":"proxy"}}`
	got := named(t, doc, germany)
	var actual, expected any
	if err := json.Unmarshal([]byte(got), &actual); err != nil {
		t.Fatal(err)
	}
	want := strings.ReplaceAll(doc, `"proxy"`, `"`+germany+`"`)
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(actual)
	e, _ := json.Marshal(expected)
	if !bytes.Equal(a, e) {
		t.Errorf("incorrect native routing: %s", got)
	}
	sharedLiteral := `{"outbounds":[{"type":"trojan","tag":"trojan","password":"trojan"}],"route":{"final":"trojan"}}`
	got = named(t, sharedLiteral, germany)
	if !strings.Contains(got, `"tag":"`+germany+`"`) || !strings.Contains(got, `"password":"trojan"`) || !strings.Contains(got, `"type":"trojan"`) {
		t.Error("native endpoint name or coincident credential changed incorrectly")
	}
	for _, complex := range []string{
		`{"outbounds":[{"type":"vless","tag":"p","dial_extension":"p"}],"route":{"final":"p"}}`,
		`{"outbounds":[{"type":"vless","tag":"p"},{"type":"direct","tag":"d"}]}`,
		`{"outbounds":[{"type":"vless","tag":"p"}],"route":{"rule_set":[{"tag":"rules","type":"remote"}]}}`,
	} {
		if got := named(t, complex, germany); got != complex {
			t.Error("ambiguous native graph was modified")
		}
	}
}

func TestWireGuardININameKeepsSyntax(t *testing.T) {
	for _, eol := range []string{"\n", "\r\n"} {
		head := "[Interface]" + eol
		body := "PrivateKey = secret" + eol + "[Peer]" + eol + "PublicKey = public"
		want := head + "# Name = " + germany + eol + body
		for _, existing := range []string{"", "# Name = old" + eol} {
			if got := named(t, head+existing+body, germany); got != want {
				t.Error("WireGuard INI changed outside metadata")
			}
		}
	}
}

func TestRepeatedAndAlternateDisplayNames(t *testing.T) {
	xray := `{"remarks":null,"Remarks":"old","remarks":{"old":1},"outbounds":[{"protocol":"vless","type":{"custom":true},"remarks":"nested"}]}`
	want := `{"remarks":"` + germany + `","Remarks":"` + germany + `","remarks":"` + germany + `","outbounds":[{"protocol":"vless","type":{"custom":true},"remarks":"nested"}]}`
	if got := named(t, xray, germany); got != want {
		t.Fatal("duplicate Xray names changed operational fields or left a stale title")
	}
	if got := named(t, `{"Remarks":"old"}`, germany); got != `{"remarks":"`+germany+`","Remarks":"`+germany+`"}` {
		t.Fatal("canonical metadata missing for case-variant input")
	}
	vmess := `{"ps":"one","ps":"two","name":"three","test_name":"four","add":"one","nested":{"ps":"two"}}`
	raw := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmess))
	body := strings.TrimPrefix(named(t, raw, germany), "vmess://")
	b, err := base64.StdEncoding.DecodeString(body)
	want = `{"ps":"` + germany + `","ps":"` + germany + `","name":"` + germany + `","test_name":"` + germany + `","add":"one","nested":{"ps":"two"}}`
	if err != nil || string(b) != want {
		t.Fatal("duplicate or alternate VMess display name survived")
	}
	ini := "[Interface]\n#name=old\n; Name = stale\nPrivateKey = unchanged"
	want = "[Interface]\n# Name = " + germany + "\n# Name = " + germany + "\nPrivateKey = unchanged"
	if got := named(t, ini, germany); got != want {
		t.Fatal("duplicate WireGuard name comments survived")
	}
}

func TestMalformedExportFails(t *testing.T) {
	for _, raw := range []string{"", "vmess://!!!", "vmess://e30I", "unsupported://foo", `{"a":3`, "json://garbage#old"} {
		if _, err := Render([]byte(raw), germany); err == nil {
			t.Errorf("accepted invalid %q", raw)
		}
	}
	if _, err := Render([]byte("vless://example"), "injected\nlabel"); err == nil {
		t.Fatal("accepted multiline label")
	}
}
