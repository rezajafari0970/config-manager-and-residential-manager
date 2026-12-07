package networkclass

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func witness(provider, ip string, wave int) ExitObservation {
	return ExitObservation{Provider: provider, IP: ip, Wave: wave}
}
func seedBGP(t *testing.T, c *Classifier, asn, prefix string) {
	t.Helper()
	b, _ := json.Marshal([]string{prefix})
	c.put(context.Background(), "feed/asn-bgp-"+asn, Record{Data: b, Expires: time.Now().Add(time.Hour).UnixMilli()})
}
func TestV4WitnessValidationAndHostSpoofing(t *testing.T) {
	good := []ExitObservation{witness("ipify", "3.1.2.3", 0), witness("amazon", "3.1.2.3", 0)}
	b, _ := json.Marshal(good)
	if _, ok := ValidExitObservations("v4", "observed", string(b)); !ok {
		t.Fatal("two independent witnesses refused")
	}
	for _, row := range [][]ExitObservation{
		{witness("ipify", "3.1.2.3", 0), witness("ipify", "3.1.2.3", 1)},
		{witness("ipify", "127.0.0.1", 0), witness("amazon", "127.0.0.1", 0)},
		{witness("evil-provider", "3.1.2.3", 0), witness("amazon", "3.1.2.3", 0)},
		{witness("ipify", "3.1.2.3", 0), witness("ipify", "5.9.1.2", 0), witness("amazon", "5.9.1.2", 0)},
	} {
		b, _ := json.Marshal(row)
		if _, ok := ValidExitObservations("v4", "observed", string(b)); ok {
			t.Fatalf("untrusted witnesses accepted: %s", b)
		}
	}
	if _, ok := ValidExitObservations("v32", "observed", string(b)); ok {
		t.Fatal("old version promoted")
	}
}
func TestV4ConfirmedExitAndLoneOutlier(t *testing.T) {
	c, _ := fixture()
	seedBGP(t, c, "16509", "3.0.0.0/8")
	seedBGP(t, c, "24940", "5.0.0.0/8")
	ctx := context.Background()
	direct := c.ClassifyExit(ctx, []ExitObservation{witness("ipify", "3.1.2.3", 0), witness("amazon", "3.1.2.3", 0)})
	if direct.Status != "verified" || !slices.Equal(direct.Providers, []string{"amazon"}) {
		t.Fatalf("real exit not verified: %+v", direct)
	}
	outlier := c.ClassifyExit(ctx, []ExitObservation{witness("ipify", "3.1.2.3", 0), witness("amazon", "5.9.1.2", 0), witness("ifconfig", "3.1.2.3", 0)})
	if outlier.Status != "verified" || !slices.Equal(outlier.Providers, []string{"amazon"}) {
		t.Fatalf("one outlier created false multi: %+v", outlier)
	}
	multi := c.ClassifyExit(ctx, []ExitObservation{
		witness("ipify", "3.1.2.3", 0), witness("amazon", "5.9.1.2", 0), witness("ifconfig", "3.1.2.3", 0),
		witness("ipify", "5.9.1.2", 1), witness("amazon", "3.1.2.3", 1), witness("ifconfig", "5.9.1.2", 1)})
	if multi.Status != "multi" || !slices.Equal(multi.Providers, []string{"amazon", "hetzner"}) {
		t.Fatalf("two real egress networks lost: %+v", multi)
	}
	c.put(ctx, "feed/asn-bgp-16509", Record{})
	if result := c.ClassifyExit(ctx, []ExitObservation{witness("ipify", "3.1.2.3", 0), witness("amazon", "3.1.2.3", 0)}); result.Status != "pending" {
		t.Fatal("expired BGP promoted network", result)
	}
}
func TestV4CloudflareExitAndIPv6Unknown(t *testing.T) {
	c, _ := fixture()
	ctx := context.Background()
	now := time.Now().Add(time.Hour).UnixMilli()
	ev := Evidence{IP: "104.16.1.1", Prefix: "104.16.0.0/12", ASNs: []int{13335}}
	b, _ := json.Marshal(ev)
	c.put(ctx, "asn/104.16.1.1", Record{Data: b, Expires: now})
	out := c.ClassifyExit(ctx, []ExitObservation{witness("ipify", ev.IP, 0), witness("ifconfig", ev.IP, 0)})
	if out.Status != "verified" || !slices.Equal(out.Providers, []string{"cloudflare-exit"}) {
		t.Fatal("exit Cloudflare not separated from ingress CDN", out)
	}
	ev = Evidence{IP: "2001:4860::1", Prefix: "2001:4860::/32", ASNs: []int{15169}}
	b, _ = json.Marshal(ev)
	c.put(ctx, "asn/2001:4860::1", Record{Data: b, Expires: now})
	out = c.ClassifyExit(ctx, []ExitObservation{witness("ipify", ev.IP, 0), witness("amazon", ev.IP, 0)})
	if out.Status != "unknown" || !out.IPv6 {
		t.Fatal("unknown but verified IPv6 exit lost", out)
	}
}

func TestV4SafeReceiptIPParsing(t *testing.T) {
	good := map[string]string{"network_exit_version": "v4", "network_exit_status": "observed", "network_exit_ipify_0": "v405090102", "network_exit_amazon_0": "v405090102"}
	got, ok := ParseExitChecks(good)
	if !ok || len(got) != 2 || got[0].IP != "5.9.1.2" || got[1].IP != "5.9.1.2" {
		t.Fatalf("valid bounded observation lost: %v %+v", ok, got)
	}
	for _, v := range []string{"v405090102invalid", "v6bad", "v40509010x"} {
		altered := map[string]string{}
		for k, value := range good {
			altered[k] = value
		}
		altered["network_exit_amazon_0"] = v
		if _, ok = ParseExitChecks(altered); ok {
			t.Fatalf("invalid receipt accepted: %s", v)
		}
	}
}

func TestExitAllSixIndependentWitnessSlots(t *testing.T) {
	ctx := context.Background()
	c, _ := fixture()
	rows := []ExitObservation{
		witness("ipify", "3.1.2.1", 0), witness("amazon", "3.1.2.2", 0), witness("ifconfig", "5.9.1.1", 0),
		witness("ipify", "5.9.1.2", 1), witness("amazon", "5.9.1.3", 1), witness("ifconfig", "3.1.2.3", 1),
	}
	for _, n := range []int{5, 6} {
		got := c.ClassifyExit(ctx, rows[:n])
		if got.Status != "multi" || !slices.Equal(got.Providers, []string{"amazon", "hetzner"}) || len(got.Evidence) != n {
			t.Fatalf("%d distinct witnessed addresses: %+v", n, got)
		}
	}
	// Six lone, unrelated origins cannot corroborate a combined unknown exit.
	until := time.Now().Add(time.Hour).UnixMilli()
	for i, row := range rows {
		ip := netip.MustParseAddr(row.IP)
		data, err := json.Marshal(Evidence{IP: row.IP, Prefix: netip.PrefixFrom(ip, 24).Masked().String(), ASNs: []int{29001 + i}})
		if err != nil {
			t.Fatal(err)
		}
		c.put(ctx, "asn/"+row.IP, Record{Data: data, Expires: until})
	}
	got := c.ClassifyExit(ctx, rows)
	if got.Status != "pending" || len(got.Providers) != 0 || got.IPv6 || len(got.Evidence) != len(rows) {
		t.Fatalf("unrelated origins granted membership: %+v", got)
	}
}
