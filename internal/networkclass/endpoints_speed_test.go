package networkclass

import (
	"bytes"
	"testing"
)

func BenchmarkConfiguredEndpoints(b *testing.B) {
	native := []byte(`{"outbounds":[{"type":"vless","server":"2001:4860::1"}],"route":{"rules":[`)
	rule := []byte(`{"domain_suffix":["example.org"],"outbound":"direct"},`)
	native = append(native, bytes.Repeat(rule, 100)...)
	native = append(native[:len(native)-1], []byte(`]}}`)...)
	for _, tc := range []struct {
		name string
		raw  []byte
		ipv6 bool
	}{{"native100rules", native, true}, {"share", raw("3.1.1.1"), false}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				hosts, ipv6 := ConfiguredEndpoints(tc.raw)
				if len(hosts) != 1 || ipv6 != tc.ipv6 {
					b.Fatal(hosts, ipv6)
				}
			}
		})
	}
}
