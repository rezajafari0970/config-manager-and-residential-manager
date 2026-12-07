package networkclass

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// Compare the same cached ingress route against inventories at production scale.
func BenchmarkCachedIngressInventory(b *testing.B) {
	c, _ := fixture()
	ctx := context.Background()
	fresh := time.Now().Add(time.Hour).UnixMilli()
	add := func(id string, size int, block int, extra string) {
		prefixes := make([]string, 0, size+1)
		for i := 0; i < size; i++ {
			prefixes = append(prefixes, fmt.Sprintf("%d.%d.%d.0/24", block, i/256, i%256))
		}
		if extra != "" {
			prefixes = append(prefixes, extra)
		}
		data, _ := json.Marshal(prefixes)
		c.put(ctx, "feed/"+id, Record{Data: data, Expires: fresh})
	}
	add("bunny", 956, 45, "")
	add("cloudfront", 252, 46, "")
	add("asn-bgp-16509", 23645, 44, "3.0.0.0/8")
	cfg := raw("3.1.2.3")
	if res := c.Classify(ctx, cfg); res.Datacenter != "amazon" {
		b.Fatal(res)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := c.Classify(ctx, cfg); res.Datacenter != "amazon" {
			b.Fatal(res)
		}
	}
}
