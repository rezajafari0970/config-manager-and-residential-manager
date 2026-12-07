package networkclass

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// Serve existing classifier fixtures locally with repeatable metadata latency.
func BenchmarkExitMetadata(b *testing.B) {
	for _, n := range []int{1, 2, 6} {
		for _, cold := range []bool{false, true} {
			b.Run(fmt.Sprintf("addresses=%d/cold=%t", n, cold), func(b *testing.B) {
				c, _ := fixture()
				original := c.HTTP.Transport
				c.HTTP.Transport = transport(func(r *http.Request) (*http.Response, error) {
					time.Sleep(8 * time.Millisecond)
					return original.RoundTrip(r)
				})
				ctx := context.Background()
				ips := []string{"3.1.1.1", "3.1.1.2", "3.1.1.3", "3.1.1.4", "3.1.1.5", "3.1.1.6"}
				rows := []ExitObservation{}
				for i, provider := range []string{"ipify", "amazon", "ifconfig", "ipify", "amazon", "ifconfig"} {
					rows = append(rows, witness(provider, ips[i%n], i/3))
				}
				c.ClassifyExit(ctx, rows)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if cold {
						for _, ip := range ips[:n] {
							c.put(ctx, "asn/"+ip, Record{})
						}
					}
					got := c.ClassifyExit(ctx, rows)
					if got.Status != "verified" || !slices.Equal(got.Providers, []string{"amazon"}) || len(got.Evidence) != n {
						b.Fatal(got)
					}
				}
			})
		}
	}
}

func TestExitOriginBudgetAndCancellation(t *testing.T) {
	c, calls := fixture()
	original := c.HTTP.Transport
	entered := make(chan string, 12)
	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var active, peak atomic.Int32
	c.HTTP.Transport = transport(func(r *http.Request) (*http.Response, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		entered <- r.URL.Query().Get("resource")
		select {
		case <-release:
			return original.RoundTrip(r)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	rows := []ExitObservation{
		witness("ipify", "3.1.1.1", 0), witness("amazon", "3.1.1.1", 0), witness("ifconfig", "3.1.1.2", 0),
		witness("ipify", "3.1.1.2", 1), witness("amazon", "3.1.1.3", 1), witness("ifconfig", "3.1.1.3", 1),
	}
	done := make(chan ExitResult, 2)
	go func() { done <- c.ClassifyExit(ctx, rows) }()
	for range ExitLookupWorkers {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("unique witnessed addresses did not overlap")
		}
	}
	// A caller waiting for the same global budget can leave independently.
	blocked, stop := context.WithTimeout(ctx, 30*time.Millisecond)
	defer stop()
	waiting := make(chan ExitResult, 1)
	one := []ExitObservation{witness("ipify", "5.9.9.9", 0), witness("amazon", "5.9.9.9", 0)}
	go func() { waiting <- c.ClassifyExit(blocked, one) }()
	select {
	case got := <-waiting:
		if got.Status != "pending" || len(got.Evidence) != 0 {
			t.Fatal(got)
		}
	case <-ctx.Done():
		t.Fatal("cancelled job waited for another job")
	}
	go func() { done <- c.ClassifyExit(ctx, rows) }()
	close(release)
	for range 2 {
		select {
		case got := <-done:
			if got.Status != "verified" || !slices.Equal(got.Providers, []string{"amazon"}) || len(got.Evidence) != 3 {
				t.Fatal(got)
			}
		case <-ctx.Done():
			t.Fatal("classification did not finish")
		}
	}
	if got := c.ClassifyExit(ctx, one); got.Status != "verified" || !slices.Equal(got.Providers, []string{"hetzner"}) {
		t.Fatal(got)
	}
	if calls.Load() != 4 || peak.Load() != ExitLookupWorkers {
		t.Fatal("requests/peak", calls.Load(), peak.Load())
	}
}

func TestExitPartialMetadataRetainsOnlyLiveMatchingOrigin(t *testing.T) {
	ctx := context.Background()
	rows := []ExitObservation{witness("ipify", "3.1.1.1", 0), witness("amazon", "5.9.1.1", 0)}
	c, _ := fixture()
	original := c.HTTP.Transport
	c.HTTP.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("resource") == "3.1.1.1" {
			return nil, fmt.Errorf("metadata unavailable")
		}
		return original.RoundTrip(r)
	})
	prev := []Evidence{{IP: "3.1.1.1", ASNs: []int{24940}, Prefix: "3.1.1.0/24", BGPMatch: "3.1.1.0/24", InventoryKey: InventoryCacheKey("asn-bgp-24940")}}
	// Both IPs must still be covered by the same live operator inventory.
	data := []byte(`["5.0.0.0/8","3.1.1.0/24"]`)
	fresh := time.Now().Add(time.Hour).UnixMilli()
	c.put(ctx, "feed/asn-bgp-24940", Record{Data: data, Expires: fresh})
	good := c.ClassifyExitWithPrior(ctx, rows, prev, fresh)
	if good.Status != "verified" || !slices.Equal(good.Providers, []string{"hetzner"}) || len(good.Evidence) != 2 || good.RetryAt <= good.Checked {
		t.Fatal(good)
	}
	for _, old := range []int64{0, time.Now().Add(-time.Hour).UnixMilli()} {
		got := c.ClassifyExitWithPrior(ctx, rows, prev, old)
		if got.Status != "pending" || len(got.Evidence) != 1 || got.Evidence[0].IP != "5.9.1.1" {
			t.Fatal(got)
		}
	}
}
