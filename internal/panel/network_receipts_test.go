package panel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
)

func TestNetworkReceiptMustMatchCurrentMeasurement(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	_, job := addConversion(t, s, conversionSample)
	if err := s.CompleteProbe(ctx, conversionResult(job, 0, true)); err != nil {
		t.Fatal(err)
	}
	var original string
	var tested, until int64
	if err := s.db.QueryRow("SELECT e.metadata,r.tested,r.valid_until FROM conversion_results r JOIN conversion_evidence e USING(hash) WHERE r.hash=?", job.Hash).Scan(&original, &tested, &until); err != nil {
		t.Fatal(err)
	}
	hashes, _ := json.Marshal([]string{job.Hash})
	check := func(want bool) {
		t.Helper()
		rows, err := s.networkReceipts(ctx, s.reader(), string(hashes))
		if err != nil {
			t.Fatal(err)
		}
		if got := rows[job.Hash].qualified; got != want {
			t.Fatalf("qualified = %t; want %t", got, want)
		}
	}
	check(true)
	replace := func(field string, value any) {
		t.Helper()
		if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(?,?,?) WHERE hash=?", original, field, value, job.Hash); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []struct {
		field string
		value any
	}{
		{"$.raw_sha256", strings.Repeat("a", 64)}, {"$.runtime_sha256", strings.Repeat("a", 64)}, {"$.pipeline", "stale"},
		{"$.tested", tested - 1}, {"$.tested", until - 1}, {"$.tested", until}, {"$.checks.network_route_google", "failed"},
	} {
		replace(item.field, item.value)
		check(false)
	}
	replace("$.tested", tested)
	check(true)
	if _, err := s.db.Exec("UPDATE conversion_results SET tested=tested+1 WHERE hash=?", job.Hash); err != nil {
		t.Fatal(err)
	}
	check(false)
}
func BenchmarkDatacenterServiceReceipt(b *testing.B) {
	checks := syntheticCompatibilityEvidence()
	data, err := json.Marshal(map[string]any{"raw_sha256": strings.Repeat("a", 64), "candidate_sha256": strings.Repeat("b", 64), "runtime_sha256": strings.Repeat("b", 64), "pipeline": convert.Version, "tested": int64(123), "code": "https_payload_verified", "checks": checks})
	if err != nil || !parseNetworkReceipt(data).qualified {
		b.Fatal("invalid fixture", err)
	}
	b.Run("parse", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !parseNetworkReceipt(data).qualified {
				b.Fatal("receipt")
			}
		}
	})
	b.Run("cached", func(b *testing.B) {
		var c networkReceiptCache
		c.fromBytes(data)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if !c.fromBytes(data).qualified {
				b.Fatal("receipt")
			}
		}
	})
}
