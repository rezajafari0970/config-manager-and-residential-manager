package panel

import (
	"testing"
	"time"
)

// Presentation accounting must never count a core-only or infrastructure
// receipt as a completed network connection test.
func TestCoverageSeparatesCoreFromRealConnectionEvidence(t *testing.T) {
	now := time.Now().UnixMilli()
	samples := []Conversion{
		{Current: true, Core: "passed", Connection: "not_run", Tested: now, State: "blocked", Code: "endpoint_dns_failed"},
		{Current: true, Core: "passed", Connection: "passed", Tested: now, ValidUntil: now + 60000, CandidateHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Current: true, Core: "passed", Connection: "failed", Tested: now, Code: "proxy_request_failed"},
		{Current: true, Core: "failed", Connection: "not_run", Tested: now, Code: "client_core_incompatible"},
		{Current: false, Core: "passed", Connection: "passed", Tested: now - 100000},
	}
	var c ConversionCoverage
	for _, v := range samples {
		c.Add(v, now)
	}
	if c.Total != 5 || c.CorePassed != 3 || c.Tested != 4 {
		t.Fatalf("structural ledger mismatch: %+v", c)
	}
	if c.ConnectionTested != 2 || c.ConnectionPassed != 1 || c.ConnectionFailedTest != 1 || c.ConnectionNotRun != 2 {
		t.Fatalf("core-only receipt presented as network test: %+v", c)
	}
	if c.Ready != 1 || c.Total != c.Ready+c.Queued+c.Running+c.Structural+c.ConnectionFailed+c.Environment+c.Expired+c.Paused+c.Withheld+c.PolicyUnavailable+c.DNSUnresolved {
		t.Fatalf("presentation ledger is not exclusive: %+v", c)
	}
}
