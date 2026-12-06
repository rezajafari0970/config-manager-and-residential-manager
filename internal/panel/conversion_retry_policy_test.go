package panel

import "testing"

func TestRepeatedFailuresDoNotStarveFirstProbes(t *testing.T) {
	for _, tc := range []struct {
		code     string
		failures int
		want     int64
	}{
		{"endpoint_dns_failed", 1, 60}, {"endpoint_dns_failed", 5, 5400}, {"endpoint_dns_failed", 10, 10800},
		{"nonpublic_endpoint_blocked", 10, 10800}, {"missing_reality_public_key", 3, 21600},
		{"unknown_vmess_field", 3, 21600}, {"peer_closed_connection", 10, 1800},
	} {
		got := ordinaryFailureDelay(tc.code, tc.failures, 1800)
		if got != tc.want {
			t.Fatalf("%s failures=%d got=%d want=%d", tc.code, tc.failures, got, tc.want)
		}
	}
}
