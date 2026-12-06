package panel

// Coverage is an exclusive partition of canonical inputs. Prepared syntax,
// attempted tests, and currently publishable connectivity are different counts.
type ConversionCoverage struct {
	Paused            int `json:"paused"`
	Withheld          int `json:"withheld"`
	Total             int `json:"total"`
	Ready             int `json:"ready"`
	Queued            int `json:"queued"`
	Running           int `json:"running"`
	Structural        int `json:"structural"`
	ConnectionFailed  int `json:"connection_failed"`
	Environment       int `json:"environment"`
	PolicyUnavailable int `json:"policy_unavailable"`
	DNSUnresolved     int `json:"dns_unresolved"`
	Expired           int `json:"expired"`
	Tested            int `json:"tested"`
	CorePassed        int `json:"core_passed"`
	// Attempt results are orthogonal to the exclusive publication partition.
	// Only an actual network connection verdict can satisfy ConnectionTested.
	ConnectionTested     int `json:"connection_tested"`
	ConnectionPassed     int `json:"connection_passed"`
	ConnectionNotRun     int `json:"connection_not_run"`
	ConnectionFailedTest int `json:"connection_failed_test"`
}

func (c Conversion) Healthy(now int64) bool {
	return c.Current && c.Core == "passed" && c.Connection == "passed" && c.ValidUntil > now && validDigest(c.CandidateHash)
}
func (c Conversion) coverageState(now int64) string {
	if c.Healthy(now) {
		return "ready"
	}
	if c.State == "running" {
		return "running"
	}
	if !c.Prepared && c.PreparationCode != "" && c.PreparationCode != "original_blob_unavailable" {
		return "structural"
	}
	if !c.Current || c.State == "queued" {
		return "queued"
	}
	if c.Connection == "passed" && c.ValidUntil <= now {
		return "expired"
	}
	if c.Core == "passed" && c.Connection == "not_run" && c.Tested > 0 {
		switch c.Code {
		case "nonpublic_endpoint_blocked":
			return "policy_unavailable"
		case "endpoint_dns_failed":
			return "dns_unresolved"
		}
	}
	switch c.Code {
	case "ipv6_relay_unavailable", "ipv6_endpoint_capacity", "ipv6_only_probe_pending", "ipv6_route_unavailable", "probe_infrastructure_error", "probe_preparation_failed", "client_core_infrastructure_error", "client_core_asset_missing", "missing_runtime_asset", "probe_resource_or_signal_failure", "original_blob_unavailable", "candidate_blob_unavailable", "probe_job_timeout":
		return "environment"
	}
	if c.Core == "failed" || c.Core == "not_run" {
		return "structural"
	}
	if c.Core == "blocked" {
		return "environment"
	}
	return "connection_failed"
}
func (v *ConversionCoverage) Add(c Conversion, now int64) {
	v.Total++
	if c.Current && c.Tested > 0 && (c.Core == "passed" || c.Core == "failed") {
		v.Tested++
	}
	if c.Current && c.Core == "passed" {
		v.CorePassed++
	}
	if c.Current {
		switch c.Connection {
		case "passed":
			if c.Tested > 0 && c.Core == "passed" {
				v.ConnectionTested++
				v.ConnectionPassed++
			}
		case "failed":
			if c.Tested > 0 && c.Core == "passed" {
				v.ConnectionTested++
				v.ConnectionFailedTest++
			}
		default:
			v.ConnectionNotRun++
		}
	}
	switch c.coverageState(now) {
	case "ready":
		v.Ready++
	case "queued":
		v.Queued++
	case "running":
		v.Running++
	case "structural":
		v.Structural++
	case "expired":
		v.Expired++
	case "environment":
		v.Environment++
	case "policy_unavailable":
		v.PolicyUnavailable++
	case "dns_unresolved":
		v.DNSUnresolved++
	default:
		v.ConnectionFailed++
	}
}
