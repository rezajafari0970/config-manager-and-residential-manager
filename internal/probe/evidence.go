package probe

// VerifiedEvidence preserves exact core and app-import acceptance, but no
// unrelated website, DNS/QUIC reachability or HTTP/3 gate.
func VerifiedEvidence(e map[string]string) bool {
	return e["target_core"] == "passed" && e["bundled_core"] == "passed" && e["app_import_contract"] == "passed"
}

// VerifiedPayload requires both directions to transfer exact nonzero bytes.
func VerifiedPayload(e map[string]string) bool {
	size := "65536"
	if e["minimal_health_version"] == "minimal_health_v2" {
		size = "1048576"
	} else if e["minimal_health_version"] != "minimal_health_v1" {
		return false
	}
	return e["minimal_download"] == "passed" && e["minimal_upload"] == "passed" &&
		e["minimal_download_bytes"] == size && e["minimal_upload_bytes"] == size
}

func VerifiedNativeEvidence(e map[string]string) bool {
	return e["native_core"] == "passed" && e["runtime_core"] == "sing_box_1_14_4" && VerifiedPayload(e)
}
