package probe

import "testing"

func TestMinimalHealthIsBidirectionalAndExact(t *testing.T) {
	e := map[string]string{"target_core": "passed", "bundled_core": "passed", "app_import_contract": "passed", "minimal_health_version": "minimal_health_v1", "minimal_download": "passed", "minimal_upload": "passed", "minimal_download_bytes": "65536", "minimal_upload_bytes": "65536"}
	if !VerifiedEvidence(e) || !VerifiedPayload(e) {
		t.Fatal("valid minimal proof rejected")
	}
	for _, key := range []string{"minimal_download", "minimal_upload", "minimal_download_bytes", "minimal_upload_bytes"} {
		old := e[key]
		e[key] = "failed"
		if VerifiedPayload(e) {
			t.Fatal("invalid proof accepted", key)
		}
		e[key] = old
	}
	if !VerifiedNativeEvidence(map[string]string{"native_core": "passed", "runtime_core": "sing_box_1_14_4", "minimal_health_version": "minimal_health_v1", "minimal_download": "passed", "minimal_upload": "passed", "minimal_download_bytes": "65536", "minimal_upload_bytes": "65536"}) {
		t.Fatal("native proof rejected")
	}
}
