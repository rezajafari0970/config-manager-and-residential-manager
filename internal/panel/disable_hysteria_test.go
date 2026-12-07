package panel

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestDisableHysteriaReconcilesLegacySubscriptionsAndRetainedProfiles(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	source, _ := newExportSource(t, s, "mixed", sourceURI(33))
	good, _ := newExportSource(t, s, "old-template", sourceURI(42))
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(expected int, query string, args ...any) {
		t.Helper()
		var n int
		if err := s.db.QueryRow(query, args...).Scan(&n); err != nil || n != expected {
			t.Fatalf("%s: %d want %d, err=%v", query, n, expected, err)
		}
	}
	storeBlob := func(raw string) string {
		t.Helper()
		ref, err := s.vault.Put(ctx, strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		s.vault.Release(ref.Hash)
		return ref.Hash
	}
	legacy := func(raw, kind string, retained bool) string {
		t.Helper()
		h := storeBlob(raw)
		stamp := time.Now().UnixMilli()
		exec("INSERT INTO artifacts(id,hash,kind,size,created,expires) VALUES(?,?,?,?,?,?)", h, h, kind, len(raw), stamp, stamp+3600000)
		exec("INSERT INTO memberships VALUES(?,?,1,?,?,?)", source, h, h, kind, len(raw))
		exec("INSERT OR IGNORE INTO conversion_jobs(hash) VALUES(?)", h)
		exec("UPDATE egress_jobs SET token='old-lease',lease_until=?,ever_accepted=1,state='RESIDENTIAL',valid_until=? WHERE hash=?", stamp+60000, stamp+60000, h)
		if retained {
			exec("DELETE FROM artifacts WHERE id=?", h)
		}
		return h
	}
	uri := legacy("hy2://password@proxy.example:443", "hy2", false)
	// Historical fingerprints can have a different byte representative in
	// another source. That membership must keep its own Residential job.
	aliasSource := testSource()
	aliasSource.URL = "https://example.org/alias"
	aliasID, err := s.Save(ctx, "", 0, aliasSource)
	if err != nil {
		t.Fatal(err)
	}
	aliasRaw := sourceURI(43)
	aliasHash := storeBlob(aliasRaw)
	exec("INSERT INTO memberships VALUES(?,?,1,?,'vless',?)", aliasID, uri, aliasHash, len(aliasRaw))
	retained := legacy(`{"outbounds":[{"type":"hysteria","server":"relay.example"}]}`, "json", true)
	// A legacy template on an otherwise healthy input must be re-prepared
	// without detaching its input from the source.
	template := storeBlob(`{"outbounds":[{"protocol":"vless","streamSettings":{"network":"hysteria"}}]}`)
	exec("UPDATE conversion_results SET candidate_hash=? WHERE hash IN(SELECT raw_hash FROM memberships WHERE source_id=?)", template, good)
	exec("INSERT INTO network_rotation_state(scope,cycle) VALUES('test-scope',1)")
	exec("INSERT INTO network_rotation_queue VALUES('test-scope',1,?)", template)
	before, err := egressMetricState(ctx, s.db)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := s.reconcileDisabledProtocols(); err != nil {
			t.Fatal(err)
		}
	}
	after, err := egressMetricState(ctx, s.db)
	if err != nil || before.Registered != after.Registered {
		t.Fatalf("replacing a representative changed registrations: %d -> %d, err=%v", before.Registered, after.Registered, err)
	}
	count(0, "SELECT count(*) FROM metadata WHERE key='egress-representative-registration-floor'")
	count(1, "SELECT count(*) FROM memberships WHERE source_id=?", source)
	count(1, "SELECT stored_count FROM sources WHERE id=?", source)
	count(1, "SELECT count(*) FROM conversion_results WHERE hash IN(SELECT raw_hash FROM memberships WHERE source_id=?)", source)
	count(0, "SELECT count(*) FROM conversion_jobs WHERE hash IN(?,?)", uri, retained)
	count(0, "SELECT count(*) FROM egress_inventory WHERE hash IN(?,?)", uri, retained)
	count(2, "SELECT count(*) FROM egress_jobs WHERE hash IN(?,?) AND paused=1 AND state='DELETED' AND reason='protocol_disabled' AND ever_accepted=0 AND candidate_hash='' AND token=''", uri, retained)
	for _, blocked := range []string{uri, retained} {
		if kept, err := s.Referenced(ctx, blocked); err != nil || kept {
			t.Fatalf("ineligible profile kept alive in vault: kept=%t, err=%v", kept, err)
		}
	}
	count(1, "SELECT count(*) FROM conversion_inputs WHERE hash IN(SELECT raw_hash FROM memberships WHERE source_id=?)", good)
	count(0, "SELECT count(*) FROM conversion_results WHERE candidate_hash=?", template)
	count(0, "SELECT count(*) FROM network_rotation_queue WHERE candidate_hash=?", template)
	count(1, "SELECT count(*) FROM egress_unique WHERE identity=? AND hash=?", uri, aliasHash)
	count(1, "SELECT count(*) FROM artifacts WHERE id=? AND hash=?", uri, aliasHash)
	count(0, "SELECT count(*) FROM egress_work WHERE hash=?", aliasHash) // A replacement alone has no new source receipt.
	count(0, "SELECT count(*) FROM input_exclusions")
}

func TestRestoredHysteriaCandidateIsWithheldAndRetired(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	source, _ := newExportSource(t, s, "restored", sourceURI(73))
	raw := `{"outbounds":[{"type":"hysteria2","server":"relay.example"}]}`
	hash := repair.Digest([]byte(raw))
	_, err := s.db.Exec("UPDATE conversion_results SET candidate_hash=? WHERE hash IN(SELECT raw_hash FROM memberships WHERE source_id=?)", hash, source)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.reconcileDisabledProtocols(); err != nil {
		t.Fatal(err)
	}
	if s.allowedProtocols.contains(hash) {
		t.Fatal("missing candidate entered the allowlist")
	}
	ref, err := s.vault.Put(ctx, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer s.vault.Release(ref.Hash)
	if body, err := s.openExportBlob(hash); body != nil || err != ErrNotFound {
		t.Fatal("restored Hysteria candidate reached export", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var count int
		if err = s.db.QueryRow("SELECT count(*) FROM conversion_results WHERE candidate_hash=?", hash).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("obsolete candidate remained eligible for rotation")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestNewBlobsMustPassPolicyOnFirstRead(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	for _, raw := range []string{
		"socks5://proxy.example:1080",
		`{"outbounds":[{"type":"tuic","server":"example.org"}]}`,
		`{"outbounds":[{"protocol":"vmess"},{"protocol":"hysteria"}]}`,
		`{"outbound":{"protocol":"trojan"},"outboundDetour":[{"protocol":"hysteria"}]}`,
	} {
		ref, err := s.vault.Put(ctx, strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		s.vault.Release(ref.Hash)
		body, err := s.openExportBlob(ref.Hash)
		if body != nil {
			body.Close()
			t.Fatalf("new unsupported bytes became readable: %s", raw)
		}
		if err != ErrNotFound || s.allowedProtocols.contains(ref.Hash) {
			t.Fatalf("admission returned %v", err)
		}
	}
	raw := sourceURI(23)
	ref, err := s.vault.Put(ctx, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer s.vault.Release(ref.Hash)
	body, err := s.openExportBlob(ref.Hash)
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	if !s.allowedProtocols.contains(ref.Hash) {
		t.Fatal("allowed immutable bytes not memoized")
	}
}

func TestRetireOlderDisabledQuarantineWithoutVaultBytes(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	h := repair.Digest([]byte("retired unavailable profile"))
	if _, err := s.db.Exec("INSERT INTO egress_jobs(hash,kind,size,first_seen,last_seen,state,reason,paused,ever_accepted) VALUES(?,'json',2,1,1,'QUARANTINED','protocol_disabled',1,1)", h); err != nil {
		t.Fatal(err)
	}
	if err := s.reconcileDisabledProtocols(); err != nil {
		t.Fatal(err)
	}
	if retained, err := s.Referenced(ctx, h); err != nil || retained {
		t.Fatalf("older quarantine retained: %t, %v", retained, err)
	}
}

func TestProtocolInventorySelectionCoversRetainedAndDetachedInputs(t *testing.T) {
	s := testStore(t)
	inputs := []string{sourceURI(301), sourceURI(302), sourceURI(303), sourceURI(304), sourceURI(305), sourceURI(306)}
	source, _ := newExportSource(t, s, "protocol-inventory", inputs...)
	hash := func(i int) string { return repair.Digest([]byte(inputs[i])) }
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	// A completed current member, accepted and quarantined detached identities,
	// and a withdrawn first arrival with a backlog receipt all need verification.
	exec("UPDATE egress_jobs SET first_completed=1 WHERE hash IN(?,?,?)", hash(0), hash(1), hash(2))
	exec("UPDATE egress_jobs SET ever_accepted=1 WHERE hash=?", hash(1))
	exec("INSERT INTO egress_iran_guard(identity,state,first_seen) SELECT identity,'QUARANTINED',1 FROM egress_unique WHERE hash=?", hash(2))
	exec("INSERT INTO egress_first_backlog(source_id,hash) VALUES(?,?)", source, hash(3))
	exec("DELETE FROM memberships WHERE raw_hash IN(?,?,?)", hash(1), hash(2), hash(3))
	// Candidates cannot bypass the actual inventory view.
	exec("UPDATE egress_first_arrivals SET received_at=0 WHERE identity=(SELECT identity FROM egress_unique WHERE hash=?)", hash(4))
	exec("UPDATE egress_jobs SET state='DELETED' WHERE hash=?", hash(5))
	exec("UPDATE egress_jobs SET candidate_hash=hash||'-candidate'")
	pendingCount(t, s.db, 4, "SELECT count(*) FROM egress_inventory")
	pendingCount(t, s.db, 4, protocolInventoryCTE+" SELECT count(*) FROM live_inventory")
	pendingCount(t, s.db, 0, protocolInventoryCTE+" SELECT count(*) FROM (SELECT hash,kind,candidate_hash FROM egress_inventory EXCEPT SELECT hash,kind,candidate_hash FROM live_inventory)")
}
