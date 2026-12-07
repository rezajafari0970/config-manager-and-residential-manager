package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

// Aliases from separate links flow through ordinary collection and the same
// Datacenter reads the public API uses. Refresh without accessible config
// blobs proves that metadata maintenance does not parse another raw file.
func TestNetworkEntryOnceAcrossAliases(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	add := func(name, raw string) string {
		input := testSource()
		input.URL = "https://example.com/" + name
		src, err := s.Save(ctx, "", 0, input)
		if err != nil {
			t.Fatal(err)
		}
		j := claimOne(t, s, src)
		if err = s.Complete(ctx, j, fixtureResult(t, s, raw), time.Now()); err != nil {
			t.Fatal(err)
		}
		return src
	}
	const raw = "vless://00000000-0000-4000-8000-000000000001@104.16.0.17:443?security=tls&sni=example.com"
	first := add("a", raw+"#one")
	second := add("b", raw+"#two")
	third := strings.Replace(raw, "000001@", "000002@", 1)
	blocked := add("c", third+"#disabled")
	if _, err := s.db.Exec("INSERT INTO config_controls(id,action,created,expires) SELECT artifact_id,'disabled',1,? FROM memberships WHERE source_id=?", time.Now().Add(time.Hour).UnixMilli(), blocked); err != nil {
		t.Fatal(err)
	}
	coverage := func(want networkEntryProgress) {
		t.Helper()
		got, err := networkIngressCoverage(ctx, s.reader())
		if err != nil || got != want {
			t.Fatalf("coverage: got %+v err=%v want %+v", got, err, want)
		}
	}
	coverage(networkEntryProgress{Total: 2, Eligible: 1, Excluded: 1, Pending: 1})
	var jobs []networkEntryJob
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			list, err := s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			jobs = append(jobs, list...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(jobs) != 1 {
		t.Fatalf("got %d competing claims", len(jobs))
	}
	original := jobs[0]
	if _, err := s.db.Exec("UPDATE network_entry_profiles SET lease_until=0 WHERE identity=?", original.identity); err != nil {
		t.Fatal(err)
	}
	take := func() networkEntryJob {
		t.Helper()
		list, err := s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
		if err != nil || len(list) != 1 {
			t.Fatalf("claim: %d %v", len(list), err)
		}
		return list[0]
	}
	j := take()
	if j.hash == original.hash || j.token == original.token || j.identity != original.identity {
		t.Fatal("expired work did not rotate representative and token")
	}
	cache := networkCache{s}
	deadline := time.Now().Add(time.Hour).UnixMilli()
	if err := cache.Put(ctx, "feed/cloudflare", networkclass.Record{Data: []byte(`["104.16.0.0/12"]`), Expires: deadline, Refresh: deadline}); err != nil {
		t.Fatal(err)
	}
	classifier := networkclass.New(cache)
	if err := s.runNetworkEntry(ctx, classifier, original); err != nil {
		t.Fatal(err)
	}
	var parsed int64
	if err := s.db.QueryRow("SELECT parsed FROM network_entry_profiles WHERE identity=?", j.identity).Scan(&parsed); err != nil || parsed != 0 {
		t.Fatal("lost claim wrote a receipt", err)
	}
	if err := s.runNetworkEntry(ctx, classifier, j); err != nil {
		t.Fatal(err)
	}
	var ciphertext []byte
	state := func() {
		t.Helper()
		if err := s.db.QueryRow("SELECT parsed,endpoints FROM network_entry_profiles WHERE identity=?", j.identity).Scan(&parsed, &ciphertext); err != nil {
			t.Fatal(err)
		}
		data, err := s.open("network-entry/"+j.identity, ciphertext)
		var hosts []string
		if err != nil || json.Unmarshal(data, &hosts) != nil || len(hosts) != 1 || hosts[0] != "104.16.0.17" || bytes.Contains(ciphertext, []byte(hosts[0])) {
			t.Fatal("sealed endpoints not available", err)
		}
	}
	state()
	initial := parsed
	initialCipher := bytes.Clone(ciphertext)
	coverage(networkEntryProgress{Total: 2, Eligible: 1, Excluded: 1, Assessed: 1, RecentFirstAssessments: 1})
	for _, src := range []string{first, second} {
		// Transfer ownership while at least one source is enabled; revoking
		// the last source is an explicit purge of its private DC receipt.
		if _, err := s.db.Exec("UPDATE sources SET enabled=1 WHERE id=?", src); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec("UPDATE sources SET enabled=0 WHERE id!=? AND id!=?", src, blocked); err != nil {
			t.Fatal(err)
		}
		entries, err := s.networkEntries(ctx, s.reader(), "cdn", "cloudflare")
		if err != nil || len(entries) != 1 || entries[0].ID != j.identity {
			var provider, reason string
			var checked, until int64
			errProfile := s.db.QueryRow("SELECT cdn,reason,checked,expires FROM network_entry_profiles WHERE identity=?", j.identity).Scan(&provider, &reason, &checked, &until)
			choices, errChoices := queryScopedConversions(ctx, s.reader(), "", []string{j.identity}, "", 0, true, false)
			t.Fatalf("canonical alias: %d entries,err=%v; profile=%s reason=%s checked=%d expires=%d profileErr=%v; selected=%d err=%v", len(entries), err, provider, reason, checked, until, errProfile, len(choices), errChoices)
		}
	}
	if _, err := s.db.Exec("UPDATE sources SET enabled=1"); err != nil {
		t.Fatal(err)
	}
	due := func() {
		if _, err := s.db.Exec("UPDATE network_entry_profiles SET next_run=0"); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
	if err != nil || len(list) != 0 {
		t.Fatal("repeated work", len(list), err)
	}
	parked := []string{filepath.Join(s.vault.Directory(), j.hash+".blob"), filepath.Join(s.vault.Directory(), original.hash+".blob")}
	for _, p := range parked {
		if err := os.Rename(p, p+".park"); err != nil {
			t.Fatal(err)
		}
	}
	due()
	if err = s.runNetworkEntry(ctx, classifier, take()); err != nil {
		t.Fatal("metadata refresh read raw again", err)
	}
	state()
	if parsed != initial || !bytes.Equal(ciphertext, initialCipher) {
		t.Fatal("static receipt changed on metadata-only refresh")
	}
	for _, p := range parked {
		if err := os.Rename(p+".park", p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.db.Exec("UPDATE network_entry_profiles SET endpoints=x'00',next_run=0"); err != nil {
		t.Fatal(err)
	}
	if err = s.runNetworkEntry(ctx, classifier, take()); err != nil {
		t.Fatal(err)
	}
	state()
	if parsed != initial || bytes.Equal(ciphertext, initialCipher) {
		t.Fatal("cache corruption did not self-repair")
	}
	if _, err := s.db.Exec("DELETE FROM artifacts WHERE id=?", j.identity); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM network_entry_profiles").Scan(&count); err != nil || count != 0 {
		t.Fatal("withdrawn endpoints retained", count, err)
	}
}

func TestNetworkEntryFailedBlobDoesNotBecomeUnsupported(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	_, _ = addConversion(t, s, conversionSample)
	jobs, err := s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
	if err != nil || len(jobs) != 1 {
		t.Fatal(len(jobs), err)
	}
	j := jobs[0]
	path := filepath.Join(s.vault.Directory(), j.hash+".blob")
	if err := os.Rename(path, path+".missing"); err != nil {
		t.Fatal(err)
	}
	if err := s.runNetworkEntry(ctx, networkclass.New(nil), j); err == nil {
		t.Fatal("missing raw descriptor accepted")
	}
	p, err := networkIngressCoverage(ctx, s.reader())
	if err != nil || p.Pending != 1 || p.Unsupported != 0 {
		t.Fatal(p, err)
	}
	// Revoked claims must stop before opening the missing raw again.
	if _, err := s.db.Exec("INSERT INTO config_controls(id,action,created,expires) VALUES(?,'disabled',1,?)", j.identity, time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := s.runNetworkEntry(ctx, networkclass.New(nil), j); err != nil {
		t.Fatal("withdrawn source read its missing blob", err)
	}
}

func TestNetworkEntryRestartAfterStaticExtraction(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	src, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	fetch := claimOne(t, s, src)
	// A share URI whose literal address is valid for display. Endpoint/network
	// classification cannot admit this invalid transport and fails closed.
	const raw = "vless://synthetic@[2001:db8::1]:443?futureKey=value"
	if err := s.Complete(ctx, fetch, fixtureResult(t, s, raw), time.Now()); err != nil {
		t.Fatal(err)
	}
	take := func() networkEntryJob {
		t.Helper()
		list, err := s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
		if err != nil || len(list) != 1 {
			t.Fatalf("claim: %d %v", len(list), err)
		}
		return list[0]
	}
	j := take()
	hosts, current, err := s.readNetworkEntryEndpoints(ctx, j)
	if err != nil || !current || len(hosts) != 0 {
		t.Fatal("unsupported extraction", err)
	}
	var checked, parsed int64
	var literal bool
	if err := s.db.QueryRow("SELECT checked,parsed,literal_ipv6 FROM network_entry_profiles WHERE identity=?", j.identity).Scan(&checked, &parsed, &literal); err != nil || checked != 0 || parsed == 0 || !literal {
		t.Fatal("durable static assessment before metadata", checked, parsed, literal, err)
	}
	// Release the claim as after a process crash. No raw file is available to
	// the next worker; it must resume from the existing static assessment.
	if _, err := s.db.Exec("UPDATE network_entry_profiles SET lease_until=0 WHERE identity=?", j.identity); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.vault.Directory(), j.hash+".blob")
	if err := os.Rename(path, path+".park"); err != nil {
		t.Fatal(err)
	}
	if err := s.runNetworkEntry(ctx, networkclass.New(nil), take()); err != nil {
		t.Fatal("metadata recovery read raw", err)
	}
	var done, currentParsed int64
	if err := s.db.QueryRow("SELECT checked,parsed FROM network_entry_profiles WHERE identity=?", j.identity).Scan(&done, &currentParsed); err != nil || done == 0 || parsed != currentParsed {
		t.Fatal("metadata recovery", done, currentParsed, err)
	}
	// Terminal unsupported static profiles are not scheduled on a minute loop.
	var next int64
	if err := s.db.QueryRow("SELECT next_run FROM network_entry_profiles WHERE identity=?", j.identity).Scan(&next); err != nil || next != permanentEntryResult {
		t.Fatal("unsupported rescheduled", next, err)
	}
}
