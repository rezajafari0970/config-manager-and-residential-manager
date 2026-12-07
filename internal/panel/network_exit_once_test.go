package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

// Return the exact routing dataset and count independent origin lookups.
// Each test caller uses a separate in-memory classifier, as after a restart.
type countedExitOrigin struct{ hits atomic.Int64 }

func (c *countedExitOrigin) Get(_ context.Context, key string) (networkclass.Record, error) {
	if key != "asn/5.9.1.2" {
		return networkclass.Record{}, fmt.Errorf("unexpected lookup %s", key)
	}
	c.hits.Add(1)
	until := time.Now().Add(5 * time.Hour).UnixMilli()
	return networkclass.Record{Data: json.RawMessage(`{"ip":"5.9.1.2","asns":[63949],"prefix":"5.0.0.0/8"}`), Expires: until, Refresh: until}, nil
}
func (c *countedExitOrigin) Put(context.Context, string, networkclass.Record) error { return nil }

func TestNetworkExitAliasesShareMeasuredReceiptWithoutProbes(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	hashes := seedExitReceipts(t, s, 2)
	candidate := hashes[0]
	measured := time.Now().Add(-30 * time.Minute).UnixMilli()
	until := measured + int64(90*time.Minute/time.Millisecond)
	if _, err := s.db.Exec("UPDATE conversion_results SET candidate_hash=?,runtime_hash=?,tested=?,valid_until=?", candidate, candidate, measured, until); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE conversion_evidence SET metadata=json_set(metadata,'$.candidate_sha256',?1,'$.runtime_sha256',?1,'$.tested',?2)`, candidate, measured); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE conversion_jobs SET next_run=?", until); err != nil {
		t.Fatal(err)
	}
	cache := &countedExitOrigin{}
	done := make(chan error, len(hashes))
	for _, h := range hashes {
		go func(hash string) { done <- s.refreshNetworkExit(ctx, networkclass.New(cache), hash) }(h)
	}
	for range hashes {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if got := cache.hits.Load(); got != 1 {
		t.Fatalf("origin looked up %d times", got)
	}
	pendingCount(t, s.db, 2, "SELECT count(*) FROM network_exit_results WHERE candidate_hash=? AND version=? AND tested=? AND expires=? AND status='verified'", candidate, networkclass.ExitAnalysisVersion, measured, until)
	pendingCount(t, s.db, 2, "SELECT count(*) FROM conversion_jobs WHERE next_run=?", until)
	// Label reappearance after prior projection removal can consume another
	// alias's still-valid receipt. Both the probe time and expiry must survive.
	if _, err := s.db.Exec("DELETE FROM network_exit_results WHERE raw_hash=?", hashes[1]); err != nil {
		t.Fatal(err)
	}
	if err := s.refreshNetworkExit(ctx, networkclass.New(cache), hashes[1]); err != nil {
		t.Fatal(err)
	}
	if got := cache.hits.Load(); got != 1 {
		t.Fatal("durable attribution not reused", got)
	}
	if _, err := s.db.Exec("DELETE FROM network_exit_results"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE artifacts SET expires=0"); err != nil {
		t.Fatal(err)
	}
	for _, hash := range hashes {
		if err := s.refreshNetworkExit(ctx, networkclass.New(cache), hash); err != nil {
			t.Fatal(err)
		}
	}
	pendingCount(t, s.db, 0, "SELECT count(*) FROM network_exit_results")
	if got := cache.hits.Load(); got != 1 {
		t.Fatal("unowned alias generated lookup", got)
	}
}

func TestNetworkExitLegacyCompatibility(t *testing.T) {
	origins := `[{"ip":"5.9.1.2","prefix":"5.9.1.0/24","asns":[2914]},{"ip":"5.9.1.3","prefix":"5.9.1.0/24","asns":[2915]}]`
	split := `[{"provider":"ipify","ip":"5.9.1.2","wave":0},{"provider":"amazon","ip":"5.9.1.3","wave":0}]`
	agreed := `[{"provider":"ipify","ip":"5.9.1.2","wave":0},{"provider":"amazon","ip":"5.9.1.2","wave":0}]`
	for _, tc := range []struct {
		observed string
		want     []string
	}{{split, []string{"hetzner"}}, {agreed, []string{"hetzner", "unknown"}}} {
		got := carryLegacyExitLabels([]string{"google", "hetzner", "unknown"}, origins, tc.observed)
		if !slices.Equal(got, tc.want) {
			t.Fatalf("accepted legacy labels %v, want %v", got, tc.want)
		}
	}
}

func TestNetworkExitMalformedWitnessesRemainUnpublishable(t *testing.T) {
	s := testStore(t)
	h := seedExitReceipts(t, s, 1)[0]
	if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.checks.network_exit_ipify_0','v40a000001') WHERE hash=?", h); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cache := &countedExitOrigin{}
	if err := s.refreshNetworkExit(ctx, networkclass.New(cache), h); err != nil {
		t.Fatal(err)
	}
	pendingCount(t, s.db, 1, "SELECT count(*) FROM network_exit_results WHERE raw_hash=? AND status='insufficient' AND labels='[]' AND observations='[]' AND expires=(SELECT valid_until FROM conversion_results WHERE hash=?)", h, h)
	now := time.Now().UnixMilli()
	page, err := s.networkExitPage(ctx, now, now, networkExitCursor{})
	if err != nil || len(page) != 0 || cache.hits.Load() != 0 {
		t.Fatal("unusable receipt dispatched again", page, err, cache.hits.Load())
	}
}
