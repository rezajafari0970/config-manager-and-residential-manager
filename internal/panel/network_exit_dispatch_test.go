package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

// Seed only the owning membership and exact receipts consumed by the DC lane.
// These synthetic proofs never invoke a core, network provider, or live store.
func seedExitReceipts(t *testing.T, s *Store, n int) []string {
	t.Helper()
	source, err := s.Save(context.Background(), "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Now().UnixMilli()
	var hashes []string
	for i := 1; i <= n; i++ {
		h := fmt.Sprintf("%064x", i)
		until := now + 3600000
		tested := now - 1000
		metadata, err := json.Marshal(map[string]any{"raw_sha256": h, "code": "https_payload_verified", "pipeline": convert.Version, "tested": tested, "candidate_sha256": h, "runtime_sha256": h, "checks": map[string]string{"network_exit_version": "v4", "network_exit_status": "observed", "network_exit_amazon_0": "v405090102", "network_exit_ipify_0": "v405090102"}})
		if err != nil {
			t.Fatal(err)
		}
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := tx.Exec(q, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec("INSERT INTO artifacts(id,hash,kind,size,created,expires) VALUES(?,?,'fixture',1,?,?)", h, h, now, until)
		exec("INSERT INTO memberships VALUES(?,?,1,?,'fixture',1)", source, h, h)
		exec("INSERT INTO conversion_jobs(hash) VALUES(?)", h)
		exec("INSERT INTO conversion_results VALUES(?,?,1,'fixture','passed','passed','https_payload_verified',?,?,?,?,1)", h, h, tested, until, h, convert.Version)
		exec("INSERT INTO conversion_evidence VALUES(?,?)", h, string(metadata))
		hashes = append(hashes, h)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return hashes
}

func TestExitPassDrainsBeyondUnclassifiablePage(t *testing.T) {
	s := testStore(t)
	hashes := seedExitReceipts(t, s, networkExitPageSize*2+7)
	if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata='{' WHERE hash=?", hashes[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.runtime_sha256','wrong') WHERE hash=?", hashes[1]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var mu sync.Mutex
	seen := map[string]int{}
	if err := s.runNetworkExitPass(ctx, func(_ context.Context, h string) error {
		mu.Lock()
		defer mu.Unlock()
		seen[h]++ // no persistence: equally-timed failures remain due
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(hashes)-2 {
		t.Fatalf("classified %d of %d", len(seen), len(hashes)-2)
	}
	for _, h := range hashes[2:] {
		if seen[h] != 1 {
			t.Fatal("receipt not visited exactly once")
		}
	}
}

type pausedExitLookup struct{ started, resume chan struct{} }

func (p pausedExitLookup) Get(ctx context.Context, key string) (networkclass.Record, error) {
	if key != "asn/5.9.1.2" {
		return networkclass.Record{}, fmt.Errorf("unexpected cache key %s", key)
	}
	close(p.started)
	select {
	case <-p.resume:
	case <-ctx.Done():
		return networkclass.Record{}, ctx.Err()
	}
	until := time.Now().Add(time.Hour).UnixMilli()
	return networkclass.Record{Data: json.RawMessage(`{"ip":"5.9.1.2","asns":[63949],"prefix":"5.0.0.0/8"}`), Expires: until, Refresh: until}, nil
}
func (p pausedExitLookup) Put(context.Context, string, networkclass.Record) error { return nil }

func TestExitLookupCannotOverwriteChangedOrWithdrawnProof(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"retested", "UPDATE conversion_results SET tested=tested+1"},
		{"newer classification", "UPDATE network_exit_results SET tested=tested+100"},
		{"withdrawn", "UPDATE sources SET enabled=0"},
		{"expired", "UPDATE conversion_results SET valid_until=0"},
		{"different runtime", "UPDATE conversion_results SET runtime_hash='changed'"},
		{"changed proof", "UPDATE conversion_evidence SET metadata='{}'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			h := seedExitReceipts(t, s, 1)[0]
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cache := pausedExitLookup{make(chan struct{}), make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- s.refreshNetworkExit(ctx, networkclass.New(cache), h) }()
			select {
			case <-cache.started:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if _, err := s.db.Exec("INSERT INTO network_exit_results SELECT hash,candidate_hash,tested,'v4','pending','[]','[]','[]',0,0,0 FROM conversion_results"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(tc.change); err != nil {
				t.Fatal(err)
			}
			close(cache.resume)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var status string
			if err := s.db.QueryRow("SELECT status FROM network_exit_results").Scan(&status); err != nil || status != "pending" {
				t.Fatal("superseded exit persisted", status, err)
			}
		})
	}
}
