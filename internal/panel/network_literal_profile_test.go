package panel

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Switching to a second source alias after a real store restart must use the
// canonical literal-address result even if the original inputs cannot be read.
func TestNetworkLiteralAddressProfileAfterRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state", "panel.db")
	key := bytes.Repeat([]byte{7}, 32)
	s, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	const raw = "vless://00000000-0000-4000-8000-000000000001@[2606:4700::1111]:443?security=tls&sni=example.com"
	var sourceIDs, hashes []string
	for _, name := range []string{"one", "two"} {
		input := testSource()
		input.URL = "https://example.com/" + name
		source, err := s.Save(ctx, "", 0, input)
		if err != nil {
			t.Fatal(err)
		}
		job := claimOne(t, s, source)
		if err := s.Complete(ctx, job, fixtureResult(t, s, raw+"#"+name), time.Now()); err != nil {
			t.Fatal(err)
		}
		var hash string
		if err := s.db.QueryRow("SELECT raw_hash FROM memberships WHERE source_id=?", source).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		sourceIDs = append(sourceIDs, source)
		hashes = append(hashes, hash)
	}
	// Existing installations may serve a group while its first assessment waits.
	check := func(axis, group string, durable bool) {
		t.Helper()
		rows, err := s.networkEntries(ctx, s.reader(), axis, group)
		if err != nil || len(rows) != 1 || !rows[0].LiteralIPv6 || rows[0].literalIPv6Known != durable {
			t.Fatalf("axis=%q want persisted=%v, got %d entries, err=%v", axis, durable, len(rows), err)
		}
	}
	check("address", "ipv6", false)
	jobs, err := s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
	if err != nil || len(jobs) != 1 {
		t.Fatal("expected one canonical profile", len(jobs), err)
	}
	// A worker can stop after its static checkpoint and before the network lookup.
	if _, stored, err := s.readNetworkEntryEndpoints(ctx, jobs[0]); err != nil || !stored {
		t.Fatal("expected a stored static assessment", err)
	}
	for i, hash := range hashes {
		if hash == jobs[0].hash {
			if _, err := s.db.Exec("UPDATE sources SET enabled=0 WHERE id=?", sourceIDs[i]); err != nil {
				t.Fatal(err)
			}
		}
		p := filepath.Join(s.vault.Directory(), hash+".blob")
		if err := os.Rename(p, p+".park"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	check("", "", true)
	check("address", "ipv6", true)
}
