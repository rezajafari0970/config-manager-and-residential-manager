package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"testing"
)

func sweepFixture(t *testing.T) (*Vault, []string) {
	t.Helper()
	v, err := New(t.TempDir(), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	hashes := []string{}
	for i := 0; i < 6; i++ {
		r, err := v.Put(context.Background(), bytes.NewReader([]byte{byte(i)}))
		if err != nil {
			t.Fatal(err)
		}
		v.Release(r.Hash)
		hashes = append(hashes, r.Hash)
	}
	sort.Strings(hashes)
	return v, hashes
}

func TestSweepResumesAfterRepeatedBudgetsAndWraps(t *testing.T) {
	v, hashes := sweepFixture(t)
	seen := map[string]int{}
	for range 3 {
		ctx, cancel := context.WithCancel(context.Background())
		n := 0
		err := v.Sweep(ctx, func(_ context.Context, h string) (bool, error) {
			seen[h]++
			n++
			if n == 2 {
				cancel()
			}
			return true, nil
		})
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	for _, h := range hashes {
		if seen[h] != 1 {
			t.Fatal("tail starved", seen)
		}
	}
	// A new pinned publication survives, including a resumed/wrapped pass.
	newRef, err := v.Put(context.Background(), bytes.NewReader([]byte("new publication")))
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Sweep(context.Background(), func(context.Context, string) (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	for _, h := range hashes {
		if _, err = os.Stat(v.path(h)); !os.IsNotExist(err) {
			t.Fatal("unreferenced file remained", err)
		}
	}
	if _, err = os.Stat(v.path(newRef.Hash)); err != nil {
		t.Fatal("pinned file deleted", err)
	}
	v.Release(newRef.Hash)
	if err = v.Sweep(context.Background(), func(context.Context, string) (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(v.path(newRef.Hash)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	// Empty directories do not cause a modulo-by-zero on the wrapped traversal.
	if err = v.Sweep(context.Background(), func(context.Context, string) (bool, error) { t.Fatal("empty callback"); return false, nil }); err != nil {
		t.Fatal(err)
	}
}

func TestSweepReferenceErrorPreservesFileWithoutStarvingPeers(t *testing.T) {
	v, hashes := sweepFixture(t)
	failure := errors.New("reference query unavailable")
	check := func(_ context.Context, h string) (bool, error) {
		if h == hashes[0] {
			return false, failure
		}
		return false, nil
	}
	if err := v.Sweep(context.Background(), check); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if err := v.Sweep(context.Background(), check); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, err := os.Stat(v.path(hashes[0])); err != nil {
		t.Fatal("query error authorized deletion", err)
	}
	for _, h := range hashes[1:] {
		if _, err := os.Stat(v.path(h)); !os.IsNotExist(err) {
			t.Fatal("error starved later files", err)
		}
	}
	if err := v.Sweep(context.Background(), func(context.Context, string) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(v.path(hashes[0])); err != nil {
		t.Fatal(err)
	}
}

func TestSweepBoundsLargeVaultAndResumesWithoutDeletingReferences(t *testing.T) {
	v, err := New(t.TempDir(), bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	hashes := make([]string, 0, 300)
	for i := 0; i < 300; i++ {
		payload := []byte{byte(i), byte(i >> 8)}
		ref, err := v.Put(context.Background(), bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		v.Release(ref.Hash)
		hashes = append(hashes, ref.Hash)
	}
	calls := 0
	seen := map[string]bool{}
	check := func(_ context.Context, h string) (bool, error) { calls++; seen[h] = true; return true, nil }
	if err := v.Sweep(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if calls != 256 {
		t.Fatalf("expected bounded first pass, got %d", calls)
	}
	if err := v.Sweep(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if calls != 512 || len(seen) != 300 {
		t.Fatalf("expected complete wrapped coverage, got %d calls and %d hashes", calls, len(seen))
	}
	for _, h := range hashes {
		if _, err := os.Stat(v.path(h)); err != nil {
			t.Fatal("referenced file lost", err)
		}
	}
}

func TestSweepContinuesOnTheSameDirectoryStream(t *testing.T) {
	v, err := New(t.TempDir(), bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.CloseSweep)
	for i := 0; i < 600; i++ {
		name := fmt.Sprintf("%064x", i)
		if err := os.WriteFile(v.path(name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	check := func(_ context.Context, hash string) (bool, error) {
		if seen[hash] {
			t.Fatalf("visited %s twice before the end of the directory", hash)
		}
		seen[hash] = true
		return true, nil
	}
	if err := v.Sweep(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	stream := v.sweepDir
	if stream == nil {
		t.Fatal("lost the unfinished directory stream")
	}
	if err := v.Sweep(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if v.sweepDir != stream || len(seen) != 512 {
		t.Fatalf("unexpected traversal progress, saw %d files", len(seen))
	}
	v.CloseSweep()
	if _, err := stream.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("collector stop did not release directory: %v", err)
	}
}
