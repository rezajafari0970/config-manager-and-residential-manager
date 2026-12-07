package blob

import (
	"bytes"
	"context"
	"crypto/cipher"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"
)

func TestPutBytesAuthenticatesWithoutTemporaryWrites(t *testing.T) {
	ctx := context.Background()
	for _, data := range [][]byte{nil, bytes.Repeat([]byte("new candidate"), chunkSize)} {
		v, err := New(t.TempDir(), bytes.Repeat([]byte{9}, 32))
		if err != nil {
			t.Fatal(err)
		}
		first, err := v.PutBytes(ctx, data)
		if err != nil {
			t.Fatal(err)
		}
		if first.Size != int64(len(data)) {
			t.Fatal(first)
		}
		v.Release(first.Hash)
		// A create-and-unlink of even a short-lived temp file would update the
		// directory mtime. Set a fixed time far in the past on the real FS.
		stamp := time.Unix(100, 0)
		if err = os.Chtimes(v.dir, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			got, err := v.PutBytes(ctx, data)
			if err != nil || got != first {
				t.Fatal(got, err)
			}
			v.Release(got.Hash)
		}
		st, err := os.Stat(v.dir)
		if err != nil || !st.ModTime().Equal(stamp) {
			t.Fatalf("duplicate candidate wrote a directory entry: %v %v", st, err)
		}
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		if ref, err := v.PutBytes(stopped, data); !errors.Is(err, context.Canceled) || ref != (Ref{}) {
			t.Fatal(ref, err)
		}
		if len(v.pins) != 0 {
			t.Fatal("leaked pin", v.pins)
		}
	}
}

func TestPutBytesRepairsCorruptAndMissingCandidates(t *testing.T) {
	ctx := context.Background()
	v, err := New(t.TempDir(), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("candidate asset"), 8192)
	expected, err := v.PutBytes(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	v.Release(expected.Hash)
	path := v.path(expected.Hash)
	for _, mode := range []string{"missing", "damaged termination", "other authenticated content"} {
		switch mode {
		case "missing":
			err = os.Remove(path)
		case "damaged termination":
			var st os.FileInfo
			st, err = os.Stat(path)
			if err == nil {
				err = os.Truncate(path, st.Size()-5)
			}
		case "other authenticated content":
			var other Ref
			other, err = v.Put(ctx, bytes.NewReader(bytes.Repeat([]byte{'q'}, len(data))))
			if err == nil {
				v.Release(other.Hash)
				err = os.Rename(v.path(other.Hash), path)
			}
		}
		if err != nil {
			t.Fatal(mode, err)
		}
		got, err := v.PutBytes(ctx, data)
		if err != nil || got != expected {
			t.Fatal(mode, got, err)
		}
		r, err := v.Open(got.Hash)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := io.ReadAll(r)
		r.Close()
		v.Release(got.Hash)
		if err != nil || !bytes.Equal(restored, data) {
			t.Fatal(mode, "failed authenticated restore", err)
		}
		if len(v.pins) != 0 {
			t.Fatal(mode, "leaked pin", v.pins)
		}
	}
}

type holdFirstDecryption struct {
	cipher.AEAD
	once           sync.Once
	opened, resume chan struct{}
}

func (a *holdFirstDecryption) Open(dst, nonce, ciphertext, associatedData []byte) ([]byte, error) {
	a.once.Do(func() { close(a.opened); <-a.resume })
	return a.AEAD.Open(dst, nonce, ciphertext, associatedData)
}

func TestPutBytesPinCoversConcurrentSweepAndPublication(t *testing.T) {
	ctx := context.Background()
	v, err := New(t.TempDir(), bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("existing candidate")
	first, err := v.PutBytes(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	v.Release(first.Hash)
	a := &holdFirstDecryption{AEAD: v.aead, opened: make(chan struct{}), resume: make(chan struct{})}
	v.aead = a
	var resume sync.Once
	unblock := func() { resume.Do(func() { close(a.resume) }) }
	defer unblock()
	done := make(chan error, 1)
	go func() {
		got, err := v.PutBytes(ctx, data)
		if err == nil && got != first {
			err = errors.New("returned different content")
		}
		done <- err
	}()
	select {
	case <-a.opened:
	case <-time.After(2 * time.Second):
		t.Fatal("verification did not start")
	}
	unused := func(context.Context, string) (bool, error) { return false, nil }
	sweeping := make(chan error, 1)
	go func() { sweeping <- v.Sweep(ctx, unused) }()
	select {
	case err := <-sweeping:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sweep blocked on candidate verification")
	}
	if _, err := os.Stat(v.path(first.Hash)); err != nil {
		t.Fatal("sweep deleted candidate during verification", err)
	}
	unblock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := v.Sweep(ctx, unused); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(v.path(first.Hash)); err != nil {
		t.Fatal("publication pin lost", err)
	}
	v.Release(first.Hash)
	if err := v.Sweep(ctx, unused); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(v.path(first.Hash)); !os.IsNotExist(err) {
		t.Fatal("file retained after release", err)
	}
}
