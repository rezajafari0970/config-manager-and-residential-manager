// Package blob stores immutable response/config bytes in encrypted streaming files.
package blob

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const chunkSize = 64 * 1024

type Ref struct {
	Hash string `json:"hash"`
	Size int64  `json:"size"`
}
type Vault struct {
	dir  string
	aead cipher.AEAD
	mu   sync.Mutex
	pins map[string]int
	// Sweep progress is independent of pins and publication. A bounded pass must
	// resume after its last attempted entry rather than starve a large tail.
	sweepMu  sync.Mutex
	sweepDir *os.File
}

func New(dir string, key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid vault key")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	b, _ := aes.NewCipher(key)
	a, _ := cipher.NewGCM(b)
	return &Vault{dir: dir, aead: a, pins: map[string]int{}}, nil
}
func (v *Vault) Directory() string { return v.dir }
func nonce(base []byte, n uint64) []byte {
	b := append([]byte(nil), base...)
	value := binary.BigEndian.Uint64(b[4:])
	binary.BigEndian.PutUint64(b[4:], value^n)
	return b
}
func validHash(h string) bool         { b, e := hex.DecodeString(h); return e == nil && len(b) == 32 }
func (v *Vault) path(h string) string { return filepath.Join(v.dir, h+".blob") }

// Put pins the resulting file until Release. A DB publication must finish before Release.
func (v *Vault) Put(ctx context.Context, r io.Reader) (Ref, error) {
	return v.put(ctx, r, chunkSize)
}

func (v *Vault) put(ctx context.Context, r io.Reader, bufferSize int) (Ref, error) {
	f, err := os.CreateTemp(v.dir, ".write-")
	if err != nil {
		return Ref{}, err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	header := make([]byte, 16)
	copy(header, "CRV1")
	if _, err = rand.Read(header[4:]); err != nil {
		return Ref{}, err
	}
	if _, err = f.Write(header); err != nil {
		return Ref{}, err
	}
	hash := sha256.New()
	buf := make([]byte, bufferSize)
	var size int64
	var sequence uint64
	input := &sourceReader{Reader: r}
	for {
		if err = ctx.Err(); err != nil {
			return Ref{}, err
		}
		n, readErr := io.ReadFull(input, buf)
		if input.err != nil {
			return Ref{}, input.err
		}
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return Ref{}, readErr
		}
		if n > 0 {
			hash.Write(buf[:n])
			size += int64(n)
			sealed := v.aead.Seal(nil, nonce(header[4:], sequence), buf[:n], header)
			sequence++
			var length [4]byte
			binary.BigEndian.PutUint32(length[:], uint32(len(sealed)))
			if _, err = f.Write(length[:]); err != nil {
				return Ref{}, err
			}
			if _, err = f.Write(sealed); err != nil {
				return Ref{}, err
			}
		}
		if readErr != nil {
			break
		}
	}
	terminal := v.aead.Seal(nil, nonce(header[4:], sequence), nil, header)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(terminal)))
	if _, err = f.Write(length[:]); err != nil {
		return Ref{}, err
	}
	if _, err = f.Write(terminal); err != nil {
		return Ref{}, err
	}
	ref := Ref{Hash: hex.EncodeToString(hash.Sum(nil)), Size: size}
	if v.pinVerified(ctx, ref.Hash, io.Discard) {
		return ref, nil
	}
	if err = ctx.Err(); err != nil {
		return Ref{}, err
	}
	if err = f.Sync(); err != nil {
		return Ref{}, err
	}
	if err = f.Close(); err != nil {
		return Ref{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	// The completed, fsynced ciphertext also repairs a corrupt existing file.
	// Rename is atomic; readers holding the previous inode remain unaffected.
	// Content identity and plaintext are unchanged, even when ciphertext rotates.
	if err = os.Rename(name, v.path(ref.Hash)); err != nil {
		return Ref{}, err
	}
	v.pins[ref.Hash]++
	if d, e := os.Open(v.dir); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return ref, nil
}

// PutBytes pins known immutable content until Release. For repeated candidates
// authenticate the existing file before staging another encrypted copy.
func (v *Vault) PutBytes(ctx context.Context, data []byte) (Ref, error) {
	if err := ctx.Err(); err != nil {
		return Ref{}, err
	}
	sum := sha256.Sum256(data)
	ref := Ref{Hash: hex.EncodeToString(sum[:]), Size: int64(len(data))}
	remaining := expectedBytes(data)
	if v.pinVerified(ctx, ref.Hash, &remaining) {
		if len(remaining) == 0 {
			return ref, nil
		}
		v.Release(ref.Hash)
	}
	if err := ctx.Err(); err != nil {
		return Ref{}, err
	}
	// A missing or damaged entry uses the same durable atomic repair as a
	// streaming acquisition, including concurrent duplicate publication.
	// A known small profile fits into a single unchanged CRV1 chunk. Avoid
	// allocating a full streaming buffer for each new share URI.
	return v.put(ctx, bytes.NewReader(data), max(1, min(len(data), chunkSize)))
}

// Match decoded chunks to the caller's exact bytes without a second buffer.
type expectedBytes []byte

func (remaining *expectedBytes) Write(p []byte) (int, error) {
	if len(p) > len(*remaining) || !bytes.Equal((*remaining)[:len(p)], p) {
		return 0, errors.New("existing blob differs from candidate bytes")
	}
	*remaining = (*remaining)[len(p):]
	return len(p), nil
}

func (v *Vault) pinVerified(ctx context.Context, hash string, plain io.Writer) bool {
	v.mu.Lock()
	existing, err := os.Open(v.path(hash))
	if err == nil {
		v.pins[hash]++
	}
	v.mu.Unlock()
	if err != nil {
		return false
	}
	defer existing.Close()
	// Keep the pin while reading outside the shared GC/publication lock.
	if v.decode(&sourceContextReader{ctx: ctx, Reader: existing}, plain, hash) == nil {
		return true
	}
	v.Release(hash)
	return false
}

func (v *Vault) Release(hash string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pins[hash]--
	if v.pins[hash] <= 0 {
		delete(v.pins, hash)
	}
}
func (v *Vault) Open(hash string) (io.ReadCloser, error) {
	if !validHash(hash) {
		return nil, os.ErrNotExist
	}
	// Opening an immutable inode needs no publication pin. Atomic replacement or
	// unlink may change the next open, but cannot change an open descriptor.
	f, err := os.Open(v.path(hash))
	if err != nil {
		return nil, err
	}
	r, w := io.Pipe()
	go func() { defer f.Close(); err := v.decode(f, w, hash); _ = w.CloseWithError(err) }()
	return r, nil
}
func (v *Vault) decode(r io.Reader, w io.Writer, expected string) error {
	header := make([]byte, 16)
	if _, err := io.ReadFull(r, header); err != nil {
		return mandatoryReadError(err)
	}
	if string(header[:4]) != "CRV1" {
		return errors.New("invalid blob")
	}
	hash := sha256.New()
	var sequence uint64
	var chunk []byte
	for {
		var length [4]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return mandatoryReadError(err)
		}
		size := binary.BigEndian.Uint32(length[:])
		if size < uint32(v.aead.Overhead()) || size > chunkSize+uint32(v.aead.Overhead()) {
			return errors.New("invalid blob chunk")
		}
		if cap(chunk) < int(size) {
			chunk = make([]byte, size)
		}
		chunk = chunk[:size]
		if _, err := io.ReadFull(r, chunk); err != nil {
			return mandatoryReadError(err)
		}
		plain, err := v.aead.Open(chunk[:0], nonce(header[4:], sequence), chunk, header)
		sequence++
		if err != nil {
			return mandatoryReadError(err)
		}
		if len(plain) == 0 {
			var extra [1]byte
			n, e := r.Read(extra[:])
			if n != 0 || e != io.EOF {
				return errors.New("trailing blob data")
			}
			if hex.EncodeToString(hash.Sum(nil)) != expected {
				return errors.New("blob checksum mismatch")
			}
			return nil
		}
		hash.Write(plain)
		if _, err = w.Write(plain); err != nil {
			return mandatoryReadError(err)
		}
	}
}

// CloseSweep releases the directory stream when the collector stops.
func (v *Vault) CloseSweep() {
	v.sweepMu.Lock()
	defer v.sweepMu.Unlock()
	if v.sweepDir != nil {
		_ = v.sweepDir.Close()
		v.sweepDir = nil
	}
}

// Sweep checks at most one bounded page. Keeping the directory stream between
// calls avoids listing and sorting the entire vault for every page.
func (v *Vault) Sweep(ctx context.Context, referenced func(context.Context, string) (bool, error)) error {
	v.sweepMu.Lock()
	defer v.sweepMu.Unlock()
	const maxSweepEntries = 256
	mayWrap := v.sweepDir != nil
	seen := make(map[string]bool, maxSweepEntries)
	for len(seen) < maxSweepEntries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if v.sweepDir == nil {
			dir, err := os.Open(v.dir)
			if err != nil {
				return err
			}
			v.sweepDir = dir
		}
		entries, err := v.sweepDir.ReadDir(1)
		if err != nil {
			_ = v.sweepDir.Close()
			v.sweepDir = nil
			if err != io.EOF {
				return err
			}
			if !mayWrap {
				return nil
			}
			// Entries created behind the directory offset are reconsidered
			// on the next traversal. Never revisit an entry twice in one call.
			mayWrap = false
			continue
		}
		entry := entries[0]
		name := entry.Name()
		if seen[name] {
			return nil
		}
		seen[name] = true
		if entry.IsDir() {
			continue
		}
		if strings.HasPrefix(name, ".write-") {
			if info, e := entry.Info(); e == nil && time.Since(info.ModTime()) > time.Hour {
				_ = os.Remove(filepath.Join(v.dir, name))
			}
			continue
		}
		hash, blobName := strings.CutSuffix(name, ".blob")
		if !blobName || !validHash(hash) {
			continue
		}
		v.mu.Lock()
		if v.pins[hash] > 0 {
			v.mu.Unlock()
			continue
		}
		// Reference checks need the database writer, which may itself need a blob.
		// Never monopolize the publication lock for the whole sweep budget while
		// waiting for that connection. A timed-out check retains the file and the
		// existing cursor/retry cycle revisits it; it is never a negative reference.
		checkCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		used, e := referenced(checkCtx, hash)
		if e == nil {
			e = checkCtx.Err()
		}
		cancel()
		if e == nil && !used {
			e = os.Remove(v.path(hash))
			if os.IsNotExist(e) {
				e = nil
			}
		}
		v.mu.Unlock()
		if e != nil {
			return e
		}
	}
	return nil
}

// io.ReadFull synthesizes ErrUnexpectedEOF at a normal short final chunk. Keep
// a distinct underlying failure, including n>0 with an error, from being hidden.
type sourceReader struct {
	io.Reader
	err error
}

func (r *sourceReader) Read(p []byte) (int, error) {
	n, e := r.Reader.Read(p)
	if e != nil && e != io.EOF {
		r.err = e
	}
	return n, e
}

type sourceContextReader struct {
	ctx context.Context
	io.Reader
}

func (r *sourceContextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.Reader.Read(p)
}

// EOF before authenticated termination is truncation, never a successful pipe
// close. io.Pipe otherwise translates CloseWithError(io.EOF) into normal EOF.
func mandatoryReadError(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
