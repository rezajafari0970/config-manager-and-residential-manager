package panel

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/transient"
	"hash"
	"io"
	"os"
)

// Full exports can contain hundreds of large output profiles. Spool validated
// lines without retaining the entire subscription in RAM. The private file is
// unlinked immediately: cancellation or process death leaves no plaintext path.
// Headers (including the exact output checksum/count) are ready before delivery.
type exportSpool struct {
	file     *os.File
	digest   hash.Hash
	buffer   *bufio.Writer
	writer   io.Writer
	array    bool
	count    int
	finished bool
}

var (
	exportArrayStart = []byte{'['}
	exportArrayComma = []byte{','}
	exportLineBreak  = []byte{'\n'}
)

func newExportSpool() (*exportSpool, error) {
	f, _, e := transient.NewFile()
	if e != nil {
		return nil, e
	}
	buffer := bufio.NewWriterSize(f, 32<<10)
	digest := sha256.New()
	return &exportSpool{file: f, digest: digest, buffer: buffer, writer: io.MultiWriter(buffer, digest)}, nil
}
func (s *exportSpool) Close() error {
	// After cancellation, even a small write must fail instead of entering the buffer.
	s.writer = s.file
	return s.file.Close()
}
func (s *exportSpool) Line(b []byte) error {
	w := s.writer
	if s.array {
		separator := exportArrayStart
		if s.count > 0 {
			separator = exportArrayComma
		}
		if _, e := w.Write(separator); e != nil {
			return e
		}
		s.count++
	}
	if _, e := w.Write(b); e != nil {
		return e
	}
	_, e := w.Write(exportLineBreak)
	return e
}
func (s *exportSpool) Hash() string { return hex.EncodeToString(s.digest.Sum(nil)) }
func (s *exportSpool) Rewind() error {
	if s.array && !s.finished {
		ending := "]\n"
		if s.count == 0 {
			ending = "[]\n"
		}
		if _, e := s.writer.Write([]byte(ending)); e != nil {
			return e
		}
		s.finished = true
	}
	// Flush before emitting headers so even a delayed write error aborts the export.
	if err := s.buffer.Flush(); err != nil {
		return err
	}
	_, e := s.file.Seek(0, io.SeekStart)
	return e
}
func (s *exportSpool) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, s.file) }
