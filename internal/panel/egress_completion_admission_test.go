package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

type waitingCompletionBody struct {
	body    io.Reader
	entered chan struct{}
	open    chan struct{}
	once    sync.Once
}

func (b *waitingCompletionBody) Read(buf []byte) (int, error) {
	b.once.Do(func() { close(b.entered); <-b.open })
	return b.body.Read(buf)
}

func TestEgressCompletionReadDoesNotReserveWriter(t *testing.T) {
	s := testStore(t)
	h := s.PrivateProbeHandler()
	start := func(ctx context.Context, path string) (*waitingCompletionBody, <-chan int) {
		b := &waitingCompletionBody{body: bytes.NewReader([]byte("{")), entered: make(chan struct{}), open: make(chan struct{})}
		done := make(chan int, 1)
		go func() {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("POST", path, b).WithContext(ctx))
			done <- w.Code
		}()
		t.Cleanup(func() { close(b.open) })
		return b, done
	}
	waitRead := func(b *waitingCompletionBody) {
		t.Helper()
		select {
		case <-b.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("request did not start reading its body")
		}
	}
	first, one := start(context.Background(), "/egress/%63omplete")
	waitRead(first)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	at := time.Now()
	err := s.Ping(ctx)
	cancel()
	t.Logf("writer ping while Residential body stalled: %v", time.Since(at))
	if err != nil {
		t.Fatal("slow completion reserved the writer", err)
	}
	second, two := start(context.Background(), "/egress/complete")
	waitRead(second)
	ctx, cancel = context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	third, three := start(ctx, "/egress/complete")
	select {
	case status := <-three:
		if status == http.StatusOK {
			t.Fatal("cancelled completion succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("third request was not cancelled")
	}
	select {
	case <-third.entered:
		t.Fatal("decoded an unbounded third receipt")
	default:
	}
	// Both admitted callers have deliberately malformed bodies. Neither can
	// change metrics, even after their preflight slots become available.
	for _, item := range []struct {
		b    *waitingCompletionBody
		done <-chan int
	}{{first, one}, {second, two}} {
		item.b.open <- struct{}{}
		select {
		case status := <-item.done:
			if status != http.StatusUnprocessableEntity {
				t.Fatal("malformed completion", status)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("completion stalled")
		}
	}
	pendingCount(t, s.db, 0, "SELECT completed FROM egress_metrics")
}

func TestEgressCompletionRechecksLeaseAfterWriterQueue(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	newExportSource(t, s, "completion", sourceURI(809))
	j, err := s.ClaimEgress(ctx)
	if err != nil || j == nil {
		t.Fatal("claim", err)
	}
	c := egress.Completion{Job: *j, Report: syntheticEgress(*j)}
	bytesOut, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	h := s.PrivateProbeHandler()
	result := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/egress/%63omplete", bytes.NewReader(bytesOut)))
		result <- w.Code
	}()
	waitAdmission(t, &s.operations, 0, 1)
	// This transaction represents the operation currently holding admission.
	// A completion that already prepared its bytes cannot use a revoked lease.
	if _, err = s.db.Exec("UPDATE egress_jobs SET revision=revision+1,token='',lease_until=0 WHERE hash=?", j.Hash); err != nil {
		t.Fatal(err)
	}
	release()
	select {
	case status := <-result:
		if status != http.StatusConflict {
			t.Fatal("revoked completion status", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nested writer admission")
	}
	pendingCount(t, s.db, 0, "SELECT completed FROM egress_metrics")
	pendingCount(t, s.db, 0, "SELECT count(*) FROM egress_events")
}
