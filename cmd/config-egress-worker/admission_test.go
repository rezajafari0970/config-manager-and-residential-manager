package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/worker"
)

type testReservation struct{ normal, priority func() (func(), bool) }

func (r testReservation) Try(int64) (func(), bool)      { return r.normal() }
func (r testReservation) TryProbe(int64) (func(), bool) { return r.priority() }

func TestDropAfterGateHandoffCannotReserveOrClaim(t *testing.T) {
	var gate worker.PollGate
	if !gate.Begin(time.Now()) {
		t.Fatal("lock gate")
	}
	a := admissionController{budget: testReservation{normal: func() (func(), bool) { t.Error("new reservation after handoff"); return nil, false }}}
	a.capacity.Store(12)
	done := make(chan struct{})
	go func() { a.claim(context.Background(), &gate, 8, "followup"); close(done) }()
	a.capacity.Store(2)
	gate.Finish(time.Now(), true)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("handoff deadlock")
	}
	if !gate.Begin(time.Now()) {
		t.Fatal("slot failed to return gate")
	}
}

func TestDropDuringReservationOrFallbackRefundsBeforeClaim(t *testing.T) {
	for _, where := range []string{"ordinary", "ready", "priority"} {
		t.Run(where, func(t *testing.T) {
			var gate worker.PollGate
			var a admissionController
			a.capacity.Store(12)
			releases := 0
			refund := func() { releases++ }
			a.budget = testReservation{
				normal: func() (func(), bool) {
					if where == "ordinary" {
						a.capacity.Store(2)
						return refund, true
					}
					return nil, false
				},
				priority: func() (func(), bool) {
					if where != "priority" {
						t.Fatal("stale priority request")
					}
					a.capacity.Store(2)
					return refund, true
				},
			}
			a.client = client{&http.Client{Transport: receiptTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/egress/ready" {
					t.Fatal("claim after capacity drop")
				}
				if where == "ready" {
					a.capacity.Store(2)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("true"))}, nil
			})}}
			j, release := a.claim(context.Background(), &gate, 8, "followup")
			want := 1
			if where == "ready" {
				want = 0
			}
			if j != nil || release != nil || releases != want || a.denied.Load() != 0 || !gate.Begin(time.Now()) {
				t.Fatal("resource or gate not returned", releases)
			}
		})
	}
}

func TestSmallPanelAcknowledgmentsReuseConnection(t *testing.T) {
	var opens atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "true\n") }))
	server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			opens.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}}
	defer transport.CloseIdleConnections()
	c := client{&http.Client{Transport: transport}}
	for _, path := range []string{"status", "renew", "complete"} {
		if err := c.call(context.Background(), path, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if opens.Load() != 1 {
		t.Fatalf("%d connections for short acknowledgments", opens.Load())
	}
}

func TestStatusSingleFlightAndNegativeAcknowledgment(t *testing.T) {
	start := make(chan struct{})
	finish := make(chan struct{})
	calls := atomic.Int32{}
	c := client{&http.Client{Transport: receiptTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		close(start)
		<-finish
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("false"))}, nil
	})}}
	var h panelHeartbeat
	h.send(context.Background(), c, 2, 12)
	select {
	case <-start:
	case <-time.After(time.Second):
		t.Fatal("status not sent")
	}
	h.send(context.Background(), c, 2, 12)
	if h.healthy(time.Now()) {
		t.Fatal("unanswered status accepted")
	}
	close(finish)
	select {
	case value := <-h.pending:
		if !value.IsZero() || calls.Load() != 1 {
			t.Fatal("unacknowledged/duplicate status", value, calls.Load())
		}
	case <-time.After(time.Second):
		t.Fatal("status did not return")
	}
}
