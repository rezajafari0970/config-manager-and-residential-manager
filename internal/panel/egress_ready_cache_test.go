package panel

import (
	"context"
	"errors"
	"testing"
)

func TestEgressReadinessHintCacheNeverOverridesCancellation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	expected, err := s.egressReady(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		got, err := s.egressReadyCached(ctx)
		if err != nil || got != expected {
			t.Fatalf("cached readiness changed: %v %v", got, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.egressReadyCached(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller accepted: %v", err)
	}
}

func TestEgressReadinessConcurrentWaiterCancellation(t *testing.T) {
	s := testStore(t)
	pending := make(chan struct{})
	s.egressReadyMu.Lock()
	s.egressReadyRefresh = pending
	s.egressReadyMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.egressReadyCached(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled readiness waiter blocked on shared refresh: %v", err)
	}
	s.egressReadyMu.Lock()
	if s.egressReadyRefresh != pending {
		t.Fatal("waiter altered active refresh")
	}
	s.egressReadyRefresh = nil
	close(pending)
	s.egressReadyMu.Unlock()
}
