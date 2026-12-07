package panel

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
)

func TestEgressConcurrentLanesRankAfterCommit(t *testing.T) {
	s := testStore(t)
	newExportSource(t, s, "concurrent-rank", sourceURI(961), sourceURI(962))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Hold only the writer, so the first lane has already selected its
	// candidate and is waiting to commit its lease when the second starts.
	resume, err := s.operations.acquire(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer resume()
	type result struct {
		job *egress.Job
		err error
	}
	claims := make(chan result, 2)
	claim := func(lane string) {
		job, err := s.ClaimEgressLane(ctx, lane)
		claims <- result{job, err}
	}
	go claim("initial")
	waitAdmission(t, &s.operations, 0, 1)
	go claim("followup")
	waitAdmission(t, &s.egressRanks, 0, 1)
	resume()
	seen := make(map[string]bool)
	for range 2 {
		got := <-claims
		if got.err != nil || got.job == nil || seen[got.job.Hash] {
			t.Fatalf("two ready inputs should yield distinct leases in two calls: grants=%d err=%v", len(seen), got.err)
		}
		seen[got.job.Hash] = true
	}
	pendingCount(t, s.db, 2, "SELECT count(*) FROM egress_jobs WHERE token!='' AND attempts=1")
}

func TestQueuedEgressRankCancelsIndependentlyOfOrdinaryClaims(t *testing.T) {
	s := testStore(t)
	seedPendingClaimInputs(t, s, sourceURI(963))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resume, err := s.egressRanks.acquire(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	defer resume()
	waiting, stop := context.WithCancel(ctx)
	defer stop()
	result := make(chan error, 1)
	go func() {
		_, err := s.ClaimEgressLane(waiting, "initial")
		result <- err
	}()
	waitAdmission(t, &s.egressRanks, 0, 1)
	if job, err := s.ClaimProbe(ctx); err != nil || job == nil {
		t.Fatal("ordinary claim waited for Residential ranking", err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatal("panel watchdog waited for Residential ranking", err)
	}
	stop()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal("waiting Residential claim disregarded cancellation", err)
	}
	resume()
	job, err := s.ClaimEgressLane(ctx, "initial")
	if err != nil || job == nil || job.Attempt != 1 {
		t.Fatal("cancelled rank consumed the first lease", err)
	}
}
