package worker

import (
	"context"
	"errors"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
	"testing"
	"time"
)

type queueFunc func(context.Context) (*probe.Job, error)

func (f queueFunc) Claim(ctx context.Context) (*probe.Job, error) { return f(ctx) }

func TestSlotRecoversFromQueueFailuresAndStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	calls, runs := 0, 0
	q := queueFunc(func(context.Context) (*probe.Job, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("offline")
		}
		if calls == 2 {
			return nil, nil
		}
		return &probe.Job{Hash: "fixture"}, nil
	})
	RunSlot(ctx, q, func(_ context.Context, slot int, j probe.Job) {
		if slot != 3 || j.Hash != "fixture" {
			t.Fatal("wrong slot/job")
		}
		runs++
		cancel()
	}, 3, time.Millisecond, 4*time.Millisecond)
	if calls != 3 || runs != 1 {
		t.Fatal("queue recovery", calls, runs)
	}
}

func TestIdleSlotDoesNotHotPoll(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Millisecond)
	defer cancel()
	calls := 0
	RunSlot(ctx, queueFunc(func(context.Context) (*probe.Job, error) { calls++; return nil, nil }), func(context.Context, int, probe.Job) { t.Fatal("executed empty job") }, 1, time.Millisecond, 20*time.Millisecond)
	if calls > 8 {
		t.Fatal("unbounded idle polling", calls)
	}
}

func TestSlotImmediatelyDrainsSuccessfulJobs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var first, second time.Time
	claims := 0
	q := queueFunc(func(context.Context) (*probe.Job, error) {
		claims++
		if claims == 1 {
			first = time.Now()
		} else if claims == 2 {
			second = time.Now()
		}
		return &probe.Job{Hash: "fixture"}, nil
	})
	RunSlot(ctx, q, func(_ context.Context, _ int, _ probe.Job) {
		if claims == 2 {
			cancel()
		}
	}, 1, 150*time.Millisecond, 300*time.Millisecond)
	if claims != 2 || second.Sub(first) >= 100*time.Millisecond {
		t.Fatalf("successful job added an idle poll delay: claims=%d delay=%v", claims, second.Sub(first))
	}
}

type retryQueue struct {
	calls int
	at    []time.Time
}

func (q *retryQueue) Claim(context.Context) (*probe.Job, error) {
	q.calls++
	q.at = append(q.at, time.Now())
	if q.calls <= 3 {
		return nil, nil
	}
	return &probe.Job{Hash: "fixture"}, nil
}
func (q *retryQueue) RetryAfter() time.Duration { return time.Millisecond }
func TestResourceDenialDoesNotExponentiallyDelaySlot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q := &retryQueue{}
	RunSlot(ctx, q, func(context.Context, int, probe.Job) { cancel() }, 1, time.Millisecond, 250*time.Millisecond)
	if q.calls != 4 || q.at[3].Sub(q.at[0]) > 50*time.Millisecond {
		t.Fatalf("denied resource backoff delayed live queue: calls=%d span=%v", q.calls, q.at[3].Sub(q.at[0]))
	}
}
