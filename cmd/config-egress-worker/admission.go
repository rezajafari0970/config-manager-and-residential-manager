package main

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/egress"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/worker"
)

type reservationPool interface {
	Try(int64) (func(), bool)
	TryProbe(int64) (func(), bool)
}

type admissionController struct {
	client                         client
	budget                         reservationPool
	capacity, active, outstanding  atomic.Int32
	continuityUntil                atomic.Pointer[time.Time]
	denied, empty, errors, granted atomic.Uint64
}

func (a *admissionController) allows(slot int) bool {
	capacity := a.capacity.Load()
	if capacity == continuityCapacity {
		return slot == 1 && a.continuityFresh() && a.outstanding.Load() == 0
	}
	return int32(slot) <= capacity
}

func (a *admissionController) continuityFresh() bool {
	until := a.continuityUntil.Load()
	return until != nil && time.Now().Before(*until)
}

// Track the whole claim RPC and measurement so the exceptional single slot
// cannot start while an earlier normal claim is still waiting at the panel.
func (a *admissionController) take(slot int, priority bool) bool {
	if a.capacity.Load() == continuityCapacity {
		if priority || slot != 1 || !a.continuityFresh() || !a.outstanding.CompareAndSwap(0, 1) {
			return false
		}
	} else {
		a.outstanding.Add(1)
	}
	capacity := a.capacity.Load()
	if int32(slot) <= capacity || capacity == continuityCapacity && slot == 1 && !priority && a.continuityFresh() && a.outstanding.Load() == 1 {
		return true
	}
	a.outstanding.Add(-1)
	return false
}

func (a *admissionController) limit() int {
	n := a.capacity.Load()
	if n == continuityCapacity {
		return 1
	}
	return int(n)
}

func (a *admissionController) claim(ctx context.Context, gate *worker.PollGate, slot int, lane string) (*egress.Job, func()) {
	if !gate.Wait(ctx) {
		return nil, nil
	}
	// Another lane can spend multiple governor ticks inside a slow claim.
	// A waiter must observe the current ceiling after the handoff.
	if !a.allows(slot) {
		gate.FinishAfter(time.Now(), 0)
		return nil, nil
	}
	const workingSet = 128 * 1024 * 1024
	release, ok := a.budget.Try(workingSet)
	priority := false
	if !ok && a.capacity.Load() > 0 && a.allows(slot) && a.active.Load() < min(int32(4), a.capacity.Load()) {
		var ready bool
		if err := a.client.call(ctx, "ready", nil, &ready); err == nil && ready && a.capacity.Load() > 0 && a.allows(slot) {
			release, ok = a.budget.TryProbe(workingSet)
			priority = ok
		}
	}
	// A readiness RPC or system-wide memory reservation may also have waited.
	// Refund acquired resources before handing the lane to an eligible slot.
	if !a.allows(slot) {
		if ok {
			release()
		}
		gate.FinishAfter(time.Now(), 0)
		return nil, nil
	}
	if !ok {
		a.denied.Add(1)
		gate.FinishAfter(time.Now(), 100*time.Millisecond)
		return nil, nil
	}
	if !a.take(slot, priority) {
		release()
		gate.FinishAfter(time.Now(), 0)
		return nil, nil
	}
	refund := func() { release(); a.outstanding.Add(-1) }
	if a.capacity.Load() == continuityCapacity {
		until := a.continuityUntil.Load()
		if until == nil || !time.Now().Before(*until) {
			refund()
			gate.FinishAfter(time.Now(), 0)
			return nil, nil
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, *until)
		defer cancel()
	}
	var job *egress.Job
	err := a.client.call(ctx, "claim", map[string]string{"lane": lane}, &job)
	gate.Finish(time.Now(), err == nil && job != nil)
	if err != nil || job == nil {
		refund()
		if err != nil {
			a.errors.Add(1)
		} else {
			a.empty.Add(1)
		}
		return nil, nil
	}
	a.granted.Add(1)
	return job, refund
}
