// Package worker owns queue scheduling independently of transport, preparation
// and sandbox execution. No untrusted configuration is executed here.
package worker

import (
	"context"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
	"time"
)

type Queue interface {
	Claim(context.Context) (*probe.Job, error)
}
type Execute func(context.Context, int, probe.Job)

// RunSlot drains useful work immediately and backs off only on empty/error
// responses. The bounded delay avoids hot database polling without a global
// queue lock; each slot and each pipeline recovers independently.
func RunSlot(ctx context.Context, q Queue, execute Execute, slot int, minimum, maximum time.Duration) {
	if minimum <= 0 || maximum < minimum {
		panic("invalid worker polling interval")
	}
	delay := minimum
	for {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		j, e := q.Claim(ctx)
		if ctx.Err() != nil {
			return
		}
		if e != nil || j == nil {
			// A queue can distinguish resource contention or a shared gate
			// from an actually empty/error response. Do not exponentially
			// back off busy workers while a populated queue is waiting.
			if e == nil {
				if retry, ok := q.(interface{ RetryAfter() time.Duration }); ok && retry.RetryAfter() > 0 {
					delay = min(maximum, max(minimum, retry.RetryAfter()))
					continue
				}
			}
			delay = min(maximum, max(minimum, delay*2))
			continue
		}
		execute(ctx, slot, *j)
		if ctx.Err() != nil {
			return
		}
		// Successful work proves the queue was populated. Claim the next
		// item immediately instead of adding a fixed polling delay after
		// every completed network test. Empty/error paths still back off.
		delay = 0
	}
}
