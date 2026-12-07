package main

import (
	"context"
	"fmt"
	"time"
)

// Keep the existing status RPC single-flight. A busy or unreachable panel must
// not block the 5s resource sampling clock or justify a larger worker ceiling.
type panelHeartbeat struct {
	pending <-chan time.Time
	last    time.Time
}

func (h *panelHeartbeat) healthy(now time.Time) bool {
	select {
	case h.last = <-h.pending:
		h.pending = nil
	default:
	}
	return !h.last.IsZero() && !now.Before(h.last) && now.Sub(h.last) <= 8*time.Second
}

func (h *panelHeartbeat) send(ctx context.Context, c client, active, capacity int) {
	if h.pending != nil {
		return
	}
	result := make(chan time.Time, 1)
	h.pending = result
	go func() {
		start := time.Now()
		var acknowledged bool
		err := c.call(ctx, "status", map[string]any{"status": "running", "active": active, "code": fmt.Sprintf("capacity_%d", capacity)}, &acknowledged)
		now := time.Now()
		if err != nil || !acknowledged || now.Sub(start) > time.Second {
			result <- time.Time{}
			return
		}
		result <- now
	}()
}
