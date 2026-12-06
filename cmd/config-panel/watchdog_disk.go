package main

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	watchdogDiskInterval = 5 * time.Second
	// The deployed unit kills the process 45 seconds after the last pulse.
	// The combined worst-case deadline is three minutes from verified progress.
	watchdogDiskGraceLimit = 135 * time.Second
)

type watchdogDiskGrace struct {
	// Only a successful application heartbeat publishes a collector tick.
	healthy atomic.Pointer[time.Time]

	// These samples belong exclusively to the pressure polling goroutine.
	sampled time.Time
	total   uint64
}

func fullIOStallTotal(data string) (uint64, bool) {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "full" {
			continue
		}
		for _, field := range fields[1:] {
			if raw, ok := strings.CutPrefix(field, "total="); ok {
				total, err := strconv.ParseUint(raw, 10, 64)
				return total, err == nil
			}
		}
	}
	return 0, false
}

func readIOStallTotal() (uint64, bool) {
	data, err := os.ReadFile("/proc/pressure/io")
	if err != nil {
		return 0, false
	}
	return fullIOStallTotal(string(data))
}

func (g *watchdogDiskGrace) withinLimit(now time.Time) bool {
	healthy := g.healthy.Load()
	if healthy == nil {
		return false
	}
	age := now.Sub(*healthy)
	return age >= watchdogInterval && age < watchdogDiskGraceLimit
}

func (g *watchdogDiskGrace) check(ctx context.Context, clock func() time.Time, read func() (uint64, bool), notify func() error) {
	if ctx.Err() != nil || !g.withinLimit(clock()) {
		g.sampled = time.Time{}
		return
	}
	total, valid := read()
	now := clock()
	previous, previousAt := g.total, g.sampled
	g.sampled = time.Time{}
	if !valid || ctx.Err() != nil || !g.withinLimit(now) {
		return
	}
	g.total, g.sampled = total, now
	elapsed := now.Sub(previousAt)
	if previousAt.IsZero() || elapsed < watchdogDiskInterval/2 || elapsed > 3*watchdogDiskInterval || total < previous {
		return
	}

	// PSI full.total counts microseconds where all non-idle tasks stalled on
	// I/O. Match the existing 25% full-pressure admission threshold over the
	// latest interval. A stale avg10 or counter reset cannot qualify.
	micros := uint64(elapsed.Microseconds())
	stalled := total - previous
	if stalled <= micros+micros/10 && stalled*4 >= micros {
		_ = notify()
	}
}

func (g *watchdogDiskGrace) run(ctx context.Context, notify func() error) {
	ticker := time.NewTicker(watchdogDiskInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.check(ctx, time.Now, readIOStallTotal, notify)
		}
	}
}
