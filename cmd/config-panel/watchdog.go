package main

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/collect"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/panel"
)

const (
	watchdogInterval     = 10 * time.Second
	watchdogRetry        = time.Second
	watchdogProbeTimeout = 2 * time.Second
	watchdogFreshTick    = 20 * time.Second
	watchdogReadGrace    = 30 * time.Second
	watchdogOldestTick   = 35 * time.Second
)

type panelWatchdog struct {
	now            func() time.Time
	status         func() (bool, int, int64)
	writer, reader func(context.Context) error
	notify         func() error
	lastHealthy    time.Time
	disk           *watchdogDiskGrace
}

func watchdog(ctx context.Context, engine *collect.Engine, store *panel.Store) {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return
	}
	disk := &watchdogDiskGrace{}
	w := panelWatchdog{
		disk: disk,
		now:  time.Now, status: engine.Status, writer: store.Ping,
		reader: func(ctx context.Context) error {
			_, err := store.Settings(ctx)
			return err
		},
		notify: panelNotifier(socket),
	}
	// Database or engine calls can be stuck in the kernel beyond their Go deadline.
	// Use one sampler for the service lifetime, independent of these calls.
	go disk.run(ctx, func() error {
		healthy := disk.healthy.Load()
		if healthy == nil || ctx.Err() != nil {
			return nil
		}
		return panelNotify(socket, "WATCHDOG=1", healthy.Add(watchdogDiskGraceLimit))
	})
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			timer.Reset(w.poll(ctx))
		}
	}
}

// The first successful notification ends systemd's bounded startup phase.
// poll requires a fresh collector tick and a writer check before this can run.
func panelNotifier(socket string) func() error {
	ready := false
	return func() error {
		message := "WATCHDOG=1"
		if !ready {
			message = "READY=1\nWATCHDOG=1"
		}
		if err := panelNotify(socket, message, time.Time{}); err != nil {
			return err
		}
		ready = true
		return nil
	}
}

func panelNotify(socket, message string, cutoff time.Time) error {
	now := time.Now()
	deadline := now.Add(time.Second)
	if !cutoff.IsZero() && cutoff.Before(deadline) {
		if !now.Before(cutoff) {
			return context.DeadlineExceeded
		}
		deadline = cutoff
	}
	dialer := net.Dialer{Deadline: deadline}
	connection, err := dialer.Dial("unixgram", socket)
	if err != nil {
		return err
	}
	defer connection.Close()
	if err := connection.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err = connection.Write([]byte(message))
	return err
}

func (w *panelWatchdog) collectorTick(limit time.Duration) (time.Time, bool) {
	running, _, tick := w.status()
	if !running && w.disk != nil {
		w.disk.healthy.Store(nil)
	}
	now := w.now()
	age := now.Sub(time.UnixMilli(tick))
	return now.Add(-age), running && tick > 0 && age >= 0 && age <= limit
}

func (w *panelWatchdog) recentTick(limit time.Duration) bool {
	_, ok := w.collectorTick(limit)
	return ok
}

func watchdogProbe(ctx context.Context, check func(context.Context) error) bool {
	probe, cancel := context.WithTimeout(ctx, watchdogProbeTimeout)
	defer cancel()
	return check(probe) == nil && probe.Err() == nil
}

func (w *panelWatchdog) readGrace() bool {
	return !w.lastHealthy.IsZero() && w.now().Sub(w.lastHealthy) <= watchdogReadGrace && w.recentTick(watchdogOldestTick)
}

// The healthy check still needs a real writer grant and collector progress.
// During a short storage stall the independent WAL reader can prove that the
// application still serves committed data. This cannot renew the grace period
// or establish initial health. /healthz retains its ordinary readiness check.
func (w *panelWatchdog) poll(ctx context.Context) time.Duration {
	if ctx.Err() != nil {
		return watchdogRetry
	}
	if w.recentTick(watchdogFreshTick) && watchdogProbe(ctx, w.writer) {
		if tick, ok := w.collectorTick(watchdogFreshTick); ok {
			verified := w.now()
			if ctx.Err() == nil && w.notify() == nil {
				w.lastHealthy = verified
				if w.disk != nil {
					// A responsive writer cannot extend disk grace past a frozen collector tick.
					w.disk.healthy.Store(&tick)
				}
				return watchdogInterval
			}
			return watchdogRetry
		}
	}
	if ctx.Err() == nil && w.readGrace() && watchdogProbe(ctx, w.reader) && w.readGrace() && ctx.Err() == nil {
		_ = w.notify()
	}
	return watchdogRetry
}
