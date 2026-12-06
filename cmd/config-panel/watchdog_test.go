package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// poll runs on a simulated clock. A writer timeout consumes its actual
// two-second budget, so a late retry counts against systemd's 45s deadline.
func TestWatchdogRecoversAfterTransientWriterStall(t *testing.T) {
	base := time.Unix(1700000000, 0)
	now := base
	resume := base.Add(44 * time.Second) // Nine seconds after the healthy notification, the writer stalls for 35s.
	var notifications []time.Time
	var firstHealthyAfterStall time.Time
	var reads int
	w := panelWatchdog{
		now: func() time.Time { return now },
		status: func() (bool, int, int64) {
			if now.Before(base.Add(9*time.Second)) || !now.Before(resume) {
				return true, 0, now.UnixMilli()
			}
			return true, 1, base.Add(9 * time.Second).UnixMilli()
		},
		writer: func(ctx context.Context) error {
			if now.Before(base.Add(9*time.Second)) || !now.Before(resume) {
				return nil
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("writer probe has no deadline")
			}
			now = now.Add(watchdogProbeTimeout)
			return context.DeadlineExceeded
		},
		reader: func(ctx context.Context) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("reader probe has no deadline")
			}
			reads++
			return nil
		},
		notify: func() error { notifications = append(notifications, now); return nil },
	}
	ctx := context.Background()
	for now.Before(base.Add(50 * time.Second)) {
		next := w.poll(ctx)
		if now.Before(resume) && !now.Equal(base) && next != watchdogRetry {
			t.Fatalf("slow retry after a failed health check at %s", now.Sub(base))
		}
		if now.Equal(base) && (next != watchdogInterval || reads != 0) {
			t.Fatal("healthy path did extra work")
		}
		if !now.Before(resume) && next == watchdogInterval && firstHealthyAfterStall.IsZero() {
			firstHealthyAfterStall = now
		}
		now = now.Add(next)
	}
	if reads == 0 || len(notifications) < 3 || firstHealthyAfterStall.IsZero() || firstHealthyAfterStall.After(resume.Add(watchdogRetry)) {
		t.Fatalf("recovery reads=%d notifications=%d first_healthy=%v", reads, len(notifications), firstHealthyAfterStall)
	}
	for i := 1; i < len(notifications); i++ {
		if gap := notifications[i].Sub(notifications[i-1]); gap >= 45*time.Second {
			t.Fatalf("systemd would restart at gap %s", gap)
		}
	}
}

func TestWatchdogCannotRenewWithoutSustainedApplicationHealth(t *testing.T) {
	cases := []struct {
		name           string
		bootstrap      bool
		running        bool
		writer, reader bool
		tickAdvances   bool
	}{
		{"writer wedged but reads and collector respond", true, true, false, true, true},
		{"collector wedged but database responds", true, true, true, true, false},
		{"both database lanes wedged", true, true, false, false, true},
		{"collector drained", true, false, true, true, true},
		{"no initial writer proof", false, true, false, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := time.Unix(1700000000, 0)
			now := base
			var signals, reads int
			var lastSignal time.Time
			running, working := true, true
			w := panelWatchdog{now: func() time.Time { return now },
				status: func() (bool, int, int64) {
					if tc.tickAdvances {
						return running, 0, now.UnixMilli()
					}
					return running, 0, base.UnixMilli()
				},
				writer: func(context.Context) error {
					if working {
						return nil
					}
					return context.DeadlineExceeded
				},
				reader: func(context.Context) error {
					reads++
					if tc.reader {
						return nil
					}
					return context.DeadlineExceeded
				},
				notify: func() error { signals++; lastSignal = now; return nil }}
			ctx := context.Background()
			if tc.bootstrap && w.poll(ctx) != watchdogInterval {
				t.Fatal("fixture failed to establish health")
			}
			running, working = tc.running, tc.writer
			for i := 1; i <= 100; i++ {
				now = base.Add(time.Duration(i) * time.Second)
				w.poll(ctx)
			}
			if lastSignal.After(base.Add(35 * time.Second)) {
				t.Fatalf("unhealthy process kept renewing for %s", lastSignal.Sub(base))
			}
			if (!tc.running || !tc.bootstrap) && reads != 0 {
				t.Fatalf("unstarted or drained collector was readied with %d probes", reads)
			}
			if !tc.bootstrap && signals != 0 {
				t.Fatal("startup was falsely marked healthy")
			}
			if tc.bootstrap && (!tc.running || (!tc.writer && !tc.reader)) && signals != 1 {
				t.Fatal("no ongoing proof was available", signals)
			}
		})
	}
}

func TestWatchdogRechecksAfterCancellationAndNotificationFailure(t *testing.T) {
	now := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sends, reads int
	w := panelWatchdog{now: func() time.Time { return now }, status: func() (bool, int, int64) { return true, 0, now.UnixMilli() },
		writer: func(context.Context) error { return nil },
		reader: func(context.Context) error { reads++; return nil },
		notify: func() error { sends++; return errors.New("socket unavailable") }}
	if w.poll(ctx) != watchdogRetry || sends != 1 || reads != 0 || !w.lastHealthy.IsZero() {
		t.Fatal("notification failure deferred retry or triggered excess DB probes")
	}
	w.writer = func(context.Context) error { cancel(); return nil }
	if w.poll(ctx) != watchdogRetry || sends != 1 || reads != 0 {
		t.Fatal("notification after cancellation")
	}
	w.writer = func(context.Context) error { t.Fatal("writer called on canceled context"); return nil }
	w.poll(ctx)
}

func TestWatchdogDoesNotNotifyWhenGraceExpiresDuringRead(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	good := now
	var sent bool
	w := panelWatchdog{
		now: func() time.Time { return now }, status: func() (bool, int, int64) { return true, 0, now.UnixMilli() },
		writer: func(context.Context) error { return context.DeadlineExceeded },
		reader: func(context.Context) error { now = now.Add(2 * time.Second); return nil },
		notify: func() error { sent = true; return nil }, lastHealthy: good,
	}
	now = good.Add(watchdogReadGrace - time.Second)
	if w.poll(context.Background()) != watchdogRetry || sent || !w.lastHealthy.Equal(good) {
		t.Fatal("late read extended watchdog grace")
	}
}

func TestNotifierStartsWatchdogAfterFirstHealthyPoll(t *testing.T) {
	ctx := context.Background()
	base := time.Unix(1700000000, 0)
	now := base
	running, healthy := false, false
	var calls int
	sock := filepath.Join(t.TempDir(), "notify")
	w := panelWatchdog{
		now:    func() time.Time { return now },
		status: func() (bool, int, int64) { return running, 0, now.UnixMilli() },
		writer: func(context.Context) error {
			if !healthy {
				return context.DeadlineExceeded
			}
			return nil
		},
		reader: func(context.Context) error { t.Fatal("read grace during startup"); return nil },
	}
	send := panelNotifier(sock)
	w.notify = func() error { calls++; return send() }
	w.poll(ctx)
	now = base.Add(50 * time.Second) // Startup has already taken longer than WatchdogSec.
	running = true
	w.poll(ctx)
	if calls != 0 || !w.lastHealthy.IsZero() {
		t.Fatal("startup declared ready before a successful writer probe")
	}
	healthy = true
	if w.poll(ctx) != watchdogRetry || !w.lastHealthy.IsZero() {
		t.Fatal("missing notification socket accepted as readiness")
	}
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var data [64]byte
	for _, want := range []string{"READY=1\nWATCHDOG=1", "WATCHDOG=1"} {
		if w.poll(ctx) != watchdogInterval || !w.lastHealthy.Equal(now) {
			t.Fatal("healthy service did not send notification")
		}
		if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		n, _, err := listener.ReadFromUnix(data[:])
		if err != nil || string(data[:n]) != want {
			t.Fatalf("notification = %q, %v, want %q", data[:n], err, want)
		}
		now = now.Add(watchdogInterval)
	}
}
