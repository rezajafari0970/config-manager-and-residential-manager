package main

import (
	"context"
	"testing"
	"time"
)

func TestWatchdogDiskPSIReadsOnlyFullTotal(t *testing.T) {
	for _, c := range []struct {
		data string
		want uint64
		ok   bool
	}{
		{"some avg10=99.99 total=900000\nfull avg10=91.47 total=123456\n", 123456, true},
		{"full avg10=85.00 total=0", 0, true},
		{"some avg10=100 total=123456", 0, false},
		{"full avg10=100", 0, false},
		{"full total=-1", 0, false},
		{"full total=18446744073709551616", 0, false},
	} {
		got, ok := fullIOStallTotal(c.data)
		if ok != c.ok || ok && got != c.want {
			t.Fatalf("fullIOStallTotal(%q) = (%d, %v), want (%d, %v)", c.data, got, ok, c.want, c.ok)
		}
	}
}

func TestWatchdogDiskRequiresRecentStallWithinVerifiedGrace(t *testing.T) {
	base := time.Now()
	now := base
	var total uint64
	valid := true
	var sends int
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := &watchdogDiskGrace{}
	poll := func(second int, counter uint64, available, want bool) {
		t.Helper()
		now, total, valid = base.Add(time.Duration(second)*time.Second), counter, available
		before := sends
		g.check(ctx, func() time.Time { return now }, func() (uint64, bool) { return total, valid },
			func() error { sends++; return nil })
		if (sends > before) != want {
			t.Fatalf("at %ds total=%d valid=%v sent=%v, want %v", second, counter, available, sends > before, want)
		}
	}
	poll(5, 1_000_000, true, false)
	poll(10, 2_500_000, true, false) // Bootstrap cannot be supplied by pressure.
	g.healthy.Store(&base)
	poll(15, 4_000_000, true, false)
	poll(20, 5_249_999, true, false)
	poll(25, 6_499_999, true, true)  // Exactly 25% of the latest interval.
	poll(30, 6_499_999, true, false) // avg10 may still be high after recovery.
	poll(35, 0, false, false)
	poll(40, 10_000_000, true, false)
	poll(45, 100, true, false) // Counter reset.
	poll(50, 3_000_100, true, true)
	poll(55, 13_000_100, true, false) // Implausible jump.
	poll(75, 18_000_100, true, false) // No recent sample.
	poll(80, 21_000_100, true, true)
	for sec := 85; sec <= 150; sec += 5 {
		poll(sec, 21_000_100+uint64(sec-80)*600_000, true, sec < int(watchdogDiskGraceLimit/time.Second))
	}
	recovered := base.Add(150 * time.Second)
	g.healthy.Store(&recovered)
	poll(160, 70_000_000, true, false)
	poll(165, 72_000_000, true, true)
	cancel()
	poll(170, 74_000_000, true, false)
}

func TestWatchdogDiskDoesNotDependOnWedgedNormalProbe(t *testing.T) {
	ctx := context.Background()
	base := time.Now()
	g := &watchdogDiskGrace{}
	w := panelWatchdog{now: func() time.Time { return base },
		status: func() (bool, int, int64) { return true, 0, base.UnixMilli() },
		writer: func(context.Context) error { return nil },
		reader: func(context.Context) error { return nil },
		notify: func() error { return nil }, disk: g}
	if w.poll(ctx) != watchdogInterval || g.healthy.Load() == nil {
		t.Fatal("successful readiness did not publish the last healthy collector tick")
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	w.writer = func(context.Context) error {
		close(entered)
		<-release
		return context.DeadlineExceeded
	}
	go func() { defer close(done); w.poll(ctx) }()
	<-entered
	defer func() { close(release); <-done }()
	sends := 0
	for sec := 10; sec <= 150; sec += 5 {
		now := base.Add(time.Duration(sec) * time.Second)
		before := sends
		g.check(ctx, func() time.Time { return now }, func() (uint64, bool) { return uint64(sec) * 600_000, true },
			func() error { sends++; return nil })
		want := sec > 10 && sec < int(watchdogDiskGraceLimit/time.Second)
		if (sends > before) != want {
			t.Fatalf("wedged probe, time=%ds sent=%v want %v", sec, sends > before, want)
		}
	}
}

func TestWatchdogDiskCannotExtendFromUnchangedTickOrPastDeadline(t *testing.T) {
	now := time.Now()
	tick := now.UnixMilli()
	running := true
	g := &watchdogDiskGrace{}
	w := panelWatchdog{now: func() time.Time { return now },
		status: func() (bool, int, int64) { return running, 0, tick },
		writer: func(context.Context) error { return nil }, reader: func(context.Context) error { return nil },
		notify: func() error { return nil }, disk: g}
	ctx := context.Background()
	w.poll(ctx)
	proof := *g.healthy.Load()
	now = now.Add(watchdogInterval)
	w.poll(ctx)
	if !proof.Equal(*g.healthy.Load()) {
		t.Fatal("writer responses extended the frozen collector's disk grace")
	}
	now = proof.Add(watchdogDiskGraceLimit - 6*time.Second)
	g.check(ctx, func() time.Time { return now }, func() (uint64, bool) { return 20, true }, func() error { t.Fatal("first sample"); return nil })
	now = now.Add(watchdogDiskInterval)
	g.check(ctx, func() time.Time { return now }, func() (uint64, bool) {
		now = now.Add(time.Second)
		return 4_000_000, true
	}, func() error { t.Fatal("sample completed after deadline"); return nil })
	running = false
	w.poll(ctx)
	if g.healthy.Load() != nil {
		t.Fatal("drained collector remained eligible for disk grace")
	}
}

func TestWatchdogDiskExpiredSocketDeadline(t *testing.T) {
	err := panelNotify("unused", "WATCHDOG=1", time.Now().Add(-time.Second))
	if err != context.DeadlineExceeded {
		t.Fatalf("attempted notification after disk deadline: %v", err)
	}
}
