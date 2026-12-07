package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func healthyReadings() map[string]string {
	files := map[string]string{
		"/proc/self/cgroup":     "0::/system.slice/config-repair-egress.service\n",
		"/proc/pressure/memory": "full avg10=0.01", "/proc/pressure/io": "full avg10=1", "/proc/pressure/cpu": "some avg10=10",
	}
	for _, dir := range []string{"cge-sandboxes", "system.slice/config-repair-egress.service", "system.slice/config-repair.service", "system.slice/config-repair-prober.service"} {
		base := filepath.Join("/sys/fs/cgroup", dir)
		for name, value := range map[string]string{"cgroup.events": "populated 1\nfrozen 0\n", "cpu.pressure": "some avg10=2.0\n", "io.pressure": "full avg10=0\n", "memory.pressure": "full avg10=0\n", "memory.current": "134217728", "memory.high": "max", "memory.max": "2147483648", "pids.current": "40", "pids.max": "1024"} {
			files[filepath.Join(base, name)] = value
		}
	}
	return files
}

func TestBoostNeedsFiniteHealthyHeadroomForHostWorkersAndSiblings(t *testing.T) {
	for _, tc := range []struct {
		path, value string
		expected    int
	}{
		{"", "", 24}, {"/proc/pressure/io", "full avg10=4.00", 12}, {"/proc/pressure/memory", "full avg10=NaN", 12},
		{"/sys/fs/cgroup/cge-sandboxes/memory.max", "1073741824", 18},
		{"/sys/fs/cgroup/cge-sandboxes/memory.high", "268435456", 12},
		{"/sys/fs/cgroup/cge-sandboxes/pids.current", "992", 12},
		{"/sys/fs/cgroup/cge-sandboxes/cpu.pressure", "some avg10=66.00", 12},
		{"/sys/fs/cgroup/system.slice/config-repair-prober.service/memory.max", "?", 12},
		{"/sys/fs/cgroup/system.slice/config-repair-prober.service/cgroup.events", "populated 0\nfrozen 0", 12},
		{"/sys/fs/cgroup/system.slice/config-repair.service/cgroup.events", "populated 1\nfrozen 1", 12},
		{"/sys/fs/cgroup/system.slice/config-repair.service/memory.pressure", "", 12},
		{"/sys/fs/cgroup/system.slice/config-repair-egress.service/pids.max", "max", 12},
	} {
		files := healthyReadings()
		if tc.path != "" {
			files[tc.path] = tc.value
		}
		read := func(path string) ([]byte, error) {
			if v, ok := files[path]; ok {
				return []byte(v), nil
			}
			return nil, os.ErrNotExist
		}
		got, reason := expansionCeiling("cge", read, 8*1024*1024, 12, 24)
		if got != tc.expected {
			t.Fatalf("%s=%s ceiling %d want %d (%s)", tc.path, tc.value, got, tc.expected, reason)
		}
		short, _ := expansionCeiling("cge", read, 2*1024*1024, 12, 24)
		if short != 12 {
			t.Fatal("no host memory reserve")
		}
	}
}

func TestExpansionWaitsForSustainedDemandAndShedsImmediately(t *testing.T) {
	now := time.Now()
	g := expansionGovernor{resourceGovernor: resourceGovernor{current: 12, changed: now}}
	sample := resourceSample{availableKB: 8 * 1024 * 1024}
	good := func() (int, string) { return 24, "healthy" }
	var grants uint64
	at := func(seconds int, active int, ack bool) capacityDecision {
		grants++
		return g.decide(24, sample, active, grants, ack, now.Add(time.Duration(seconds)*time.Second), good)
	}
	for i, want := range []int{12, 12, 14, 14, 16, 16, 18, 18, 20, 20, 22, 22, 24} {
		if d := at(i*5, g.current, true); d.effective != want {
			t.Fatalf("step %d: %+v want %d", i, d, want)
		}
	}
	if d := at(65, 24, false); d.effective != 12 || d.reason != "panel_status" {
		t.Fatal(d)
	}
	if d := at(70, 4, true); d.effective != 12 || d.reason != "unsaturated" {
		t.Fatal(d)
	}
	for _, tc := range []struct {
		io   float64
		want int
	}{{8, 6}, {15, 2}, {25, 0}} {
		sample.io = tc.io
		if d := at(75, 16, true); d.effective != tc.want {
			t.Fatal(d)
		}
	}
	sample.io = 0
	noTelemetry := func() (int, string) { t.Fatal("read boost telemetry under operator cap"); return 0, "" }
	if d := g.decide(4, sample, 4, grants, true, now.Add(time.Minute), noTelemetry); d.target != 4 {
		t.Fatal(d)
	}
}

func TestBoostCannotUseStaleGrantsOrMissedSamples(t *testing.T) {
	now := time.Now()
	g := expansionGovernor{resourceGovernor: resourceGovernor{current: 14}, healthy: 3, lastSample: now.Add(-15 * time.Second), lastGrant: now, lastTotal: 5}
	s := resourceSample{availableKB: 8 * 1024 * 1024}
	good := func() (int, string) { return 24, "healthy" }
	if d := g.decide(24, s, 14, 5, true, now, good); d.effective != 12 {
		t.Fatal("boost persisted across sensor gap", d)
	}
	if d := g.decide(24, s, 12, 5, true, now.Add(22*time.Second), good); d.reason != "unsaturated" {
		t.Fatal("stale grant", d)
	}
}

func TestPanelHeartbeatRequiresRecentSuccessfulAck(t *testing.T) {
	now := time.Now()
	result := make(chan time.Time, 1)
	h := panelHeartbeat{pending: result}
	if h.healthy(now) {
		t.Fatal("incomplete request treated as healthy")
	}
	result <- now
	if !h.healthy(now.Add(time.Second)) || h.pending != nil || h.healthy(now.Add(9*time.Second)) {
		t.Fatal("invalid heartbeat freshness")
	}
	h.pending = result
	result <- time.Time{}
	if h.healthy(now) {
		t.Fatal("failed request treated as healthy")
	}
}

func TestBoostHoldsOneBriefUnderfillAndRearmsOnSustainedDemand(t *testing.T) {
	now := time.Now()
	g := expansionGovernor{resourceGovernor: resourceGovernor{current: 12, changed: now}}
	s := resourceSample{availableKB: 8 * 1024 * 1024}
	good := func() (int, string) { return 24, "healthy" }
	for i, x := range []struct {
		active, want int
		reason       string
	}{
		{12, 12, "observing"}, {12, 12, "observing"}, {12, 14, "healthy"},
		{12, 14, "holding"}, {14, 14, "observing"}, {14, 14, "observing"},
		{14, 16, "healthy"}, {13, 16, "holding"}, {15, 16, "observing"},
		// One saturated tick between dips cannot rearm another hold.
		{13, 12, "unsaturated"}, {10, 12, "unsaturated"},
	} {
		got := g.decide(24, s, x.active, uint64(i+1), true, now.Add(time.Duration(i)*5*time.Second), good)
		if got.effective != x.want || got.reason != x.reason {
			t.Fatalf("tick %d active %d: %+v, want %d %s", i, x.active, got, x.want, x.reason)
		}
	}
}

func TestBoostHoldRequiresNearSaturationAndFreshSafety(t *testing.T) {
	now := time.Now()
	for _, x := range []struct {
		name                string
		active, limit, want int
		gap, grantAge       time.Duration
		io                  float64
		panel               bool
		reason              string
	}{
		{"unchanged capacity", 14, 24, 16, 5 * time.Second, 5 * time.Second, 0, true, "holding"},
		{"smaller safe capacity", 14, 15, 15, 5 * time.Second, 5 * time.Second, 0, true, "holding"},
		{"insufficient headroom", 14, 12, 12, 5 * time.Second, 5 * time.Second, 0, true, "sibling_headroom"},
		{"missing panel ACK", 14, 24, 12, 5 * time.Second, 5 * time.Second, 0, false, "panel_status"},
		{"missed sample", 14, 24, 12, 10 * time.Second, 5 * time.Second, 0, true, "sample_gap"},
		{"stale grant", 14, 24, 12, 5 * time.Second, 10 * time.Second, 0, true, "unsaturated"},
		{"insufficient demand", 12, 24, 12, 5 * time.Second, 5 * time.Second, 0, true, "unsaturated"},
		{"pressure cap", 14, 24, 6, 5 * time.Second, 5 * time.Second, 8, true, "baseline"},
		{"disk stop", 14, 24, 0, 5 * time.Second, 5 * time.Second, 25, true, "baseline"},
	} {
		t.Run(x.name, func(t *testing.T) {
			g := expansionGovernor{resourceGovernor: resourceGovernor{current: 16}, lastSample: now.Add(-x.gap), lastGrant: now.Add(-x.grantAge), lastTotal: 5, healthy: 3}
			s := resourceSample{availableKB: 8 * 1024 * 1024, io: x.io}
			calls := 0
			ceiling := func() (int, string) {
				calls++
				if x.limit <= baselineWorkers {
					return x.limit, "sibling_headroom"
				}
				return x.limit, "healthy"
			}
			d := g.decide(24, s, x.active, 5, x.panel, now, ceiling)
			wantCalls := 0
			if x.reason == "holding" || x.reason == "sibling_headroom" {
				wantCalls = 1
			}
			if calls != wantCalls || d.effective != x.want || d.reason != x.reason {
				t.Fatalf("decision %+v calls %d", d, calls)
			}
			if d.reason == "holding" {
				next := g.decide(24, s, x.active-1, 6, x.panel, now.Add(5*time.Second), ceiling)
				if next.effective != 12 || next.reason != "unsaturated" {
					t.Fatalf("consecutive underfill %+v", next)
				}
			}
		})
	}
}
