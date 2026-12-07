package main

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const baselineWorkers = 12
const MiB = 1024 * 1024

type sensorReader func(string) ([]byte, error)

func (read sensorReader) belowPressure(path, kind string, limit float64) bool {
	data, err := read(path)
	value, ok := psiAverage(data, kind)
	return err == nil && ok && value < limit
}

func (read sensorReader) number(path string, allowMax bool) (int64, bool) {
	data, err := read(path)
	if err != nil {
		return 0, false
	}
	field := strings.TrimSpace(string(data))
	if allowMax && field == "max" {
		return 1 << 62, true
	}
	value, err := strconv.ParseInt(field, 10, 64)
	return value, err == nil && value >= 0 && value < 1<<62
}

// A group must be populated and unfrozen. Siblings need no work or forward
// progress of their own: an idle healthy panel or prober is acceptable.
func (read sensorReader) groupRoom(path string, allowIdle bool) (int, bool) {
	data, err := read(filepath.Join(path, "cgroup.events"))
	lines := "\n" + string(data) + "\n"
	populated := strings.Contains(lines, "\npopulated 1\n") || allowIdle && strings.Contains(lines, "\npopulated 0\n")
	if err != nil || !populated || !strings.Contains(lines, "\nfrozen 0\n") {
		return 0, false
	}
	if !read.belowPressure(filepath.Join(path, "cpu.pressure"), "some", 65) ||
		!read.belowPressure(filepath.Join(path, "io.pressure"), "full", 4) ||
		!read.belowPressure(filepath.Join(path, "memory.pressure"), "full", 0.5) {
		return 0, false
	}

	mem, ok1 := read.number(filepath.Join(path, "memory.current"), false)
	maximum, ok2 := read.number(filepath.Join(path, "memory.max"), true)
	high, ok3 := read.number(filepath.Join(path, "memory.high"), true)
	pids, ok4 := read.number(filepath.Join(path, "pids.current"), false)
	pidLimit, ok5 := read.number(filepath.Join(path, "pids.max"), true)
	limit := min(maximum, high)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || limit == 1<<62 || pidLimit == 1<<62 {
		return 0, false
	}
	// Leave at least 1/8 of each finite limit unspent. Budget the full 128MiB
	// reservation in *each* group, even though the core and helper split it.
	memFree := limit - mem - max(int64(128*MiB), limit/8)
	pidFree := pidLimit - pids - max(int64(16), pidLimit/8)
	room := min(memFree/(128*MiB), pidFree/16)
	return int(max(int64(0), min(int64(31), room))), true
}

func expansionCeiling(prefix string, read sensorReader, availableKB int64, active, maximum int) (int, string) {
	if availableKB < 2*1024*1024 || !read.belowPressure("/proc/pressure/cpu", "some", 55) ||
		!read.belowPressure("/proc/pressure/io", "full", 4) || !read.belowPressure("/proc/pressure/memory", "full", 0.5) {
		return baselineWorkers, "host_pressure"
	}
	helper := helperCgroup(read)
	if helper == "" || (prefix != "cge" && prefix != "cgt") {
		return baselineWorkers, "worker_telemetry"
	}
	for _, sibling := range []string{"config-repair.service", "config-repair-prober.service"} {
		room, ok := read.groupRoom(filepath.Join("/sys/fs/cgroup/system.slice", sibling), false)
		if !ok || room < 1 {
			return baselineWorkers, "sibling_headroom"
		}
	}
	limit := min(maximum, active+int((availableKB-2*1024*1024)/(128*1024)))
	for _, path := range []string{helper, "/sys/fs/cgroup/" + prefix + "-sandboxes"} {
		room, ok := read.groupRoom(path, false)
		if !ok {
			return baselineWorkers, "worker_telemetry"
		}
		limit = min(limit, active+room)
	}
	if limit <= baselineWorkers {
		return baselineWorkers, "worker_headroom"
	}
	return limit, "healthy"
}

type expansionGovernor struct {
	resourceGovernor
	lastSample, lastGrant time.Time
	lastTotal             uint64
	healthy               int
}

type capacityDecision struct {
	base, target, effective int
	reason                  string
}

func (g *expansionGovernor) decide(maximum int, sample resourceSample, active int, grants uint64, panelReady bool, now time.Time, ceiling func() (int, string)) capacityDecision {
	base := resourceCapacity(min(maximum, baselineWorkers), sample)
	d := capacityDecision{base: base, target: base, reason: "baseline"}
	fresh := !g.lastSample.IsZero() && now.After(g.lastSample) && now.Sub(g.lastSample) <= 8*time.Second
	if !fresh {
		g.healthy = 0
	}
	g.lastSample = now
	if grants != g.lastTotal {
		g.lastGrant = now
		g.lastTotal = grants
	}
	switch {
	case maximum <= baselineWorkers || base < baselineWorkers:
	case !panelReady:
		d.reason = "panel_status"
	case g.current > base && !fresh:
		d.reason = "sample_gap"
	case g.lastGrant.IsZero() || now.Before(g.lastGrant) || now.Sub(g.lastGrant) > 20*time.Second:
		d.reason = "unsaturated"
	case active < max(baselineWorkers, g.current)-1:
		d.reason = "unsaturated"
		// Finishes can briefly leave two or three holes in a busy pool. Keep
		// warm slots for just this tick if demand and fresh telemetry agree.
		// A hold spends the three saturated ticks that earned the boost.
		if g.current > base && g.healthy == 3 && active >= max(base, g.current-3) && now.Sub(g.lastGrant) <= 8*time.Second {
			limit, reason := ceiling()
			d.reason = reason
			if limit > base {
				d.target = min(limit, g.current)
				d.reason = "holding"
			}
		}
	default:
		limit, reason := ceiling()
		d.reason = reason
		if limit > base {
			g.healthy = min(3, g.healthy+1)
			d.target = min(limit, max(base, g.current))
			if g.healthy == 3 {
				d.target = min(limit, max(base, g.current)+2)
			} else {
				d.reason = "observing"
			}
		}
	}
	if d.reason != "healthy" && d.reason != "observing" {
		g.healthy = 0
	}
	d.effective = g.update(d.target, now)
	return d
}
