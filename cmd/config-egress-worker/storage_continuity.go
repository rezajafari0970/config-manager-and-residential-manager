package main

import (
	"os"
	"path/filepath"
	"time"
)

// A single slot can keep making progress through moderate host-only I/O
// contention. It has no priority budget and never bypasses a stalled device,
// an unhealthy panel, a distressed sibling or the ordinary job/lease checks.
const continuityCapacity int32 = -1

type storageContinuity struct {
	disk      panelDisk
	lastDisk  diskCounters
	path      string
	last, ack time.Time
	quiet     int
}

func continuityHeadroom(prefix string, read sensorReader) bool {
	if prefix != "cge" && prefix != "cgt" {
		return false
	}
	if !read.belowPressure("/proc/pressure/cpu", "some", 55) || !read.belowPressure("/proc/pressure/memory", "full", 0.5) {
		return false
	}
	helper := helperCgroup(read)
	if helper == "" {
		return false
	}
	for _, path := range []string{helper, "/sys/fs/cgroup/system.slice/config-repair.service", "/sys/fs/cgroup/system.slice/config-repair-prober.service"} {
		if room, ok := read.groupRoom(path, false); !ok || room < 1 {
			return false
		}
	}
	core := filepath.Join("/sys/fs/cgroup", prefix+"-sandboxes")
	room, ok := read.groupRoom(core, true)
	return ok && room >= 1
}

func (g *storageContinuity) permit(now, ack time.Time, sample resourceSample, active int, disk func() (string, diskCounters, bool), headroom func() bool) bool {
	reset := func() { g.last = time.Time{}; g.quiet = 0 }
	if !(sample.io >= 25 && sample.io < 50) || sample.availableKB < 2*1024*1024 || active > 1 || ack.IsZero() || !ack.After(g.ack) || now.Before(ack) || now.Sub(ack) > 8*time.Second {
		reset()
		return false
	}
	g.ack = ack
	if !headroom() {
		reset()
		return false
	}
	path, cur, ok := disk()
	if !ok || path == "" {
		reset()
		return false
	}
	dt := now.Sub(g.last)
	if g.last.IsZero() || path != g.path || dt <= 0 || !quietDisk(g.lastDisk, cur, uint64(dt.Milliseconds())) {
		g.quiet = 0
	} else {
		g.quiet = min(2, g.quiet+1)
	}
	g.last, g.path, g.lastDisk = now, path, cur
	return g.quiet == 2
}

func (g *storageContinuity) observe(socket string) (string, diskCounters, bool) {
	path := g.disk.statPath(socket)
	if path == "" {
		return "", diskCounters{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", diskCounters{}, false
	}
	cur, ok := parseDisk(b)
	// A restarted panel requires a new series of fast acknowledgements and
	// disk comparisons, even if the physical disk did not change.
	return g.disk.pid + "@" + path, cur, ok
}
