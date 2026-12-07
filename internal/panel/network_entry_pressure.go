package panel

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const entryPressureCadence = 4 * time.Second

type entryPSI struct {
	avg10  float64
	micros uint64
}

func readEntryPSI(path, kind string) (entryPSI, bool) {
	data, err := os.ReadFile(path + "/io.pressure")
	if err != nil {
		return entryPSI{}, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 || f[0] != kind || !strings.HasPrefix(f[1], "avg10=") || !strings.HasPrefix(f[4], "total=") {
			continue
		}
		avg, err1 := strconv.ParseFloat(f[1][6:], 64)
		total, err2 := strconv.ParseUint(f[4][6:], 10, 64)
		return entryPSI{avg, total}, err1 == nil && err2 == nil && !math.IsNaN(avg) && avg >= 0 && avg <= 100
	}
	return entryPSI{}, false
}

type entryIOObservation struct {
	at     time.Time
	device string
	// Linux block stat, including discard and flush counters.
	disk        [17]uint64
	services    [3]entryPSI
	maintenance entryPSI
}

// Resolve the actual SQLite and blob mounts on every high-pressure sample.
// Only attest a single underlying disk. Stacked, virtual or unknown devices
// and installations without all three service gauges keep the host-wide pause.
func observeEntryIO(db, blobs string) (entryIOObservation, bool) {
	var o entryIOObservation
	var d, b unix.Stat_t
	if db == "" || blobs == "" || unix.Stat(db, &d) != nil || unix.Stat(blobs, &b) != nil || d.Dev != b.Dev {
		return o, false
	}
	dev := uint64(d.Dev)
	p, err := filepath.EvalSymlinks(fmt.Sprintf("/sys/dev/block/%d:%d", unix.Major(dev), unix.Minor(dev)))
	if err != nil {
		return o, false
	}
	if _, err = os.Stat(filepath.Join(p, "partition")); err == nil {
		p = filepath.Dir(p)
	} else if !os.IsNotExist(err) {
		return o, false
	}
	if _, err = os.Stat(filepath.Join(p, "device")); err != nil {
		return o, false
	}
	slaves, err := os.ReadDir(filepath.Join(p, "slaves"))
	if err != nil || len(slaves) != 0 {
		return o, false
	}
	self, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || strings.TrimSpace(string(self)) != "0::/system.slice/config-repair.service" {
		return o, false
	}
	data, err := os.ReadFile(filepath.Join(p, "stat"))
	f := strings.Fields(string(data))
	if err != nil || len(f) < len(o.disk) {
		return o, false
	}
	for i := range o.disk {
		o.disk[i], err = strconv.ParseUint(f[i], 10, 64)
		if err != nil {
			return o, false
		}
	}
	for i, unit := range [...]string{"config-repair", "config-repair-prober", "config-repair-egress"} {
		var ok bool
		o.services[i], ok = readEntryPSI("/sys/fs/cgroup/system.slice/"+unit+".service", "some")
		if !ok {
			return o, false
		}
	}
	m, ok := readEntryPSI("/sys/fs/cgroup/configrepairmaintenance.slice", "full")
	if !ok {
		return o, false
	}
	o.maintenance = m
	o.device = p
	o.at = time.Now()
	return o, true
}

func quietEntryDisk(a, b entryIOObservation) bool {
	dt := b.at.Sub(a.at)
	if a.device == "" || a.device != b.device || dt < 3*time.Second || dt > 9*time.Second {
		return false
	}
	if a.disk[8] != 0 || b.disk[8] != 0 {
		return false
	} // an outstanding request has no final latency yet
	for i := range a.disk {
		if i != 8 && b.disk[i] < a.disk[i] {
			return false
		}
	}
	// Utilization below 15% and average queue depth below .25. The measured
	// quiet disk completed cache flushes in 5–8ms; give flushes their own
	// 10ms ceiling while bounding reads, writes and discards to 4ms.
	ms := uint64(dt.Milliseconds())
	if b.disk[9]-a.disk[9] >= ms*15/100 || b.disk[10]-a.disk[10] >= ms/4 {
		return false
	}
	for _, c := range [...][3]int{{0, 3, 4}, {4, 7, 4}, {11, 14, 4}, {15, 16, 10}} {
		n := b.disk[c[0]] - a.disk[c[0]]
		t := b.disk[c[1]] - a.disk[c[1]]
		if t > 0 && (n == 0 || float64(t)/float64(n) >= float64(c[2])) {
			return false
		}
	}
	us := uint64(dt.Microseconds())
	for i, v := range b.services {
		prev := a.services[i]
		if prev.avg10 >= 2 || v.avg10 >= 2 || v.micros < prev.micros || v.micros-prev.micros >= us/100 {
			return false
		}
	}
	// Specifically distinguish throttled maintenance from unexplained host stalls.
	m, p := b.maintenance, a.maintenance
	return p.avg10 >= 25 && m.avg10 >= 25 && m.micros >= p.micros && m.micros-p.micros >= us/4 && m.micros-p.micros <= us
}

type entryPressureGate struct {
	last entryIOObservation
}

// Called by the single ingress scheduler after any previous normal jobs drain.
// A confirmed maintenance-only window earns one serial identity and the sample
// is consumed. Missing, stale or contradictory evidence keeps ingress paused.
func (g *entryPressureGate) next(ctx context.Context, s *Store, drain func(), sample func(string, string) (entryIOObservation, bool)) int {
	for ctx.Err() == nil {
		if s.backgroundIO == nil || !s.backgroundIO.stalled(time.Now()) {
			g.last = entryIOObservation{}
			return networkEntryBatch
		}
		drain()
		if ctx.Err() != nil {
			return 0
		}
		if s.vault != nil && (g.last.at.IsZero() || time.Since(g.last.at) >= entryPressureCadence) {
			current, ok := sample(s.backgroundIO.entryDatabase, s.vault.Directory())
			if !ok {
				g.last = entryIOObservation{}
			} else {
				quiet := quietEntryDisk(g.last, current)
				g.last = current
				if quiet {
					return 1
				}
			}
		}
		timer := time.NewTimer(entryPressureCadence)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0
		case <-timer.C:
		}
	}
	return 0
}
