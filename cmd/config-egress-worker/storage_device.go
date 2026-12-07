package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Inspect only descriptor symlink metadata. Match the panel's one open SQLite
// DB/WAL/SHM family beside its own bound socket, never read database bytes or
// credentials. Unknown, ambiguous, deleted or layered storage fails closed.
type panelDisk struct {
	pid, database, device string
	descriptors           [3]string
	nextScan              time.Time
	dev                   uint64
}

func (d *panelDisk) locate(pid, socket string) bool {
	proc := filepath.Join("/proc", pid)
	f, err := os.Open(filepath.Join(proc, "fd"))
	if err != nil {
		return false
	}
	defer f.Close()
	entries, err := f.ReadDir(513)
	if err != nil || len(entries) > 512 {
		return false
	}
	files := make(map[string]string)
	for _, entry := range entries {
		fd := filepath.Join(f.Name(), entry.Name())
		path, err := os.Readlink(fd)
		if err != nil || !filepath.IsAbs(path) || filepath.Dir(path) != filepath.Dir(socket) {
			continue
		}
		if strings.HasSuffix(path, " (deleted)") {
			return false
		}
		files[path] = fd
	}
	var db string
	for name := range files {
		base, ok := strings.CutSuffix(name, "-wal")
		if !ok || files[base] == "" || files[base+"-shm"] == "" {
			continue
		}
		if db != "" {
			return false
		}
		db = base
	}
	if db == "" {
		return false
	}
	// Confirm both processes see the same socket through their mounts.
	panelSocket, err := os.Stat(filepath.Join(proc, "root", filepath.Dir(db), "probe.sock"))
	if err != nil {
		return false
	}
	workerSocket, err := os.Stat(socket)
	if err != nil || panelSocket.Mode()&os.ModeSocket == 0 || !os.SameFile(panelSocket, workerSocket) {
		return false
	}
	d.database = db
	d.descriptors = [3]string{files[db], files[db+"-wal"], files[db+"-shm"]}
	return true
}

// Detect closed/reused descriptors and file-level bind mounts before each
// reading, without listing descriptors again on an ordinary polling tick.
func (d *panelDisk) familyDevice() (uint64, bool) {
	var dev uint64
	for i, suffix := range []string{"", "-wal", "-shm"} {
		fd := d.descriptors[i]
		if fd == "" {
			return 0, false
		}
		path, err := os.Readlink(fd)
		if err != nil || path != d.database+suffix {
			return 0, false
		}
		info, err := os.Stat(fd)
		if err != nil || !info.Mode().IsRegular() {
			return 0, false
		}
		value := info.Sys().(*syscall.Stat_t).Dev
		if i > 0 && value != dev {
			return 0, false
		}
		dev = value
	}
	return dev, true
}

func (d *panelDisk) statPath(socket string) string {
	b, err := os.ReadFile("/sys/fs/cgroup/system.slice/config-repair.service/cgroup.procs")
	if err != nil {
		return ""
	}
	pid := strings.TrimSpace(string(b))
	if id, err := strconv.Atoi(pid); err != nil || id <= 1 {
		return ""
	}
	if d.pid != pid {
		*d = panelDisk{pid: pid}
	}
	dev, ok := d.familyDevice()
	if !ok {
		if time.Now().Before(d.nextScan) {
			return ""
		}
		d.nextScan = time.Now().Add(time.Minute)
		d.descriptors = [3]string{}
		if !d.locate(pid, socket) {
			return ""
		}
		if dev, ok = d.familyDevice(); !ok {
			return ""
		}
	}
	if dev == d.dev && d.device != "" {
		return d.device
	}
	d.device = ""
	d.dev = dev
	path, err := filepath.EvalSymlinks(fmt.Sprintf("/sys/dev/block/%d:%d", unix.Major(dev), unix.Minor(dev)))
	if err != nil || !strings.HasPrefix(path, "/sys/devices/") || strings.HasPrefix(path, "/sys/devices/virtual/") {
		return ""
	}
	if _, err = os.Stat(filepath.Join(path, "partition")); err == nil {
		path = filepath.Dir(path)
	} else if !os.IsNotExist(err) {
		return ""
	}
	slaves, err := os.ReadDir(filepath.Join(path, "slaves"))
	if err != nil || len(slaves) != 0 {
		return ""
	}
	d.device = filepath.Join(path, "stat")
	return d.device
}

// Kernel block statistics for the entire backing device, including flushes.
type diskCounters [17]uint64

func parseDisk(b []byte) (diskCounters, bool) {
	var values diskCounters
	fields := strings.Fields(string(b))
	if len(fields) < len(values) {
		return values, false
	}
	for i := range values {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return values, false
		}
		values[i] = v
	}
	return values, true
}

func quietDisk(old, cur diskCounters, elapsedMS uint64) bool {
	if elapsedMS < 3000 || elapsedMS > 8000 || old[8] > 1 || cur[8] != 0 {
		return false
	}
	var delta diskCounters
	for i := range cur {
		if i == 8 {
			continue
		}
		if cur[i] < old[i] {
			return false
		}
		delta[i] = cur[i] - old[i]
	}
	// At least one completed write is needed to distinguish progress from an
	// idle or wedged device. Reject high total busy or weighted queue time,
	// or a slow read/write/discard/flush class even when the averages differ.
	if delta[4] == 0 || delta[9] >= elapsedMS/2 || delta[10] >= elapsedMS/2 {
		return false
	}
	for _, op := range [][2]int{{0, 3}, {4, 7}, {11, 14}, {15, 16}} {
		ops, ms := delta[op[0]], delta[op[1]]
		if (ops == 0 && ms != 0) || (ops > 0 && ms/ops >= 40) {
			return false
		}
	}
	return true
}
