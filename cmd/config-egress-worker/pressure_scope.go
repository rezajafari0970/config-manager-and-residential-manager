package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Host CPU PSI includes unrelated collectors and projects. It must not make an
// idle Residential lane back off while its own tasks have CPU time available.
// Observe both trusted helpers and isolated cores; keep host memory/I/O gates
// and the sandbox's CPU quota unchanged. Missing telemetry falls back to host PSI.
func scopedCPUPressure(prefix string, read func(string) ([]byte, error)) (float64, bool) {
	if prefix != "cge" && prefix != "cgt" {
		return 0, false
	}
	member := helperCgroup(read)
	if member == "" {
		return 0, false
	}
	data, err := read(filepath.Join(member, "cpu.pressure"))
	if err != nil {
		return 0, false
	}
	value, ok := cpuSome(data)
	if !ok {
		return 0, false
	}
	data, err = read("/sys/fs/cgroup/" + prefix + "-sandboxes/cpu.pressure")
	if os.IsNotExist(err) {
		return value, true // no sandbox exists before the first core starts
	}
	if err != nil {
		return 0, false
	}
	cores, ok := cpuSome(data)
	return max(value, cores), ok
}

func helperCgroup(read func(string) ([]byte, error)) string {
	data, err := read("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if path, ok := strings.CutPrefix(line, "0::/"); ok && path != "" && path == filepath.Clean(path) && !strings.HasPrefix(path, "..") {
			return filepath.Join("/sys/fs/cgroup", path)
		}
	}
	return ""
}

func cpuSome(data []byte) (float64, bool) { return psiAverage(data, "some") }
func psiAverage(data []byte, kind string) (float64, bool) {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != kind {
			continue
		}
		for _, field := range fields[1:] {
			if strings.HasPrefix(field, "avg10=") {
				value, err := strconv.ParseFloat(strings.TrimPrefix(field, "avg10="), 64)
				return value, err == nil && value >= 0 && value <= 100
			}
		}
	}
	return 0, false
}
