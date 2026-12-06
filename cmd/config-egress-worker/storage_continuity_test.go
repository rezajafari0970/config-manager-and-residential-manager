package main

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/worker"
)

func TestQuietPanelDiskRejectsRealStalls(t *testing.T) {
	before := diskCounters{}
	// Representative 5s device deltas. 15ms write await is comparable to
	// the 13:35:59 observation; 2563ms to the 13:32:26 observation.
	quiet := diskCounters{4: 100, 7: 1500, 9: 800, 10: 1000, 15: 2, 16: 12}
	for _, tt := range []struct {
		name           string
		index          int
		value, elapsed uint64
		want           bool
	}{
		{"quiet with real writes", 7, 1500, 5000, true},
		{"write stalls", 7, 256300, 5000, false},
		{"slow flush", 16, 84, 5000, false},
		{"nothing completed", 4, 0, 5000, false},
		{"unfinished IO", 8, 1, 5000, false},
		{"drive mostly busy", 9, 3000, 5000, false},
		{"queue buildup", 10, 3600, 5000, false},
		{"unattributed read delay", 3, 120, 5000, false},
		{"old interval", 7, 1500, 9000, false},
		{"bad interval", 7, 1500, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cur := quiet
			cur[tt.index] = tt.value
			if got := quietDisk(before, cur, tt.elapsed); got != tt.want {
				t.Fatalf("got %v", got)
			}
		})
	}
	reset := before
	reset[4] = 200
	if quietDisk(reset, quiet, 5000) {
		t.Fatal("reset counters admitted")
	}
	if _, ok := parseDisk([]byte("1 0 1 1 0 0 0 0 0 0 0")); ok {
		t.Fatal("missing flush support admitted")
	}
	if _, ok := parseDisk([]byte("0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 -1 0")); ok {
		t.Fatal("invalid flush counter admitted")
	}
}

func TestContinuityRequiresConsecutiveIndependentSignals(t *testing.T) {
	base := time.Now()
	const period = 5 * time.Second
	g := storageContinuity{}
	s := resourceSample{availableKB: 8 * 1024 * 1024, io: 45.96}
	path := "panel@disk"
	var n uint64
	room := true
	readOK := true
	read := func() (string, diskCounters, bool) {
		n++
		return path, diskCounters{4: n * 40, 7: n * 600, 9: n * 400, 10: n * 450, 15: n * 2, 16: n * 6}, readOK
	}
	at := func(sec int, ack time.Time, active int) bool {
		return g.permit(base.Add(time.Duration(sec)*time.Second), ack, s, active, read, func() bool { return room })
	}
	when := func(sec int) time.Time { return base.Add(time.Duration(sec)*time.Second - period/2) }
	for i := 0; i < 3; i++ {
		if got := at(5*i, when(5*i), 0); got != (i == 2) {
			t.Fatalf("warmup %d got %v", i, got)
		}
	}
	if at(15, when(10), 0) {
		t.Fatal("same heartbeat justified another tick")
	}
	for i := 0; i < 3; i++ {
		if got := at(20+5*i, when(20+5*i), 1); got != (i == 2) {
			t.Fatalf("recover %d", i)
		}
	}
	path = "replacement-panel@disk"
	if at(35, when(35), 0) {
		t.Fatal("replaced panel on same device used old intervals")
	}
	for _, io := range []float64{50, 80, math.NaN(), 21} {
		s.io = io
		if at(40, when(40), 0) {
			t.Fatal("unsafe or out-of-scope PSI", io)
		}
	}
	s.io = 38.93
	room = false
	if at(45, when(45), 0) {
		t.Fatal("sibling pressure ignored")
	}
	room = true
	readOK = false
	if at(50, when(50), 0) {
		t.Fatal("missing device admitted")
	}
	readOK = true
	s.availableKB = 256 * 1024
	if at(55, when(55), 0) {
		t.Fatal("memory floor bypassed")
	}
	s.availableKB = 8 * 1024 * 1024
	if at(60, when(60), 5) {
		t.Fatal("additional slots while earlier work drains")
	}
	if at(65, when(45), 0) {
		t.Fatal("stale panel status admitted")
	}
}

func TestContinuityColdCoreRequiresFiniteScopeAndHealthySiblings(t *testing.T) {
	m := healthyReadings()
	read := func(p string) ([]byte, error) {
		v, ok := m[p]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(v), nil
	}
	m["/sys/fs/cgroup/cge-sandboxes/cgroup.events"] = "populated 0\nfrozen 0\n"
	if !continuityHeadroom("cge", read) {
		t.Fatal("cannot recover with empty but bounded core cgroup")
	}
	m["/sys/fs/cgroup/system.slice/config-repair.service/io.pressure"] = "full avg10=14.57"
	if continuityHeadroom("cge", read) {
		t.Fatal("ignored live panel pressure")
	}
	m["/sys/fs/cgroup/system.slice/config-repair.service/io.pressure"] = "full avg10=0"
	delete(m, "/sys/fs/cgroup/cge-sandboxes/memory.max")
	if continuityHeadroom("cge", read) {
		t.Fatal("missing core ceiling admitted")
	}
}

func TestContinuityCannotBorrowOrOverlapExistingClaims(t *testing.T) {
	var g worker.PollGate
	var a admissionController
	a.capacity.Store(12)
	if !a.take(7, false) {
		t.Fatal("normal slot failed")
	}
	until := time.Now().Add(time.Minute)
	a.continuityUntil.Store(&until)
	a.capacity.Store(continuityCapacity)
	if a.limit() != 1 || a.allows(1) || a.take(1, false) {
		t.Fatal("admitted alongside outstanding normal RPC")
	}
	a.outstanding.Add(-1)
	if a.take(2, false) || a.take(1, true) || !a.take(1, false) || a.take(1, false) {
		t.Fatal("incorrect continuity exclusivity")
	}
	a.outstanding.Add(-1)
	a.budget = testReservation{normal: func() (func(), bool) { return nil, false }, priority: func() (func(), bool) { t.Fatal("borrowed budget"); return nil, false }}
	if j, release := a.claim(context.Background(), &g, 1, "followup"); j != nil || release != nil || a.denied.Load() != 1 {
		t.Fatal("missing normal permit did not block")
	}
	expired := time.Now().Add(-time.Second)
	a.continuityUntil.Store(&expired)
	if a.allows(1) || a.take(1, false) {
		t.Fatal("admitted after telemetry expiration")
	}
}

func TestPanelDiskMatchesUniqueOpenFamilyWithoutReadingFiles(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "probe.sock")
	server, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	open := func(n string) {
		f, err := os.OpenFile(filepath.Join(dir, n), os.O_RDWR|os.O_CREATE, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
	}
	for _, s := range []string{"a.db", "a.db", "a.db-wal", "a.db-shm"} {
		open(s)
	}
	var d panelDisk
	pid := strconv.Itoa(os.Getpid())
	if !d.locate(pid, sock) {
		t.Fatal("duplicate open handles are not duplicate DBs")
	}
	if _, ok := d.familyDevice(); !ok {
		t.Fatal("unverifiable live family")
	}
	for _, s := range []string{"b.db", "b.db-wal", "b.db-shm"} {
		open(s)
	}
	if d.locate(pid, sock) {
		t.Fatal("ambiguous databases allowed")
	}
	if err := os.Remove(filepath.Join(dir, "a.db-wal")); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.familyDevice(); ok {
		t.Fatal("deleted or replaced WAL allowed")
	}
}

func TestContinuityClaimRPCExpiresWithHealthSignals(t *testing.T) {
	var a admissionController
	var gate worker.PollGate
	until := time.Now().Add(100 * time.Millisecond)
	a.continuityUntil.Store(&until)
	a.capacity.Store(continuityCapacity)
	refunds := 0
	a.budget = testReservation{normal: func() (func(), bool) { return func() { refunds++ }, true }}
	a.client = client{&http.Client{Transport: receiptTransport(func(r *http.Request) (*http.Response, error) {
		deadline, ok := r.Context().Deadline()
		if !ok || deadline.After(until) {
			t.Fatal("exceptional claim outlives health checks")
		}
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}}
	job, release := a.claim(context.Background(), &gate, 1, "followup")
	if job != nil || release != nil || refunds != 1 || a.outstanding.Load() != 0 {
		t.Fatal("timed-out claim admitted or retained resources")
	}
	a.capacity.Store(2)
	a.client = client{&http.Client{Transport: receiptTransport(func(r *http.Request) (*http.Response, error) {
		if _, ok := r.Context().Deadline(); ok {
			t.Fatal("normal claim received exceptional deadline")
		}
		return nil, errors.New("unused fixture")
	})}}
	var next worker.PollGate
	a.claim(context.Background(), &next, 1, "initial")
}
