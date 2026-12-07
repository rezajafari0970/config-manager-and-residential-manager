package panel

import (
	"context"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/resources"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEntryPressureRequiresIdleDeviceAndHealthyServiceGauges(t *testing.T) {
	a := entryIOObservation{at: time.Now(), device: "disk", maintenance: entryPSI{80, 10000000}}
	for i := range a.disk {
		a.disk[i] = 100
	}
	a.disk[8] = 0
	b := a
	b.at = a.at.Add(4 * time.Second)
	b.disk[0] += 10
	b.disk[3] += 3
	b.disk[4] += 100
	b.disk[7] += 140
	b.disk[9] += 60
	b.disk[10] += 143
	b.disk[15] += 2
	b.disk[16] += 14
	b.maintenance.micros += 3000000
	if !quietEntryDisk(a, b) {
		t.Fatal("idle disk under throttled maintenance did not qualify")
	}
	cases := map[string]func(*entryIOObservation){
		"unknown disk":                func(r *entryIOObservation) { r.device = "" },
		"different device":            func(r *entryIOObservation) { r.device = "another" },
		"short interval":              func(r *entryIOObservation) { r.at = a.at.Add(time.Second) },
		"stale interval":              func(r *entryIOObservation) { r.at = a.at.Add(10 * time.Second) },
		"busy disk":                   func(r *entryIOObservation) { r.disk[9] = a.disk[9] + 601 },
		"queue buildup":               func(r *entryIOObservation) { r.disk[10] = a.disk[10] + 1000 },
		"request in flight":           func(r *entryIOObservation) { r.disk[8]++ },
		"counter reset":               func(r *entryIOObservation) { r.disk[2] = 0 },
		"read latency":                func(r *entryIOObservation) { r.disk[3] = a.disk[3] + 40 },
		"write latency":               func(r *entryIOObservation) { r.disk[7] = a.disk[7] + 400 },
		"slow flush":                  func(r *entryIOObservation) { r.disk[16] = a.disk[16] + 20 },
		"slow discard":                func(r *entryIOObservation) { r.disk[11]++; r.disk[14] += 15 },
		"unexplained service time":    func(r *entryIOObservation) { r.disk[15] = a.disk[15]; r.disk[16]++ },
		"panel pressure":              func(r *entryIOObservation) { r.services[0].avg10 = 2 },
		"prober pressure":             func(r *entryIOObservation) { r.services[1].avg10 = 4 },
		"egress acute stall":          func(r *entryIOObservation) { r.services[2].micros = 40000 },
		"no current attribution":      func(r *entryIOObservation) { r.maintenance.avg10 = 10 },
		"no interval attribution":     func(r *entryIOObservation) { r.maintenance.micros = a.maintenance.micros },
		"invalid interval accounting": func(r *entryIOObservation) { r.maintenance.micros += 6000000 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := b
			mutate(&candidate)
			if quietEntryDisk(a, candidate) {
				t.Fatal("admitted under uncorroborated conditions")
			}
		})
	}
	if quietEntryDisk(b, b) || quietEntryDisk(entryIOObservation{}, b) {
		t.Fatal("one observation must never earn a permit")
	}
}

func TestEntryPressureMissingAndMalformedTelemetry(t *testing.T) {
	dir := t.TempDir()
	if _, ok := observeEntryIO(filepath.Join(dir, "missing"), dir); ok {
		t.Fatal("admitted without the actual DB mount")
	}
	for _, line := range []string{"", "some avg10=0", "some avg10=NaN avg60=0 avg300=0 total=0", "some avg10=-1 avg60=0 avg300=0 total=0", "some avg10=0 avg60=0 avg300=0 total=bad", "full avg10=0 avg60=0 avg300=0 total=0"} {
		if err := os.WriteFile(filepath.Join(dir, "io.pressure"), []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok := readEntryPSI(dir, "some"); ok {
			t.Fatalf("accepted malformed gauge %q", line)
		}
	}
}

func TestEntryTrickleClaimsOneWithoutLosingNextIdentity(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	src, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	fixture := fixtureResult(t, s, intakeFirst)
	fixture.Items = append(fixture.Items, fixtureResult(t, s, intakeSecond).Items...)
	fixture.Extracted = len(fixture.Items)
	completeIntakeFixture(t, s, src, fixture, false, now)
	first, err := s.claimNetworkEntries(ctx, now, 1)
	if err != nil || len(first) != 1 {
		t.Fatalf("serial claim: %d (%v)", len(first), err)
	}
	next, err := s.claimNetworkEntries(ctx, now, networkEntryBatch)
	if err != nil || len(next) != 1 || next[0].identity == first[0].identity {
		t.Fatalf("remaining identities: %d (%v)", len(next), err)
	}
}

func TestEntryPressureGateConsumesOneFreshWindowAfterDrain(t *testing.T) {
	s := testStore(t)
	gauge := "full avg10=80"
	s.backgroundIO = &backgroundStoragePressure{sensor: resources.LinuxSensor{ReadFile: func(string) ([]byte, error) { return []byte(gauge), nil }}}
	now := time.Now()
	g := entryPressureGate{last: entryIOObservation{at: now.Add(-4 * time.Second), device: "disk", maintenance: entryPSI{80, 10000000}}}
	current := g.last
	current.at = now
	current.maintenance.micros += 3000000
	drained, reads := 0, 0
	drain := func() { drained++ }
	sample := func(string, string) (entryIOObservation, bool) {
		reads++
		if drained == 0 {
			t.Fatal("sampled before previous workers drained")
		}
		return current, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if n := g.next(ctx, s, drain, sample); n != 1 || reads != 1 || drained != 1 {
		t.Fatalf("first budget=%d reads=%d drains=%d", n, reads, drained)
	}
	if n := g.next(ctx, s, drain, sample); n != 0 || reads != 1 {
		t.Fatalf("reused a pressure window: %d reads=%d", n, reads)
	}
	gauge = "full avg10=0"
	s.backgroundIO.last.Store(nil)
	if n := g.next(context.Background(), s, drain, sample); n != networkEntryBatch || !g.last.at.IsZero() {
		t.Fatal("normal capacity did not recover and reset old evidence")
	}
}
