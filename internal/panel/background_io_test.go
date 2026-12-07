package panel

import (
	"context"
	"errors"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/resources"
	"sync/atomic"
	"testing"
	"time"
)

func TestStoragePressureUsesOnlyFreshFullIO(t *testing.T) {
	var reads int
	var text string
	var err error
	p := backgroundStoragePressure{sensor: resources.LinuxSensor{ReadFile: func(path string) ([]byte, error) {
		if path != "/proc/pressure/io" {
			return nil, errors.New("unavailable")
		}
		reads++
		return []byte(text), err
	}}}
	now := time.Now()
	text = "some avg10=99.00\nfull avg10=24.99\n"
	if p.stalled(now) {
		t.Fatal("partial waits should not pause a batch")
	}
	text = "full avg10=25.00"
	if p.stalled(now.Add(time.Second)) || !p.stalled(now.Add(2*time.Second)) || reads != 2 {
		t.Fatal("unexpected acute threshold or sample frequency", reads)
	}
	err = errors.New("unavailable")
	if p.stalled(now.Add(4 * time.Second)) {
		t.Fatal("stale pressure withheld new work without current evidence")
	}
	err = nil
	text = "full avg10=invalid"
	if p.stalled(now.Add(6 * time.Second)) {
		t.Fatal("invalid telemetry withheld new work")
	}
}

func TestStoragePressureConcurrentRefreshDoesNotBlockLanes(t *testing.T) {
	now := time.Now()
	var calls atomic.Int32
	started, resume := make(chan struct{}), make(chan struct{})
	p := backgroundStoragePressure{sensor: resources.LinuxSensor{ReadFile: func(path string) ([]byte, error) {
		if path != "/proc/pressure/io" {
			return nil, errors.New("unavailable")
		}
		if calls.Add(1) == 2 {
			close(started)
			<-resume
			return []byte("full avg10=0"), nil
		}
		return []byte("full avg10=70"), nil
	}}}
	if !p.stalled(now) {
		t.Fatal("expected initial pressure")
	}
	done := make(chan bool, 1)
	go func() { done <- p.stalled(now.Add(3 * time.Second)) }()
	<-started
	concurrent := make(chan bool, 1)
	go func() { concurrent <- p.stalled(now.Add(3 * time.Second)) }()
	select {
	case paused := <-concurrent:
		if !paused {
			t.Fatal("lost the last confirmed pressure while refreshing")
		}
	case <-time.After(time.Second):
		close(resume)
		t.Fatal("one lane blocked behind another's procfs read")
	}
	close(resume)
	if <-done || calls.Load() != 2 {
		t.Fatal("expected recovery from a single new read")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p.wait(ctx, time.Second) {
		t.Fatal("canceled run admitted another batch")
	}
}
