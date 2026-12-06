package panel

import (
	"context"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/resources"
	"sync/atomic"
	"time"
)

type storageReading struct {
	at      time.Time
	stalled bool
}

// backgroundStoragePressure admits new elective batches. Lanes share one host sample;
// a refreshing caller does not block another lane or hold a database resource.
type backgroundStoragePressure struct {
	entryDatabase string // Only DC ingress uses the backing-device corroboration.
	sensor        resources.Sensor
	last          atomic.Pointer[storageReading]
	reading       atomic.Bool
}

func (p *backgroundStoragePressure) stalled(now time.Time) bool {
	cached := p.last.Load()
	if cached != nil && now.Sub(cached.at) < 2*time.Second {
		return cached.stalled
	}
	if !p.reading.CompareAndSwap(false, true) {
		return cached != nil && cached.stalled
	}
	defer p.reading.Store(false)
	if current := p.last.Load(); current != cached {
		return current.stalled
	}
	sensor := p.sensor
	if sensor == nil {
		sensor = resources.LinuxSensor{}
	}
	sample := sensor.Sample()
	result := &storageReading{at: now, stalled: sample.IOValid && sample.IO >= 25}
	p.last.Store(result)
	return result.stalled
}

// wait allows active work to finish. Only a confirmed host-wide I/O stall
// defers another batch. Each lane polls on its normal idle schedule.
func (p *backgroundStoragePressure) wait(ctx context.Context, cadence time.Duration) bool {
	for ctx.Err() == nil {
		if p == nil || !p.stalled(time.Now()) {
			return true
		}
		timer := time.NewTimer(cadence)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
	return false
}
