package panel

import (
	"log"
	"sync/atomic"
	"time"
)

// Sample expensive queue operations without logging raw configs, credentials,
// individual endpoints or other sensitive identifiers.
var queuePerfProbe atomic.Int64
var queuePerfEgress atomic.Int64
var queuePerfReady atomic.Int64
var queuePerfSync atomic.Int64
var queuePerfSyncInputs atomic.Int64
var queuePerfSyncPrune atomic.Int64
var queuePerfSyncInsert atomic.Int64
var queuePerfSelect atomic.Int64
var queuePerfAdmission atomic.Int64
var queuePerfWriter atomic.Int64
var queuePerfEgressRank atomic.Int64
var queuePerfEgressAdmission atomic.Int64
var queuePerfEgressWriter atomic.Int64

func slowQueueOperation(name string, started time.Time, clock *atomic.Int64) {
	elapsed := time.Since(started)
	if elapsed < 300*time.Millisecond {
		return
	}
	now := time.Now().UnixMilli()
	for {
		old := clock.Load()
		if now-old < 30000 {
			return
		}
		if clock.CompareAndSwap(old, now) {
			log.Printf("queue_slow_operation op=%s duration_ms=%d", name, elapsed.Milliseconds())
			return
		}
	}
}
