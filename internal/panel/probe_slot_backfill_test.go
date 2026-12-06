package panel

import (
	"context"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestSlotContractBackfillRequeuesOnlyLiveInfrastructureFailures(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	validSource, _ := newExportSource(t, s, "recover-slot", sourceURI(63))
	disabledSource, _ := newExportSource(t, s, "disabled-slot", sourceURI(64))
	liveHash := repair.Digest([]byte(sourceURI(63)))
	disabledHash := repair.Digest([]byte(sourceURI(64)))
	future := time.Now().Add(time.Hour).UnixMilli()
	if _, e := s.db.Exec("DELETE FROM metadata WHERE key=?", slotContractRepairKey); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE conversion_results SET core='blocked',connection='not_run',code='probe_infrastructure_error' WHERE hash IN (?,?)", liveHash, disabledHash); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE conversion_jobs SET token='',state='blocked',next_run=?,failures=5 WHERE hash IN (?,?)", future, liveHash, disabledHash); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE sources SET enabled=0 WHERE id=?", disabledSource); e != nil {
		t.Fatal(e)
	}
	if e := s.scheduleProbeSlotRepairBackfill(); e != nil {
		t.Fatal(e)
	}
	var next, failures int64
	if e := s.db.QueryRow("SELECT next_run,failures FROM conversion_jobs WHERE hash=?", liveHash).Scan(&next, &failures); e != nil || next != 0 || failures != 0 {
		t.Fatal("live unstarted sandbox not renewed", next, failures, e)
	}
	if e := s.db.QueryRow("SELECT next_run,failures FROM conversion_jobs WHERE hash=?", disabledHash).Scan(&next, &failures); e != nil || next != future || failures != 5 {
		t.Fatal("disabled source was reintroduced", next, failures, e)
	}
	// Existing diagnostic history remains intact until the actual new probe.
	var code string
	if e := s.db.QueryRow("SELECT code FROM conversion_results WHERE hash=?", liveHash).Scan(&code); e != nil || code != "probe_infrastructure_error" {
		t.Fatal("receipt erased or forged", code, e)
	}
	if _, e := s.db.Exec("UPDATE conversion_jobs SET next_run=? WHERE hash=?", future, liveHash); e != nil {
		t.Fatal(e)
	}
	if e := s.scheduleProbeSlotRepairBackfill(); e != nil {
		t.Fatal(e)
	}
	if e := s.db.QueryRow("SELECT next_run FROM conversion_jobs WHERE hash=?", liveHash).Scan(&next); e != nil || next != future {
		t.Fatal("one-time repair replayed", next, e)
	}
	_ = ctx
	_ = validSource
}
