package panel

import (
	"context"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestConversionQueueReconcilerRestoresOnlyLiveInputs(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	source, _ := newExportSource(t, s, "queue-self-heal", sourceURI(8991), sourceURI(8992))
	first := repair.Digest([]byte(sourceURI(8991)))
	second := repair.Digest([]byte(sourceURI(8992)))

	// A dynamic owner transition may remove a projection or a job between
	// source reconciliations. Neither case may silently lose the input.
	if _, e := s.db.Exec("DELETE FROM conversion_ready_queue WHERE hash=?", first); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("DELETE FROM conversion_jobs WHERE hash=?", second); e != nil {
		t.Fatal(e)
	}
	recovered, e := s.reconcileMissingConversionWork(ctx)
	if e != nil || recovered < 2 {
		t.Fatalf("missing valid work not recovered: n=%d err=%v", recovered, e)
	}
	for _, h := range []string{first, second} {
		var n int
		if e := s.db.QueryRow("SELECT count(*) FROM conversion_jobs j JOIN conversion_ready_queue q ON q.hash=j.hash WHERE j.hash=?", h).Scan(&n); e != nil || n != 1 {
			t.Fatalf("missing live job/queue after healing: %d %v", n, e)
		}
	}
	recovered, e = s.reconcileMissingConversionWork(ctx)
	if e != nil || recovered != 0 {
		t.Fatal("unchanged work was needlessly requeued", recovered, e)
	}

	// Disabled sources and their orphaned inputs must not be resurrected by
	// the background repair lane.
	if _, e = s.db.Exec("UPDATE sources SET enabled=0 WHERE id=?", source); e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec("DELETE FROM conversion_jobs WHERE hash IN (?,?)", first, second); e != nil {
		t.Fatal(e)
	}
	recovered, e = s.reconcileMissingConversionWork(ctx)
	if e != nil || recovered != 0 {
		t.Fatal("policy-excluded work revived", recovered, e)
	}
	var remaining int
	if e = s.db.QueryRow("SELECT count(*) FROM conversion_jobs WHERE hash IN (?,?)", first, second).Scan(&remaining); e != nil || remaining != 0 {
		t.Fatal("disabled source regained work", remaining, e)
	}
}
