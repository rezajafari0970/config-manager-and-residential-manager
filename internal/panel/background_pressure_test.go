package panel

import (
	"context"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/resources"
)

func TestPressureLeavesExitReceiptAvailableForNextPass(t *testing.T) {
	s := testStore(t)
	seedExitReceipts(t, s, 1)
	s.backgroundIO = &backgroundStoragePressure{sensor: resources.LinuxSensor{ReadFile: func(string) ([]byte, error) {
		return []byte("full avg10=80"), nil
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	calls := 0
	classify := func(context.Context, string) error { calls++; return nil }
	if err := s.runNetworkExitPass(ctx, classify); err != context.DeadlineExceeded || calls != 0 {
		t.Fatalf("pressured pass made %d calls, err=%v", calls, err)
	}
	s.backgroundIO = &backgroundStoragePressure{sensor: resources.LinuxSensor{ReadFile: func(string) ([]byte, error) {
		return []byte("full avg10=0"), nil
	}}}
	if err := s.runNetworkExitPass(context.Background(), classify); err != nil || calls != 1 {
		t.Fatalf("recovered pass made %d calls, err=%v", calls, err)
	}
}

func TestPreparationPrunesOnlyDueReceipts(t *testing.T) {
	s := testStore(t)
	// Occupy the only writer connection. An empty cleanup must use only its
	// independent reader and leave the writer available for actual work.
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err = s.prunePreparationReceipts(ctx, 10)
	tx.Rollback()
	if err != nil {
		t.Fatal("empty cleanup waited for the writer", err)
	}

	_, err = s.db.Exec(`WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<10001)
 INSERT INTO conversion_receipts SELECT printf('%064x',i),'test','test','raw',1,'example','passed','passed','ok',i,100000,'runtime',1,'{}' FROM seq`)
	if err != nil {
		t.Fatal(err)
	}
	check := func(count, oldest, newest int) {
		t.Helper()
		if err := s.prunePreparationReceipts(context.Background(), 10); err != nil {
			t.Fatal(err)
		}
		var n, lo, hi int
		if err := s.db.QueryRow("SELECT count(*),min(tested),max(tested) FROM conversion_receipts").Scan(&n, &lo, &hi); err != nil || n != count || lo != oldest || hi != newest {
			t.Fatalf("remaining count/min/max = %d/%d/%d, err=%v", n, lo, hi, err)
		}
	}
	check(10000, 2, 10001)
	if _, err := s.db.Exec("UPDATE conversion_receipts SET valid_until=10 WHERE tested=10001"); err != nil {
		t.Fatal(err)
	}
	check(9999, 2, 10000)
}
