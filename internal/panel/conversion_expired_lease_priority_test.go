package panel

import (
	"context"
	"testing"
	"time"
)

func TestExpiredConversionLeaseReclaimedBeforeFreshQueue(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, _ := newExportSource(t, s, "expired-first", sourceURI(8701))
	commitProbeInputs(t, s, id, sourceURI(8701), sourceURI(8702), sourceURI(8703))
	first, err := s.ClaimProbe(ctx)
	if err != nil || first == nil {
		t.Fatal("first claim", err)
	}
	if _, err := s.db.Exec("UPDATE conversion_jobs SET lease_until=? WHERE hash=?", time.Now().Add(-15*time.Minute).UnixMilli(), first.Hash); err != nil {
		t.Fatal(err)
	}
	second, err := s.ClaimProbe(ctx)
	if err != nil || second == nil || second.Hash != first.Hash {
		t.Fatalf("expired lease starved: %v %+v", err, second)
	}
	if second.Token == first.Token {
		t.Fatal("reused expired lease token")
	}
}
