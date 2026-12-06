package panel

import (
	"context"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
	"testing"
	"time"
)

func TestOrdinaryCurrentUntestedIdentityPrecedesOlderRawOfAssessedIdentity(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	old, fresh := sourceURI(1741), sourceURI(1742)
	id, _ := newExportSource(t, s, "old-and-new", old)
	commitProbeInputs(t, s, id, old, fresh)
	oldHash, newHash := repair.Digest([]byte(old)), repair.Digest([]byte(fresh))
	if _, err := s.db.Exec("DELETE FROM conversion_results WHERE hash=?; UPDATE conversion_jobs SET next_run=0; UPDATE conversion_schedule SET created=?,last_started=0 WHERE hash=?; DELETE FROM metadata WHERE key='conversion-first-grants'", oldHash, time.Now().Add(-time.Hour).UnixMilli(), oldHash); err != nil {
		t.Fatal(err)
	}
	j, err := s.ClaimProbe(ctx)
	if err != nil || j == nil || j.Hash != newHash {
		t.Fatal("fresh identity was displaced by older individually untested raw", j != nil, err)
	}
}
func TestOrdinaryDirectSeedWithoutProjectionRemainsClaimable(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	raw := sourceURI(1743)
	id, _ := newExportSource(t, s, "old-install", sourceURI(1744))
	commitProbeInputs(t, s, id, raw)
	h := repair.Digest([]byte(raw))
	if _, err := s.db.Exec("DELETE FROM conversion_ready_queue WHERE hash=?; UPDATE conversion_jobs SET next_run=9999999999999 WHERE hash!=?", h, h); err != nil {
		t.Fatal(err)
	}
	job, err := s.ClaimProbe(ctx)
	if err != nil || job == nil || job.Hash != h {
		t.Fatal("authoritative raw lost when queue projection missing", err)
	}
	var projected int
	if err = s.db.QueryRow("SELECT count(*) FROM conversion_ready_queue WHERE hash=?", h).Scan(&projected); err != nil || projected != 1 {
		t.Fatal("missing repaired projection", projected, err)
	}
}
