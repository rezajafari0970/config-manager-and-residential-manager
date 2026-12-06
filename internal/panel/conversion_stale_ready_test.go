package panel

import (
	"context"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
	"testing"
)

func TestClaimPrunesStaleReadyProjectionWithoutDeletingJob(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	raw := sourceURI(143)
	commitProbeInputs(t, s, id, raw)
	h := repair.Digest([]byte(raw))
	var identity string
	if err = s.db.QueryRow("SELECT artifact_id FROM memberships WHERE raw_hash=?", h).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	// A direct policy mutation is not a source ingestion; the ready projection
	// is stale until the next reconciliation. Claim must never lease this raw.
	if _, err = s.db.Exec("INSERT INTO config_controls(id,action,expires,created) VALUES(?,'deleted',9999999999999,1)", identity); err != nil {
		t.Fatal(err)
	}
	j, err := s.ClaimProbe(ctx)
	if err != nil || j != nil {
		t.Fatalf("policy-blocked raw leased: %+v %v", j, err)
	}
	var ready, jobs int
	if err = s.db.QueryRow("SELECT count(*) FROM conversion_ready_queue WHERE hash=?", h).Scan(&ready); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow("SELECT count(*) FROM conversion_jobs WHERE hash=?", h).Scan(&jobs); err != nil {
		t.Fatal(err)
	}
	if ready != 0 || jobs != 1 {
		t.Fatalf("stale projection not pruned safely: ready=%d jobs=%d", ready, jobs)
	}
}
