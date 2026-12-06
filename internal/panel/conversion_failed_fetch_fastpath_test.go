package panel

import (
	"context"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/collect"
	"testing"
	"time"
)

func TestFailedSourceFetchRetainsReadyQueueAndPendingFirst(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	raw := sourceURI(147)
	commitProbeInputs(t, s, id, raw)
	var before int
	if err := s.db.QueryRow("SELECT count(*) FROM conversion_ready_queue").Scan(&before); err != nil || before != 1 {
		t.Fatalf("before %d %v", before, err)
	}
	failure := collect.Result{State: "error", ErrorCode: "proxy_request_failed"}
	if err := s.Complete(ctx, claimOne(t, s, id), failure, time.Now()); err != nil {
		t.Fatal(err)
	}
	var after int
	if err := s.db.QueryRow("SELECT count(*) FROM conversion_ready_queue").Scan(&after); err != nil || after != before {
		t.Fatalf("failure changed ready queue %d to %d: %v", before, after, err)
	}
	job, err := s.ClaimProbe(ctx)
	if err != nil || job == nil || string(job.Raw) != raw {
		t.Fatalf("failed fetch lost first probe %+v %v", job, err)
	}
}

func TestEmptyAndInvalidReceiptsSkipOnlyUnchangedOwnership(t *testing.T) {
	for _, state := range []string{"empty", "invalid"} {
		t.Run(state, func(t *testing.T) {
			s := testStore(t)
			ctx := context.Background()
			id, err := s.Save(ctx, "", 0, testSource())
			if err != nil {
				t.Fatal(err)
			}
			commitProbeInputs(t, s, id, sourceURI(148))
			for _, expire := range []bool{false, true} {
				j := claimOne(t, s, id)
				if expire {
					if _, err = s.db.Exec("UPDATE artifacts SET expires=1"); err != nil {
						t.Fatal(err)
					}
				}
				if _, err = s.db.Exec("DROP TABLE IF EXISTS temp.conversion_sync_inputs"); err != nil {
					t.Fatal(err)
				}
				result := collect.Result{State: state, Staged: true, ContentState: state, HTTPStatus: 200}
				if err = s.Complete(ctx, j, result, time.Now()); err != nil {
					t.Fatal(err)
				}
				var rebuilt bool
				if err = s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_temp_master WHERE name='conversion_sync_inputs')").Scan(&rebuilt); err != nil {
					t.Fatal(err)
				}
				if rebuilt != expire {
					t.Fatalf("expiry %v, queue rebuilt %v", expire, rebuilt)
				}
				var members int
				if err = s.db.QueryRow("SELECT count(*) FROM memberships WHERE source_id=?", id).Scan(&members); err != nil {
					t.Fatal(err)
				}
				if (members == 0) != expire {
					t.Fatalf("expiry %v, memberships %d", expire, members)
				}
			}
		})
	}
}
