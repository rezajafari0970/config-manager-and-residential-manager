package collect

import (
	"bytes"
	"context"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/blob"
	"testing"
	"time"
)

type abandonedHandoffRepo struct {
	Repository
	job       Job
	abandoned []Job
}

func (r *abandonedHandoffRepo) Settings(context.Context) (Settings, error) {
	return Settings{Concurrency: 2, TimeoutSeconds: 10}, nil
}
func (r *abandonedHandoffRepo) Claim(context.Context, time.Time, int, time.Duration) ([]Job, error) {
	return []Job{r.job}, nil
}
func (r *abandonedHandoffRepo) Abandon(_ context.Context, j Job) error {
	r.abandoned = append(r.abandoned, j)
	return nil
}

func TestEditedSourceStillDrainingDoesNotStrandNewClaim(t *testing.T) {
	vault, e := blob.New(t.TempDir(), bytes.Repeat([]byte{3}, 32))
	if e != nil {
		t.Fatal(e)
	}
	repo := &abandonedHandoffRepo{job: Job{ID: "same-source", Token: "new-token", Revision: 2}}
	engine := NewEngine(repo, vault, nil)
	engine.active[repo.job.ID] = func() {} // Old canceled fetch has not finished its cleanup.
	engine.dispatch(context.Background())
	if len(repo.abandoned) != 1 || repo.abandoned[0].Token != "new-token" || repo.abandoned[0].Revision != 2 {
		t.Fatal("known discarded claim was left leased", repo.abandoned)
	}
	if len(engine.active) != 1 {
		t.Fatal("old active worker bookkeeping changed")
	}
}

type hintedDispatchRepo struct {
	Repository
	due    int
	claims []int
}

func (r *hintedDispatchRepo) DispatchSettings(_ context.Context, _ time.Time, _ int) (Settings, int, error) {
	return Settings{Concurrency: 4, TimeoutSeconds: 5}, r.due, nil
}
func (r *hintedDispatchRepo) Claim(_ context.Context, _ time.Time, limit int, _ time.Duration) ([]Job, error) {
	r.claims = append(r.claims, limit)
	return nil, nil
}

func TestDispatchSkipsIdleWriterAndCapsPermitRequestsAtDueCount(t *testing.T) {
	v, err := blob.New(t.TempDir(), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	repo := &hintedDispatchRepo{}
	e := NewEngine(repo, v, nil)
	e.dispatch(context.Background())
	if len(repo.claims) != 0 {
		t.Fatal("idle writer claim", repo.claims)
	}
	repo.due = 2
	e.dispatch(context.Background())
	if len(repo.claims) != 1 || repo.claims[0] != 2 {
		t.Fatal("unbounded claim", repo.claims)
	}
}
