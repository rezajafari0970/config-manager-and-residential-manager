package panel

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

func TestNetworkEntryWakeAfterCommittedReceipt(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now()
	src, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	notice := func(want bool) {
		t.Helper()
		select {
		case <-s.networkEntryWake:
			if !want {
				t.Fatal("duplicate or uncommitted receipt signalled the datacenter queue")
			}
		default:
			if want {
				t.Fatal("new committed receipt did not wake the datacenter queue")
			}
		}
	}
	first := fixtureResult(t, s, intakeFirst)
	job := claimOne(t, s, src)
	expired := job
	expired.Token += "-stale"
	if err := s.Complete(ctx, expired, first, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale collector result: %v", err)
	}
	notice(false)
	if err := s.Complete(ctx, job, first, now); err != nil {
		t.Fatal(err)
	}
	notice(true)
	completeIntakeFixture(t, s, src, fixtureResult(t, s, intakeFirst+"#alias"), false, now)
	notice(false)

	// A staged expansion and in-memory update can arrive while a reader is
	// busy. The one wake is enough because the durable inventory holds both.
	completeIntakeFixture(t, s, src, cardinalityFixture(t, s, 64), true, now)
	completeIntakeFixture(t, s, src, fixtureResult(t, s, intakeSecond), false, now)
	notice(true)
	notice(false)
	// The privately held admission path also needs to wake a sleeping queue.
	// Use a different canonical input from the preceding held receipt.
	completeIntakeFixture(t, s, src, fixtureResult(t, s, strings.Replace(intakeFirst, "000001@", "000003@", 1)), true, now)
	notice(true)
}

type interruptEntryDNS chan struct{}

func (r interruptEntryDNS) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	select {
	case r <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestNetworkEntryGracefulStopResumesOnlyOwnClaims(t *testing.T) {
	s := testStore(t)
	s.backgroundIO = nil
	ctx := context.Background()
	src, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	first := cardinalityFixture(t, s, 2*networkEntryWorkers+1)
	completeIntakeFixture(t, s, src, first, false, time.Now())
	foreign := first.Items[0]
	_, err = s.db.Exec(`INSERT INTO network_entry_profiles(identity,last_raw,token,lease_until)
 VALUES(?,?,'other-runner',?)`, foreign.Identity, foreign.Hash, time.Now().Add(time.Minute).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	started := make(interruptEntryDNS, 1)
	c := networkclass.New(nil)
	c.Resolver = started
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.runNetworkEntryQueue(run, c) }()
	defer func() { stop(); <-done }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never persisted its first parse")
	}
	stop()
	<-done
	var all, others, parsed int
	if err := s.db.QueryRow(`SELECT count(*) FILTER(WHERE token!=''),
 count(*) FILTER(WHERE token='other-runner'),count(*) FILTER(WHERE parsed>0) FROM network_entry_profiles`).Scan(&all, &others, &parsed); err != nil || all != 1 || others != 1 || parsed == 0 {
		t.Fatal("shutdown changed another runner's lease, lost a parse, or kept its own lease", all, others, parsed, err)
	}
	claimed, err := s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
	if err != nil || len(claimed) != len(first.Items)-1 {
		t.Fatal("restart could not immediately resume all interrupted jobs", len(claimed), err)
	}
	if err := s.releaseInterruptedNetworkEntries([]networkEntryJob{{identity: claimed[0].identity, token: "expired-token"}}); err != nil {
		t.Fatal(err)
	}
	var token string
	if err := s.db.QueryRow("SELECT token FROM network_entry_profiles WHERE identity=?", claimed[0].identity).Scan(&token); err != nil || token != claimed[0].token {
		t.Fatal("stale shutdown discarded a new lease", err)
	}
}
