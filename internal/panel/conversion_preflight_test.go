package panel

import (
	"context"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
)

func TestWithdrawnEndpointDiagnosticsDoNotDisplaceFirstWork(t *testing.T) {
	for _, code := range []string{"nonpublic_endpoint_blocked", "endpoint_dns_failed"} {
		t.Run(code, func(t *testing.T) {
			s := testStore(t)
			ctx := context.Background()
			src, first := addConversion(t, s, sourceURI(711))
			finish := func(job probe.Job) {
				t.Helper()
				r := conversionResult(job, 0, false)
				r.Connection, r.Code, r.RuntimeSHA256 = "not_run", code, ""
				r.Attempts = []probe.Attempt{r.Attempt}
				if err := s.CompleteProbe(ctx, r); err != nil {
					t.Fatal(err)
				}
			}
			makeDue := func() {
				t.Helper()
				if _, err := s.db.Exec("UPDATE conversion_jobs SET next_run=0 WHERE hash=?", first.Hash); err != nil {
					t.Fatal(err)
				}
			}
			finish(first)
			commitProbeInputs(t, s, src, sourceURI(712))
			makeDue()
			next, err := s.ClaimProbe(ctx)
			if err != nil || next == nil || next.Hash == first.Hash {
				t.Fatalf("older endpoint diagnostic displaced the untested raw: %v", err)
			}
			if err = s.CompleteProbe(ctx, conversionResult(*next, 0, false)); err != nil {
				t.Fatal(err)
			}
			if code == "endpoint_dns_failed" {
				retry, err := s.ClaimProbe(ctx)
				if err != nil || retry == nil || retry.Hash != first.Hash {
					t.Fatalf("withdrawn DNS confirmation missing: %v", err)
				}
				finish(*retry)
				makeDue()
			}
			next, err = s.ClaimProbe(ctx)
			if err != nil || next != nil {
				t.Fatalf("shelved endpoint claimed, err=%v", err)
			}
			pendingCount(t, s.db, 0, "SELECT count(*) FROM conversion_first_assessed WHERE hash=?", first.Hash)
			pendingCount(t, s.db, 1, "SELECT count(*) FROM conversion_results WHERE hash=? AND tested>0 AND valid_until=0 AND connection='not_run'", first.Hash)
			commitProbeInputs(t, s, src, sourceURI(711), sourceURI(712))
			makeDue()
			next, err = s.ClaimProbe(ctx)
			if err != nil || next == nil || next.Hash != first.Hash {
				t.Fatalf("re-acquired raw lost its real retry: %v", err)
			}
			if err = s.CompleteProbe(ctx, conversionResult(*next, 0, false)); err != nil {
				t.Fatal(err)
			}
			pendingCount(t, s.db, 1, "SELECT count(*) FROM conversion_first_assessed WHERE hash=? AND version=?", first.Hash, convert.Version)
		})
	}
}

func TestConversionFirstReceiptUsesExactCurrentMembershipWithoutEgressOwner(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	_, job := addConversion(t, s, sourceURI(735))
	var identity string
	if e := s.db.QueryRow("SELECT artifact_id FROM memberships WHERE raw_hash=?", job.Hash).Scan(&identity); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("DELETE FROM egress_owners WHERE hash=?", job.Hash); e != nil {
		t.Fatal(e)
	}
	if e := s.CompleteProbe(ctx, conversionResult(job, 0, false)); e != nil {
		t.Fatal(e)
	}
	pendingCount(t, s.db, 1, `SELECT count(*) FROM conversion_first_assessed a JOIN conversion_results r
 ON r.hash=a.hash AND r.tested=a.tested AND r.version=a.version WHERE a.identity=? AND r.hash=? AND r.connection='failed'`, identity, job.Hash)
}
