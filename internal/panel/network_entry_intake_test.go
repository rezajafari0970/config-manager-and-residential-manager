package panel

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/collect"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

const intakeFirst = "vless://00000000-0000-4000-8000-000000000001@104.16.0.17:443?security=tls&sni=example.com"
const intakeSecond = "vless://00000000-0000-4000-8000-000000000002@104.16.0.18:443?security=tls&sni=example.com"

func completeIntakeFixture(t *testing.T, s *Store, src string, result collect.Result, staged bool, now time.Time) {
	t.Helper()
	ctx := context.Background()
	j := claimOne(t, s, src)
	if staged {
		for _, item := range result.Items {
			if _, err := s.Stage(ctx, j, item); err != nil {
				t.Fatal(err)
			}
		}
		result.Items = nil
		result.Staged = true
	}
	if err := s.Complete(ctx, j, result, now); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkIntakeNaturalWithdrawal(t *testing.T) {
	for _, staged := range []bool{false, true} {
		t.Run(fmt.Sprint(staged), func(t *testing.T) {
			ctx := context.Background()
			s := testStore(t)
			now := time.Now()
			src, err := s.Save(ctx, "", 0, testSource())
			if err != nil {
				t.Fatal(err)
			}
			first := fixtureResult(t, s, intakeFirst+"#one")
			second := fixtureResult(t, s, intakeSecond)
			completeIntakeFixture(t, s, src, first, staged, now)
			id := first.Items[0].Identity
			completeIntakeFixture(t, s, src, second, staged, now)
			// Ordinary expiry deletes the orphan artifact before the first DC claim.
			if err := s.Expire(ctx, now); err != nil {
				t.Fatal(err)
			}
			var artifacts int
			if err := s.db.QueryRow("SELECT count(*) FROM artifacts WHERE id=?", id).Scan(&artifacts); err != nil || artifacts != 0 {
				t.Fatal(artifacts, err)
			}
			assertCoverage := func(pending, assessed int) {
				t.Helper()
				p, err := networkIngressCoverage(ctx, s.reader())
				if err != nil || p.Total != 1 || p.RetainedPending != pending || p.RetainedAssessed != assessed {
					t.Fatal(p, err)
				}
			}
			assertCoverage(1, 0)
			pinned := func() bool {
				t.Helper()
				var n int
				if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 WHERE 0 "+networkIntakePins+")", first.Items[0].Hash).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n == 1
			}
			if !pinned() {
				t.Fatal("withdrawal before first claim released the DC raw reference")
			}
			dbCache := networkCache{s}
			deadline := now.Add(time.Hour).UnixMilli()
			if err := dbCache.Put(ctx, "feed/cloudflare", networkclass.Record{Data: []byte(`["104.16.0.0/12"]`), Expires: deadline, Refresh: deadline}); err != nil {
				t.Fatal(err)
			}
			c := networkclass.New(dbCache)
			jobs, err := s.claimNetworkEntries(ctx, now, networkEntryBatch)
			if err != nil || len(jobs) != 2 {
				t.Fatal(len(jobs), err)
			}
			for _, j := range jobs {
				if err := s.runNetworkEntry(ctx, c, j); err != nil {
					t.Fatal(err)
				}
			}
			if pinned() {
				t.Fatal("parsed private receipt retained the raw pin")
			}
			assertCoverage(0, 1)
			var parsed int64
			if err := s.db.QueryRow("SELECT parsed FROM network_entry_profiles WHERE identity=?", id).Scan(&parsed); err != nil || parsed == 0 {
				t.Fatal(parsed, err)
			}
			entries, err := s.networkEntries(ctx, s.reader(), "cdn", "cloudflare")
			if err != nil || len(entries) != 1 || entries[0].ID == id {
				t.Fatal("unowned proof leaked into exports", len(entries), err)
			}
			completeIntakeFixture(t, s, src, fixtureResult(t, s, intakeFirst+"#new-remark"), staged, now.Add(time.Second))
			jobs, err = s.claimNetworkEntries(ctx, time.Now(), networkEntryBatch)
			if err != nil || len(jobs) != 0 {
				t.Fatal("reappearing assessed identity was dispatched again", len(jobs), err)
			}
			var reused int64
			if err := s.db.QueryRow("SELECT parsed FROM network_entry_profiles WHERE identity=?", id).Scan(&reused); err != nil || reused != parsed {
				t.Fatal("lost canonical receipt", reused, err)
			}
			entries, err = s.networkEntries(ctx, s.reader(), "cdn", "cloudflare")
			if err != nil || len(entries) != 1 || entries[0].ID != id {
				t.Fatal("live alias could not reuse evidence", len(entries), err)
			}
		})
	}
}

func TestNetworkIntakeHeldAndRevoked(t *testing.T) {
	ctx := context.Background()
	for _, action := range []string{"disable", "delete", "replace", "purge", "all", "retention", "guard"} {
		t.Run(action, func(t *testing.T) {
			s := testStore(t)
			now := time.Now()
			input := testSource()
			src, err := s.Save(ctx, "", 0, input)
			if err != nil {
				t.Fatal(err)
			}
			first := fixtureResult(t, s, intakeFirst)
			completeIntakeFixture(t, s, src, cardinalityFixture(t, s, 64), false, now)
			completeIntakeFixture(t, s, src, first, false, now)
			id := first.Items[0].Identity
			var pending, live int
			if err := s.db.QueryRow("SELECT (SELECT count(*) FROM network_entry_intake WHERE identity=?),(SELECT count(*) FROM memberships WHERE artifact_id=?)", id, id).Scan(&pending, &live); err != nil || pending != 1 || live != 0 {
				t.Fatal("held source intake", pending, live, err)
			}
			// Seed the durable static receipt as after extraction and a stopped worker.
			if _, err := s.db.Exec("INSERT INTO network_entry_profiles(identity,last_raw,parsed) VALUES(?,?,1)", id, first.Items[0].Hash); err != nil {
				t.Fatal(err)
			}
			switch action {
			case "disable":
				input.Enabled = false
				_, err = s.Save(ctx, src, 1, input)
			case "delete":
				err = s.Delete(ctx, src, 1)
			case "replace":
				input.URL = "https://example.net/replaced"
				_, err = s.Save(ctx, src, 1, input)
			case "purge":
				_, err = s.ManageConfigs(ctx, ConfigBatch{Action: "delete", IDs: []string{id}})
			case "all":
				_, err = s.ManageConfigs(ctx, ConfigBatch{Action: "delete", All: true})
			case "retention":
				if _, err = s.db.Exec("UPDATE network_entry_intake SET created=? WHERE identity=?", now.Add(-3*time.Minute).UnixMilli(), id); err == nil {
					err = s.SaveSettings(ctx, collect.Settings{RetentionSeconds: 60, Concurrency: 1, TimeoutSeconds: 10})
				}
			case "guard":
				_, err = s.db.Exec("INSERT INTO egress_iran_guard(identity,state,first_seen) VALUES(?,'QUARANTINED',?)", id, now.UnixMilli())
				if err != nil {
					t.Fatal(err)
				}
				p, e := networkIngressCoverage(ctx, s.reader())
				if e != nil || p.RetainedAssessed != 0 {
					t.Fatal("quarantine still eligible", p, e)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := s.db.QueryRow("SELECT (SELECT count(*) FROM network_entry_intake WHERE identity=?),(SELECT count(*) FROM network_entry_profiles WHERE identity=?)", id, id).Scan(&pending, &live); err != nil || pending != 0 || live != 0 {
				t.Fatal("revoked private DC evidence survived", pending, live, err)
			}
		})
	}
}

func TestNetworkIntakeKeepsLeasedBytesAcrossRemarkChange(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	now := time.Now()
	src, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	first := fixtureResult(t, s, intakeFirst+"#one")
	completeIntakeFixture(t, s, src, first, false, now)
	items, err := s.claimNetworkEntries(ctx, now, networkEntryBatch)
	if err != nil || len(items) != 1 {
		t.Fatal(len(items), err)
	}
	completeIntakeFixture(t, s, src, fixtureResult(t, s, intakeFirst+"#two"), false, now)
	hosts, current, err := s.readNetworkEntryEndpoints(ctx, items[0])
	if err != nil || !current || len(hosts) != 1 {
		t.Fatal("leased admission lost its exact input", len(hosts), current, err)
	}
	var p networkEntryProgress
	p, err = networkIngressCoverage(ctx, s.reader())
	if err != nil || p.Total != 1 || p.Assessed != 1 || p.RetainedAssessed != 0 {
		t.Fatal(p, err)
	}
}
