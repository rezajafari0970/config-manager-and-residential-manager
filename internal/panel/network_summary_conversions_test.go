package panel

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

// Exercise both selection paths on the same frozen clock and transaction.
func TestNetworkSummaryWinnersMatchConversions(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	_, job := addConversion(t, s, conversionSample)
	if err := s.CompleteProbe(ctx, conversionResult(job, 0, true)); err != nil {
		t.Fatal(err)
	}
	add := func(name, raw string) string {
		t.Helper()
		source := testSource()
		source.URL = "https://example.com/" + name
		src, err := s.Save(ctx, "", 0, source)
		if err != nil {
			t.Fatal(err)
		}
		completeIntakeFixture(t, s, src, fixtureResult(t, s, raw), false, time.Now())
		return src
	}
	dup := add("same-bytes", conversionSample)
	alias := add("different-bytes", conversionSample+"-alternate")
	distinct := add("separate-identity", intakeSecond)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int) []Conversion {
		t.Helper()
		snap, done, err := s.readSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
		q := s.read(snap)
		old, err := queryScopedConversions(snap, q, "", nil, "", 0, true, false)
		if err != nil {
			t.Fatal(err)
		}
		got, err := queryNetworkConversions(snap, q, "", "", nil, false)
		if err != nil || len(got) != want || !slices.Equal(old, got) {
			t.Fatalf("summary/legacy conversion mismatch: rows=%d/%d want=%d err=%v", len(got), len(old), want, err)
		}
		return got
	}
	rows := check(2)
	if !slices.ContainsFunc(rows, func(c Conversion) bool { return c.Hash == job.Hash && c.Available }) {
		t.Fatal("did not preserve the exact healthy winner")
	}
	// Odd pre-existing kind metadata must preserve the legacy winner as well.
	exec("UPDATE memberships SET kind='legacy' WHERE source_id=?", dup)
	check(2)
	exec("UPDATE memberships SET kind='vless' WHERE source_id=?", dup)
	// The fresher valid receipt wins even if a stale sibling has a later test.
	var alternate string
	if err := s.db.QueryRow("SELECT raw_hash FROM memberships WHERE source_id=?", alias).Scan(&alternate); err != nil {
		t.Fatal(err)
	}
	exec("INSERT OR IGNORE INTO conversion_jobs(hash) VALUES(?)", alternate)
	exec(`INSERT OR REPLACE INTO conversion_results
 SELECT ?,candidate_hash,candidate_size,rule,core,connection,code,tested+1,valid_until,runtime_hash,version,requires_connection
 FROM conversion_results WHERE hash=?`, alternate, job.Hash)
	winner := func(hash string) {
		t.Helper()
		rows := check(2)
		if !slices.ContainsFunc(rows, func(c Conversion) bool { return c.Hash == hash }) {
			t.Fatal("wrong raw alias selected")
		}
	}
	winner(alternate)
	exec("UPDATE conversion_results SET valid_until=0 WHERE hash=?", alternate)
	winner(job.Hash)
	exec("UPDATE conversion_results SET version='old' WHERE hash=?", job.Hash)
	winner(alternate)
	exec("UPDATE conversion_results SET version=(SELECT version FROM conversion_results WHERE hash=?) WHERE hash=?", alternate, job.Hash)
	exec("UPDATE conversion_evidence SET metadata=json_set(metadata,'$.engine','sing-box','$.family','fixture') WHERE hash=?", job.Hash)
	check(2)
	// A blocked historical sibling excludes the entire canonical identity even
	// when it is absent from every current membership.
	sibling := repair.Digest([]byte("retired historical alias"))
	exec("INSERT INTO egress_jobs(hash,kind,size,first_seen,last_seen) VALUES(?,'vless',1,1,1)", sibling)
	exec("INSERT INTO egress_owners(hash,identity,source) SELECT ?,artifact_id,source_id FROM memberships WHERE source_id=?", sibling, alias)
	exec("INSERT INTO egress_retirements(hash,reason,hits,at) VALUES(?,'test',1,1)", sibling)
	remaining := check(1)
	if remaining[0].Hash == job.Hash {
		t.Fatal("blocked canonical winner survived")
	}
	exec("UPDATE sources SET enabled=0 WHERE id=?", distinct)
	check(0)
	exec("DELETE FROM egress_retirements WHERE hash=?", sibling)
	check(1)
	exec("UPDATE artifacts SET expires=0 WHERE id=(SELECT artifact_id FROM memberships WHERE source_id=?)", alias)
	check(0)
}

func TestNetworkGroupScopeKeepsEveryAliasInWinnerRanking(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	_, job := addConversion(t, s, conversionSample)
	if err := s.CompleteProbe(ctx, conversionResult(job, 0, true)); err != nil {
		t.Fatal(err)
	}
	source := testSource()
	source.URL = "https://example.com/alias"
	aliasSource, err := s.Save(ctx, "", 0, source)
	if err != nil {
		t.Fatal(err)
	}
	completeIntakeFixture(t, s, aliasSource, fixtureResult(t, s, conversionSample+"-alias"), false, time.Now())
	var other string
	if err := s.db.QueryRow("SELECT raw_hash FROM memberships WHERE source_id=?", aliasSource).Scan(&other); err != nil || other == job.Hash {
		t.Fatal("fixture requires distinct raw revisions", err)
	}
	now := time.Now().UnixMilli()
	for hash, cdn := range map[string]string{job.Hash: "cloudflare", other: "fastly"} {
		if _, err := s.db.Exec("INSERT INTO network_classifications VALUES(?,'unknown',?,'fixture','[]',?,?,0)", hash, cdn, now, now+60000); err != nil {
			t.Fatal(err)
		}
	}
	snap, done, err := s.readSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	for _, healthyOnly := range []bool{false, true} {
		for _, cdn := range []string{"cloudflare", "fastly"} {
			rows, err := s.scopedNetworkEntries(snap, s.read(snap), "cdn", cdn, nil, healthyOnly)
			if err != nil {
				t.Fatal(err)
			}
			if cdn == "cloudflare" {
				if len(rows) != 1 || rows[0].Hash != job.Hash {
					t.Fatal("winning raw revision lost its CDN")
				}
			} else if len(rows) != 0 {
				t.Fatal("a losing alias supplied the CDN")
			}
		}
	}
}
