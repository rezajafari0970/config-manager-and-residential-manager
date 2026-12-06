package panel

import (
	"context"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestDueInfrastructureRecoveryClaimsStillOwnedRaw(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	rawInfra, rawOther := sourceURI(206), sourceURI(207)
	id, _ := newExportSource(t, s, "infrastructure-fairness", rawInfra, rawOther)
	infraHash := repair.Digest([]byte(rawInfra))
	otherHash := repair.Digest([]byte(rawOther))
	when := time.Now().Add(-3 * time.Minute).UnixMilli()
	if _, e := s.db.Exec("UPDATE conversion_results SET core='blocked',connection='not_run',code='probe_infrastructure_error',tested=? WHERE hash=?", when, infraHash); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("UPDATE conversion_jobs SET state='queued',token='',next_run=0 WHERE hash IN (?,?)", infraHash, otherHash); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Exec("INSERT INTO metadata(key,value) VALUES('conversion-first-grants','0') ON CONFLICT(key) DO UPDATE SET value='0'"); e != nil {
		t.Fatal(e)
	}
	var chosen string
	if e := s.db.QueryRow(ordinaryDueInfrastructure, time.Now().UnixMilli()).Scan(&chosen); e != nil || chosen != infraHash {
		t.Fatal("due infrastructure candidate not found", chosen, e)
	}
	j, e := s.ClaimProbe(ctx)
	if e != nil || j == nil || j.Hash != infraHash {
		t.Fatal("unstarted infrastructure was starved", j, e)
	}
	if _, e := s.db.Exec("UPDATE sources SET enabled=0 WHERE id=?", id); e != nil {
		t.Fatal(e)
	}
	var n int
	if e := s.db.QueryRow("SELECT count(*) FROM ("+ordinaryDueInfrastructure+")", time.Now().UnixMilli()).Scan(&n); e != nil || n != 0 {
		t.Fatal("disabled source still eligible", n, e)
	}
	_ = convert.Version
}
