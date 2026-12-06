package panel

import (
	"context"
	"testing"
)

// Older database fixtures predate these triggers and their migrations may
// legitimately replace a measurement epoch or repair historical totals.
func useHistoricalEgressMetricSchema(t *testing.T, s *Store) {
	t.Helper()
	for _, name := range []string{"egress_metrics_no_delete", "egress_metrics_no_insert", "egress_metrics_no_rewind"} {
		if _, err := s.db.Exec("DROP TRIGGER " + name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEgressMetricGuardPreservesHistoryAndAllowsRealZero(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	empty, err := egressMetricState(ctx, s.db)
	if err != nil || empty.Completed != 0 || empty.Registered != 0 || empty.Since <= 0 {
		t.Fatalf("fresh totals=%+v err=%v", empty, err)
	}
	if _, err := s.db.Exec("UPDATE egress_metrics SET completed=3,first_assessments=2,definitive=2,registered=2,lease_recoveries=1,unhealthy_deleted=1"); err != nil {
		t.Fatal(err)
	}
	before, err := egressMetricState(ctx, s.db)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"DELETE FROM egress_metrics", "REPLACE INTO egress_metrics(id,since,baseline_inputs) VALUES(1,1,0)",
		"INSERT OR REPLACE INTO egress_metrics SELECT * FROM egress_metrics",
		"UPDATE egress_metrics SET since=since-1", "UPDATE egress_metrics SET baseline_inputs=baseline_inputs+1",
		"UPDATE egress_metrics SET registered=1", "UPDATE egress_metrics SET completed=2",
		"UPDATE egress_metrics SET first_assessments=1", "UPDATE egress_metrics SET definitive=1",
		"UPDATE egress_metrics SET lease_recoveries=0", "UPDATE egress_metrics SET unhealthy_deleted=0",
		"UPDATE egress_metrics SET completed=3.125", "UPDATE egress_metrics SET registered='invalid'",
		"UPDATE egress_metrics SET first_assessments=completed+1", "UPDATE egress_metrics SET definitive=completed+1",
	} {
		if _, err := s.db.Exec(q); err == nil {
			t.Fatalf("accepted corrupting write %s", q)
		}
	}
	if err := s.ensureEgressMetricIntegrity(); err != nil {
		t.Fatalf("repeated setup: %v", err)
	}
	after, err := egressMetricState(ctx, s.db)
	if err != nil || after != before {
		t.Fatalf("history changed: before=%+v after=%+v err=%v", before, after, err)
	}
}

func TestEgressMetricGuardRefusesDamagedLegacyState(t *testing.T) {
	for _, stmt := range []string{"UPDATE egress_metrics SET since=0", "UPDATE egress_metrics SET registered=-1", "UPDATE egress_metrics SET completed=0.5", "DELETE FROM egress_metrics"} {
		s := testStore(t)
		useHistoricalEgressMetricSchema(t, s)
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
		if _, err := egressMetricState(context.Background(), s.db); err == nil {
			t.Fatalf("reported corrupt state after %s", stmt)
		}
		if err := s.ensureEgressMetricIntegrity(); err == nil {
			t.Fatalf("admitted corrupt legacy state after %s", stmt)
		}
	}
}
