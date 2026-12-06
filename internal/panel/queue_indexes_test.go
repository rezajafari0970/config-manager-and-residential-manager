package panel

import "testing"

func TestResidentialAcceptedDueIndexIsInstalled(t *testing.T) {
	s := testStore(t)
	var present int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='egress_accepted_due_partial'").Scan(&present); err != nil || present != 1 {
		t.Fatalf("missing partial index: %d %v", present, err)
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 61 {
		t.Fatalf("schema version: %d %v", version, err)
	}
	if err := s.migrateV61(); err != nil {
		t.Fatalf("idempotent migration: %v", err)
	}
}
