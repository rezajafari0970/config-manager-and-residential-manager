package panel

import (
	"context"
	"testing"
)

func TestRetiredFeatureNotCreatedInFreshStore(t *testing.T) {
	s := testStore(t)
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name GLOB 'side_*'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("retired objects remain: %d", count)
	}
	for _, name := range []string{"conversion_jobs", "egress_jobs", "sources", "memberships"} {
		var present bool
		if err := s.db.QueryRowContext(context.Background(), "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name=?)", name).Scan(&present); err != nil || !present {
			t.Fatalf("active table %s lost: %v", name, err)
		}
	}
}

func TestRetiredSchemaMigrationPreservesActiveData(t *testing.T) {
	s := testStore(t)
	if _, err := s.db.Exec(`CREATE TABLE side_jobs(identity TEXT PRIMARY KEY);
 CREATE TABLE side_sources(identity TEXT REFERENCES side_jobs(identity));
 CREATE TRIGGER side_member AFTER INSERT ON memberships BEGIN SELECT 1; END;
 CREATE VIEW side_work AS SELECT identity FROM side_jobs;
 INSERT INTO side_jobs VALUES('old');
 INSERT INTO side_sources VALUES('old');
 PRAGMA user_version=59;`); err != nil {
		t.Fatal(err)
	}
	if err := s.migrateV60(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name GLOB 'side_*'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("retired schema remains %d: %v", count, err)
	}
	for _, name := range []string{"conversion_jobs", "egress_jobs", "memberships"} {
		var exists bool
		if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name=?)", name).Scan(&exists); err != nil || !exists {
			t.Fatalf("lost %s: %v", name, err)
		}
	}
}
