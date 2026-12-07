package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/panel"
)

func privateDB(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(path, "panel.db")
}
func TestProvisionedIdentitySurvivesRestartAndRefusesFreshSameKey(t *testing.T) {
	db := privateDB(t)
	binding := filepath.Join(t.TempDir(), "panel.json.database-id")
	key := bytes.Repeat([]byte{9}, 32)
	if err := initializeDatabase(db, binding, key); err != nil {
		t.Fatal(err)
	}
	if err := bindDatabase(binding, db, key); err != nil {
		t.Fatal(err)
	}
	id, err := readBinding(binding)
	if err != nil || len(id) != 64 {
		t.Fatal(id, err)
	}
	if err := bindDatabase(binding, db, key); err != nil {
		t.Fatal(err)
	}
	store, err := panel.OpenExisting(db, key, id)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	other := privateDB(t)
	if err := initializeDatabase(other, other+".binding", key); err != nil {
		t.Fatal(err)
	}
	if err := bindDatabase(binding, other, key); err == nil {
		t.Fatal("rebound distinct store with same master key")
	}
	if store, err = panel.OpenExisting(other, key, id); err == nil {
		store.Close()
		t.Fatal("accepted different store")
	}
	if err := bindDatabase(binding, db, bytes.Repeat([]byte{4}, 32)); err == nil {
		t.Fatal("accepted incorrect master key")
	}
	if err := os.Rename(db, db+".kept"); err != nil {
		t.Fatal(err)
	}
	if store, err = panel.OpenExisting(db, key, id); err == nil {
		store.Close()
		t.Fatal("created a replacement DB")
	}
	if err := initializeDatabase(db, binding, key); err == nil {
		t.Fatal("initialized after loss of provisioned DB")
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("unexpected replacement file", err)
	}
	if err := os.Rename(db+".kept", db); err != nil {
		t.Fatal(err)
	}
	if store, err = panel.OpenExisting(db, key, id); err != nil {
		t.Fatal(err)
	}
	store.Close()
}

func TestDamagedOrUninitializedStoreCannotBecomeNew(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	for _, mode := range []string{"empty", "foreign", "missing sentinel", "broken sentinel"} {
		t.Run(mode, func(t *testing.T) {
			db := privateDB(t)
			if err := os.WriteFile(db, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if mode != "empty" {
				conn, err := sql.Open("sqlite", db)
				if err != nil {
					t.Fatal(err)
				}
				setup := "CREATE TABLE sample(value)"
				if mode != "foreign" {
					setup = "CREATE TABLE metadata(key TEXT PRIMARY KEY,value BLOB); PRAGMA user_version=1;"
				}
				if mode == "broken sentinel" {
					setup += "INSERT INTO metadata VALUES('key-check',x'1234');"
				}
				if _, err = conn.Exec(setup); err != nil {
					t.Fatal(err)
				}
				conn.Close()
			}
			before, err := os.ReadFile(db)
			if err != nil {
				t.Fatal(err)
			}
			if err := bindDatabase(db+".binding", db, key); err == nil {
				t.Fatal("bound damaged store")
			}
			if store, err := panel.OpenExisting(db, key, "expected"); err == nil {
				store.Close()
				t.Fatal("opened damaged store")
			}
			after, err := os.ReadFile(db)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("wrong file modified", err)
			}
		})
	}
}

func TestPanelDaemonProvisioningAndContinuity(t *testing.T) {
	db := privateDB(t)
	cfg := filepath.Join(t.TempDir(), "panel.json")
	settings, err := json.Marshal(config{Listen: "127.0.0.1:0", PublicOrigin: "unusable-fixture-origin", Database: db, MasterKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32))})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(cfg, settings, 0600); err != nil {
		t.Fatal(err)
	}
	invoke := func(extra ...string) error {
		originalFlags, originalArgs := flag.CommandLine, os.Args
		defer func() { flag.CommandLine, os.Args = originalFlags, originalArgs }()
		flag.CommandLine = flag.NewFlagSet("config-panel", flag.ContinueOnError)
		os.Args = append([]string{"config-panel", "-config", cfg}, extra...)
		return run()
	}
	if err := invoke(); err == nil || !strings.Contains(err.Error(), "binding missing") {
		t.Fatalf("unprovisioned daemon: %v", err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatalf("daemon created database: %v", err)
	}
	if err := invoke("-initialize"); err != nil {
		t.Fatal(err)
	}
	if err := invoke("-bind-database"); err != nil {
		t.Fatal(err)
	}
	if err := invoke("-initialize"); err == nil {
		t.Fatal("initialized over bound data")
	}
	// Invalid fixture origin stops immediately after successful store admission.
	// This exercises startup without launching any real listeners or workers.
	if err := invoke(); err == nil || !strings.Contains(err.Error(), "invalid public origin") {
		t.Fatalf("healthy database was not admitted: %v", err)
	}
	if err := os.Rename(db, db+".snapshot"); err != nil {
		t.Fatal(err)
	}
	if err := invoke(); err == nil || !os.IsNotExist(err) {
		t.Fatalf("lost database admitted: %v", err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatalf("replaced lost database: %v", err)
	}
	if err := os.Rename(db+".snapshot", db); err != nil {
		t.Fatal(err)
	}
	if err := invoke(); err == nil || !strings.Contains(err.Error(), "invalid public origin") {
		t.Fatalf("restored store not admitted: %v", err)
	}
}
