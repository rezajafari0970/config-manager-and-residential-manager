package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/panel"
)

func readBinding(path string) (string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(data))
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 32 {
		return "", errors.New("invalid database identity binding")
	}
	return id, nil
}

func bindDatabase(path, db string, key []byte) error {
	id, err := panel.DatabaseIdentity(db, key)
	if err != nil {
		return err
	}
	current, err := readBinding(path)
	if err != nil {
		return err
	}
	if current != "" {
		if current != id {
			return errors.New("configured database identity differs from its protected binding")
		}
		return nil
	}
	// Publish without replacing a binding created concurrently.
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".database-identity-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = fmt.Fprintln(tmp, id); err == nil {
		err = tmp.Chmod(0644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Link(tmp.Name(), path); err != nil {
		if os.IsExist(err) {
			if current, readErr := readBinding(path); readErr == nil && current == id {
				return nil
			}
		}
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Only explicit first-install provisioning may create a database. Refuse
// initialization if any indicator of old database or vault state survives.
func initializeDatabase(db, binding string, key []byte) error {
	for _, p := range []string{db, db + "-wal", db + "-shm", db + "-journal", binding, filepath.Join(filepath.Dir(db), "blobs")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			if err != nil {
				return err
			}
			return errors.New("refusing to initialize over an existing database, binding or vault")
		}
	}
	store, err := panel.Open(db, key)
	if err != nil {
		return err
	}
	return store.Close()
}
