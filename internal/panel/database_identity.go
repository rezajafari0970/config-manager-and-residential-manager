package panel

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
)

// DatabaseIdentity is based on the randomly sealed key check already present
// in every provisioned store. A second database initialized with the same key
// therefore has a different identity. A matched backup retains its identity.
func DatabaseIdentity(path string, key []byte) (string, error) {
	if !filepath.IsAbs(path) || len(key) != 32 {
		return "", errors.New("absolute database path and 32-byte master key required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return "", errors.New("existing database is empty or not a regular file")
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return "", err
	}
	defer db.Close()
	return readDatabaseIdentity(db, key)
}

func readDatabaseIdentity(db *sql.DB, key []byte) (string, error) {
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return "", err
	}
	if version < 1 || version > currentSchemaVersion {
		return "", errors.New("existing database has unsupported or uninitialized schema")
	}
	var sentinel []byte
	if err := db.QueryRow("SELECT value FROM metadata WHERE key='key-check'").Scan(&sentinel); err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sentinel) < aead.NonceSize() {
		return "", errors.New("missing or damaged database key check")
	}
	plain, err := aead.Open(nil, sentinel[:aead.NonceSize()], sentinel[aead.NonceSize():], []byte("metadata"))
	if err != nil || !bytes.Equal(plain, []byte("config-panel-key-v1")) {
		return "", errors.New("existing database master key verification failed")
	}
	digest := sha256.Sum256(sentinel)
	return hex.EncodeToString(digest[:]), nil
}
