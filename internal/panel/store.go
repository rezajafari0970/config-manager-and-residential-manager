package panel

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/blob"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	_ "modernc.org/sqlite"
)

type Store struct {
	backgroundIO        *backgroundStoragePressure
	allowedProtocols    protocolHashCache // verified immutable configuration content only
	protocolRetirements sync.Map          // in-flight retirement of a forbidden blob
	literalIPv6         literalIPv6Cache
	networkProofs       networkReceiptCache
	networkEntryWake    chan struct{}
	db                  *sql.DB
	readDB              *sql.DB
	workerReadDB        *sql.DB
	claimOnce           sync.Once
	claimSlot           chan struct{}
	egressRanks         operationAdmission // FIFO from Residential ranking through lease commit.
	egressCompletions   chan struct{}      // Bound fully decoded worker envelopes, including those waiting to commit.
	operations          operationAdmission
	aead                cipher.AEAD
	key                 []byte
	vault               *blob.Vault
	renewalTurn         atomic.Uint64
	egressQueries       egressReadStatements
	egressReadyMu       sync.Mutex
	egressReadyAt       int64
	egressReadyValue    bool
	egressReadyRefresh  chan struct{}
	rotationMu          sync.Mutex
	rotationLocks       map[string]*rotationLock
}

const currentSchemaVersion = 61

// Open creates a new store when needed. Provisioning and isolated fixtures use it.
func Open(path string, key []byte) (*Store, error) {
	return openStore(path, key, false, "")
}

// OpenExisting never creates a missing store or initializes an empty SQLite file.
// Verify the bound identity on the writer connection before issuing any write.
func OpenExisting(path string, key []byte, identity string) (*Store, error) {
	if identity == "" {
		return nil, errors.New("existing database identity required")
	}
	return openStore(path, key, true, identity)
}

func openStore(path string, key []byte, existing bool, identity string) (*Store, error) {
	if len(key) != 32 || !filepath.IsAbs(path) {
		return nil, errors.New("absolute database path and 32-byte key required")
	}
	if !existing {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
	}
	if info, err := os.Stat(filepath.Dir(path)); err != nil || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("database directory must be private (0700)")
	}
	flags := os.O_RDWR
	if !existing {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	f.Close()

	// database/sql may replace a connection after cancellation. Connection-local
	// pragmas must therefore be part of the DSN, not only issued once at Open.
	dsn := url.URL{Scheme: "file", Path: path}
	params := url.Values{}
	params.Set("mode", "rw")
	for _, pragma := range []string{"foreign_keys(1)", "busy_timeout(5000)", "synchronous(NORMAL)"} {
		params.Add("_pragma", pragma)
	}
	dsn.RawQuery = params.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	s := &Store{db: db, aead: aead, key: append([]byte(nil), key...), egressCompletions: make(chan struct{}, 2)}
	s.networkEntryWake = make(chan struct{}, 1)
	success := false
	defer func() {
		if !success {
			if s.workerReadDB != nil {
				s.workerReadDB.Close()
			}
			if s.readDB != nil {
				s.readDB.Close()
			}
			db.Close()
		}
	}()
	if existing {
		s.backgroundIO = &backgroundStoragePressure{entryDatabase: path}
		actual, err := readDatabaseIdentity(db, key)
		if err != nil {
			return nil, fmt.Errorf("cannot verify provisioned database: %w", err)
		}
		if actual != identity {
			return nil, errors.New("configured database identity differs from its protected binding")
		}
	}
	if err = os.Chmod(path, 0600); err != nil {
		return nil, err
	}
	for _, q := range []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL", "PRAGMA busy_timeout=5000", "PRAGMA foreign_keys=ON"} {
		if _, err = db.Exec(q); err != nil {
			return nil, err
		}
	}
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return nil, err
	}
	if version > currentSchemaVersion {
		return nil, errors.New("database schema newer than application")
	}
	if version == 0 {
		tx, e := db.Begin()
		if e != nil {
			return nil, e
		}
		defer tx.Rollback()
		_, err = tx.Exec(`
CREATE TABLE metadata (key TEXT PRIMARY KEY,value BLOB NOT NULL);
CREATE TABLE sources (id TEXT PRIMARY KEY,name TEXT NOT NULL,url BLOB NOT NULL,url_hash TEXT NOT NULL UNIQUE,display_url TEXT NOT NULL,min INTEGER NOT NULL,max INTEGER NOT NULL,unit TEXT NOT NULL,enabled INTEGER NOT NULL,revision INTEGER NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL,next_run INTEGER NOT NULL);
CREATE TABLE admin (id INTEGER PRIMARY KEY CHECK(id=1),password_hash TEXT NOT NULL);
CREATE TABLE sessions (hash TEXT PRIMARY KEY,expires INTEGER NOT NULL);
CREATE TABLE attempts (key TEXT PRIMARY KEY,count INTEGER NOT NULL,window INTEGER NOT NULL);
PRAGMA user_version=1;`)
		if err != nil {
			return nil, err
		}
		if err = tx.Commit(); err != nil {
			return nil, err
		}
	}
	// Reject the wrong master key immediately, even when there are no sources.
	var sentinel []byte
	err = db.QueryRow("SELECT value FROM metadata WHERE key='key-check'").Scan(&sentinel)
	if errors.Is(err, sql.ErrNoRows) {
		sentinel = s.seal("metadata", []byte("config-panel-key-v1"))
		_, err = db.Exec("INSERT INTO metadata VALUES ('key-check',?)", sentinel)
	} else if err == nil {
		var plain []byte
		plain, err = s.open("metadata", sentinel)
		if err == nil && string(plain) != "config-panel-key-v1" {
			err = errors.New("master key mismatch")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("database key verification failed: %w", err)
	}
	if version > 0 && version < currentSchemaVersion {
		if err = s.detachNetworkEntryCleanup(); err != nil {
			return nil, err
		}
	}
	if err = s.migrateV2(); err != nil {
		return nil, err
	}
	if err = s.migrateV3(); err != nil {
		return nil, err
	}
	if err = s.migrateV4(); err != nil {
		return nil, err
	}
	if err = s.migrateV6(); err != nil {
		return nil, err
	}
	if err = s.migrateV7(); err != nil {
		return nil, err
	}
	if err = s.migrateV8(); err != nil {
		return nil, err
	}
	if err = s.migrateV10(); err != nil {
		return nil, err
	}
	if err = s.migrateV14(); err != nil {
		return nil, err
	}
	if err = s.migrateV19(); err != nil {
		return nil, err
	}
	if err = s.migrateV20(); err != nil {
		return nil, err
	}
	// Additive performance indexes are safe for schema20 readers. GC must retain
	// the writer connection for current-reference admission, but never scan the
	// retained investigation archive or eligibility views for every encrypted blob.
	for _, q := range []string{
		"CREATE INDEX IF NOT EXISTS conversion_candidate_blob ON conversion_results(candidate_hash)",
	} {
		if _, err = s.db.Exec(q); err != nil {
			return nil, err
		}
	}
	if err = s.migrateV21(); err != nil {
		return nil, err
	}
	if err = s.migrateV22(); err != nil {
		return nil, err
	}
	if err = s.migrateEgress(); err != nil {
		return nil, err
	}
	if err = s.migrateV24(); err != nil {
		return nil, err
	}
	if err = s.migrateV25(); err != nil {
		return nil, err
	}
	if err = s.migrateV26(); err != nil {
		return nil, err
	}
	if err = s.migrateV27(); err != nil {
		return nil, err
	}
	if err = s.migrateV28(); err != nil {
		return nil, err
	}
	if err = s.migrateV29(); err != nil {
		return nil, err
	}
	if err = s.migrateV30(); err != nil {
		return nil, err
	}
	if err = s.migrateV31(); err != nil {
		return nil, err
	}
	if err = s.migrateV32(); err != nil {
		return nil, err
	}
	if err = s.migrateV33(); err != nil {
		return nil, err
	}
	if err = s.migrateV34(); err != nil {
		return nil, err
	}
	if err = s.migrateV35(); err != nil {
		return nil, err
	}
	if err = s.migrateV36(); err != nil {
		return nil, err
	}
	if err = s.migrateV37(); err != nil {
		return nil, err
	}
	if err = s.migrateV41(); err != nil {
		return nil, err
	}
	if err = s.migrateV42(); err != nil {
		return nil, err
	}
	if err = s.migrateV43(); err != nil {
		return nil, err
	}
	if err = s.migrateV44(); err != nil {
		return nil, err
	}
	if err = s.migrateV45(); err != nil {
		return nil, err
	}
	if err = s.reconcileEgressNetworkPolicy(); err != nil {
		return nil, err
	}
	if err = s.removeRetiredIPFamilies(); err != nil {
		return nil, err
	}
	if err = s.ensureEgressIndexes(); err != nil {
		return nil, err
	}
	if err = s.ensureEgressEligibilityLookup(); err != nil {
		return nil, err
	}
	if err = s.ensureEgressGuardLookup(); err != nil {
		return nil, err
	}
	if err = s.reconcileEgressVersion(); err != nil {
		return nil, err
	}
	s.vault, err = blob.New(filepath.Join(filepath.Dir(path), "blobs"), key)
	if err != nil {
		return nil, err
	}
	if err = s.migrateV46(); err != nil {
		return nil, err
	}
	if err = s.migrateV47(); err != nil {
		return nil, err
	}
	if err = s.migrateV48(); err != nil {
		return nil, err
	}
	if err = s.migrateV49(); err != nil {
		return nil, err
	}
	if err = s.migrateV50(); err != nil {
		return nil, err
	}
	if err = s.migrateV51(); err != nil {
		return nil, err
	}
	if err = s.migrateV52(false); err != nil {
		return nil, err
	}
	if err = s.migrateV53(); err != nil {
		return nil, err
	}
	if err = s.migrateV54(); err != nil {
		return nil, err
	}
	if err = s.migrateV55(); err != nil {
		return nil, err
	}
	if err = s.migrateV56(); err != nil {
		return nil, err
	}
	if err = s.migrateV57(); err != nil {
		return nil, err
	}
	if err = s.migrateV58(); err != nil {
		return nil, err
	}
	if err = s.migrateV59(); err != nil {
		return nil, err
	}
	if err = s.migrateV60(); err != nil {
		return nil, err
	}
	if err = s.migrateV61(); err != nil {
		return nil, err
	}
	if err = s.ensureEgressClaimReserve(); err != nil {
		return nil, err
	}
	if err = s.ensureEgressMetricIntegrity(); err != nil {
		return nil, err
	}
	if err = s.ensureNetworkEntrySchema(); err != nil {
		return nil, err
	}
	if err = s.ensureNetworkExitSchema(); err != nil {
		return nil, err
	}
	if err = s.optimizeConversionFirstScope(); err != nil {
		return nil, err
	}
	if err = s.optimizeConversionWorkInputs(); err != nil {
		return nil, err
	}
	if err = s.ensureConversionScheduleTrigger(); err != nil {
		return nil, err
	}
	if err = s.ensureConversionReadyQueue(); err != nil {
		return nil, err
	}
	// Replay live, untested jobs once after fixing the 8-slot sandbox contract.
	if err = s.scheduleProbeSlotRepairBackfill(); err != nil {
		return nil, err
	}
	// Reconcile transient children left by older connections with foreign keys
	// disabled. This never deletes source definitions or a still-owned artifact.
	if err = s.reconcileTransient(); err != nil {
		return nil, err
	}
	if err = s.reconcileProtocolResponses(); err != nil {
		return nil, err
	}
	if err = s.reconcileDisabledProtocols(); err != nil {
		return nil, err
	}
	// WAL readers see committed data without waiting for the serialized writer.
	// Keep writes/claims/rotation rechecks on db: multiple deferred writers can
	// otherwise deadlock on a read-to-write upgrade (SQLITE_BUSY_SNAPSHOT).
	params.Set("mode", "ro")
	params.Add("_pragma", "query_only(1)")
	dsn.RawQuery = params.Encode()
	s.readDB, err = sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	s.readDB.SetMaxOpenConns(3)
	s.readDB.SetMaxIdleConns(3)
	if err = s.readDB.Ping(); err != nil {
		return nil, err
	}
	// Background queue preflights have their own bounded WAL pool. A burst of
	// idle worker polls must not consume all readers needed by public exports.
	s.workerReadDB, err = sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	// Conversion and Residential claim ranks run concurrently against WAL,
	// independent of the single authoritative writer. Two readers caused
	// multi-second queueing behind unrelated ranking scans; six is bounded
	// below the eight server CPUs and does not increase write concurrency.
	const queueWALReaders = 6
	s.workerReadDB.SetMaxOpenConns(queueWALReaders)
	s.workerReadDB.SetMaxIdleConns(queueWALReaders)
	if err = s.workerReadDB.Ping(); err != nil {
		return nil, err
	}
	success = true
	return s, nil
}
func (s *Store) Close() error {
	err := s.egressQueries.close()
	if s.workerReadDB != nil {
		err = errors.Join(err, s.workerReadDB.Close())
	}
	if s.readDB != nil {
		err = errors.Join(err, s.readDB.Close())
	}
	return errors.Join(err, s.db.Close())
}
func (s *Store) reader() *sql.DB {
	if s.readDB != nil {
		return s.readDB
	}
	return s.db // Migrations and isolated legacy-store fixtures.
}
func (s *Store) workerReader() *sql.DB {
	if s.workerReadDB != nil {
		return s.workerReadDB
	}
	return s.reader()
}
func (s *Store) Ping(ctx context.Context) error {
	release, err := s.operations.acquire(ctx, true)
	if err != nil {
		return err
	}
	defer release()
	return s.db.PingContext(ctx)
}
func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func (s *Store) digest(scope, value string) string {
	h := hmac.New(sha256.New, s.key)
	h.Write([]byte(scope + "\x00" + value))
	return hex.EncodeToString(h.Sum(nil))
}
func (s *Store) seal(id string, plain []byte) []byte {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return s.aead.Seal(nonce, nonce, plain, []byte(id))
}
func (s *Store) open(id string, data []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(data) < n {
		return nil, errors.New("invalid ciphertext")
	}
	return s.aead.Open(nil, data[:n], data[n:], []byte(id))
}

func (s *Store) reconcileTransient() error {
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	for _, q := range []string{
		"DELETE FROM memberships WHERE NOT EXISTS(SELECT 1 FROM sources s WHERE s.id=memberships.source_id) OR NOT EXISTS(SELECT 1 FROM artifacts a WHERE a.id=memberships.artifact_id)",
		"DELETE FROM responses WHERE NOT EXISTS(SELECT 1 FROM sources s WHERE s.id=responses.source_id)",
		"DELETE FROM staged WHERE NOT EXISTS(SELECT 1 FROM sources s WHERE s.id=staged.source_id)",
		"DELETE FROM conversion_results WHERE NOT EXISTS(SELECT 1 FROM conversion_jobs j WHERE j.hash=conversion_results.hash)",
	} {
		if _, e = tx.Exec(q); e != nil {
			return e
		}
	}
	if e = syncConversions(context.Background(), tx); e != nil {
		return e
	}
	return tx.Commit()
}
