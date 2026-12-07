package panel

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/blob"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/native"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/protocolpolicy"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
	"io"
	"strings"
	"time"
)

const conversionCurrentMembers = `SELECT DISTINCT m.raw_hash AS hash,m.kind,m.size
 FROM memberships m JOIN artifacts a ON a.id=m.artifact_id JOIN sources s ON s.id=m.source_id
 WHERE a.expires>CAST(unixepoch('subsec')*1000 AS INTEGER) AND s.enabled=1
 AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.expires>CAST(unixepoch('subsec')*1000 AS INTEGER))`

const conversionMemberVetoes = ` AND m.raw_hash NOT IN (SELECT hash FROM input_blocked) AND m.artifact_id NOT IN (SELECT identity FROM input_blocked_identities)`
const conversionRetainedUnion = ` UNION SELECT hash,kind,size FROM egress_eligible`

// A full sync runs under the sole writer. Share one veto set between current
// raw inputs and whole retained identity partitions. The post-ranking filter
// keeps a live source raw ahead of the same retained first-test representative.
const sharedConversionVetoes = `input_blocked(hash) AS MATERIALIZED (SELECT hash FROM main.input_blocked),
 input_blocked_identities(identity) AS MATERIALIZED (` + blockedConversionIdentities + `)`

const conversionSyncInputs = `WITH ` + sharedConversionVetoes + `,
 ordinary AS MATERIALIZED (` + conversionCurrentMembers + conversionMemberVetoes + conversionRetainedUnion + `),
 retained AS (` + rankedConversionFirst + selectedConversionFirst + `)
 SELECT hash,kind,size FROM ordinary
 UNION ALL SELECT f.hash,f.kind,f.size FROM retained f
 WHERE NOT EXISTS(SELECT 1 FROM ordinary i WHERE i.hash=f.hash)`

// Schema 6 deliberately removes the persistent laboratory. Only current source
// membership may own conversion jobs or results. Original payloads remain exact.
func (s *Store) migrateV6() error {
	var v int
	if e := s.db.QueryRow("PRAGMA user_version").Scan(&v); e != nil {
		return e
	}
	if v >= 6 {
		return nil
	}
	previous := probe.Settings{Enabled: true, Concurrency: 6, TimeoutSeconds: 10, RetestSeconds: 900, HealthTTLSeconds: 1800}
	if v == 5 {
		if e := s.db.QueryRow("SELECT enabled,concurrency,timeout_seconds,retest_seconds,health_ttl_seconds FROM probe_settings WHERE id=1").Scan(&previous.Enabled, &previous.Concurrency, &previous.TimeoutSeconds, &previous.RetestSeconds, &previous.HealthTTLSeconds); e != nil {
			return e
		}
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	_, e = tx.Exec(`
 DROP TABLE IF EXISTS bank_variants;DROP TABLE IF EXISTS probe_rule_evidence;
 DROP TABLE IF EXISTS probe_results;DROP TABLE IF EXISTS probe_jobs;
 DROP TABLE IF EXISTS probe_models;DROP TABLE IF EXISTS probe_settings;
 DROP TABLE IF EXISTS probe_worker;DROP TABLE IF EXISTS bank_samples;
 CREATE VIEW conversion_inputs AS ` + conversionCurrentMembers + `;
 CREATE TABLE conversion_jobs(hash TEXT PRIMARY KEY,revision INTEGER NOT NULL DEFAULT 1,state TEXT NOT NULL DEFAULT 'queued',token TEXT NOT NULL DEFAULT '',lease_until INTEGER NOT NULL DEFAULT 0,next_run INTEGER NOT NULL DEFAULT 0,failures INTEGER NOT NULL DEFAULT 0,version TEXT NOT NULL DEFAULT '');
 CREATE INDEX conversion_due ON conversion_jobs(next_run,lease_until);
 CREATE TABLE conversion_results(hash TEXT PRIMARY KEY REFERENCES conversion_jobs(hash) ON DELETE CASCADE,candidate_hash TEXT NOT NULL,candidate_size INTEGER NOT NULL,rule TEXT NOT NULL,core TEXT NOT NULL,connection TEXT NOT NULL,code TEXT NOT NULL,tested INTEGER NOT NULL,valid_until INTEGER NOT NULL,runtime_hash TEXT NOT NULL,version TEXT NOT NULL,requires_connection INTEGER NOT NULL);
 CREATE TABLE conversion_settings(id INTEGER PRIMARY KEY CHECK(id=1),enabled INTEGER NOT NULL,concurrency INTEGER NOT NULL,timeout_seconds INTEGER NOT NULL,retest_seconds INTEGER NOT NULL,health_ttl_seconds INTEGER NOT NULL);
 INSERT INTO conversion_settings VALUES(1,1,6,10,900,1800);
 CREATE TABLE conversion_worker(id INTEGER PRIMARY KEY CHECK(id=1),status TEXT NOT NULL,code TEXT NOT NULL,version TEXT NOT NULL,active INTEGER NOT NULL,heartbeat INTEGER NOT NULL);
 INSERT INTO conversion_worker VALUES(1,'offline','','',0,0);
 INSERT INTO conversion_jobs(hash) SELECT hash FROM conversion_inputs;
 PRAGMA user_version=6;`)
	if e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE conversion_settings SET enabled=?,concurrency=?,timeout_seconds=?,retest_seconds=?,health_ttl_seconds=? WHERE id=1", previous.Enabled, previous.Concurrency, previous.TimeoutSeconds, previous.RetestSeconds, previous.HealthTTLSeconds); e != nil {
		return e
	}
	return tx.Commit()
}
func syncConversions(ctx context.Context, tx *sql.Tx) error {
	// All mutations remain inside the caller's writer transaction. Separating
	// statements exposes which stage holds the sole SQLite writer longest.
	// Never log raw configuration data or individual identifiers.
	started := time.Now()
	_, err := tx.ExecContext(ctx, `
 CREATE TEMP TABLE IF NOT EXISTS conversion_sync_inputs(
 hash TEXT NOT NULL,kind TEXT NOT NULL,size INTEGER NOT NULL,PRIMARY KEY(hash,kind,size)
 ) WITHOUT ROWID;
 DELETE FROM temp.conversion_sync_inputs;
 INSERT OR IGNORE INTO temp.conversion_sync_inputs
`+conversionSyncInputs)
	slowQueueOperation("conversion_sync_inputs", started, &queuePerfSyncInputs)
	if err != nil {
		return err
	}
	started = time.Now()
	_, err = tx.ExecContext(ctx, `DELETE FROM conversion_jobs WHERE NOT EXISTS(
 SELECT 1 FROM temp.conversion_sync_inputs i WHERE i.hash=conversion_jobs.hash)`)
	slowQueueOperation("conversion_sync_prune", started, &queuePerfSyncPrune)
	if err != nil {
		return err
	}
	started = time.Now()
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO conversion_jobs(hash)
 SELECT hash FROM temp.conversion_sync_inputs`)
	slowQueueOperation("conversion_sync_insert", started, &queuePerfSyncInsert)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM conversion_ready_queue WHERE hash NOT IN
 (SELECT hash FROM temp.conversion_sync_inputs);
 INSERT INTO conversion_ready_queue(hash,kind,size)
 SELECT hash,kind,size FROM temp.conversion_sync_inputs WHERE true
 ON CONFLICT(hash) DO UPDATE SET kind=excluded.kind,size=excluded.size
 WHERE kind!=excluded.kind OR size!=excluded.size`)
	return err
}

func (s *Store) ProbeSettings(ctx context.Context) (probe.Settings, error) {
	var v probe.Settings
	e := s.read(ctx).QueryRowContext(ctx, "SELECT enabled,concurrency,timeout_seconds,retest_seconds,health_ttl_seconds FROM conversion_settings WHERE id=1").Scan(&v.Enabled, &v.Concurrency, &v.TimeoutSeconds, &v.RetestSeconds, &v.HealthTTLSeconds)
	return v, e
}
func (s *Store) SaveProbeSettings(ctx context.Context, v probe.Settings) error {
	if v.Concurrency < 1 || v.Concurrency > 20 || v.TimeoutSeconds < 1 || v.TimeoutSeconds > 120 || v.RetestSeconds < 30 || v.HealthTTLSeconds < v.RetestSeconds || v.HealthTTLSeconds > 86400 {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	_, e = tx.ExecContext(ctx, "UPDATE conversion_settings SET enabled=?,concurrency=?,timeout_seconds=?,retest_seconds=?,health_ttl_seconds=? WHERE id=1", v.Enabled, v.Concurrency, v.TimeoutSeconds, v.RetestSeconds, v.HealthTTLSeconds)
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE conversion_results SET valid_until=min(valid_until,tested+?)", v.HealthTTLSeconds*1000); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE conversion_jobs SET next_run=min(next_run,?)", time.Now().UnixMilli()+int64(v.RetestSeconds)*1000); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE conversion_first_clock SET retry_at=min(retry_at,?) WHERE failures>0", time.Now().UnixMilli()+int64(v.RetestSeconds)*1000); e != nil {
		return e
	}
	if !v.Enabled {
		if _, e = tx.ExecContext(ctx, "UPDATE conversion_jobs SET token='',lease_until=0,state='queued' WHERE token!=''"); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func validDigest(s string) bool { b, e := hex.DecodeString(s); return e == nil && len(b) == 32 }

func safeCode(s string) bool {
	if len(s) > 200 || s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return true
}

var errProbeRerank = errors.New("conversion shortlist changed")

func (s *Store) ClaimProbe(ctx context.Context) (*probe.Job, error) {
	defer slowQueueOperation("conversion_claim", time.Now(), &queuePerfProbe)
	job, err := s.claimProbe(ctx, false)
	if errors.Is(err, errProbeRerank) {
		// A conflicting grant or source change can invalidate an entire shortlist.
		// The previous writer transaction has closed before the authoritative WAL read.
		job, err = s.claimProbe(ctx, true)
		if errors.Is(err, errProbeRerank) {
			return nil, nil
		}
	}
	return job, err
}

func (s *Store) claimProbe(ctx context.Context, full bool) (*probe.Job, error) {
	preNow := time.Now().UnixMilli()
	var enabled, maintenance bool
	var concurrency, activeBefore int
	prefCtx, stopPreflight := context.WithTimeout(ctx, 100*time.Millisecond)
	errPre := s.read(ctx).QueryRowContext(prefCtx, `SELECT enabled,concurrency,
 (SELECT count(*) FROM conversion_jobs WHERE token!='' AND lease_until>?1),`+probeMaintenanceTurn+`
 FROM conversion_settings WHERE id=1`, preNow).Scan(&enabled, &concurrency, &activeBefore, &maintenance)
	stopPreflight()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errPre != nil && !errors.Is(errPre, context.DeadlineExceeded) {
		return nil, errPre
	}
	if errPre == nil && (!enabled || activeBefore >= min(20, concurrency)) {
		return nil, nil
	}
	candidates, e := s.readProbeShortlist(ctx, preNow, full)
	// With no hint there is nothing the writer can grant. Newly arrived work
	// will be selected by the next poll, as after an empty writer recheck.
	if e != nil || len(candidates) == 0 {
		return nil, e
	}
	admissionStarted := time.Now()
	release, err := s.admitClaim(ctx)
	slowQueueOperation("conversion_admission", admissionStarted, &queuePerfAdmission)
	if err != nil {
		return nil, err
	}
	defer release()
	writerStarted := time.Now()
	tx, e := s.admittedTransaction(ctx, false)
	slowQueueOperation("conversion_writer_wait", writerStarted, &queuePerfWriter)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	// Reserve the writer before reading capacity (also serializes other Stores).
	if _, e = tx.ExecContext(ctx, "UPDATE conversion_settings SET enabled=enabled WHERE id=1"); e != nil {
		return nil, e
	}
	var settings probe.Settings
	now := time.Now().UnixMilli()
	var active int
	var writerMaintenance bool
	if e = tx.QueryRowContext(ctx, `SELECT enabled,concurrency,timeout_seconds,retest_seconds,health_ttl_seconds,
 (SELECT count(*) FROM conversion_jobs WHERE token!='' AND lease_until>?1),`+probeMaintenanceTurn+`
 FROM conversion_settings WHERE id=1`, now).Scan(&settings.Enabled, &settings.Concurrency, &settings.TimeoutSeconds, &settings.RetestSeconds, &settings.HealthTTLSeconds, &active, &writerMaintenance); e != nil {
		return nil, e
	}
	if !settings.Enabled || active >= min(20, settings.Concurrency) {
		return nil, tx.Commit()
	}
	if errPre == nil && maintenance != writerMaintenance {
		return nil, errProbeRerank
	}
	j := &probe.Job{Settings: settings}
	var size int64
	var first, neverTested bool
	selectStarted := time.Now()
	for _, hint := range candidates {
		if hint.direct {
			// Legacy or directly seeded jobs may lack a projection. Repair only
			// the verified identity read from authoritative ownership on the WAL.
			var owned bool
			if e = tx.QueryRowContext(ctx, "SELECT "+conversionOwnedSQL("?1"), hint.hash).Scan(&owned); e != nil {
				return nil, e
			}
			if !owned {
				continue
			}
			if _, e = tx.ExecContext(ctx, `INSERT OR IGNORE INTO conversion_ready_queue(hash,kind,size)
 SELECT hash,?2,?3 FROM conversion_jobs WHERE hash=?1`, hint.hash, hint.kind, hint.size); e != nil {
				return nil, e
			}
		}
		e = tx.QueryRowContext(ctx, ordinaryPrefetchedCandidate, hint.hash, now, convert.Version).Scan(&j.Kind, &size, &j.Revision, &first, &neverTested)
		if errors.Is(e, sql.ErrNoRows) {
			continue
		}
		if e != nil {
			return nil, e
		}
		var stillOwned bool
		if e = tx.QueryRowContext(ctx, "SELECT "+conversionOwnedSQL("?1"), hint.hash).Scan(&stillOwned); e != nil {
			return nil, e
		}
		if !stillOwned {
			if _, e = tx.ExecContext(ctx, "DELETE FROM conversion_ready_queue WHERE hash=?", hint.hash); e != nil {
				return nil, e
			}
			continue
		}
		j.Hash = hint.hash
		break
	}
	slowQueueOperation("conversion_select", selectStarted, &queuePerfSelect)
	if j.Hash == "" {
		if e = tx.Commit(); e != nil {
			return nil, e
		}
		return nil, errProbeRerank
	}
	j.Token = randomToken()
	if _, e = tx.ExecContext(ctx, "UPDATE conversion_jobs SET token=?,lease_until=?,state='running',version=? WHERE hash=?", j.Token, now+120000, convert.Version, j.Hash); e != nil {
		return nil, e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE conversion_schedule SET last_started=? WHERE hash=?", now, j.Hash); e != nil {
		return nil, e
	}
	if first {
		if e = startOrdinaryClock(ctx, tx.Tx, j.Hash, now); e != nil {
			return nil, e
		}
	}
	if first || neverTested {
		if e = recordFirstProbeTurn(ctx, tx.Tx, j.Hash, now); e != nil {
			return nil, e
		}
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO metadata(key,value) VALUES('conversion-first-grants',?)
 ON CONFLICT(key) DO UPDATE SET value=CASE WHEN CAST(excluded.value AS INTEGER)=1 THEN min(7,CAST(metadata.value AS INTEGER)+1) ELSE 0 END`, first || neverTested); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	release()
	if size > repair.MaxBytes {
		j.Issue = "inspection_size_limit"
		return j, nil
	}
	body, e := s.openExportBlob(j.Hash)
	if e != nil {
		j.Issue = "original_blob_unavailable"
		return j, nil
	}
	defer body.Close()
	j.Raw, e = io.ReadAll(io.LimitReader(body, repair.MaxBytes+1))
	if e != nil {
		j.Raw = nil
		j.Issue = "original_blob_unavailable"
	}
	return j, nil
}
func (s *Store) RenewProbe(ctx context.Context, j probe.Job) error {
	res, e := s.db.ExecContext(ctx, `UPDATE conversion_jobs SET lease_until=? WHERE hash=? AND token=? AND revision=? AND lease_until>? AND `+conversionOwnedSQL("conversion_jobs.hash"), time.Now().Add(2*time.Minute).UnixMilli(), j.Hash, j.Token, j.Revision, time.Now().UnixMilli())
	if e != nil {
		return e
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return ErrConflict
	}
	return nil
}
func (s *Store) CompleteProbe(ctx context.Context, r probe.Result) error {
	coreSHA := probe.CoreSHA256
	verified := probe.VerifiedEvidence(r.Evidence)
	if r.Engine == "sing-box" {
		coreSHA = native.NativeSHA
		verified = probe.VerifiedNativeEvidence(r.Evidence)
	} else if r.Engine != "" && r.Engine != "xray" {
		return ErrInvalid
	}
	if !safeCode(r.Rule) || !safeCode(r.Code) || !validDigest(r.Hash) || r.Version != convert.Version || r.CoreSHA256 != coreSHA {
		return ErrInvalid
	}
	if r.Core != "passed" && r.Core != "failed" && r.Core != "blocked" && r.Core != "not_run" {
		return ErrInvalid
	}
	if r.Connection != "passed" && r.Connection != "partial" && r.Connection != "failed" && r.Connection != "not_run" {
		return ErrInvalid
	}
	if r.Code == "https_payload_verified" && !probe.VerifiedPayload(r.Evidence) {
		return ErrInvalid
	}
	if r.Connection == "passed" && (r.Core != "passed" || r.RuntimeSHA256 != r.SHA256 || !verified || !probe.VerifiedPayload(r.Evidence)) {
		return ErrInvalid
	}
	var ref blob.Ref
	requires := false
	if len(r.Candidate) > 0 {
		if len(r.Candidate) > repair.MaxBytes || repair.Digest(r.Candidate) != r.SHA256 || !json.Valid(r.Candidate) || protocolpolicy.Disabled("", r.Candidate) {
			return ErrInvalid
		}
		// Only this version's deterministic template candidates may be completed.
		original, e := s.openExportBlob(r.Hash)
		if e != nil {
			return ErrInvalid
		}
		raw, e := io.ReadAll(io.LimitReader(original, repair.MaxBytes+1))
		original.Close()
		if e != nil {
			return e
		}
		p := convert.Prepare(raw)
		matched := false
		for _, c := range p.Candidates {
			if c.SHA256 == r.SHA256 && c.Rule == r.Rule && ((c.Engine == r.Engine) || (c.Engine == "" && r.Engine == "xray")) {
				matched = true
				requires = c.RequiresConnection
				break
			}
		}
		if !matched {
			return ErrInvalid
		}
		ref, e = s.vault.PutBytes(ctx, r.Candidate)
		if e != nil {
			return e
		}
		defer s.vault.Release(ref.Hash)
	} else if r.Core == "passed" || r.Connection == "passed" {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	now := time.Now().UnixMilli()
	var failures int
	e = tx.QueryRowContext(ctx, `SELECT failures FROM conversion_jobs j WHERE hash=? AND token=? AND revision=? AND lease_until>? AND `+conversionOwnedSQL("j.hash"), r.Hash, r.Token, r.Revision, now).Scan(&failures)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrConflict
	}
	if e != nil {
		return e
	}
	var retest, ttl int64
	if e = tx.QueryRowContext(ctx, "SELECT retest_seconds,health_ttl_seconds FROM conversion_settings WHERE id=1").Scan(&retest, &ttl); e != nil {
		return e
	}
	if e = saveConversionEvidence(ctx, tx, r); e != nil {
		return e
	}
	state := "blocked"
	valid := int64(0)
	delay := retest
	if r.Core == "passed" {
		state = "converted"
	}
	if r.Connection == "passed" {
		valid = now + ttl*1000
		failures = 0
	} else {
		failures++
		delay = ordinaryFailureDelay(r.Code, failures, retest)
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO conversion_results VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET candidate_hash=excluded.candidate_hash,candidate_size=excluded.candidate_size,rule=excluded.rule,core=excluded.core,connection=excluded.connection,code=excluded.code,tested=excluded.tested,valid_until=excluded.valid_until,runtime_hash=excluded.runtime_hash,version=excluded.version,requires_connection=excluded.requires_connection`, r.Hash, ref.Hash, ref.Size, r.Rule, r.Core, r.Connection, r.Code, now, valid, r.RuntimeSHA256, r.Version, requires)
	if e != nil {
		return e
	}
	if e = settleCurrentConversionFirst(ctx, tx, r.Hash); e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, "UPDATE conversion_jobs SET state=?,token='',lease_until=0,next_run=?,failures=?,version=? WHERE hash=?", state, now+delay*1000, failures, r.Version, r.Hash)
	if e != nil {
		return e
	}
	if e = deferOrdinaryClock(ctx, tx, r.Hash, r.Version, now+delay*1000, failures); e != nil {
		return e
	}
	if r.Connection == "failed" || r.Connection == "partial" {
		if _, e = tx.ExecContext(ctx, "DELETE FROM conversion_receipts WHERE candidate_hash=? AND version=?", r.SHA256, r.Version); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE conversion_results SET valid_until=0 WHERE candidate_hash=? AND version=? AND hash!=? AND tested<?", r.SHA256, r.Version, r.Hash, now); e != nil {
			return e
		}
	}
	if r.Connection == "passed" {
		engine := r.Engine
		if engine == "" {
			engine = "xray"
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO template_preparations VALUES(?,?,?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET version=excluded.version,candidate_hash=excluded.candidate_hash,code=excluded.code,engine=excluded.engine,rule=excluded.rule,prepared=excluded.prepared`, r.Hash, r.Version, ref.Hash, r.Code, engine, r.Rule, now); e != nil {
			return e
		}
		if e = retainConversionReceipt(ctx, tx, r.Hash, r.Engine); e != nil {
			return e
		}
		// Reuse only a fresh receipt for byte-identical deterministic output,
		// preserving its timestamp/expiry and recording the tested raw identity.
		aliases, err := completionAliases(ctx, tx, ref.Hash, r.Version, r.Hash, engine)
		if err != nil {
			return err
		}
		for _, a := range aliases {
			if _, err = tx.ExecContext(ctx, `INSERT INTO conversion_results SELECT ?,candidate_hash,candidate_size,?,core,connection,code,tested,valid_until,runtime_hash,version,requires_connection FROM conversion_results WHERE hash=? ON CONFLICT(hash) DO UPDATE SET candidate_hash=excluded.candidate_hash,candidate_size=excluded.candidate_size,rule=excluded.rule,core=excluded.core,connection=excluded.connection,code=excluded.code,tested=excluded.tested,valid_until=excluded.valid_until,runtime_hash=excluded.runtime_hash,version=excluded.version,requires_connection=excluded.requires_connection`, a[0], a[1], r.Hash); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO conversion_evidence SELECT ?,json_set(metadata,'$.raw_sha256',?,'$.rule',?,'$.reused_from_raw_sha256',?) FROM conversion_evidence WHERE hash=? ON CONFLICT(hash) DO UPDATE SET metadata=excluded.metadata`, a[0], a[0], a[1], r.Hash, r.Hash); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, "UPDATE conversion_jobs SET state='converted',next_run=?,failures=0,version=? WHERE hash=? AND token=''", now+delay*1000, r.Version, a[0]); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// Old source spellings can render the same exact candidate. Check the indexed
// candidate set before preparing the ownership view on the shared writer.
const completionAliasFrom = ` FROM template_preparations p JOIN conversion_jobs j ON j.hash=p.hash
 WHERE p.candidate_hash=? AND p.version=? AND p.hash!=? AND j.token='' AND p.engine=?`

func completionAliases(ctx context.Context, tx *sql.Tx, candidate, version, raw, engine string) ([][2]string, error) {
	const scopedLimit = 32
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1"+completionAliasFrom+" LIMIT ?)", candidate, version, raw, engine, scopedLimit+1).Scan(&count); err != nil || count == 0 {
		return nil, err
	}
	// Check the same ownership policy per hash for a short list. For a broad
	// fan-out, materialize fleet-wide vetoes once using the authoritative view.
	owner := "EXISTS(SELECT 1 FROM conversion_inputs i WHERE i.hash=p.hash)"
	if count <= scopedLimit {
		owner = currentPreparationOwner("p.hash")
	}
	rows, err := tx.QueryContext(ctx, "SELECT p.hash,p.rule"+completionAliasFrom+" AND "+owner, candidate, version, raw, engine)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var aliases [][2]string
	for rows.Next() {
		var pair [2]string
		if err := rows.Scan(&pair[0], &pair[1]); err != nil {
			return nil, err
		}
		aliases = append(aliases, pair)
	}
	return aliases, rows.Err()
}

func (s *Store) ProbeWorker(ctx context.Context) (probe.WorkerStatus, error) {
	var v probe.WorkerStatus
	e := s.read(ctx).QueryRowContext(ctx, "SELECT status,code,version,active,heartbeat FROM conversion_worker WHERE id=1").Scan(&v.Status, &v.Code, &v.Version, &v.Active, &v.Heartbeat)
	return v, e
}
func (s *Store) SetProbeWorker(ctx context.Context, v probe.WorkerStatus) error {
	if !safeCode(v.Status) || v.Code != "" && !safeCode(v.Code) {
		return ErrInvalid
	}
	_, e := s.db.ExecContext(ctx, "UPDATE conversion_worker SET status=?,code=?,version=?,active=?,heartbeat=? WHERE id=1", v.Status, v.Code, v.Version, v.Active, time.Now().UnixMilli())
	return e
}

// Repeated, identical endpoint failures are maintenance, not fresh work.
// Keep bounded periodic retests so recovered DNS/servers are rediscovered,
// without letting hundreds of unchanged failures monopolize worker slots.
func ordinaryFailureDelay(code string, failures int, retest int64) int64 {
	delay := min(retest, int64(30<<min(failures, 6)))
	switch code {
	case "endpoint_dns_failed", "nonpublic_endpoint_blocked":
		if failures >= 10 {
			return max(delay, 3*3600)
		}
		if failures >= 5 {
			return max(delay, 90*60)
		}
	case "missing_reality_public_key", "unsupported_template_protocol", "unknown_vmess_field":
		if failures >= 3 {
			return max(delay, 6*3600)
		}
	}
	return delay
}
