package panel

import (
	"context"
	"database/sql"
	"errors"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/blob"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/collect"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/schedule"
	"strings"
	"time"
)

func (s *Store) migrateV2() error {
	var version int
	if e := s.db.QueryRow("PRAGMA user_version").Scan(&version); e != nil {
		return e
	}
	if version >= 2 {
		return nil
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	_, e = tx.Exec(`
ALTER TABLE sources ADD COLUMN state TEXT NOT NULL DEFAULT 'queued';
ALTER TABLE sources ADD COLUMN error_code TEXT NOT NULL DEFAULT '';
ALTER TABLE sources ADD COLUMN last_fetch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN last_success INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN http_status INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN fetch_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN duplicates INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN lease_token TEXT NOT NULL DEFAULT '';
ALTER TABLE sources ADD COLUMN lease_until INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN etag TEXT NOT NULL DEFAULT '';
ALTER TABLE sources ADD COLUMN modified TEXT NOT NULL DEFAULT '';
CREATE INDEX sources_due ON sources(enabled,next_run,lease_until);
CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1),retention_seconds INTEGER NOT NULL,concurrency INTEGER NOT NULL,timeout_seconds INTEGER NOT NULL);
INSERT INTO settings VALUES(1,7200,16,30);
CREATE TABLE artifacts(id TEXT PRIMARY KEY,hash TEXT NOT NULL,kind TEXT NOT NULL,size INTEGER NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL);
CREATE INDEX artifacts_expiry ON artifacts(expires);
CREATE TABLE memberships(source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,artifact_id TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,generation INTEGER NOT NULL,raw_hash TEXT NOT NULL,kind TEXT NOT NULL,size INTEGER NOT NULL,PRIMARY KEY(source_id,artifact_id));
CREATE INDEX memberships_artifact ON memberships(artifact_id);
CREATE TABLE responses(source_id TEXT PRIMARY KEY REFERENCES sources(id) ON DELETE CASCADE,hash TEXT NOT NULL,size INTEGER NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL);
CREATE INDEX responses_expiry ON responses(expires);
CREATE TABLE staged(source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,token TEXT NOT NULL,identity TEXT NOT NULL,hash TEXT NOT NULL,kind TEXT NOT NULL,size INTEGER NOT NULL,PRIMARY KEY(token,identity));
CREATE INDEX staged_hash ON staged(hash);
DROP TABLE admin; DROP TABLE sessions; DROP TABLE attempts;
UPDATE sources SET next_run=0,state=CASE WHEN enabled=1 THEN 'queued' ELSE 'paused' END;
PRAGMA user_version=2;`)
	if e != nil {
		return e
	}
	return tx.Commit()
}

type scanner interface{ Scan(...any) error }

const baseColumns = "id,name,url,display_url,min,max,unit,enabled,revision,created,updated,next_run"
const sourceColumns = baseColumns + ",state,error_code,last_fetch,last_success,http_status,duration_ms,fetch_count,duplicates,timeout_seconds,content_state,valid_count,invalid_count,unknown_count,received_count,response_bytes,error_streak,stored_count,suppressed_count,receipt_unique,receipt_new,receipt_at,refresh_reason"

func scanSource(row scanner) (Source, []byte, error) {
	var s Source
	var sealed []byte
	var created, updated, next int64
	e := row.Scan(&s.ID, &s.Name, &sealed, &s.DisplayURL, &s.Min, &s.Max, &s.Unit, &s.Enabled, &s.Revision, &created, &updated, &next, &s.State, &s.ErrorCode, &s.LastFetch, &s.LastSuccess, &s.HTTPStatus, &s.DurationMS, &s.FetchCount, &s.DuplicateCount, &s.TimeoutSeconds, &s.ContentState, &s.ValidCount, &s.InvalidCount, &s.UnknownCount, &s.ReceivedCount, &s.ResponseBytes, &s.ErrorStreak, &s.StoredCount, &s.SuppressedCount, &s.ReceiptUnique, &s.ReceiptNew, &s.ReceiptAt, &s.RefreshReason, &s.ConfigCount, &s.HasResponse, &s.DisabledCount)
	s.CreatedAt = time.Unix(created, 0)
	s.UpdatedAt = time.Unix(updated, 0)
	s.NextRunAt = time.Unix(0, next)
	return s, sealed, e
}

const sourceQuery = "SELECT " + sourceColumns + ",(SELECT count(*) FROM memberships m JOIN artifacts a ON a.id=m.artifact_id WHERE m.source_id=sources.id AND a.expires>?),EXISTS(SELECT 1 FROM responses r WHERE r.source_id=sources.id AND r.expires>?),(SELECT count(*) FROM memberships m JOIN artifacts a ON a.id=m.artifact_id JOIN config_controls c ON c.id=a.id WHERE m.source_id=sources.id AND c.action='disabled' AND min(a.expires,c.expires)>CAST(unixepoch('subsec')*1000 AS INTEGER)) FROM sources "

func (s *Store) List(ctx context.Context) ([]Source, error) { return s.list(ctx, "", 0, false) }
func (s *Store) ListPage(ctx context.Context, search string, page int) ([]Source, error) {
	return s.list(ctx, search, page, true)
}
func (s *Store) list(ctx context.Context, search string, page int, paged bool) ([]Source, error) {
	now := readStamp(ctx)
	args := []any{now, now}
	query := sourceQuery
	if search != "" {
		query += "WHERE name LIKE ? OR display_url LIKE ? "
		args = append(args, "%"+search+"%", "%"+search+"%")
	}
	query += "ORDER BY created DESC,id "
	if paged {
		if page < 0 {
			page = 0
		}
		query += "LIMIT 100 OFFSET ?"
		args = append(args, page*100)
	}
	rows, e := s.read(ctx).QueryContext(ctx, query, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Source{}
	for rows.Next() {
		v, _, e := scanSource(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *Store) Get(ctx context.Context, id string) (Source, error) {
	now := readStamp(ctx)
	v, sealed, e := scanSource(s.read(ctx).QueryRowContext(ctx, sourceQuery+"WHERE id=?", now, now, id))
	if errors.Is(e, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	if e != nil {
		return v, e
	}
	b, e := s.open(id, sealed)
	v.URL = string(b)
	return v, e
}
func (s *Store) Save(ctx context.Context, id string, revision int64, input SourceInput) (string, error) {
	creating := id == ""
	if input.Name == "" {
		input.Name = AutoName(input.URL)
	}
	display, e := validateSource(input)
	if e != nil {
		return "", e
	}
	now := time.Now()
	state := "queued"
	if !input.Enabled {
		state = "paused"
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	var replacedOwner bool
	if id == "" {
		id = randomToken()
		_, e = tx.ExecContext(ctx, "INSERT INTO sources ("+baseColumns+",url_hash,state) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", id, input.Name, s.seal(id, []byte(input.URL)), display, input.Min, input.Max, input.Unit, input.Enabled, 1, now.Unix(), now.Unix(), now.UnixNano(), s.digest("source-url", input.URL), state)
	} else {
		var oldHash string
		e = tx.QueryRowContext(ctx, "SELECT url_hash FROM sources WHERE id=? AND revision=?", id, revision).Scan(&oldHash)
		if errors.Is(e, sql.ErrNoRows) {
			return "", ErrConflict
		}
		if e != nil {
			return "", e
		}
		result, err := tx.ExecContext(ctx, "UPDATE sources SET name=?,url=?,url_hash=?,display_url=?,min=?,max=?,unit=?,enabled=?,revision=revision+1,updated=?,next_run=?,state=?,error_code='',lease_token='',lease_until=0 WHERE id=? AND revision=?", input.Name, s.seal(id, []byte(input.URL)), s.digest("source-url", input.URL), display, input.Min, input.Max, input.Unit, input.Enabled, now.Unix(), now.UnixNano(), state, id, revision)
		e = err
		if e == nil {
			n, _ := result.RowsAffected()
			if n != 1 {
				return "", ErrConflict
			}
		}
		if e == nil && oldHash != s.digest("source-url", input.URL) {
			replacedOwner = true
			if _, e = tx.ExecContext(ctx, "DELETE FROM memberships WHERE source_id=?", id); e != nil {
				return "", e
			}
			if _, e = tx.ExecContext(ctx, "DELETE FROM responses WHERE source_id=?", id); e != nil {
				return "", e
			}
			_, e = tx.ExecContext(ctx, "UPDATE sources SET etag='',modified='',last_fetch=0,last_success=0,http_status=0,duration_ms=0,duplicates=0,content_state='unknown',valid_count=0,invalid_count=0,unknown_count=0,received_count=0,response_bytes=0,error_streak=0,stored_count=0,suppressed_count=0,receipt_unique=-1,receipt_new=-1,receipt_at=0,refresh_reason='' WHERE id=?", id)
		}
	}
	if e == nil {
		_, e = tx.ExecContext(ctx, "UPDATE sources SET timeout_seconds=? WHERE id=?", input.TimeoutSeconds, id)
	}
	if e != nil {
		if strings.Contains(e.Error(), "UNIQUE constraint") {
			return "", ErrConflict
		}
		return "", e
	}

	// A new source has no memberships or owned proofs to invalidate. Running the
	// full conversion reconciliation for every imported empty source makes
	// bulk ingestion quadratic and can exhaust the request deadline. Edits still
	// reconcile atomically; the collector reconciles new data when it arrives.
	if !creating {
		if e = syncConversions(ctx, tx); e != nil {
			return "", e
		}
	}
	if replacedOwner {
		if e = forgetUnownedOrdinaryClocks(ctx, tx); e != nil {
			return "", e
		}
	}
	return id, tx.Commit()
}
func (s *Store) Delete(ctx context.Context, id string, revision int64) error {
	_, e := s.ManageSources(ctx, SourceBatch{Action: "delete", Items: []SourceSelection{{ID: id, Revision: revision}}})
	return e
}
func (s *Store) RunNow(ctx context.Context, id string) error {
	result, e := s.db.ExecContext(ctx, "UPDATE sources SET next_run=?,state=CASE WHEN lease_token='' THEN 'queued' ELSE state END WHERE id=? AND enabled=1", time.Now().UnixNano(), id)
	if e != nil {
		return e
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return ErrConflict
	}
	return nil
}
func (s *Store) Settings(ctx context.Context) (collect.Settings, error) {
	var v collect.Settings
	e := s.read(ctx).QueryRowContext(ctx, "SELECT retention_seconds,concurrency,timeout_seconds FROM settings WHERE id=1").Scan(&v.RetentionSeconds, &v.Concurrency, &v.TimeoutSeconds)
	return v, e
}

// DispatchSettings leaves the writer and the process-wide memory budget free
// when no source is due. Concurrent wakeups and lease changes are still checked
// by Claim and by the collection loop on each wake or tick.
func (s *Store) DispatchSettings(ctx context.Context, now time.Time, limit int) (collect.Settings, int, error) {
	var settings collect.Settings
	var due int
	err := s.read(ctx).QueryRowContext(ctx, `SELECT retention_seconds,concurrency,timeout_seconds,
		(SELECT count(*) FROM (SELECT 1 FROM sources WHERE enabled=1
		   AND next_run<=? AND (lease_token='' OR lease_until<=?) LIMIT ?))
		FROM settings WHERE id=1`, now.UnixNano(), now.UnixMilli(), limit).
		Scan(&settings.RetentionSeconds, &settings.Concurrency, &settings.TimeoutSeconds, &due)
	return settings, due, err
}

func (s *Store) SaveSettings(ctx context.Context, v collect.Settings) error {
	if v.RetentionSeconds <= 0 || v.Concurrency < 1 || v.TimeoutSeconds < 1 || v.RetentionSeconds > int64((1<<63-1)/int64(time.Second)) || v.TimeoutSeconds > int64((1<<63-1)/int64(time.Second))-210 {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	now := time.Now()
	if e = queueExpiredSources(ctx, tx, now); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM artifacts WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM responses WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM config_controls WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE config_controls SET expires=min(expires,created+?)", v.RetentionSeconds*1000); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE settings SET retention_seconds=?,concurrency=?,timeout_seconds=? WHERE id=1", v.RetentionSeconds, v.Concurrency, v.TimeoutSeconds); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE artifacts SET expires=min(expires,created+?)", v.RetentionSeconds*1000); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE responses SET expires=min(expires,created+?)", v.RetentionSeconds*1000); e != nil {
		return e
	}
	if e = expireNetworkIntake(ctx, tx, now.UnixMilli()); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) Recover(ctx context.Context) error {
	if _, e := s.db.ExecContext(ctx, "DELETE FROM staged"); e != nil {
		return e
	}
	_, e := s.db.ExecContext(ctx, "UPDATE sources SET lease_token='',lease_until=0,state=CASE WHEN enabled=1 THEN 'queued' ELSE 'paused' END,next_run=CASE WHEN enabled=1 AND lease_token!='' THEN 0 ELSE next_run END WHERE lease_token!=''")
	if e != nil {
		return e
	}
	return s.recoverInventory(ctx)
}
func (s *Store) Claim(ctx context.Context, now time.Time, limit int, lease time.Duration) ([]collect.Job, error) {
	// Dispatch leases are short and drive the collector liveness heartbeat.
	// Bulk staging and completion still use background admission.
	release, err := s.operations.acquire(ctx, true)
	if err != nil {
		return nil, err
	}
	defer release()

	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(ctx, "SELECT id,url,revision,min,max,unit,etag,modified,timeout_seconds,EXISTS(SELECT 1 FROM responses r WHERE r.source_id=sources.id AND r.expires>?),(stored_count>0 AND refresh_reason='' AND (SELECT count(*) FROM memberships m JOIN artifacts a ON a.id=m.artifact_id WHERE m.source_id=sources.id AND a.expires>?)>=stored_count),refresh_reason!='' FROM sources WHERE enabled=1 AND next_run<=? AND (lease_token='' OR lease_until<=?) ORDER BY next_run,id LIMIT ?", now.UnixMilli(), now.UnixMilli(), now.UnixNano(), now.UnixMilli(), limit)
	if e != nil {
		return nil, e
	}
	jobs := []collect.Job{}
	corrupt := []string{}
	for rows.Next() {
		var j collect.Job
		var sealed []byte
		var in SourceInput
		var response, items bool
		if e = rows.Scan(&j.ID, &sealed, &j.Revision, &in.Min, &in.Max, &in.Unit, &j.ETag, &j.Modified, &j.TimeoutSeconds, &response, &items, &j.Revalidate); e != nil {
			rows.Close()
			return nil, e
		}
		raw, err := s.open(j.ID, sealed)
		if err != nil {
			corrupt = append(corrupt, j.ID)
			continue
		}
		j.URL = string(raw)
		j.Min, j.Max, e = in.durations()
		if e != nil {
			corrupt = append(corrupt, j.ID)
			continue
		}
		j.Token = randomToken()
		if !response || !items {
			j.ETag = ""
			j.Modified = ""
		}
		jobs = append(jobs, j)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	for _, id := range corrupt {
		if _, e = tx.ExecContext(ctx, "UPDATE sources SET state='error',error_code='source_data_error',lease_token='',lease_until=0,last_fetch=?,error_streak=error_streak+1,next_run=? WHERE id=?", now.UnixMilli(), now.Add(time.Minute).UnixNano(), id); e != nil {
			return nil, e
		}
	}
	for _, j := range jobs {
		jobLease := lease
		if j.TimeoutSeconds > 0 {
			jobLease = collect.LeaseDuration(time.Duration(j.TimeoutSeconds) * time.Second)
		}
		if _, e = tx.ExecContext(ctx, "UPDATE sources SET lease_token=?,lease_until=?,state='fetching',error_code='' WHERE id=?", j.Token, now.Add(jobLease).UnixMilli(), j.ID); e != nil {
			return nil, e
		}
	}
	return jobs, tx.Commit()
}
func (s *Store) Complete(ctx context.Context, job collect.Job, result collect.Result, now time.Time) error {
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return err
	}
	defer release()

	next, e := schedule.Next(now, job.Min, job.Max)
	if e != nil {
		return e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var generation int64
	e = tx.QueryRowContext(ctx, "SELECT generation FROM sources WHERE id=? AND revision=? AND lease_token=? AND enabled=1", job.ID, job.Revision, job.Token).Scan(&generation)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrConflict
	}
	if e != nil {
		return e
	}
	var retention int64
	if e = tx.QueryRowContext(ctx, "SELECT retention_seconds FROM settings WHERE id=1").Scan(&retention); e != nil {
		return e
	}
	stamp := now.UnixMilli()
	expiry := stamp + retention*1000
	// An unchanged source cannot alter Conversion ownership unless expiry
	// housekeeping removes an owner. Record this before housekeeping; the
	// source receipt and worker lease updates below are not ownership changes.
	// Snapshot the source's raw/identity aliases before a successful
	// replacement. If any unrelated expiry changes occur, the full sync wins.
	if result.State == "updated" {
		if e = conversionAffected(ctx, tx, job.ID); e != nil {
			return e
		}
	}
	var beforeExpiryChanges int64
	if e = tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&beforeExpiryChanges); e != nil {
		return e
	}
	if e = queueExpiredSources(ctx, tx, now); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM artifacts WHERE expires<=?", stamp); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM responses WHERE expires<=?", stamp); e != nil {
		return e
	}
	var afterExpiryChanges int64
	if e = tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&afterExpiryChanges); e != nil {
		return e
	}
	if result.DiscardResponse {
		if _, e = tx.ExecContext(ctx, "DELETE FROM responses WHERE source_id=?", job.ID); e != nil {
			return e
		}
		result.Raw = blob.Ref{}
		result.ETag, result.Modified = "", ""
	} else if result.Raw.Hash != "" {
		_, e = tx.ExecContext(ctx, "INSERT INTO responses VALUES (?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET hash=excluded.hash,size=excluded.size,created=CASE WHEN responses.hash=excluded.hash THEN responses.created ELSE excluded.created END,expires=CASE WHEN responses.hash=excluded.hash THEN responses.expires ELSE excluded.expires END", job.ID, result.Raw.Hash, result.Raw.Size, stamp, expiry)
		if e != nil {
			return e
		}
	}
	seen := map[string]bool{}
	items := result.Items[:0]
	for _, item := range result.Items {
		if !seen[item.Identity] {
			seen[item.Identity] = true
			items = append(items, item)
		}
	}
	result.Items = items
	newCount := 0
	duplicates := max(0, result.Extracted-len(result.Items))
	suppressed := 0
	globallySuppressed := false
	var stagedCount int
	if result.Staged {
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM staged WHERE token=?", job.Token).Scan(&stagedCount); e != nil {
			return e
		}
	}
	if result.Staged && result.State == "updated" && stagedCount == 0 {
		result.State = "error"
		result.ErrorCode = "staging_expired"
	}
	if result.State == "updated" && (len(result.Items) > 0 || stagedCount > 0) {
		unique := len(result.Items)
		if result.Staged {
			unique = stagedCount
		}
		eligible, withhold, err := eligibleSourceItems(ctx, tx, result, job.Token, stamp)
		if err != nil {
			return err
		}
		globallySuppressed = withhold
		if !withhold {
			if err := recordResponseInputs(ctx, tx, job.ID, result, job.Token); err != nil {
				return err
			}
		}
		admission, err := sourceAdmission(ctx, tx, job.ID, eligible, result.Raw.Hash, now)
		if err != nil {
			return err
		}
		if !admission.Accept {
			if err := rememberHeldSource(ctx, tx, result, job, stamp); err != nil {
				return err
			}
			suppressed = unique - eligible
			result.State = "error"
			result.ErrorCode = "source_count_drop_pending"
			if retry := now.Add(admission.RetryAfter); retry.Before(next) {
				next = retry
			}
		}
	}
	if result.State == "updated" && (len(result.Items) > 0 || stagedCount > 0) {
		generation++
		if e = rememberNetworkWithdrawal(ctx, tx, result, job.ID, job.Token, stamp); e != nil {
			return e
		}
		if e = rememberReplacedEgress(ctx, tx, result, job.ID, job.Token, stamp); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "DELETE FROM memberships WHERE source_id=?", job.ID); e != nil {
			return e
		}
		for _, item := range result.Items {
			var manual bool
			if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM input_exclusions WHERE identity=? AND manual=1)", item.Identity).Scan(&manual); e != nil {
				return e
			}
			if manual {
				suppressed++
				globallySuppressed = true
				continue
			}
			if e = saveRepairs(ctx, tx, []collect.Item{item}); e != nil {
				return e
			}
			res, err := tx.ExecContext(ctx, "INSERT INTO artifacts(id,hash,kind,size,created,expires,quality) SELECT ?,?,?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM config_controls WHERE id=? AND action='deleted' AND expires>?) ON CONFLICT(id) DO NOTHING", item.Identity, item.Hash, item.Kind, item.Size, stamp, expiry, item.Quality, item.Identity, stamp)
			if err != nil {
				return err
			}
			inserted, _ := res.RowsAffected()
			newCount += int(inserted)
			if _, e = tx.ExecContext(ctx, "UPDATE artifacts SET quality=? WHERE id=? AND quality IS NOT ?", item.Quality, item.Identity, item.Quality); e != nil {
				return e
			}
			if inserted == 0 {
				var deleted bool
				if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM config_controls WHERE id=? AND action='deleted' AND expires>?)", item.Identity, stamp).Scan(&deleted); e != nil {
					return e
				}
				if deleted {
					suppressed++
				} else {
					duplicates++
				}
			}
			if _, e = tx.ExecContext(ctx, "INSERT INTO memberships SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM artifacts WHERE id=?)", job.ID, item.Identity, generation, item.Hash, item.Kind, item.Size, item.Identity); e != nil {
				return e
			}
		}
	}
	if result.State == "unchanged" {
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM responses WHERE source_id=? AND expires>? AND (SELECT count(*) FROM memberships m JOIN artifacts a ON a.id=m.artifact_id WHERE m.source_id=? AND a.expires>?) >= (SELECT max(1,stored_count) FROM sources WHERE id=?)", job.ID, stamp, job.ID, stamp, job.ID).Scan(&count); e != nil {
			return e
		}
		if count == 0 {
			result.State = "error"
			result.ErrorCode = "cache_missing"
			result.ETag = ""
			result.Modified = ""
		} else if e = refreshUnchangedEgress(ctx, tx, job.ID, stamp); e != nil {
			return e
		}
	}
	if result.State == "updated" && result.Staged && stagedCount > 0 {
		res, err := tx.ExecContext(ctx, "INSERT INTO artifacts(id,hash,kind,size,created,expires,quality) SELECT identity,hash,kind,size,?,?,quality FROM staged WHERE token=? AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=staged.identity AND c.action='deleted' AND c.expires>?) AND NOT EXISTS(SELECT 1 FROM input_exclusions t WHERE t.identity=staged.identity AND t.manual=1) ON CONFLICT(id) DO NOTHING", stamp, expiry, job.Token, stamp)
		if err != nil {
			return err
		}
		inserted, _ := res.RowsAffected()
		newCount += int(inserted)
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM staged t WHERE t.token=? AND (EXISTS(SELECT 1 FROM config_controls c WHERE c.id=t.identity AND c.action='deleted' AND c.expires>?) OR EXISTS(SELECT 1 FROM input_exclusions r WHERE r.identity=t.identity AND r.manual=1))", job.Token, stamp).Scan(&suppressed); e != nil {
			return e
		}
		duplicates = result.Extracted - int(inserted) - suppressed
		if _, e = tx.ExecContext(ctx, "UPDATE artifacts SET quality=(SELECT quality FROM staged WHERE token=? AND identity=artifacts.id) WHERE id IN (SELECT identity FROM staged WHERE token=?)", job.Token, job.Token); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "INSERT INTO memberships SELECT source_id,identity,?,hash,kind,size FROM staged WHERE token=? AND EXISTS(SELECT 1 FROM artifacts a WHERE a.id=staged.identity)", generation, job.Token); e != nil {
			return e
		}
	}
	if result.Staged && !globallySuppressed && result.State != "updated" {
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM staged t WHERE t.token=?
 AND (EXISTS(SELECT 1 FROM input_exclusions r WHERE r.identity=t.identity AND r.manual=1)
 OR EXISTS(SELECT 1 FROM egress_iran_guard g WHERE g.identity=t.identity)))`, job.Token).Scan(&globallySuppressed); e != nil {
			return e
		}
	}
	if globallySuppressed {
		if _, e = tx.ExecContext(ctx, "DELETE FROM responses WHERE source_id=?", job.ID); e != nil {
			return e
		}
	}
	// A successful HTTP/extraction stage is not evidence that a source owns output.
	// Deleted identities are intentionally suppressed, not ordinary duplicates.
	if result.State == "updated" || result.ContentState != "" {
		var stored int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM memberships m JOIN artifacts a ON a.id=m.artifact_id WHERE m.source_id=? AND a.expires>?", job.ID, stamp).Scan(&stored); e != nil {
			return e
		}
		if result.State == "updated" && stored == 0 && suppressed > 0 {
			result.State, result.ErrorCode = "filtered", "configs_deleted"
		}
		if _, e = tx.ExecContext(ctx, "UPDATE sources SET stored_count=?,suppressed_count=? WHERE id=?", stored, suppressed, job.ID); e != nil {
			return e
		}
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM staged WHERE token=?", job.Token); e != nil {
		return e
	}
	success := result.State == "updated" || result.State == "unchanged"
	if result.ContentState != "" {
		unique := len(result.Items)
		if result.Staged {
			unique = stagedCount
		}
		if !success && result.State != "filtered" {
			newCount = -1
		}
		if _, e = tx.ExecContext(ctx, "UPDATE sources SET receipt_unique=?,receipt_new=?,receipt_at=? WHERE id=?", unique, newCount, stamp, job.ID); e != nil {
			return e
		}
		receivedBytes := result.ReceivedBytes
		if receivedBytes == 0 {
			receivedBytes = result.Raw.Size
		}
		_, e = tx.ExecContext(ctx, "UPDATE sources SET content_state=?,valid_count=?,invalid_count=?,unknown_count=?,received_count=?,response_bytes=? WHERE id=?", result.ContentState, result.ValidCount, result.InvalidCount, result.UnknownCount, result.Extracted, receivedBytes, job.ID)
		if e != nil {
			return e
		}
	}
	if result.State == "updated" || result.State == "filtered" {
		if _, e = tx.ExecContext(ctx, "UPDATE sources SET refresh_reason='' WHERE id=?", job.ID); e != nil {
			return e
		}
	}
	if result.ErrorCode == "cache_missing" {
		if _, e = tx.ExecContext(ctx, "UPDATE sources SET refresh_reason='missing_inventory' WHERE id=?", job.ID); e != nil {
			return e
		}
	}
	// Validators authorize only a generation that was actually accepted. A failed
	// replacement must not turn the next request into a false unchanged success.
	if result.HTTPStatus >= 200 && result.HTTPStatus < 300 && result.State != "updated" && result.State != "filtered" {
		result.ETag = ""
		result.Modified = ""
		reason := "incomplete_response"
		if result.ErrorCode == "source_count_drop_pending" {
			reason = "source_count_drop_pending"
		}
		if _, e = tx.ExecContext(ctx, "UPDATE sources SET refresh_reason=? WHERE id=?", reason, job.ID); e != nil {
			return e
		}
	}
	next, e = sourceRefreshDeadline(ctx, tx, job.ID, now, next)
	if e != nil {
		return e
	}
	updateValidators := (result.HTTPStatus >= 200 && result.HTTPStatus < 300) || result.ErrorCode == "cache_missing" || result.DiscardResponse
	_, e = tx.ExecContext(ctx, "UPDATE sources SET state=?,error_code=?,last_fetch=?,last_success=CASE WHEN ? THEN ? ELSE last_success END,http_status=?,duration_ms=?,fetch_count=fetch_count+1,duplicates=?,generation=?,error_streak=CASE WHEN ? THEN 0 ELSE error_streak+1 END,lease_token='',lease_until=0,next_run=?,etag=CASE WHEN ? THEN ? ELSE etag END,modified=CASE WHEN ? THEN ? ELSE modified END WHERE id=? AND revision=? AND lease_token=?", result.State, result.ErrorCode, stamp, success, stamp, result.HTTPStatus, result.DurationMS, duplicates, generation, success || result.State == "filtered", next.UnixNano(), updateValidators, result.ETag, updateValidators, result.Modified, job.ID, job.Revision, job.Token)
	if e != nil {
		return e
	}
	// Failed, empty, invalid and unchanged responses retain the previous
	// memberships. A rejected updated response may, however, pin first
	// ownership through rememberHeldSource, so it must still reconcile.
	// Expiry housekeeping remains authoritative even on a failed fetch.
	noMembershipChange := result.State == "unchanged" || result.State == "empty" || result.State == "invalid" ||
		(result.State == "error" && result.ErrorCode != "source_count_drop_pending")
	if !noMembershipChange || afterExpiryChanges != beforeExpiryChanges {
		incremental := false
		if result.State == "updated" && afterExpiryChanges == beforeExpiryChanges {
			incremental, e = syncConversionAffected(ctx, tx, job.ID)
			if e != nil {
				return e
			}
		}
		if !incremental {
			if e = syncConversions(ctx, tx); e != nil {
				return e
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.notifyNetworkEntryReceipt(result.State, result.ErrorCode, newCount)
	return nil
}
func (s *Store) Expire(ctx context.Context, now time.Time) error {
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return err
	}
	defer release()

	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = expireNetworkIntake(ctx, tx, now.UnixMilli()); e != nil {
		return e
	}
	// The ordinary ownership view depends on expiry mutations, not on a
	// five-second timer. Avoid rebuilding thousands of jobs when the expiry
	// transaction changed no rows. total_changes includes trigger cascades.
	var beforeChanges int64
	if e = tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&beforeChanges); e != nil {
		return e
	}
	retiredEvents, e := s.expireEgress(ctx, tx, now.UnixMilli())
	if e != nil {
		return e
	}
	if e = queueExpiredSources(ctx, tx, now); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM config_controls WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM artifacts WHERE expires<=? OR NOT EXISTS(SELECT 1 FROM memberships m WHERE m.artifact_id=artifacts.id)", now.UnixMilli()); e != nil {
		return e
	}
	var afterChanges int64
	if e = tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&afterChanges); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM staged WHERE NOT EXISTS(SELECT 1 FROM sources s WHERE s.id=staged.source_id AND s.lease_token=staged.token AND s.lease_until>?)", now.UnixMilli()); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM responses WHERE expires<=?", now.UnixMilli()); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM repairs WHERE NOT ("+repairReferences+")"); e != nil {
		return e
	}
	// Removing audit history alone cannot change ordinary conversion ownership.
	// RowsAffected counts direct event deletions only; trigger writes remain in the delta.
	if afterChanges-beforeChanges != retiredEvents {
		if e = syncConversions(ctx, tx); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func (s *Store) Referenced(ctx context.Context, hash string) (bool, error) {
	check := func(db *sql.DB) (bool, error) {
		var used bool
		err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM egress_jobs WHERE hash=? AND state!='DELETED' UNION ALL SELECT 1 FROM egress_jobs WHERE candidate_hash=? AND state!='DELETED' UNION ALL SELECT 1 FROM memberships WHERE raw_hash=? UNION ALL SELECT 1 FROM responses WHERE hash=? UNION ALL SELECT 1 FROM staged WHERE hash=? UNION ALL SELECT 1 FROM repairs WHERE candidate_hash=? AND ("+repairReferences+") UNION ALL SELECT 1 FROM conversion_results WHERE candidate_hash=? UNION ALL SELECT 1 FROM template_preparations WHERE candidate_hash=? UNION ALL SELECT 1 FROM conversion_receipts WHERE candidate_hash=? AND valid_until>CAST(unixepoch('subsec')*1000 AS INTEGER)"+networkIntakePins+")", hash, hash, hash, hash, hash, hash, hash, hash, hash, hash).Scan(&used)
		return used, err
	}
	// A positive committed reference is sufficient to retain a blob. A WAL
	// reader cannot see an in-flight publisher, so only the serialized writer
	// may authorize a negative result while Sweep still holds the pin lock.
	if reader := s.workerReader(); reader != s.db {
		if used, err := check(reader); err != nil || used {
			return used, err
		}
	}
	return check(s.db)
}

type Artifact struct {
	ID       string `json:"id"`
	Hash     string `json:"hash"`
	Kind     string `json:"kind"`
	Size     int64  `json:"size"`
	Created  int64  `json:"created"`
	Expires  int64  `json:"expires"`
	Sources  int    `json:"sources"`
	Disabled bool   `json:"disabled"`
	Quality  string `json:"quality"`
}

const inputOutputGate = " AND m.raw_hash NOT IN (SELECT hash FROM input_blocked) AND a.id NOT IN (SELECT identity FROM input_blocked_identities) "

const representativeJoin = " FROM artifacts a JOIN memberships m ON m.artifact_id=a.id AND m.source_id=(SELECT min(m2.source_id) FROM memberships m2 WHERE m2.artifact_id=a.id) "

func (s *Store) Outputs(ctx context.Context, kind string, page int, all bool) ([]Artifact, error) {
	return s.OutputsFiltered(ctx, kind, "", page, all)
}
func (s *Store) OutputsFiltered(ctx context.Context, kind, repairStatus string, page int, all bool) ([]Artifact, error) {
	args := []any{readStamp(ctx)}
	query := "SELECT a.id,m.raw_hash,m.kind,m.size,a.created,a.expires,(SELECT count(*) FROM memberships m3 WHERE m3.artifact_id=a.id),EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.action='disabled' AND c.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)),a.quality" + representativeJoin + "WHERE a.expires>?" + inputOutputGate
	if kind != "" {
		query += " AND m.kind=?"
		args = append(args, kind)
	}
	if repairStatus != "" {
		query += " AND EXISTS(SELECT 1 FROM repairs r WHERE r.raw_hash=m.raw_hash AND r.status=?)"
		args = append(args, repairStatus)
	}
	query += " ORDER BY a.created DESC,a.id"
	if !all {
		if page < 0 {
			page = 0
		}
		query += " LIMIT 100 OFFSET ?"
		args = append(args, page*100)
	}
	rows, e := s.read(ctx).QueryContext(ctx, query, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Artifact{}
	for rows.Next() {
		var a Artifact
		if e = rows.Scan(&a.ID, &a.Hash, &a.Kind, &a.Size, &a.Created, &a.Expires, &a.Sources, &a.Disabled, &a.Quality); e != nil {
			return nil, e
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
func (s *Store) Output(ctx context.Context, id string) (Artifact, error) {
	var a Artifact
	e := s.read(ctx).QueryRowContext(ctx, "SELECT a.id,m.raw_hash,m.kind,m.size,a.created,a.expires,EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.action='disabled' AND c.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)),a.quality"+representativeJoin+"WHERE a.id=? AND a.expires>?"+inputOutputGate, id, readStamp(ctx)).Scan(&a.ID, &a.Hash, &a.Kind, &a.Size, &a.Created, &a.Expires, &a.Disabled, &a.Quality)
	if errors.Is(e, sql.ErrNoRows) {
		e = ErrNotFound
	}
	return a, e
}
func (s *Store) Response(ctx context.Context, id string) (blob.Ref, error) {
	var ref blob.Ref
	e := s.read(ctx).QueryRowContext(ctx, "SELECT hash,size FROM responses WHERE source_id=? AND expires>? AND NOT EXISTS(SELECT 1 FROM memberships m WHERE m.source_id=responses.source_id AND (m.raw_hash IN (SELECT hash FROM input_blocked) OR m.artifact_id IN (SELECT identity FROM input_blocked_identities)))", id, readStamp(ctx)).Scan(&ref.Hash, &ref.Size)
	if errors.Is(e, sql.ErrNoRows) {
		e = ErrNotFound
	}
	return ref, e
}

type Stats struct {
	Sources         int   `json:"sources"`
	Enabled         int   `json:"enabled"`
	Fetching        int   `json:"fetching"`
	Errors          int   `json:"errors"`
	Configs         int   `json:"configs"`
	Bytes           int64 `json:"bytes"`
	GivingConfigs   int   `json:"giving_configs"`
	EmptySources    int   `json:"empty_sources"`
	InvalidSources  int   `json:"invalid_sources"`
	DisabledConfigs int   `json:"disabled_configs"`
}

type headerStats struct {
	Sources  int `json:"sources"`
	Fetching int `json:"fetching"`
	Configs  int `json:"configs"`
}

// The common page header needs one count per owned, unexpired identity.
// Ownership is enough here even when several sources supply different bytes.
func (s *Store) headerStats(ctx context.Context) (headerStats, error) {
	var v headerStats
	err := s.read(ctx).QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE state='fetching'),
		(SELECT count(*) FROM artifacts a WHERE a.expires>? AND EXISTS (
			SELECT 1 FROM memberships m WHERE m.artifact_id=a.id
		)) FROM sources`, readStamp(ctx)).Scan(&v.Sources, &v.Fetching, &v.Configs)
	return v, err
}

func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var v Stats
	now := readStamp(ctx)
	q := s.read(ctx)
	var enabledSources int
	e := q.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(enabled),0),
		count(*) FILTER (WHERE state='fetching'),
		count(*) FILTER (WHERE state IN ('error','invalid')),
		count(*) FILTER (WHERE enabled=1 AND EXISTS (
			SELECT 1 FROM memberships m JOIN artifacts a ON a.id=m.artifact_id
			WHERE m.source_id=sources.id AND a.expires>?
		)),count(*) FILTER (WHERE enabled=1),
		count(*) FILTER (WHERE content_state IN ('invalid','partial','unrecognized','error_response'))
		FROM sources`, now).Scan(&v.Sources, &v.Enabled, &v.Fetching, &v.Errors, &v.GivingConfigs, &enabledSources, &v.InvalidSources)
	if e != nil {
		return v, e
	}
	v.EmptySources = enabledSources - v.GivingConfigs

	// SQLite takes the bare size from the row that supplied the single MIN.
	// The (source_id, artifact_id) key makes that representative unique.
	e = q.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(size),0) FROM (
		SELECT m.size,min(m.source_id) FROM memberships m JOIN artifacts a ON a.id=m.artifact_id
		WHERE a.expires>? GROUP BY m.artifact_id
	)`, now).Scan(&v.Configs, &v.Bytes)
	if e == nil {
		e = q.QueryRowContext(ctx, "SELECT count(*) FROM config_controls c JOIN artifacts a ON a.id=c.id WHERE c.action='disabled' AND c.expires>? AND a.expires>?", now, now).Scan(&v.DisabledConfigs)
	}
	return v, e
}

func (s *Store) NewEngine() *collect.Engine {
	return collect.NewEngine(s, s.vault, collect.HTTPDriver{})
}

func (s *Store) Stage(ctx context.Context, job collect.Job, item collect.Item) (bool, error) {
	n, err := s.StageBatch(ctx, job, []collect.Item{item})
	return n == 1, err
}
func (s *Store) StageBatch(ctx context.Context, job collect.Job, items []collect.Item) (int, error) {
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return 0, err
	}
	defer release()

	if len(items) > 32 {
		return 0, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	var valid bool
	e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sources WHERE id=? AND revision=? AND lease_token=? AND enabled=1)", job.ID, job.Revision, job.Token).Scan(&valid)
	if e != nil {
		return 0, e
	}
	if !valid {
		return 0, ErrConflict
	}
	if len(items) == 0 {
		return 0, tx.Commit()
	}
	// Keep input order: the first representation of an identity wins and each
	// distinct raw representation still receives its individual repair report.
	args := make([]any, 0, 7*len(items))
	for _, item := range items {
		args = append(args, job.ID, job.Token, item.Identity, item.Hash, item.Kind, item.Size, item.Quality)
	}
	values := strings.TrimSuffix(strings.Repeat("(?,?,?,?,?,?,?),", len(items)), ",")
	result, e := tx.ExecContext(ctx, `INSERT INTO staged(source_id,token,identity,hash,kind,size,quality) VALUES `+values+` ON CONFLICT(token,identity) DO NOTHING`, args...)
	if e != nil {
		return 0, e
	}
	added, e := result.RowsAffected()
	if e != nil {
		return 0, e
	}
	if e = saveRepairs(ctx, tx, items); e != nil {
		return 0, e
	}
	if e = tx.Commit(); e != nil {
		return 0, e
	}
	return int(added), nil
}

func (s *Store) WalkOutputs(ctx context.Context, visit func(Artifact) error) error {
	return walkOutputs(ctx, s.read(ctx), visit)
}
func walkOutputs(ctx context.Context, q databaseQuery, visit func(Artifact) error) error {
	rows, e := q.QueryContext(ctx, "SELECT a.id,m.raw_hash,m.kind,m.size,a.created,a.expires"+representativeJoin+"WHERE a.expires>?"+inputOutputGate+" AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.action='disabled' AND c.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)) ORDER BY a.created DESC,a.id", time.Now().UnixMilli())
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var a Artifact
		if e = rows.Scan(&a.ID, &a.Hash, &a.Kind, &a.Size, &a.Created, &a.Expires); e != nil {
			return e
		}
		if e = visit(a); e != nil {
			return e
		}
	}
	return rows.Err()
}

// Abandon releases only a known undelivered claim. An old revision/token cannot
// revoke a replacement worker or mutate retained source data.
func (s *Store) Abandon(ctx context.Context, j collect.Job) error {
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return err
	}
	defer release()

	_, e := s.db.ExecContext(ctx, `UPDATE sources SET lease_token='',lease_until=0,state='queued',next_run=0 WHERE id=? AND revision=? AND lease_token=? AND enabled=1`, j.ID, j.Revision, j.Token)
	return e
}
