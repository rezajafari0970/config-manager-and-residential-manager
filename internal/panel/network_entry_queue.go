package panel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"sync"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

const networkEntryBatch = 32
const networkEntryWorkers = 8
const incompleteNetworkMetadata = "('dns_unresolved','lookup_unavailable','feed_unavailable','lookup_incomplete')"
const permanentEntryResult int64 = 253402300799000

// The collector's canonical identity ignores display-only aliases and retains
// credentials and transport settings. Only the derived transport endpoints
// are sealed here. A withdrawn artifact's endpoint list follows its retention.
func (s *Store) ensureNetworkEntrySchema() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`CREATE TABLE IF NOT EXISTS network_entry_profiles(
 identity TEXT PRIMARY KEY,
 last_raw TEXT NOT NULL DEFAULT '', endpoints BLOB, literal_ipv6 INTEGER, parsed INTEGER NOT NULL DEFAULT 0,
 datacenter TEXT NOT NULL DEFAULT '',cdn TEXT NOT NULL DEFAULT '',reason TEXT NOT NULL DEFAULT '',
 evidence TEXT NOT NULL DEFAULT '[]',checked INTEGER NOT NULL DEFAULT 0,expires INTEGER NOT NULL DEFAULT 0,
 next_run INTEGER NOT NULL DEFAULT 0,token TEXT NOT NULL DEFAULT '',lease_until INTEGER NOT NULL DEFAULT 0
 ) WITHOUT ROWID;` + networkIntakeDDL + networkEntryOwnerDDL + networkFirstDDL)
	if err != nil {
		return err
	}
	return tx.Commit()
}

const networkEntryOwners = ` FROM memberships m JOIN sources s ON s.id=m.source_id AND s.enabled=1
 JOIN artifacts a ON a.id=m.artifact_id AND a.expires>?1 `
const networkEntryActiveControls = `NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.expires>?1)
 AND NOT EXISTS(SELECT 1 FROM egress_iran_guard g WHERE g.identity=a.id)`

// Scope both raw and identity vetoes to the extracted page or inventory,
// including every historical egress owner alias of those identities.
const networkEntryScopedExclusions = `ident(id) AS MATERIALIZED (SELECT DISTINCT identity FROM network_targets),
relevant(hash) AS MATERIALIZED (
 SELECT raw_hash FROM network_targets
 UNION SELECT o.hash FROM ident x CROSS JOIN egress_owners o ON o.identity=x.id
),` + conversionScopedExclusions

const networkTargetAllowed = `d.raw_hash NOT IN (SELECT hash FROM blocked) AND d.identity NOT IN (SELECT id FROM blocked_id)`

type networkEntryProgress struct {
	Total                  int `json:"total"`
	Eligible               int `json:"eligible"`
	Excluded               int `json:"excluded"`
	Pending                int `json:"pending"`
	Assessed               int `json:"assessed"`
	Unsupported            int `json:"unsupported"`
	MetadataPending        int `json:"metadata_pending"`
	RecentFirstAssessments int `json:"recent_first_assessments"`
	RetainedPending        int `json:"retained_pending"`
	RetainedAssessed       int `json:"retained_assessed"`
}

func networkIngressCoverage(ctx context.Context, q readQuerier) (networkEntryProgress, error) {
	var p networkEntryProgress
	stamp := readStamp(ctx)
	vetoes, err := networkCoverageExclusions(ctx, q, stamp)
	if err != nil {
		return p, err
	}
	err = q.QueryRowContext(ctx, vetoes+`,
 members AS MATERIALIZED (
 SELECT a.id, max(CASE WHEN `+networkEntryActiveControls+` AND m.raw_hash NOT IN (SELECT hash FROM blocked)
 AND a.id NOT IN (SELECT id FROM blocked_id) THEN 1 ELSE 0 END) AS eligible`+
		networkEntryOwners+` GROUP BY a.id), detached AS MATERIALIZED (
 SELECT DISTINCT i.identity FROM network_entry_intake i
 JOIN sources s ON s.id=i.source_id AND s.enabled=1
 WHERE i.expires>?1 AND `+networkIntakeReadControls+` AND i.raw_hash NOT IN (SELECT hash FROM blocked) AND i.identity NOT IN (SELECT id FROM blocked_id)
 AND NOT EXISTS(SELECT 1 FROM members WHERE members.id=i.identity AND members.eligible)), detached_first AS (
 SELECT coalesce(f.first_assessed,(SELECT p.parsed FROM network_entry_profiles p WHERE p.identity=d.identity),0) AS first_assessed
 FROM detached d LEFT JOIN network_entry_first_assessments f ON f.fingerprint=unhex(d.identity)), current_entries AS (
 SELECT m.eligible,coalesce(f.first_assessed,p.parsed,0) AS first_assessed,p.parsed,p.reason,p.checked,p.expires
 FROM members m LEFT JOIN network_entry_profiles p ON p.identity=m.id
 LEFT JOIN network_entry_first_assessments f ON f.fingerprint=unhex(m.id))
 SELECT count(*),coalesce(sum(eligible),0),
 count(*) FILTER(WHERE eligible AND first_assessed>0),
 count(*) FILTER(WHERE eligible AND parsed>0 AND reason='endpoint_unresolved'),
 count(*) FILTER(WHERE eligible AND first_assessed>0 AND (coalesce(parsed,0)=0 OR
  (reason!='endpoint_unresolved' AND (checked=0 OR expires<=?1 OR reason IN `+incompleteNetworkMetadata+`))))
  , (SELECT count(*) FROM detached_first WHERE first_assessed=0), (SELECT count(*) FROM detached_first WHERE first_assessed>0),
 count(*) FILTER(WHERE eligible AND first_assessed>?2 AND first_assessed<=?1)
 + (SELECT count(*) FROM detached_first WHERE first_assessed>?2 AND first_assessed<=?1)
 FROM current_entries`, stamp, stamp-(5*time.Minute).Milliseconds()).Scan(&p.Total, &p.Eligible, &p.Assessed, &p.Unsupported, &p.MetadataPending, &p.RetainedPending, &p.RetainedAssessed, &p.RecentFirstAssessments)
	p.Excluded = p.Total - p.Eligible
	p.Pending = p.Eligible - p.Assessed
	return p, err
}

type networkEntryJob struct {
	identity, hash, token string
	endpoints             []byte
}

// Pick canonical identities on a WAL reader. Only the small due page is then
// fenced by a writer. This avoids holding the writer while enumerating links.
func (s *Store) claimNetworkEntries(ctx context.Context, now time.Time, limit int) ([]networkEntryJob, error) {
	if limit < 1 || limit > networkEntryBatch {
		return nil, errors.New("invalid datacenter ingress page size")
	}
	stamp := now.UnixMilli()
	rows, err := s.workerReader().QueryContext(ctx, `WITH network_targets(identity,raw_hash,created) AS MATERIALIZED (
 SELECT a.id AS identity,m.raw_hash,a.created`+networkEntryOwners+` LEFT JOIN network_entry_profiles p ON p.identity=a.id
 WHERE `+networkEntryActiveControls+` AND (coalesce(p.next_run,0)<=?1 OR (p.checked>0 AND p.checked<`+networkExitReset+`)) AND coalesce(p.lease_until,0)<=?1
 UNION ALL SELECT i.identity,i.raw_hash,i.created FROM network_entry_intake i JOIN sources s ON s.id=i.source_id AND s.enabled=1
 LEFT JOIN network_entry_profiles p ON p.identity=i.identity
 WHERE i.expires>?1 AND (coalesce(p.checked,0)=0 OR (p.reason IN `+incompleteNetworkMetadata+` AND p.next_run<=?1))
 AND coalesce(p.lease_until,0)<=?1 AND `+networkIntakeControls+`),`+networkEntryScopedExclusions+`
 SELECT d.identity,coalesce(min(CASE WHEN d.raw_hash>p.last_raw THEN d.raw_hash END),min(d.raw_hash))
 FROM network_targets d LEFT JOIN network_entry_profiles p ON p.identity=d.identity
 WHERE `+networkTargetAllowed+` GROUP BY d.identity
 ORDER BY min(coalesce(p.next_run,d.created)),d.identity LIMIT ?2`, stamp, limit)
	if err != nil {
		return nil, err
	}
	selected := make([][2]string, 0, limit)
	for rows.Next() {
		var pair [2]string
		if err = rows.Scan(&pair[0], &pair[1]); err != nil {
			rows.Close()
			return nil, err
		}
		selected = append(selected, pair)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(selected) == 0 {
		return nil, err
	}
	batch, err := json.Marshal(selected)
	if err != nil {
		return nil, err
	}
	token := randomToken()
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return nil, err
	}
	defer release()
	stamp = time.Now().UnixMilli()
	// RETURNING captures only successful compare-and-set claims, even when two
	// instances selected the same page or ownership changed during admission.
	rows, err = s.db.QueryContext(ctx, `WITH target(id,hash) AS MATERIALIZED(
 SELECT j.value->>0,j.value->>1 FROM json_each(?2) j),`+networkAssessmentExclusions+`
 INSERT INTO network_entry_profiles(identity,last_raw,token,lease_until)
 SELECT t.id,t.hash,?3,?4 FROM target t WHERE `+networkAssessmentAllowed+`
 ON CONFLICT(identity) DO UPDATE SET last_raw=excluded.last_raw,token=excluded.token,lease_until=excluded.lease_until
 WHERE (network_entry_profiles.next_run<=?1 OR (network_entry_profiles.checked>0 AND network_entry_profiles.checked<`+networkExitReset+`)) AND network_entry_profiles.lease_until<=?1
 RETURNING identity,last_raw,endpoints`, stamp, string(batch), token, stamp+int64(3*time.Minute/time.Millisecond))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	jobs := make([]networkEntryJob, 0, len(selected))
	for rows.Next() {
		j := networkEntryJob{token: token}
		if err = rows.Scan(&j.identity, &j.hash, &j.endpoints); err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	return jobs, rows.Err()
}

func (s *Store) readNetworkEntryEndpoints(ctx context.Context, job networkEntryJob) ([]string, bool, error) {
	if len(job.endpoints) > 0 {
		b, err := s.open("network-entry/"+job.identity, job.endpoints)
		var hosts []string
		if err == nil && json.Unmarshal(b, &hosts) == nil {
			return hosts, true, nil
		}
		// A damaged cache is reproducible from the verified original.
	}
	body, err := s.openExportBlob(job.hash)
	if err != nil {
		return nil, false, err
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, repair.MaxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > repair.MaxBytes {
		return nil, false, errors.New("oversized ingress blob")
	}
	if repair.Digest(b) != job.hash {
		return nil, false, errors.New("ingress blob integrity")
	}
	hosts, literal := networkclass.ConfiguredEndpoints(b)
	data, err := json.Marshal(hosts)
	if err != nil {
		return nil, false, err
	}
	sealed := s.seal("network-entry/"+job.identity, data)
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return nil, false, err
	}
	defer release()
	// Fence and persist the extraction before making potentially slow metadata
	// requests. A restarted worker resumes from these hosts.
	res, err := s.db.ExecContext(ctx, `UPDATE network_entry_profiles SET endpoints=?, literal_ipv6=?,
 parsed=CASE WHEN parsed=0 THEN ? ELSE parsed END
 WHERE identity=? AND token=? AND last_raw=? AND lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) AND `+networkEntryMayAssess("?4", "?6"), sealed, literal, time.Now().UnixMilli(), job.identity, job.token, job.hash)
	if err != nil {
		return nil, false, err
	}
	count, err := res.RowsAffected()
	return hosts, count == 1, err
}

func (s *Store) completeNetworkEntry(ctx context.Context, j networkEntryJob, hosts []string, r networkclass.Result) error {
	ev, err := json.Marshal(r.Evidence)
	if err != nil {
		return err
	}
	next := max(time.Now().Add(time.Second).UnixMilli(), r.Expires)
	if len(hosts) == 0 {
		r.Reason = "endpoint_unresolved"
		r.Expires = permanentEntryResult
		next = permanentEntryResult
	}
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	_, err = s.db.ExecContext(ctx, `UPDATE network_entry_profiles SET datacenter=?,cdn=?,reason=?,evidence=?,checked=?,expires=?,next_run=?,token='',lease_until=0
 WHERE identity=? AND token=? AND last_raw=? AND lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) AND `+networkEntryMayAssess("?8", "?10"), r.Datacenter, r.CDN, r.Reason, string(ev), r.Checked, r.Expires, next, j.identity, j.token, j.hash)
	return err
}

func (s *Store) runNetworkEntry(ctx context.Context, c *networkclass.Classifier, j networkEntryJob) error {
	var current bool
	err := s.workerReader().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM network_entry_profiles p WHERE identity=? AND token=? AND last_raw=?
 AND lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) AND `+networkEntryMayAssess("?1", "?3")+`)`, j.identity, j.token, j.hash).Scan(&current)
	if err != nil || !current {
		return err
	}
	hosts, current, err := s.readNetworkEntryEndpoints(ctx, j)
	if err != nil || !current {
		return err
	} // Lease recovery rotates through the remaining raw aliases.
	lookup, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	result := c.ClassifyEndpoints(lookup, hosts)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return s.completeNetworkEntry(ctx, j, hosts, result)
}

// Called after the collector commits. Keep only a wake hint; the durable
// intake and fenced identity remain the source of truth for all workers.
func (s *Store) notifyNetworkEntryReceipt(state, code string, added int) {
	if (state != "updated" || added <= 0) && code != "source_count_drop_pending" {
		return
	}
	select {
	case s.networkEntryWake <- struct{}{}:
	default:
	}
}

// Release only leases interrupted in this runner. Completed receipts and jobs
// reclaimed with a different token are untouched. A hard crash still uses
// the durable lease deadline.
func (s *Store) releaseInterruptedNetworkEntries(jobs []networkEntryJob) error {
	if len(jobs) == 0 {
		return nil
	}
	pairs := make([][2]string, 0, len(jobs))
	for _, j := range jobs {
		pairs = append(pairs, [2]string{j.identity, j.token})
	}
	data, err := json.Marshal(pairs)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	_, err = s.db.ExecContext(ctx, `UPDATE network_entry_profiles SET token='',lease_until=0
 WHERE (identity,token) IN (SELECT value->>0,value->>1 FROM json_each(?))`, string(data))
	return err
}

func (s *Store) runNetworkEntryQueue(ctx context.Context, c *networkclass.Classifier) {
	jobs := make(chan networkEntryJob)
	interrupted := make(chan networkEntryJob, networkEntryWorkers)
	var unsent []networkEntryJob
	var wg, inflight sync.WaitGroup
	var pressure entryPressureGate
	for i := 0; i < networkEntryWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if err := s.runNetworkEntry(ctx, c, j); err != nil && ctx.Err() == nil {
					log.Print("datacenter ingress assessment will retry")
				}
				inflight.Done()
				if ctx.Err() != nil {
					interrupted <- j
					return
				}
			}
		}()
	}
	defer func() {
		close(jobs)
		wg.Wait()
		close(interrupted)
		for j := range interrupted {
			unsent = append(unsent, j)
		}
		if err := s.releaseInterruptedNetworkEntries(unsent); err != nil {
			log.Print("interrupted datacenter ingress claims will recover on lease expiry")
		}
	}()
	for ctx.Err() == nil {
		limit := pressure.next(ctx, s, inflight.Wait, observeEntryIO)
		if limit == 0 {
			return
		}
		// Consume older notices before reading. An arrival committed during the
		// claim then remains visible to the wait below. The timer also recovers
		// notices lost on restart and picks up due metadata-only work.
		select {
		case <-s.networkEntryWake:
		default:
		}
		items, err := s.claimNetworkEntries(ctx, time.Now(), limit)
		if err != nil && ctx.Err() == nil {
			log.Print("datacenter ingress queue will retry")
		}
		for i, j := range items {
			inflight.Add(1)
			select {
			case <-ctx.Done():
				inflight.Done()
				unsent = items[i:]
				return
			case jobs <- j:
			}
		}
		if len(items) == networkEntryBatch {
			continue
		}
		timer := time.NewTimer(4 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.networkEntryWake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// Prefix maintenance performs external provider I/O independently of the
// bounded config queue. A slow or unreachable feed cannot stall ingestion.
func (s *Store) runNetworkMaintenance(ctx context.Context, c *networkclass.Classifier) {
	lastCleanup := time.Time{}
	var inventoryGeneration string
	for s.backgroundIO.wait(ctx, 10*time.Second) {
		c.Refresh(ctx)
		if current, err := s.reconcileInventory(ctx, c, inventoryGeneration); err != nil {
			if ctx.Err() == nil {
				log.Print("datacenter inventory receipt reconciliation will retry")
			}
		} else {
			inventoryGeneration = current
		}
		if time.Since(lastCleanup) > time.Hour {
			release, err := s.operations.acquire(ctx, false)
			if err == nil {
				cutoff := time.Now().Add(-24 * time.Hour).UnixMilli()
				_, _ = s.db.ExecContext(ctx, `DELETE FROM network_cache WHERE expires<? AND key NOT LIKE 'feed/%'`, cutoff)
				_, _ = s.db.ExecContext(ctx, `DELETE FROM network_classifications WHERE checked<? AND raw_hash NOT IN (SELECT raw_hash FROM memberships)`, cutoff)
				release()
			}
			lastCleanup = time.Now()
		}
		timer := time.NewTimer(time.Minute)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
