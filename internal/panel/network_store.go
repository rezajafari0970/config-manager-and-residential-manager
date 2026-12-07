package panel

import (
	"context"
	"encoding/json"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
	"slices"
	"strings"
	"sync"
	"time"
)

func (s *Store) migrateV42() error {
	var v int
	if e := s.db.QueryRow("PRAGMA user_version").Scan(&v); e != nil {
		return e
	}
	if v >= 42 {
		return nil
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	_, e = tx.Exec(`CREATE TABLE IF NOT EXISTS network_classifications(raw_hash TEXT PRIMARY KEY,datacenter TEXT NOT NULL,cdn TEXT NOT NULL,reason TEXT NOT NULL,evidence TEXT NOT NULL,checked INTEGER NOT NULL,expires INTEGER NOT NULL,next_run INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS network_due ON network_classifications(next_run);
 CREATE TABLE IF NOT EXISTS network_cache(key TEXT PRIMARY KEY,data BLOB,expires INTEGER NOT NULL,refresh INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS network_rotation_state(scope TEXT PRIMARY KEY,cycle INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS network_rotation_queue(scope TEXT NOT NULL REFERENCES network_rotation_state(scope) ON DELETE CASCADE,position INTEGER NOT NULL,candidate_hash TEXT NOT NULL,PRIMARY KEY(scope,position),UNIQUE(scope,candidate_hash));
 PRAGMA user_version=42;`)
	if e != nil {
		return e
	}
	return tx.Commit()
}

type networkCache struct{ s *Store }

func (c networkCache) Get(ctx context.Context, key string) (networkclass.Record, error) {
	var r networkclass.Record
	e := c.s.reader().QueryRowContext(ctx, "SELECT data,expires,refresh FROM network_cache WHERE key=?", key).Scan(&r.Data, &r.Expires, &r.Refresh)
	return r, e
}
func (c networkCache) Put(ctx context.Context, key string, r networkclass.Record) error {
	release, e := c.s.operations.acquire(ctx, false)
	if e != nil {
		return e
	}
	defer release()
	const save = "INSERT INTO network_cache VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET data=excluded.data,expires=excluded.expires,refresh=excluded.refresh"
	if !strings.HasPrefix(key, "feed/v2/") && key != "feed/cloudflare-egress" {
		_, e = c.s.db.ExecContext(ctx, save, key, []byte(r.Data), r.Expires, r.Refresh)
		return e
	}
	tx, e := c.s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	// A correction with the same observation time and byte length still
	// changes the generation. Store the revision in the same commit.
	if _, e = tx.ExecContext(ctx, `INSERT INTO metadata(key,value)
 SELECT 'network-inventory-revision',1 WHERE NOT EXISTS(SELECT 1 FROM network_cache WHERE key=? AND data IS ?)
 ON CONFLICT(key) DO UPDATE SET value=CAST(metadata.value AS INTEGER)+1`, key, []byte(r.Data)); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, save, key, []byte(r.Data), r.Expires, r.Refresh); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) saveNetwork(ctx context.Context, hash string, r networkclass.Result) error {
	b, _ := json.Marshal(r.Evidence)
	release, e := s.operations.acquire(ctx, false)
	if e != nil {
		return e
	}
	defer release()
	_, e = s.db.ExecContext(ctx, `INSERT INTO network_classifications VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(raw_hash) DO UPDATE SET datacenter=excluded.datacenter,cdn=excluded.cdn,reason=excluded.reason,evidence=excluded.evidence,checked=excluded.checked,expires=excluded.expires,next_run=excluded.next_run`, hash, r.Datacenter, r.CDN, r.Reason, string(b), r.Checked, r.Expires, max(time.Now().Add(30*time.Second).UnixMilli(), r.Expires-15000))
	return e
}

// Ingress profiles, ASN/CDN feeds and exit receipts have independent bounded
// lanes. None of these lanes schedules a connection through a configuration.
func (s *Store) RunNetworkClassifier(ctx context.Context) {
	classifier := networkclass.New(networkCache{s})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); s.runNetworkFirstBackfill(ctx) }()
	go func() { defer wg.Done(); s.runNetworkMaintenance(ctx, classifier) }()
	go func() {
		defer wg.Done()
		s.runExitClassificationQueue(ctx, func(sub context.Context, hash string) error {
			return s.refreshNetworkExit(sub, classifier, hash)
		})
	}()
	s.runNetworkEntryQueue(ctx, classifier)
	wg.Wait()
}

func pendingNetworkReason(c Conversion, now int64, receipt networkReceipt, lookupPending bool) string {
	switch {
	case !c.Current || c.Tested <= 0:
		return "awaiting_general"
	case c.Core != "passed" || c.Connection != "passed":
		return "general_not_passed"
	case !c.Healthy(now):
		return "general_unavailable"
	case receipt.candidate != c.CandidateHash || receipt.witness == "":
		return "witness_missing"
	case receipt.witness == "insufficient":
		return "witness_insufficient"
	case lookupPending:
		return "lookup_unresolved"
	default:
		return "awaiting_lookup"
	}
}

type networkEntry struct {
	Conversion
	ExportCountry        string `json:"-"`
	routeStatus          string
	routeFailures        []string
	exitPendingReason    string
	literalIPv6Known     bool
	EntryDatacenter      string   `json:"entry_datacenter"`
	HistoricalExitLabels []string `json:"-"`
	ExitLabels           []string `json:"exit_datacenters"`
	ExitStatus           string   `json:"exit_status"`
	ExitIPv6             bool     `json:"exit_ipv6"`
	LiteralIPv6          bool     `json:"literal_ipv6"`
	Datacenter           string   `json:"datacenter"`
	CDN                  string   `json:"cdn"`
	Reason               string   `json:"reason"`
	Checked              int64    `json:"checked"`
	ClassExpires         int64    `json:"classification_expires"`
}

func (s *Store) networkEntries(ctx context.Context, q readQuerier, axis, group string) ([]networkEntry, error) {
	return s.scopedNetworkEntries(ctx, q, axis, group, nil, false)
}

func (s *Store) scopedNetworkEntries(ctx context.Context, q readQuerier, axis, group string, identities []string, healthyOnly bool) ([]networkEntry, error) {
	cs, e := queryNetworkConversions(ctx, q, axis, group, identities, healthyOnly)
	if e != nil || len(cs) == 0 {
		return nil, e
	}
	// Historical classifications can outnumber current members by orders of
	// magnitude. Look up just the selected raw winners by their primary keys.
	hashes := make([]string, len(cs))
	for i := range cs {
		hashes[i] = cs[i].Hash
	}
	raw, e := json.Marshal(hashes)
	if e != nil {
		return nil, e
	}
	diagnostics := axis == "" && !healthyOnly
	receipts, e := s.networkReceipts(ctx, q, string(raw))
	if e != nil {
		return nil, e
	}
	// Prefer a completed canonical assessment for every display alias. Existing
	// databases keep their eligible raw classifications until each identity's
	// first canonical assessment has been persisted.
	pairs := make([][2]string, len(cs))
	for i, c := range cs {
		pairs[i] = [2]string{c.ID, c.Hash}
	}
	bindings, err := json.Marshal(pairs)
	if err != nil {
		return nil, err
	}
	rows, e := q.QueryContext(ctx, `SELECT j.value->>0,coalesce(p.datacenter,n.datacenter,''),coalesce(p.cdn,n.cdn,''),
 coalesce(p.reason,n.reason,''),coalesce(p.checked,n.checked,0),coalesce(p.expires,n.expires,0),
 coalesce(p.literal_ipv6,(SELECT literal_ipv6 FROM network_entry_profiles WHERE identity=(j.value->>0)))
 FROM json_each(?) j LEFT JOIN network_entry_profiles p ON p.identity=(j.value->>0) AND p.checked>0 AND p.checked>=`+networkExitReset+`
 LEFT JOIN network_classifications n ON n.raw_hash=(j.value->>1) AND n.checked>=`+networkExitReset+`
 WHERE NOT EXISTS (SELECT 1 FROM egress_iran_guard g WHERE g.identity=(j.value->>0))`, string(bindings))
	if e != nil {
		return nil, e
	}
	classes := map[string]networkEntry{}
	for rows.Next() {
		var identity string
		var n networkEntry
		var literal *bool
		if e = rows.Scan(&identity, &n.Datacenter, &n.CDN, &n.Reason, &n.Checked, &n.ClassExpires, &literal); e != nil {
			rows.Close()
			return nil, e
		}
		if literal != nil {
			n.literalIPv6Known = true
			n.LiteralIPv6 = *literal
		}
		classes[identity] = n
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	// Egress proof is a separate network identity: never infer egress from an
	// ingress CDN edge, raw domain, server name, SNI or old route-only receipt.
	exitRows, e := q.QueryContext(ctx, `SELECT raw_hash,candidate_hash,tested,status,labels,ipv6,expires,version,CASE WHEN version=?1 THEN evidence ELSE '' END,observations
 FROM network_exit_results WHERE raw_hash IN (SELECT value FROM json_each(?)) AND version IN (?,?) AND tested>=`+networkExitReset,
		networkclass.ExitVersion, string(raw), networkclass.ExitVersion, networkclass.ExitAnalysisVersion)
	if e != nil {
		return nil, e
	}
	type exitRecord struct {
		Candidate, Status, Observed string
		Tested, Expires             int64
		Labels                      []string
		IPv6                        bool
	}
	exits := map[string]exitRecord{}
	for exitRows.Next() {
		var h, labels, version, legacyEvidence string
		var v exitRecord
		if e = exitRows.Scan(&h, &v.Candidate, &v.Tested, &v.Status, &labels, &v.IPv6, &v.Expires, &version, &legacyEvidence, &v.Observed); e != nil {
			exitRows.Close()
			return nil, e
		}
		if json.Unmarshal([]byte(labels), &v.Labels) == nil {
			if version == networkclass.ExitVersion {
				oldCount := len(v.Labels)
				v.Labels = carryLegacyExitLabels(v.Labels, legacyEvidence, v.Observed)
				if len(v.Labels) != oldCount {
					v.IPv6 = false
					switch {
					case len(v.Labels) == 0:
						v.Status = "pending"
					case len(v.Labels) > 1:
						v.Status = "multi"
					case v.Labels[0] == "unknown":
						v.Status = "unknown"
					default:
						v.Status = "verified"
					}
				}
			}
			exits[h] = v
		}
	}
	e = exitRows.Err()
	exitRows.Close()
	if e != nil {
		return nil, e
	}
	now := readStamp(ctx)
	out := []networkEntry{}
	for _, c := range cs {
		n, ok := classes[c.ID]
		if !ok {
			// A direct identity veto applies even before a raw owner has been recorded.
			continue
		}
		if n.ClassExpires <= now {
			n.Datacenter = ""
			n.CDN = ""
			n.Reason = "pending_or_expired"
		}
		n.EntryDatacenter = n.Datacenter
		// The datacenter axis is based on *verified egress*, independent
		// of the entry classification timestamp or CDN identity.
		n.Datacenter = ""
		if proof, ok := exits[c.Hash]; ok && proof.Candidate == c.CandidateHash && (proof.Status == "verified" || proof.Status == "multi" || proof.Status == "unknown") {
			n.HistoricalExitLabels = proof.Labels
		}
		receipt := receipts[c.Hash]
		if proof, ok := exits[c.Hash]; ok && proof.Expires > now && proof.Candidate == c.CandidateHash && proof.Tested == c.Tested &&
			receipt.witness == "observed" && receipt.observations == proof.Observed &&
			(proof.Status == "verified" || proof.Status == "multi" || proof.Status == "unknown") {
			n.ExitStatus = proof.Status
			n.ExitLabels = proof.Labels
			n.ExitIPv6 = proof.IPv6
			if len(proof.Labels) > 0 {
				n.Datacenter = proof.Labels[0]
			}
		}
		if n.ExitStatus == "" {
			n.ExitStatus = "pending"
			if diagnostics {
				proof := exits[c.Hash]
				lookupPending := proof.Status == "pending" && proof.Candidate == c.CandidateHash && proof.Tested == c.Tested && proof.Expires > now
				n.exitPendingReason = pendingNetworkReason(c, now, receipt, lookupPending)
			}
		}
		n.Conversion = c
		// A service receipt governs group publication. Keep the recorded general
		// connection, job state and failure code intact for coverage reporting.
		if c.Healthy(now) && (!receipt.qualified || receipt.candidate != c.CandidateHash) {
			n.Available = false
			if receipt.measured && receipt.candidate == c.CandidateHash {
				n.routeStatus = "insufficient"
				n.routeFailures = receipt.failures
			} else {
				n.routeStatus = "pending"
			}
		}
		if (axis == "" || axis == "address") && !n.literalIPv6Known {
			// Before the first durable assessment, honor existing signed links.
			n.LiteralIPv6 = s.hasLiteralIPv6(ctx, c.Hash)
		}
		if axis == "" || n.belongs(axis, group) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (n networkEntry) Healthy(now int64) bool {
	return n.routeStatus == "" && n.Conversion.Healthy(now)
}

func (n networkEntry) belongs(axis, group string) bool {
	switch axis {
	case "datacenter":
		return slices.Contains(n.ExitLabels, group)
	case "cdn":
		return n.CDN == group
	case "address":
		return group == "ipv6" && n.LiteralIPv6 || group == "ipv6-exit" && n.ExitIPv6
	}
	return false
}

func (n networkEntry) group(axis string) string {
	switch axis {
	case "datacenter":
		return n.Datacenter
	case "cdn":
		return n.CDN
	case "address":
		if n.LiteralIPv6 {
			return "ipv6"
		}
		if n.ExitIPv6 {
			return "ipv6-exit"
		}
	}
	return ""
}
