package panel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

// Only these receipt fields describe an exit observation. Changes to ordinary
// transfer/service outcomes or to unrelated metadata do not change this vector.
const networkExitWitnessPaths = `'$.checks.network_exit_version','$.checks.network_exit_status',
 '$.checks.network_exit_ipify_0','$.checks.network_exit_ipify_1',
 '$.checks.network_exit_amazon_0','$.checks.network_exit_amazon_1',
 '$.checks.network_exit_ifconfig_0','$.checks.network_exit_ifconfig_1'`

// The tested clock belongs to the actual tunnel; checked/expires describe
// interpretation of those observations against independently expiring feeds.
func (s *Store) ensureNetworkExitSchema() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS network_exit_results(
 raw_hash TEXT PRIMARY KEY,candidate_hash TEXT NOT NULL,tested INTEGER NOT NULL,
 version TEXT NOT NULL,status TEXT NOT NULL,labels TEXT NOT NULL,
 evidence TEXT NOT NULL,observations TEXT NOT NULL,ipv6 INTEGER NOT NULL,
 checked INTEGER NOT NULL,expires INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS network_exit_expiry ON network_exit_results(expires);
 CREATE INDEX IF NOT EXISTS network_exit_candidate_receipt ON network_exit_results(candidate_hash,version,expires);
 CREATE INDEX IF NOT EXISTS conversion_passed_tested ON conversion_results(version,tested DESC)
 WHERE core='passed' AND connection='passed';
 CREATE TRIGGER IF NOT EXISTS network_exit_witness_changed AFTER UPDATE OF metadata ON conversion_evidence
 WHEN EXISTS(SELECT 1 FROM network_exit_results x JOIN conversion_results r ON r.hash=x.raw_hash
 WHERE x.raw_hash=NEW.hash AND x.tested=r.tested AND x.candidate_hash=r.candidate_hash
 AND x.expires>CAST(unixepoch('subsec')*1000 AS INTEGER))
 BEGIN
  UPDATE network_exit_results SET expires=0 WHERE raw_hash=NEW.hash
  AND json_extract(CASE WHEN json_valid(OLD.metadata) THEN OLD.metadata END,` + networkExitWitnessPaths + `)
   IS NOT json_extract(CASE WHEN json_valid(NEW.metadata) THEN NEW.metadata END,` + networkExitWitnessPaths + `);
 END;`)
	return err
}

const networkExitReset = `coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='network-reset-epoch'),0)`

// The Datacenter imports measurements only for currently owned, unblocked
// source inputs. Other output lanes retain independent schedules and policies.
func networkExitOwnedSQL(hash string) string {
	return conversionOwnershipScope(hash) + " SELECT " + currentConversionMember + ")"
}

type networkExitReceipt struct {
	Candidate string
	Tested    int64
	Until     int64
	Metadata  string
	Observed  string
}

type networkExitAttribution struct {
	Status, Labels, Evidence string
	IPv6                     bool
	Checked, Expires         int64
}

// Only partial proofs carry a private retry clock on the first persisted IP.
// Consumers decoding the existing evidence array see the same origin fields.
func exitMetadataDue(table, clock string) string {
	ev := table + ".evidence"
	return `(CASE WHEN instr(` + ev + `,'"_metadata_retry"')>0 AND json_valid(` + ev + `) THEN
 coalesce(json_type(` + ev + `,'$[0]._metadata_retry')='integer' AND json_extract(` + ev + `,'$[0]._metadata_retry') BETWEEN 1 AND ` + clock + `,0) ELSE 0 END)`
}

func encodeExitOrigins(class networkclass.ExitResult) ([]byte, error) {
	if class.RetryAt == 0 || len(class.Evidence) == 0 {
		return json.Marshal(class.Evidence)
	}
	type stored struct {
		networkclass.Evidence
		RetryAt int64 `json:"_metadata_retry,omitempty"`
	}
	origins := make([]stored, len(class.Evidence))
	for i, ev := range class.Evidence {
		origins[i].Evidence = ev
	}
	origins[0].RetryAt = class.RetryAt
	return json.Marshal(origins)
}

func (s *Store) refreshNetworkExit(ctx context.Context, c *networkclass.Classifier, hash string) error {
	var receipt networkExitReceipt
	now := time.Now().UnixMilli()
	err := s.workerReader().QueryRowContext(ctx, `SELECT r.candidate_hash,r.tested,r.valid_until,e.metadata
 FROM conversion_results r JOIN conversion_evidence e ON e.hash=r.hash
 WHERE r.hash=? AND r.version=? AND r.core='passed' AND r.connection='passed' AND r.code='https_payload_verified'
 AND r.runtime_hash=r.candidate_hash AND r.valid_until>? AND r.tested>0 AND r.tested<=? AND r.tested>=`+networkExitReset+`
 AND NOT EXISTS(SELECT 1 FROM network_exit_results x WHERE x.raw_hash=r.hash AND x.tested=r.tested
 AND x.candidate_hash=r.candidate_hash AND x.version=? AND x.expires>? AND NOT `+exitMetadataDue("x", "?6")+`) AND `+networkExitOwnedSQL("r.hash"),
		hash, convert.Version, now, now, networkclass.ExitAnalysisVersion, now).Scan(&receipt.Candidate, &receipt.Tested, &receipt.Until, &receipt.Metadata)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var evidence struct {
		Raw       string            `json:"raw_sha256"`
		Candidate string            `json:"candidate_sha256"`
		Runtime   string            `json:"runtime_sha256"`
		Pipeline  string            `json:"pipeline"`
		Code      string            `json:"code"`
		Tested    int64             `json:"tested"`
		Checks    map[string]string `json:"checks"`
	}
	if json.Unmarshal([]byte(receipt.Metadata), &evidence) != nil || !validDigest(receipt.Candidate) || evidence.Raw != hash ||
		evidence.Pipeline != convert.Version || evidence.Code != "https_payload_verified" || evidence.Candidate != receipt.Candidate || evidence.Runtime != receipt.Candidate ||
		evidence.Tested < receipt.Tested || evidence.Tested >= receipt.Until || evidence.Tested > now {
		return nil
	}
	observations, ok := networkclass.ParseExitChecks(evidence.Checks)
	if !ok {
		// A bound receipt with malformed or inconsistent witnesses cannot be
		// retried into a proof. Record the outcome until this receipt expires.
		receipt.Observed = "[]"
		return s.saveNetworkExit(ctx, hash, receipt, networkExitAttribution{Status: "insufficient", Labels: "[]", Evidence: "[]", Checked: now, Expires: receipt.Until})
	}
	encoded, err := json.Marshal(observations)
	if err != nil {
		return err
	}
	receipt.Observed = string(encoded)

	// A repeated link, remark, or envelope can represent the same tested
	// bytes. Serialize only those aliases so concurrent workers reuse the
	// committed attribution even immediately after a restart.
	unlock, err := s.lockRotation(ctx, "dc-exit/"+receipt.Candidate)
	if err != nil {
		return err
	}
	defer unlock()
	var result networkExitAttribution
	var due bool
	err = s.workerReader().QueryRowContext(ctx, `SELECT status,labels,evidence,ipv6,checked,expires,`+exitMetadataDue("x", "?3")+` AS due
 FROM network_exit_results x WHERE candidate_hash=?1 AND version=?2 AND expires>?3 AND observations=?4
 AND checked>=`+networkExitReset+` ORDER BY checked DESC, due ASC, expires DESC LIMIT 1`, receipt.Candidate, networkclass.ExitAnalysisVersion, time.Now().UnixMilli(), receipt.Observed).
		Scan(&result.Status, &result.Labels, &result.Evidence, &result.IPv6, &result.Checked, &result.Expires, &due)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && !due {
		withdrawn, newRange := inventoryReplay(ctx, c, result.Evidence, receipt.Observed)
		due = withdrawn || newRange
	}
	if errors.Is(err, sql.ErrNoRows) || due {
		var prior []networkclass.Evidence
		if due && (result.Status == "verified" || result.Status == "multi" || result.Status == "unknown") {
			if json.Unmarshal([]byte(result.Evidence), &prior) != nil {
				prior = nil
			}
		}
		class := c.ClassifyExitWithPrior(ctx, observations, prior, result.Expires)
		labels, err := json.Marshal(class.Providers)
		if err != nil {
			return err
		}
		origins, err := encodeExitOrigins(class)
		if err != nil {
			return err
		}
		result = networkExitAttribution{Status: class.Status, Labels: string(labels), Evidence: string(origins), IPv6: class.IPv6, Checked: class.Checked, Expires: class.Expires}
	}

	return s.saveNetworkExit(ctx, hash, receipt, result)
}

func (s *Store) saveNetworkExit(ctx context.Context, hash string, receipt networkExitReceipt, result networkExitAttribution) error {
	release, err := s.operations.acquire(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	const clock = "CAST(unixepoch('subsec')*1000 AS INTEGER)"
	// Compare the receipt again inside the write. Withdrawal, a new test,
	// reset, expiry or changed payload during lookup must win that race.
	_, err = s.db.ExecContext(ctx, `INSERT INTO network_exit_results
 SELECT r.hash,r.candidate_hash,r.tested,?1,?2,?3,?4,?5,?6,?7,min(?8,r.valid_until)
 FROM conversion_results r JOIN conversion_evidence e ON e.hash=r.hash
 WHERE r.hash=?9 AND r.candidate_hash=?10 AND r.tested=?11 AND r.version=?12
 AND r.runtime_hash=r.candidate_hash AND e.metadata=?13 AND r.core='passed' AND r.connection='passed' AND r.code='https_payload_verified'
 AND min(?8,r.valid_until)>`+clock+` AND r.tested>=`+networkExitReset+` AND `+networkExitOwnedSQL("r.hash")+`
 ON CONFLICT(raw_hash) DO UPDATE SET candidate_hash=excluded.candidate_hash,tested=excluded.tested,version=excluded.version,
 status=excluded.status,labels=excluded.labels,evidence=excluded.evidence,observations=excluded.observations,
 ipv6=excluded.ipv6,checked=excluded.checked,expires=excluded.expires
 WHERE network_exit_results.tested<=excluded.tested AND (
 network_exit_results.tested!=excluded.tested OR network_exit_results.candidate_hash!=excluded.candidate_hash
 OR network_exit_results.version!=excluded.version OR network_exit_results.expires<=`+clock+` OR `+exitMetadataDue("network_exit_results", clock)+`)`,
		networkclass.ExitAnalysisVersion, result.Status, result.Labels, result.Evidence, receipt.Observed, result.IPv6, result.Checked, result.Expires,
		hash, receipt.Candidate, receipt.Tested, convert.Version, receipt.Metadata)
	return err
}

// Keep compatible, unexpired legacy labels during the first metadata replay.
// The previous Google mapping lacked authoritative Cloud prefix evidence.
// Unknown previously pooled disjoint origins, which could mix lone witnesses.
func carryLegacyExitLabels(labels []string, encoded, observed string) []string {
	allowUnknown := false
	if slices.Contains(labels, "unknown") {
		var origins []networkclass.Evidence
		witnesses, valid := networkclass.ValidExitObservations(networkclass.ExitVersion, "observed", observed)
		if valid && json.Unmarshal([]byte(encoded), &origins) == nil {
			votes := map[int]map[string]bool{}
			for _, origin := range origins {
				if len(origin.ASNs) != 1 || networkclass.ExitASNProvider(origin.ASNs[0]) != "unknown" {
					continue
				}
				ip, ipErr := netip.ParseAddr(origin.IP)
				prefix, prefixErr := netip.ParsePrefix(origin.Prefix)
				if ipErr != nil || prefixErr != nil || !prefix.Contains(ip) {
					continue
				}
				asn := origin.ASNs[0]
				if votes[asn] == nil {
					votes[asn] = map[string]bool{}
				}
				for _, w := range witnesses {
					if w.IP == origin.IP {
						votes[asn][w.Provider] = true
					}
				}
				if len(votes[asn]) >= 2 {
					allowUnknown = true
					break
				}
			}
		}
	}
	return slices.DeleteFunc(labels, func(label string) bool { return label == "google" || (label == "unknown" && !allowUnknown) })
}
