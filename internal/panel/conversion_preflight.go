package panel

import (
	"context"
	"database/sql"
)

// Endpoint preflight can finish without opening a tunnel. Such a diagnostic
// has a retry turn, never a first network measurement or publication receipt.
const endpointPreflightReceipt = `r.tested>0 AND r.core='passed' AND r.connection='not_run'
 AND r.code IN ('nonpublic_endpoint_blocked','endpoint_dns_failed')`

// Match the worker's reported candidate, pipeline and explicit sandbox
// attempt before shelving a withdrawn raw. A legacy or partial result with
// missing provenance stays eligible for a confirming attempt. The usual first
// attempt can be matched directly from the document. Later attempts and older
// JSON shapes retain the full per-element check.
const matchingEndpointAttempt = `length(r.candidate_hash)=64 AND json_extract(e.metadata,'$.raw_sha256')=r.hash
 AND json_extract(e.metadata,'$.pipeline')=r.version
 AND json_extract(e.metadata,'$.candidate_sha256')=r.candidate_hash
 AND json_extract(e.metadata,'$.code')=r.code
 AND (json_extract(e.metadata,'$.attempts[0].sha256','$.attempts[0].core','$.attempts[0].connection','$.attempts[0].code')
      = json_array(r.candidate_hash,'passed','not_run',r.code)
 OR EXISTS(SELECT 1 FROM json_each(e.metadata,'$.attempts') a
 WHERE json_extract(a.value,'$.sha256')=r.candidate_hash
 AND json_extract(a.value,'$.core')='passed'
 AND json_extract(a.value,'$.connection')='not_run'
 AND json_extract(a.value,'$.code')=r.code))`

func endpointRetryAllowed(hash, now, version string) string {
	return `NOT EXISTS(SELECT 1 FROM conversion_results r
 JOIN conversion_evidence e ON e.hash=r.hash
 WHERE r.hash=` + hash + ` AND r.version=` + version + ` AND ` + endpointPreflightReceipt + `
 AND (r.code='nonpublic_endpoint_blocked' OR json_extract(e.metadata,'$.dns_retry_confirmed')=1)
 AND NOT EXISTS(SELECT 1 FROM memberships m CROSS JOIN sources src ON src.id=m.source_id AND src.enabled=1
 CROSS JOIN artifacts a ON a.id=m.artifact_id AND a.expires>` + now + ` WHERE m.raw_hash=r.hash)
 AND NOT EXISTS(SELECT 1 FROM egress_eligible eligible WHERE eligible.hash=r.hash)
 AND ` + matchingEndpointAttempt + `)`
}

// The receipt trigger normally finds the identity through egress_owners. A
// currently owned ordinary raw can precede that independent egress mapping.
// Settle it only from the result just written and an eligible exact source.
func settleCurrentConversionFirst(ctx context.Context, tx *sql.Tx, hash string) error {
	var missing bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM memberships m WHERE m.raw_hash=?1
 AND NOT EXISTS(SELECT 1 FROM conversion_first_assessed done WHERE done.identity=m.artifact_id))
 AND EXISTS(SELECT 1 FROM conversion_results WHERE hash=?1 AND `+ordinaryAssessment+`)`, hash).Scan(&missing)
	if err != nil || !missing {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO conversion_first_assessed(identity,hash,version,tested)
 SELECT * FROM `+conversionOwnershipScope("?1")+` SELECT DISTINCT m.artifact_id,r.hash,r.version,r.tested
 FROM memberships m JOIN artifacts a ON a.id=m.artifact_id JOIN sources src ON src.id=m.source_id AND src.enabled=1
 JOIN conversion_results r ON r.hash=m.raw_hash WHERE m.raw_hash=?1 AND a.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)
 AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.expires>CAST(unixepoch('subsec')*1000 AS INTEGER))
 AND m.raw_hash NOT IN (SELECT hash FROM blocked) AND m.artifact_id NOT IN(SELECT id FROM blocked_id))`, hash)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM conversion_first_backlog WHERE identity IN (
 SELECT m.artifact_id FROM memberships m JOIN conversion_first_assessed done ON done.identity=m.artifact_id AND done.hash=m.raw_hash WHERE m.raw_hash=?)`, hash)
	return err
}
