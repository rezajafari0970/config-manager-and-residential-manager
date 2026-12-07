package panel

import (
	"context"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
)

// Select the dashboard winners in the request's read transaction. Scope policy
// to the retained membership and its historical aliases, then rank exact bytes
// before fetching preparation data or extracting fields from large receipts.
const networkTargets = `WITH network_targets(identity,raw_hash,kind,expires,kind_agrees) AS MATERIALIZED (
 SELECT a.id,m.raw_hash,min(m.kind),a.expires,min(m.kind)=max(m.kind)` + networkEntryOwners + `
 WHERE NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.expires>?1)`

const networkWinners = ` GROUP BY a.id,m.raw_hash
),` + networkEntryScopedExclusions + `, choices AS (
 SELECT d.identity,d.raw_hash,d.kind,d.expires,d.kind_agrees,
 row_number() OVER(PARTITION BY d.identity ORDER BY
   (r.core='passed' AND r.version=?2 AND (r.connection='passed' AND r.valid_until>?1)) DESC,
   (r.connection='passed') DESC,r.tested DESC,d.raw_hash) AS choice
 FROM network_targets d LEFT JOIN conversion_results r ON r.hash=d.raw_hash
 WHERE ` + networkTargetAllowed + `
)
 SELECT coalesce(json_extract(e.metadata,'$.family'),d.kind),coalesce(r.version=?2,0),d.identity,d.raw_hash,d.kind,d.expires,
 CASE WHEN j.state='running' AND (j.token='' OR j.lease_until<=?1) THEN 'queued' ELSE coalesce(j.state,'queued') END,
 coalesce(r.candidate_hash,''),coalesce(r.code,''),coalesce(r.core,'not_run'),coalesce(r.connection,'not_run'),
 coalesce(r.tested,0),coalesce(r.valid_until,0),
 coalesce(coalesce(json_extract(e.metadata,'$.engine'),'xray')='xray' AND r.core='passed' AND r.candidate_hash!=''
 AND r.version=?2 AND r.connection='passed' AND r.valid_until>?1,0),
 coalesce(p.candidate_hash!='' AND p.version=?2,0),coalesce(p.engine,json_extract(e.metadata,'$.engine'),'xray'),coalesce(p.code,''),coalesce(j.next_run,0),d.kind_agrees
 FROM choices d
 LEFT JOIN conversion_results r ON r.hash=d.raw_hash LEFT JOIN conversion_jobs j ON j.hash=d.raw_hash
 LEFT JOIN conversion_evidence e ON e.hash=d.raw_hash LEFT JOIN template_preparations p ON p.hash=d.raw_hash
 WHERE d.choice=1`

// A group may rule out an entire identity before ranking, never one of its
// raw aliases. The authoritative receipt, expiry and group checks still run
// on the selected winner. Missing literal profiles can require a blob read.
func networkGroupScope(axis, group string) (string, []any) {
	switch {
	case axis == "cdn":
		return ` AND (EXISTS(SELECT 1 FROM network_entry_profiles ep WHERE ep.identity=a.id AND ep.cdn=?3 AND ep.expires>?1)
 OR EXISTS(SELECT 1 FROM memberships alt CROSS JOIN network_classifications n ON n.raw_hash=alt.raw_hash
 WHERE alt.artifact_id=a.id AND n.cdn=?3 AND n.expires>?1))`, []any{group}
	case axis == "datacenter":
		return ` AND EXISTS(SELECT 1 FROM memberships alt CROSS JOIN network_exit_results x ON x.raw_hash=alt.raw_hash
 WHERE alt.artifact_id=a.id AND x.expires>?1 AND CASE WHEN json_valid(x.labels) THEN
 EXISTS(SELECT 1 FROM json_each(x.labels) label WHERE label.value=?3) END)`, []any{group}
	case axis == "address" && group == "ipv6-exit":
		return ` AND EXISTS(SELECT 1 FROM memberships alt CROSS JOIN network_exit_results x ON x.raw_hash=alt.raw_hash
 WHERE alt.artifact_id=a.id AND x.expires>?1 AND x.ipv6!=0)`, nil
	case axis == "address" && group == "ipv6":
		return ` AND NOT EXISTS(SELECT 1 FROM network_entry_profiles ep WHERE ep.identity=a.id AND ep.literal_ipv6=0)`, nil
	default:
		return "", nil
	}
}

func queryNetworkConversions(ctx context.Context, q readQuerier, axis, group string, identities []string, healthyOnly bool) ([]Conversion, error) {
	if len(identities) != 0 {
		return queryScopedConversions(ctx, q, "", identities, "", 0, true, healthyOnly)
	}
	scope, extra := networkGroupScope(axis, group)
	query := networkTargets + scope + networkWinners
	if healthyOnly {
		query += ` AND r.version=?2 AND r.core='passed' AND r.connection='passed' AND r.valid_until>?1
 AND length(r.candidate_hash)=64 AND r.candidate_hash NOT GLOB '*[^0-9a-f]*'`
	}
	args := append([]any{readStamp(ctx), convert.Version}, extra...)
	rows, err := q.QueryContext(ctx, query+" ORDER BY d.identity", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	conversions := []Conversion{}
	for rows.Next() {
		var c Conversion
		var kindAgrees bool
		if err := rows.Scan(&c.Family, &c.Current, &c.ID, &c.Hash, &c.Kind, &c.Expires, &c.State, &c.CandidateHash, &c.Code, &c.Core, &c.Connection, &c.Tested, &c.ValidUntil, &c.Available, &c.Prepared, &c.Engine, &c.PreparationCode, &c.NextRetry, &kindAgrees); err != nil {
			return nil, err
		}
		// Legacy sources may disagree on the recorded kind of identical bytes.
		// The original query has no tie breaker for these otherwise equal rows.
		if !kindAgrees {
			if err := rows.Close(); err != nil {
				return nil, err
			}
			return queryScopedConversions(ctx, q, "", nil, "", 0, true, healthyOnly)
		}
		conversions = append(conversions, c)
	}
	return conversions, rows.Err()
}
