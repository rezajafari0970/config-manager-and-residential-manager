package panel

import (
	"context"
	"strings"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

type CoverageExclusion struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type SourceConversionSummary struct {
	Excluded          []CoverageExclusion `json:"excluded,omitempty"`
	Coverage          ConversionCoverage  `json:"coverage"`
	Prepared          int                 `json:"prepared"`
	NativeReady       int                 `json:"native_ready"`
	NativePrepared    int                 `json:"native_prepared"`
	PreparationFailed int                 `json:"preparation_failed"`
	Total             int                 `json:"total"`
	Ready             int                 `json:"ready"`
	Connected         int                 `json:"connected"`
	Repaired          int                 `json:"repaired"`
	Pending           int                 `json:"pending"`
	Blocked           int                 `json:"blocked"`
	Issues            map[string]int      `json:"issues,omitempty"`
}

// A source owns at most one raw representation per identity: memberships has
// primary key (source_id, artifact_id). The cross-source ranking used by
// ordinary exports is unnecessary here. Keep the historical alias vetoes.
func (s *Store) SourceConversionSummaries(ctx context.Context, sources []Source) (map[string]SourceConversionSummary, error) {
	out := map[string]SourceConversionSummary{}
	if len(sources) == 0 {
		return out, nil
	}
	now := readStamp(ctx)
	marks := make([]string, len(sources))
	args := make([]any, 0, len(sources)+6)
	args = append(args, now, now)
	for i, source := range sources {
		marks[i] = "?"
		args = append(args, source.ID)
		out[source.ID] = SourceConversionSummary{}
	}
	// Include disabled and safety-gated members in the same inventory pass.
	// Keep the borrowed-owner case in scope even when that owner has left
	// the current source, and read preparation only at the current version.
	// Start with the requested sources: an expiry-first plan probes every source
	// for each live artifact even when the page contains just one source.
	q := `WITH members AS MATERIALIZED (
 SELECT m.source_id,m.artifact_id AS id,m.raw_hash AS hash,s.enabled,
 (s.enabled=0 OR EXISTS(SELECT 1 FROM config_controls c WHERE c.id=a.id AND c.expires>?)) AS paused
 FROM memberships m CROSS JOIN artifacts a ON a.id=m.artifact_id CROSS JOIN sources s ON s.id=m.source_id
 WHERE a.expires>? AND m.source_id IN (` + strings.Join(marks, ",") + `)
), ident(id) AS MATERIALIZED (SELECT DISTINCT id FROM members WHERE enabled=1 AND NOT paused), ` + conversionPolicyCTEs + `
, classified AS MATERIALIZED (
 SELECT m.*,CASE WHEN m.paused THEN 'paused' WHEN m.enabled!=1 OR m.hash IN (SELECT hash FROM blocked) OR m.id IN (SELECT id FROM blocked_id) THEN 'safety_policy' ELSE '' END AS exclusion FROM members m
) SELECT m.source_id,m.id,m.exclusion,
 coalesce(r.version,''),coalesce(r.rule,''),
 CASE WHEN j.state='running' AND (j.token='' OR j.lease_until<=?) THEN 'queued' ELSE coalesce(j.state,'queued') END,
 coalesce(r.code,''),
 CASE WHEN r.core='passed' AND r.candidate_hash!='' AND r.version=? AND r.connection='passed' AND r.valid_until>?
 THEN coalesce((SELECT json_extract(e.metadata,'$.engine') FROM conversion_evidence e WHERE e.hash=m.hash),'xray')='xray'
 ELSE 0 END,
 coalesce(r.connection,''),coalesce(r.valid_until,0),coalesce(p.candidate_hash,''),coalesce(p.engine,''),coalesce(p.code,''),
 coalesce(r.core,'not_run'),coalesce(r.tested,0),coalesce(r.candidate_hash,'')
 FROM classified m LEFT JOIN conversion_jobs j ON m.exclusion='' AND j.hash=m.hash
 LEFT JOIN conversion_results r ON m.exclusion='' AND r.hash=m.hash
 LEFT JOIN template_preparations p ON m.exclusion='' AND p.hash=m.hash AND p.version=?
 ORDER BY m.source_id,m.id`
	args = append(args, now, convert.Version, now, convert.Version)
	rows, err := s.read(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, identity, exclusion string
		var version, rule, state, code, connection string
		var preparedHash, engine, prepCode, core, candidate string
		var tested int64
		var available bool
		var validUntil int64
		if err = rows.Scan(&id, &identity, &exclusion, &version, &rule, &state, &code, &available, &connection, &validUntil, &preparedHash, &engine, &prepCode, &core, &tested, &candidate); err != nil {
			return nil, err
		}
		v := out[id]
		if exclusion != "" {
			if exclusion == "paused" {
				v.Coverage.Paused++
			} else {
				v.Coverage.Withheld++
			}
			v.Coverage.Total++
			v.Excluded = append(v.Excluded, CoverageExclusion{ID: identity, Reason: exclusion})
			out[id] = v
			continue
		}
		v.Total++
		v.Coverage.Add(Conversion{Current: version == convert.Version, State: state, Code: code, Core: core, Connection: connection, ValidUntil: validUntil, Tested: tested, CandidateHash: candidate, Prepared: preparedHash != "", PreparationCode: prepCode}, now)
		if preparedHash != "" {
			v.Prepared++
			if engine == "sing-box" {
				v.NativePrepared++
			}
		} else if prepCode != "" {
			v.PreparationFailed++
		}
		nativeHealthy := engine == "sing-box" && version == convert.Version && connection == "passed" && validUntil > now
		if nativeHealthy {
			v.NativeReady++
		}
		if available || nativeHealthy {
			v.Ready++
			if connection == "passed" && validUntil > now {
				v.Connected++
			}
			if strings.HasPrefix(rule, convert.Version+"."+repair.RulesVersion) {
				v.Repaired++
			}
		}
		if version != convert.Version || state == "queued" || state == "running" {
			v.Pending++
		} else if !available && !nativeHealthy {
			v.Blocked++
			if code == "" {
				code = "structural_unresolved"
			}
			if v.Issues == nil {
				v.Issues = map[string]int{}
			}
			v.Issues[code]++
		}
		out[id] = v
	}
	return out, rows.Err()
}
