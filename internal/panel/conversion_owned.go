package panel

// ident(id) lists the selected canonical identities. relevant(hash) contains
// every selected raw and every historical owner alias of those identities.
// Query the two partial indexes independently so negative matches need no
// archived decision payload. Claims and export revalidation share these vetoes.
const conversionScopedExclusions = `blocked(hash) AS MATERIALIZED (
 SELECT scoped.hash FROM relevant scoped WHERE
 EXISTS(SELECT 1 FROM input_exclusions ex WHERE ex.hash=scoped.hash) OR
 EXISTS(SELECT 1 FROM egress_owners eo CROSS JOIN egress_iran_guard ig ON ig.identity=eo.identity WHERE eo.hash=scoped.hash) OR
 EXISTS(SELECT 1 FROM egress_retirements er WHERE er.hash=scoped.hash) OR
 EXISTS(SELECT 1 FROM egress_jobs ej INDEXED BY egress_iran_conflicts WHERE ej.hash=scoped.hash AND json_extract(ej.decision,'$.country_conflict')=1) OR
 EXISTS(SELECT 1 FROM egress_jobs ej INDEXED BY egress_accepted WHERE ej.hash=scoped.hash AND ej.ever_accepted=1
 AND NOT EXISTS(SELECT 1 FROM egress_eligible ee WHERE ee.hash=scoped.hash))
),
blocked_id(id) AS MATERIALIZED (
 SELECT x.id FROM ident x WHERE EXISTS(SELECT 1 FROM input_exclusions ex WHERE ex.identity=x.id)
 OR EXISTS(SELECT 1 FROM egress_owners eo JOIN blocked ON blocked.hash=eo.hash WHERE eo.identity=x.id)
)`

// The caller supplies a package-owned SQL expression for an exact raw hash.
// Scope both the raw and identity exclusions before ranking aliases. A raw
// blocked through a sibling must never become eligible through another source.
func conversionOwnershipScope(hashExpr string) string {
	return `(WITH target(hash) AS MATERIALIZED (VALUES(` + hashExpr + `)),
ident(id) AS MATERIALIZED (
 SELECT artifact_id FROM memberships WHERE raw_hash=(SELECT hash FROM target)
 UNION SELECT identity FROM conversion_first_backlog WHERE hash=(SELECT hash FROM target)
),
relevant(hash) AS MATERIALIZED (
 SELECT hash FROM target
 UNION SELECT b.hash FROM ident x CROSS JOIN conversion_first_backlog b ON b.identity=x.id
 UNION SELECT o.hash FROM ident x CROSS JOIN egress_owners o ON o.identity=x.id
),
` + conversionScopedExclusions
}

var currentConversionMember = currentConversionMemberAt("CAST(unixepoch('subsec')*1000 AS INTEGER)")

func currentConversionMemberAt(stamp string) string {
	return `EXISTS(SELECT 1 FROM memberships m CROSS JOIN sources s ON s.id=m.source_id AND s.enabled=1 CROSS JOIN artifacts a ON a.id=m.artifact_id
 WHERE m.raw_hash=(SELECT hash FROM target) AND a.expires>` + stamp + `
 AND NOT EXISTS(SELECT 1 FROM config_controls cc WHERE cc.id=a.id AND cc.expires>` + stamp + `)
 AND m.raw_hash NOT IN (SELECT hash FROM blocked) AND m.artifact_id NOT IN (SELECT id FROM blocked_id))`
}

// Match conversion_work_inputs, including the exact retained representative
// during a live lease or after all current sources withdraw the identity.
func conversionOwnedSQL(hashExpr string) string {
	return conversionOwnershipScope(hashExpr) + `,
eligible AS (
 SELECT b.hash,row_number() OVER(PARTITION BY b.identity ORDER BY CASE WHEN j.token!='' AND j.lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) THEN 0 ELSE 1 END,b.hash) AS representative
 FROM ident x CROSS JOIN conversion_first_backlog b ON b.identity=x.id
 CROSS JOIN sources s ON s.id=b.source_id AND s.enabled=1
 CROSS JOIN egress_jobs e ON e.hash=b.hash AND e.state!='DELETED' AND e.paused=0
 LEFT JOIN conversion_jobs j ON j.hash=b.hash
 WHERE NOT EXISTS(SELECT 1 FROM config_controls cc WHERE cc.id=b.identity AND cc.expires>CAST(unixepoch('subsec')*1000 AS INTEGER))
 AND b.hash NOT IN (SELECT hash FROM blocked) AND b.identity NOT IN (SELECT id FROM blocked_id)
 AND (j.token!='' AND j.lease_until>CAST(unixepoch('subsec')*1000 AS INTEGER) OR NOT EXISTS(
 SELECT 1 FROM memberships m JOIN sources ms ON ms.id=m.source_id AND ms.enabled=1 JOIN artifacts a ON a.id=m.artifact_id
 WHERE m.artifact_id=b.identity AND a.expires>CAST(unixepoch('subsec')*1000 AS INTEGER)))
)
SELECT CASE WHEN ` + currentConversionMember + ` THEN 1
 WHEN EXISTS(SELECT 1 FROM egress_eligible WHERE hash=(SELECT hash FROM target)) THEN 1
 ELSE EXISTS(SELECT 1 FROM eligible WHERE hash=(SELECT hash FROM target) AND representative=1) END)`
}
