package panel

import "context"

// A sparse inventory needs only point lookups. When many retained receipts
// contribute to one dashboard read, materialize the indexed policy view
// once and follow its raw keys to every historical canonical owner.
const sparseNetworkCoverage = `WITH network_targets(identity,raw_hash) AS MATERIALIZED(
 SELECT a.id,m.raw_hash ` + networkEntryOwners + ` UNION SELECT i.identity,i.raw_hash FROM network_entry_intake i
 JOIN sources s ON s.id=i.source_id AND s.enabled=1 WHERE i.expires>?1),` + networkEntryScopedExclusions

const denseNetworkCoverage = `WITH blocked(hash) AS MATERIALIZED (SELECT hash FROM input_blocked),
 blocked_id(id) AS MATERIALIZED (
 SELECT identity FROM input_exclusions
 UNION SELECT o.identity FROM blocked b CROSS JOIN egress_owners o ON o.hash=b.hash)`

func networkCoverageExclusions(ctx context.Context, q readQuerier, stamp int64) (string, error) {
	var dense bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM network_entry_intake WHERE expires>? ORDER BY expires LIMIT 1 OFFSET 2047)`, stamp).Scan(&dense)
	if err != nil {
		return "", err
	}
	if dense {
		return denseNetworkCoverage, nil
	}
	return sparseNetworkCoverage, nil
}
