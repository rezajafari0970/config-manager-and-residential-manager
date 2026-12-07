package panel

import (
	"context"
	"database/sql"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/collect"
)

// Private assessment owners are recorded only by the collector transaction
// that actually received a valid item or withdrew its accepted membership.
// Publication always goes through live source ownership separately.
const networkIntakeClock = "CAST(unixepoch('subsec')*1000 AS INTEGER)"
const networkIntakeDDL = `
 DROP TRIGGER IF EXISTS network_entry_drop_intake;
 CREATE TABLE IF NOT EXISTS network_entry_intake(
 source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
 identity TEXT NOT NULL,raw_hash TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,
 PRIMARY KEY(source_id,identity)) WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS network_entry_intake_identity ON network_entry_intake(identity);
 CREATE INDEX IF NOT EXISTS network_entry_intake_hash ON network_entry_intake(raw_hash);
 CREATE INDEX IF NOT EXISTS network_entry_intake_expiry ON network_entry_intake(expires);
 CREATE TRIGGER IF NOT EXISTS network_entry_drop_artifact AFTER DELETE ON artifacts BEGIN
 DELETE FROM network_entry_profiles WHERE identity=OLD.id
 AND NOT EXISTS(SELECT 1 FROM network_entry_intake WHERE identity=OLD.id AND expires>` + networkIntakeClock + `); END;
 CREATE TRIGGER IF NOT EXISTS network_entry_retention AFTER UPDATE OF retention_seconds ON settings
 WHEN NEW.retention_seconds<OLD.retention_seconds BEGIN
 UPDATE network_entry_intake SET expires=created+NEW.retention_seconds*1000 WHERE expires>created+NEW.retention_seconds*1000;
 END;
 CREATE TRIGGER IF NOT EXISTS network_entry_control AFTER INSERT ON config_controls BEGIN
 DELETE FROM network_entry_intake WHERE identity=NEW.id;
 DELETE FROM network_entry_profiles WHERE identity=NEW.id; END;
 CREATE TRIGGER IF NOT EXISTS network_entry_guard AFTER INSERT ON egress_iran_guard BEGIN
 DELETE FROM network_entry_intake WHERE identity=NEW.identity;
 DELETE FROM network_entry_profiles WHERE identity=NEW.identity; END;
 CREATE TRIGGER IF NOT EXISTS network_entry_exclusion AFTER INSERT ON input_exclusions BEGIN
 DELETE FROM network_entry_intake WHERE identity=NEW.identity OR raw_hash=NEW.hash;
 DELETE FROM network_entry_profiles WHERE identity=NEW.identity; END;`

const networkEntryForgetSource = `DELETE FROM network_entry_profiles WHERE identity IN
 (SELECT identity FROM network_entry_intake WHERE source_id=OLD.id UNION SELECT artifact_id FROM memberships WHERE source_id=OLD.id)
 AND NOT EXISTS(SELECT 1 FROM network_entry_intake i JOIN sources s ON s.id=i.source_id AND s.enabled=1
 WHERE i.identity=network_entry_profiles.identity AND i.source_id!=OLD.id AND i.expires>` + networkIntakeClock + `)
 AND NOT EXISTS(SELECT 1 FROM memberships m JOIN sources s ON s.id=m.source_id AND s.enabled=1 JOIN artifacts a ON a.id=m.artifact_id
 WHERE m.artifact_id=network_entry_profiles.identity AND m.source_id!=OLD.id AND a.expires>` + networkIntakeClock + `);
 DELETE FROM network_entry_intake WHERE source_id=OLD.id;`

const networkEntryOwnerDDL = `
 CREATE TRIGGER IF NOT EXISTS network_entry_remove_source BEFORE DELETE ON sources BEGIN ` + networkEntryForgetSource + ` END;
 CREATE TRIGGER IF NOT EXISTS network_entry_replace_source AFTER UPDATE OF enabled,url_hash ON sources
 WHEN (NEW.enabled=0 AND OLD.enabled!=0) OR NEW.url_hash!=OLD.url_hash BEGIN ` + networkEntryForgetSource + ` END;`

// A restored database may contain additive DC objects from a newer runtime
// alongside an older inventory schema. Temporarily detach DC cleanup before
// any table rename or rebuild. ensureNetworkEntrySchema reinstalls it once
// the authoritative inventory migrations have completed.
func (s *Store) detachNetworkEntryCleanup() error {
	_, err := s.db.Exec(`DROP TRIGGER IF EXISTS network_entry_drop_artifact;
 DROP TRIGGER IF EXISTS network_entry_drop_intake;
 DROP TRIGGER IF EXISTS network_entry_retention;
 DROP TRIGGER IF EXISTS network_entry_control;
 DROP TRIGGER IF EXISTS network_entry_guard;
 DROP TRIGGER IF EXISTS network_entry_exclusion;
 DROP TRIGGER IF EXISTS network_entry_remove_source;
 DROP TRIGGER IF EXISTS network_entry_replace_source;`)
	return err
}

// Capture disappearing identities and the exact raw already leased for
// extraction. A fast source can rotate a display alias during that lease.
func rememberNetworkWithdrawal(ctx context.Context, tx *sql.Tx, result collect.Result, source, token string, stamp int64) error {
	next, arg, err := sourceInputQuery(result, token)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `WITH network_targets(source_id,identity,raw_hash,created,expires) AS MATERIALIZED(
 SELECT m.source_id,a.id,m.raw_hash,a.created,a.expires `+networkEntryOwners+`
 WHERE m.source_id=?2 AND (m.artifact_id NOT IN (`+next+`) OR EXISTS(
 SELECT 1 FROM network_entry_profiles p WHERE p.identity=a.id AND p.parsed=0 AND p.lease_until>?1 AND p.last_raw=m.raw_hash)) AND `+networkEntryActiveControls+`),
 `+networkEntryScopedExclusions+` INSERT INTO network_entry_intake(source_id,identity,raw_hash,created,expires)
 SELECT source_id,identity,raw_hash,created,expires FROM network_targets d WHERE `+networkTargetAllowed+`
 ON CONFLICT(source_id,identity) DO UPDATE SET raw_hash=excluded.raw_hash,created=excluded.created,expires=excluded.expires
 WHERE network_entry_intake.expires<=?1`, stamp, source, arg)
	return err
}

// records contains only normalized identity, raw digest, source, kind and
// size for positively parsed entries of the response held by admission.
func rememberNetworkHeld(ctx context.Context, tx *sql.Tx, records string, args []any, stamp int64) error {
	query := `WITH received AS (` + records + `), clock(t) AS (VALUES(?))
 INSERT INTO network_entry_intake(source_id,identity,raw_hash,created,expires)
 SELECT i.source_id,i.identity,i.hash,t,t+settings.retention_seconds*1000 FROM received i JOIN sources s ON s.id=i.source_id AND s.enabled=1
 CROSS JOIN clock CROSS JOIN settings
 WHERE NOT EXISTS(SELECT 1 FROM egress_iran_guard g WHERE g.identity=i.identity)
 AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=i.identity AND c.expires>t)
 AND i.hash NOT IN (SELECT hash FROM input_blocked) AND i.identity NOT IN (SELECT identity FROM input_blocked_identities)
 ON CONFLICT(source_id,identity) DO UPDATE SET raw_hash=excluded.raw_hash,created=excluded.created,expires=excluded.expires
 WHERE network_entry_intake.expires<=excluded.created`
	_, err := tx.ExecContext(ctx, query, append(args, stamp)...)
	return err
}

const networkIntakeControlsBefore = `NOT EXISTS(SELECT 1 FROM egress_iran_guard g WHERE g.identity=i.identity)
 AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=i.identity AND c.expires>`
const networkIntakeControls = networkIntakeControlsBefore + networkIntakeClock + ")"
const networkIntakeReadControls = networkIntakeControlsBefore + "?1)"

// The writer sees exclusions for every exact candidate and all of its owner
// aliases in the same snapshot used to fence the lease or receipt.
const networkAssessmentExclusions = `ident(id) AS MATERIALIZED (SELECT id FROM target),
relevant(hash) AS MATERIALIZED (
 SELECT hash FROM target
 UNION SELECT o.hash FROM ident x CROSS JOIN egress_owners o ON o.identity=x.id
),` + conversionScopedExclusions

const networkAssessmentAllowed = `t.hash NOT IN (SELECT hash FROM blocked) AND t.id NOT IN (SELECT id FROM blocked_id)
 AND NOT EXISTS(SELECT 1 FROM config_controls c WHERE c.id=t.id AND c.expires>` + networkIntakeClock + `)
 AND NOT EXISTS(SELECT 1 FROM egress_iran_guard g WHERE g.identity=t.id)
 AND (EXISTS(SELECT 1 FROM memberships m CROSS JOIN sources s ON s.id=m.source_id AND s.enabled=1
 CROSS JOIN artifacts a ON a.id=m.artifact_id AND a.expires>` + networkIntakeClock + `
 WHERE m.artifact_id=t.id AND m.raw_hash=t.hash)
 OR EXISTS(SELECT 1 FROM network_entry_intake i CROSS JOIN sources s ON s.id=i.source_id AND s.enabled=1
 WHERE i.identity=t.id AND i.raw_hash=t.hash AND i.expires>` + networkIntakeClock + `))`

func networkEntryMayAssess(identity, hash string) string {
	return `(WITH target(id,hash) AS MATERIALIZED (VALUES(` + identity + `,` + hash + `)),` +
		networkAssessmentExclusions + ` SELECT EXISTS(SELECT 1 FROM target t WHERE ` + networkAssessmentAllowed + `))`
}

const networkIntakePins = ` UNION ALL SELECT 1 WHERE EXISTS(
 WITH network_targets(identity,raw_hash) AS MATERIALIZED(SELECT i.identity,i.raw_hash
 FROM network_entry_intake i JOIN sources s ON s.id=i.source_id AND s.enabled=1
 LEFT JOIN network_entry_profiles p ON p.identity=i.identity
 WHERE i.raw_hash=? AND i.expires>` + networkIntakeClock + ` AND coalesce(p.parsed,0)=0 AND ` + networkIntakeControls + `),
 ` + networkEntryScopedExclusions + ` SELECT 1 FROM network_targets d WHERE ` + networkTargetAllowed + `)`

// Do not attach this cleanup to the foreign-key child table. SQLite also
// runs child DELETE triggers while dropping a parent during a schema rebuild,
// when other inventory tables may already have been removed.
func expireNetworkIntake(ctx context.Context, tx *sql.Tx, stamp int64) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM network_entry_profiles WHERE identity IN
 (SELECT identity FROM network_entry_intake WHERE expires<=?1)
 AND NOT EXISTS(SELECT 1 FROM network_entry_intake i WHERE i.identity=network_entry_profiles.identity AND i.expires>?1)
 AND NOT EXISTS(SELECT 1 FROM memberships m JOIN sources s ON s.id=m.source_id AND s.enabled=1
 JOIN artifacts a ON a.id=m.artifact_id AND a.expires>?1 WHERE m.artifact_id=network_entry_profiles.identity);
 DELETE FROM network_entry_intake WHERE expires<=?1`, stamp)
	return err
}

func forgetSelectedNetworkIntake(ctx context.Context, tx *sql.Tx, all, eraseHistory bool) error {
	filter := ""
	if !all {
		filter = " WHERE identity IN (SELECT id FROM selected_configs)"
	}
	for _, table := range []string{"network_entry_intake", "network_entry_profiles"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+filter); err != nil {
			return err
		}
	}
	// Delete historical facts last. A profile deletion above may have captured
	// an existing legacy receipt that the bounded backfill has not visited.
	if eraseHistory {
		q := "DELETE FROM network_entry_first_assessments"
		if !all {
			q += " WHERE fingerprint IN (SELECT unhex(id) FROM selected_configs)"
		}
		_, err := tx.ExecContext(ctx, q)
		return err
	}

	return nil
}
