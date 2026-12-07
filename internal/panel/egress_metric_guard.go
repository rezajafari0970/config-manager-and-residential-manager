package panel

import (
	"context"
	"fmt"
)

// These are historical totals for one measurement epoch. The live inventory
// and the publication count may fall all the way to zero without affecting them.
func (s *Store) ensureEgressMetricIntegrity() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = egressMetricState(context.Background(), tx); err != nil {
		return fmt.Errorf("cannot validate Residential metric history: %w", err)
	}
	_, err = tx.Exec(`
CREATE TRIGGER IF NOT EXISTS egress_metrics_no_delete BEFORE DELETE ON egress_metrics BEGIN
 SELECT RAISE(ABORT,'cannot delete Residential metric history');
END;
CREATE TRIGGER IF NOT EXISTS egress_metrics_no_insert BEFORE INSERT ON egress_metrics BEGIN
 SELECT RAISE(ABORT,'cannot replace Residential metric history');
END;
CREATE TRIGGER IF NOT EXISTS egress_metrics_no_rewind BEFORE UPDATE ON egress_metrics
WHEN NEW.id != OLD.id OR NEW.since != OLD.since OR NEW.baseline_inputs != OLD.baseline_inputs
 OR typeof(NEW.registered)!='integer' OR NEW.registered<0 OR (NEW.registered<OLD.registered AND NOT EXISTS
    (SELECT 1 FROM metadata WHERE key='egress-representative-registration-floor' AND typeof(value)='integer' AND value=NEW.registered))
 OR typeof(NEW.completed)!='integer' OR NEW.completed<OLD.completed
 OR typeof(NEW.first_assessments)!='integer' OR NEW.first_assessments<OLD.first_assessments
 OR typeof(NEW.definitive)!='integer' OR NEW.definitive<OLD.definitive
 OR typeof(NEW.lease_recoveries)!='integer' OR NEW.lease_recoveries<OLD.lease_recoveries
 OR typeof(NEW.unhealthy_deleted)!='integer' OR NEW.unhealthy_deleted<OLD.unhealthy_deleted
 OR NEW.first_assessments>NEW.completed OR NEW.definitive>NEW.completed
BEGIN
 SELECT RAISE(ABORT,'invalid Residential metric history update');
END;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}
