package panel

import (
	"log"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
)

const slotContractRepairKey = "probe-slot-capacity20-retry-v1"

// A slot-contract bug in older builds classified unstarted sandboxes as
// infrastructure failures. Requeue those still owned, exact-current inputs
// once after the compatible helper ships. Never promote or erase evidence.
func (s *Store) scheduleProbeSlotRepairBackfill() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var done int
	if err = tx.QueryRow("SELECT count(*) FROM metadata WHERE key=?", slotContractRepairKey).Scan(&done); err != nil {
		return err
	}
	if done > 0 {
		return tx.Commit()
	}
	now := time.Now().UnixMilli()
	res, err := tx.Exec(`
UPDATE conversion_jobs SET next_run=0,state='queued',failures=0
WHERE token='' AND next_run>?
AND hash IN (
 SELECT r.hash FROM conversion_results r
 JOIN conversion_work_inputs live ON live.hash=r.hash
 WHERE r.version=? AND r.core='blocked'
 AND r.connection='not_run'
 AND r.code='probe_infrastructure_error'
)`, now, convert.Version)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO metadata(key,value) VALUES(?,'1')", slotContractRepairKey); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		log.Printf("probe_slot_contract_real_reprobe_queued=%d", n)
	}
	return nil
}
