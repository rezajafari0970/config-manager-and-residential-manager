package panel

import (
	"context"
	"log"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/convert"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/networkclass"
)

const networkExitPageSize = 32
const networkExitWorkers = networkclass.ExitLookupWorkers

type networkExitCursor struct {
	hash   string
	tested int64
}

// Each pass has a fixed upper bound. A steady stream of new receipts cannot
// keep older work behind the page boundary, even when a lookup fails.
var networkExitClassifyDue = `
 SELECT r.hash,r.tested FROM conversion_results r
 JOIN conversion_evidence e ON e.hash=r.hash
 LEFT JOIN network_exit_results x ON x.raw_hash=r.hash
 WHERE r.core='passed' AND r.connection='passed' AND r.code='https_payload_verified' AND r.valid_until>?1 AND r.version=?2
 AND r.runtime_hash=r.candidate_hash
 AND r.tested>=coalesce((SELECT CAST(value AS INTEGER) FROM metadata WHERE key='network-reset-epoch'),0)
 AND r.tested>0 AND r.tested<=?3 AND (r.tested,r.hash)>(?4,?5)
 AND (x.raw_hash IS NULL OR x.candidate_hash!=r.candidate_hash OR x.tested!=r.tested OR x.version!=?7 OR x.expires<=?1 OR ` + exitMetadataDue("x", "?1") + `)
 AND CASE WHEN json_valid(e.metadata) THEN
  json_extract(e.metadata,'$.checks.network_exit_version')='v4' AND json_extract(e.metadata,'$.checks.network_exit_status')='observed'
  AND json_extract(e.metadata,'$.code')=r.code AND json_extract(e.metadata,'$.raw_sha256')=r.hash AND json_extract(e.metadata,'$.pipeline')=r.version
  AND json_type(e.metadata,'$.tested')='integer' AND json_extract(e.metadata,'$.tested') BETWEEN r.tested AND ?1
  AND json_extract(e.metadata,'$.tested')<r.valid_until AND json_extract(e.metadata,'$.candidate_sha256')=r.candidate_hash AND json_extract(e.metadata,'$.runtime_sha256')=r.candidate_hash END
 AND ` + networkExitOwnedSQL("r.hash") + `
 ORDER BY r.tested,r.hash LIMIT ?6`

func (s *Store) networkExitPage(ctx context.Context, now, through int64, after networkExitCursor) ([]networkExitCursor, error) {
	rows, err := s.workerReader().QueryContext(ctx, networkExitClassifyDue, now, convert.Version, through, after.tested, after.hash, networkExitPageSize, networkclass.ExitAnalysisVersion)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := make([]networkExitCursor, 0, networkExitPageSize)
	for rows.Next() {
		var row networkExitCursor
		if err = rows.Scan(&row.hash, &row.tested); err != nil {
			return nil, err
		}
		page = append(page, row)
	}
	return page, rows.Err()
}

// Fully drain a bounded-time snapshot before waiting for another one. The
// current hashes include requests still doing provider I/O, not just those
// waiting in a channel. The loop alone owns active and never holds a DB reader
// while waiting on a classifier.
func (s *Store) runNetworkExitPass(ctx context.Context, classify func(context.Context, string) error) error {
	through := time.Now().UnixMilli()
	var after networkExitCursor
	active := make(map[string]bool, networkExitWorkers)
	done := make(chan string, networkExitWorkers)
	defer func() {
		for len(active) > 0 {
			delete(active, <-done)
		}
	}()
	for s.backgroundIO.wait(ctx, 4*time.Second) {
		page, err := s.networkExitPage(ctx, time.Now().UnixMilli(), through, after)
		if err != nil {
			return err
		}
		for _, item := range page {
			if len(active) == networkExitWorkers {
				select {
				case h := <-done:
					delete(active, h)
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			if active[item.hash] {
				continue
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			active[item.hash] = true
			go func(hash string) {
				sub, cancel := context.WithTimeout(ctx, 25*time.Second)
				if err := classify(sub, hash); err != nil && ctx.Err() == nil {
					log.Print("network exit independent lane will retry")
				}
				cancel()
				done <- hash
			}(item.hash)
		}
		if len(page) < networkExitPageSize {
			return nil
		}
		after = page[len(page)-1]
	}
	return ctx.Err()
}

func (s *Store) runExitClassificationQueue(ctx context.Context, classify func(context.Context, string) error) {
	for ctx.Err() == nil {
		if err := s.runNetworkExitPass(ctx, classify); err != nil && ctx.Err() == nil {
			log.Print("network exit pending scan will retry")
		}
		timer := time.NewTimer(4 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
