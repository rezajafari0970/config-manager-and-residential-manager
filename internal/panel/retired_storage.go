package panel

import (
	"fmt"
	"strings"
)

// The retired auxiliary feature is removed atomically on upgrade. Neither
// conversion inputs nor Residential Ads tables are modified.
func (s *Store) migrateV60() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version >= 60 {
		return err
	}
	rows, err := tx.Query("SELECT type,name FROM sqlite_master WHERE name GLOB 'side_*' AND type IN ('view','trigger','table')")
	if err != nil {
		return err
	}
	type obj struct{ typ, name string }
	var objs []obj
	for rows.Next() {
		var o obj
		if err = rows.Scan(&o.typ, &o.name); err != nil {
			rows.Close()
			return err
		}
		objs = append(objs, o)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, typ := range []string{"trigger", "view"} {
		for _, o := range objs {
			if o.typ != typ {
				continue
			}
			if _, err = tx.Exec("DROP " + strings.ToUpper(typ) + " IF EXISTS \"" + o.name + "\""); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{"side_sources", "side_partial_receipts"} {
		if _, err = tx.Exec("DROP TABLE IF EXISTS \"" + name + "\""); err != nil {
			return err
		}
	}
	for _, typ := range []string{"table"} {
		for _, o := range objs {
			if o.typ != typ || o.name == "side_sources" || o.name == "side_partial_receipts" {
				continue
			}
			if !strings.HasPrefix(o.name, "side_") {
				return fmt.Errorf("unexpected retired object")
			}
			if _, err = tx.Exec("DROP " + strings.ToUpper(typ) + " IF EXISTS \"" + o.name + "\""); err != nil {
				return err
			}
		}
	}
	if _, err = tx.Exec("DELETE FROM metadata WHERE key LIKE 'side-%'"); err != nil {
		return err
	}
	if _, err = tx.Exec("PRAGMA user_version=60"); err != nil {
		return err
	}
	return tx.Commit()
}
