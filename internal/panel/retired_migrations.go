package panel

import "strconv"

func (s *Store) migrateV56() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version >= 56 {
		return err
	}
	if err = migrateFreshResidential(tx); err != nil {
		return err
	}
	if err = migrateResidentialHealthClock(tx); err != nil {
		return err
	}
	if _, err = tx.Exec("PRAGMA user_version=56"); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) migrateV57() error { return s.advanceRetiredSchema(57) }
func (s *Store) migrateV58() error { return s.advanceRetiredSchema(58) }
func (s *Store) migrateV59() error { return s.advanceRetiredSchema(59) }
func (s *Store) advanceRetiredSchema(version int) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&current); err != nil || current >= version {
		return err
	}
	if _, err = tx.Exec("PRAGMA user_version=" + strconv.Itoa(version)); err != nil {
		return err
	}
	return tx.Commit()
}
