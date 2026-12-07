package panel

func (s *Store) migrateV61() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version >= 61 {
		return err
	}
	if _, err = tx.Exec("CREATE INDEX IF NOT EXISTS egress_accepted_due_partial ON egress_jobs(next_run,hash) WHERE ever_accepted=1; PRAGMA user_version=61;"); err != nil {
		return err
	}
	return tx.Commit()
}
