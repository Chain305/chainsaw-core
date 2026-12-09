package pgstore

// ensureAPKSchema is the migration hook owned by WP5a (apk repository format). It is
// registered at the end of ensureEnhancedColumns, after every existing
// migration, so its owner edits only this file. Empty until then.
func (s *Store) ensureAPKSchema() error {
	return nil
}
