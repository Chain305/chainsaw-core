package pgstore

// ensureHelmSchema is the migration hook owned by WP5b (helm repository format). It is
// registered at the end of ensureEnhancedColumns, after every existing
// migration, so its owner edits only this file. Empty until then.
func (s *Store) ensureHelmSchema() error {
	return nil
}
