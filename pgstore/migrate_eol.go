package pgstore

import "fmt"

// ensureEOLSchema is the migration hook owned by WP6 (end-of-life data lane). It is
// registered at the end of ensureEnhancedColumns, after every existing
// migration, so its owner edits only this file.
//
// The end-of-life dataset (core/eol: products, release cycles, EOL dates
// and package identifiers, from endoflife.date or an offline bundle) is
// global reference data like cve_epss: no org_id, shared by every tenant,
// replaced whole by each refresh (core/eol PGStore.Save). Three small new
// tables (~500 products, ~5,000 cycles); nothing existing is altered.
func (s *Store) ensureEOLSchema() error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS eol_products (
			name TEXT PRIMARY KEY,
			label TEXT NOT NULL DEFAULT '',
			identifiers TEXT NOT NULL DEFAULT '[]'
		)`,
		`CREATE TABLE IF NOT EXISTS eol_cycles (
			product TEXT NOT NULL REFERENCES eol_products(name) ON DELETE CASCADE,
			cycle TEXT NOT NULL,
			codename TEXT NOT NULL DEFAULT '',
			release_date DATE,
			eol_date DATE,
			is_eol BOOLEAN NOT NULL DEFAULT FALSE,
			latest TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (product, cycle)
		)`,
		`CREATE TABLE IF NOT EXISTS eol_dataset (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			source TEXT NOT NULL DEFAULT '',
			generated_at TIMESTAMPTZ,
			loaded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
	} {
		if _, err := s.migExec(stmt); err != nil {
			return fmt.Errorf("eol schema: %w", err)
		}
	}
	return nil
}
