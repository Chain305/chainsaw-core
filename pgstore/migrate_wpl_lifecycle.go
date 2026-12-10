package pgstore

import "fmt"

// ensurePackageLifecycleSchema creates package_lifecycle (WP-L): the
// active / deprecated / retired state of a hosted repository's own
// versions. A new table, so nothing busy is altered.
//
//   - name_key is policy.PackageNameKey of the name, so every spelling the
//     registry folds together (PEP 503, NuGet case, ...) is one row.
//   - version is the version, or for docker the manifest digest
//     ("sha256:<hex>"); a retired index also writes a row per child
//     manifest it lists, with parent_version naming the index.
//   - state is what applies now; deprecate_at / retire_at schedule a later
//     state, read against the clock on every request (no job flips them).
func (s *Store) ensurePackageLifecycleSchema() error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS package_lifecycle (
			org_id TEXT NOT NULL,
			repository TEXT NOT NULL,
			format TEXT NOT NULL,
			name_key TEXT NOT NULL,
			package_name TEXT NOT NULL,
			version TEXT NOT NULL,
			parent_version TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL CHECK (state IN ('active', 'deprecated', 'retired')),
			replacement_version TEXT NOT NULL DEFAULT '',
			deprecate_at TIMESTAMPTZ,
			retire_at TIMESTAMPTZ,
			reason TEXT NOT NULL DEFAULT '',
			actor TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, repository, name_key, version)
		)`,
	} {
		if _, err := s.migExec(stmt); err != nil {
			return fmt.Errorf("package lifecycle schema: %w", err)
		}
	}
	return nil
}
