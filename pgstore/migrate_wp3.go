package pgstore

// ensureCIRunColumn adds events.ci_run: the CI run (JSON) behind a request
// authenticated with a credential the CI OIDC exchange minted, exported on
// the events stream.
//
// Big-table rule: nullable, no default, so ADD COLUMN is a catalog-only
// change (no rewrite of events under ACCESS EXCLUSIVE). Nothing to
// backfill: rows written before it carry no attribution to recover. Audit
// rows carry the same attribution inside metadata (no column).
func (s *Store) ensureCIRunColumn() error {
	return s.addColumnIfMissing("events", "ci_run", "TEXT")
}
