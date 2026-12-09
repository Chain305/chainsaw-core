package pgstore

// ensureCIIdentityColumns adds ci_trust_rules.provider (WP4). A GitHub
// Enterprise Server rule's issuer (https://<host>/_services/token) is a path
// a self-managed GitLab issuer could also have been saved with, so the
// issuer alone cannot say which provider a row is: a GHES rule is trusted
// only when this column names it, and a GitLab rule saved earlier with such
// an issuer fails closed. Nullable with no default (rows before it read
// NULL); ci_trust_rules is a small table.
func (s *Store) ensureCIIdentityColumns() error {
	return s.addColumnIfMissing("ci_trust_rules", "provider", "TEXT")
}
