package pgstore

// ensureFirstPartySchema creates the tables behind first-party upstreams
// (WP-T3): a proxy repository whose remote is the org's own artifact
// platform (its hosted repositories), governed by Chainsaw on consumption.
// All four are new and small; no existing table is altered.
//
//   - first_party_repositories: the per-repository opt-in and its rules
//     (JSON, as repository_cleanup.policy). No row = off, today's behaviour.
//   - first_party_names: names the platform has served through Chainsaw.
//     Each one is claimed by that repository in a group: it never falls
//     through to a public member (dependency confusion).
//   - first_party_pins: the SHA-256 of the first bytes served per
//     (repository, name, file path or docker tag). Different bytes later
//     are refused, so the platform's artefacts are immutable on consumption.
//   - first_party_attested: artefact digests whose signed attestation
//     verified against the repository's configured identity, so the check
//     runs once per digest and holds on every replica.
func (s *Store) ensureFirstPartySchema() error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS first_party_repositories (
			org_id TEXT NOT NULL,
			repository TEXT NOT NULL,
			config TEXT NOT NULL DEFAULT '{}',
			updated_by TEXT,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, repository)
		)`,
		`CREATE TABLE IF NOT EXISTS first_party_names (
			org_id TEXT NOT NULL,
			repository TEXT NOT NULL,
			package_name TEXT NOT NULL,
			first_seen_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, repository, package_name)
		)`,
		`CREATE TABLE IF NOT EXISTS first_party_pins (
			org_id TEXT NOT NULL,
			repository TEXT NOT NULL,
			package_name TEXT NOT NULL,
			ref TEXT NOT NULL,
			sha256 TEXT NOT NULL,
			first_seen_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, repository, ref)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_first_party_pins_name ON first_party_pins (org_id, repository, package_name)`,
		`CREATE TABLE IF NOT EXISTS first_party_attested (
			org_id TEXT NOT NULL,
			repository TEXT NOT NULL,
			sha256 TEXT NOT NULL,
			identity TEXT NOT NULL,
			via TEXT NOT NULL DEFAULT '',
			verified_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, repository, sha256, identity)
		)`,
	} {
		if _, err := s.migExec(stmt); err != nil {
			return err
		}
	}
	return nil
}
