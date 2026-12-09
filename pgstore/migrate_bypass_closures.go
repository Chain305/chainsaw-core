package pgstore

// ensureBypassClosureSchema is the migration hook owned by WP7b (bypass
// closures). blocked_content_digests is the content-digest block index: the
// SHA-256 of bytes a repository refused for a coordinate (a policy block,
// quarantine, malware), so the same bytes are refused under any other name,
// path or repository. org-scoped rows apply to their org; global rows
// (malware) to every org. A new, small table: no rewrite of a big one.
func (s *Store) ensureBypassClosureSchema() error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS blocked_content_digests (
			org_id       TEXT NOT NULL,
			sha256       TEXT NOT NULL,
			format       TEXT NOT NULL,
			package      TEXT NOT NULL,
			version      TEXT NOT NULL,
			repository   TEXT NOT NULL DEFAULT '',
			reason       TEXT NOT NULL DEFAULT '',
			global       BOOLEAN NOT NULL DEFAULT FALSE,
			recorded_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, sha256, format, package, version)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_blocked_content_digests_coord ON blocked_content_digests (org_id, format, package, version)`,
		// docker_manifest_bindings: the blobs each manifest a docker
		// repository served under an image name references (WP7b #4).
		`CREATE TABLE IF NOT EXISTS docker_manifest_bindings (
			org_id          TEXT NOT NULL,
			repository      TEXT NOT NULL,
			image           TEXT NOT NULL,
			blob_digest     TEXT NOT NULL,
			manifest_digest TEXT NOT NULL,
			recorded_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, repository, image, blob_digest)
		)`,
		// docker_tag_digests: the tags a judged manifest digest was served
		// under, so a version-pinned rule on one tag covers its aliases.
		`CREATE TABLE IF NOT EXISTS docker_tag_digests (
			org_id          TEXT NOT NULL,
			image           TEXT NOT NULL,
			tag             TEXT NOT NULL,
			manifest_digest TEXT NOT NULL,
			recorded_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, image, tag)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_docker_tag_digests_digest ON docker_tag_digests (org_id, image, manifest_digest)`,
	} {
		if _, err := s.migExec(stmt); err != nil {
			return err
		}
	}
	return nil
}
