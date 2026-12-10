package pgstore

import "fmt"

// ensureDockerPushVerdictSchema creates docker_push_verdicts (WP-SD): the
// per-org verdict of the optional scan of a pushed docker image's OS
// packages. A new table, so nothing busy is altered.
//
//   - keyed by the org, the hosted repository, the image and the manifest
//     digest ("sha256:<hex>"): the same digest pushed by another org, or to
//     another repository, has its own row. Never a cross-org fact, and
//     never written to intelligence_reports.
//   - state: scanned (assessed), not_assessed (the scan finished and found
//     nothing it can judge: no package database, a release with no
//     advisories), pending (the scan did not finish: never served under
//     enforce) or not_image (a signature, SBOM or chart).
//   - decision: allow or block, from the org's policy; empty while pending.
//   - os_packages and the distribution release are kept so a new
//     vulnerability database re-judges the image without reading its bytes.
//   - children: an index's per-platform manifests; its verdict is the worst
//     of theirs. blobs: the config and layers an image manifest names, so a
//     blob pull is served under enforce only for a servable manifest.
func (s *Store) ensureDockerPushVerdictSchema() error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS docker_push_verdicts (
			org_id TEXT NOT NULL,
			repository TEXT NOT NULL,
			image TEXT NOT NULL,
			manifest_digest TEXT NOT NULL,
			tag TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL CHECK (state IN ('scanned', 'not_assessed', 'pending', 'not_image')),
			decision TEXT NOT NULL DEFAULT '' CHECK (decision IN ('', 'allow', 'block')),
			rule_id TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			policy_digest TEXT NOT NULL DEFAULT '',
			scanner_db_digest TEXT NOT NULL DEFAULT '',
			distro TEXT NOT NULL DEFAULT '',
			release TEXT NOT NULL DEFAULT '',
			os_packages JSONB,
			findings JSONB,
			children JSONB,
			blobs JSONB,
			scanned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, repository, image, manifest_digest)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_docker_push_verdicts_state ON docker_push_verdicts (state, scanned_at)`,
	} {
		if _, err := s.migExec(stmt); err != nil {
			return fmt.Errorf("docker push verdict schema: %w", err)
		}
	}
	return nil
}
