package pgstore

import "fmt"

// ensureUploadScanSchema creates the tables behind the optional upload
// scanner (WP-SU, internal/server/upload_scan.go). New tables, so nothing
// busy is altered.
//
//   - upload_scan_verdicts: one org's verdict on one uploaded file, bound to
//     the bytes it judged (logical_path + sha256). Per-org by key: the same
//     bytes in another org are another row. This is never the shared
//     intelligence_reports row (INV-S3: tenant bytes never author it).
//   - upload_scan_repositories: a repository's mode override (empty inherits
//     CHAINSAW_UPLOAD_SCAN_MODE) and when every live upload in it first had
//     a verdict row (enforce waits for that).
func (s *Store) ensureUploadScanSchema() error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS upload_scan_verdicts (
			org_id TEXT NOT NULL,
			repository TEXT NOT NULL,
			logical_path TEXT NOT NULL,
			sha256 TEXT NOT NULL,
			format TEXT NOT NULL,
			package_name TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL CHECK (state IN ('pending', 'clean', 'flagged', 'blocked', 'error', 'exempt')),
			decision TEXT NOT NULL DEFAULT '',
			rule_id TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			matcher_epoch INTEGER NOT NULL DEFAULT 0,
			analyzer_epoch INTEGER NOT NULL DEFAULT 0,
			policy_digest TEXT NOT NULL DEFAULT '',
			report JSONB,
			scanned_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, repository, logical_path, sha256)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_upload_scan_verdicts_pkg ON upload_scan_verdicts (org_id, repository, package_name)`,
		`CREATE INDEX IF NOT EXISTS idx_upload_scan_verdicts_work ON upload_scan_verdicts (org_id, state, updated_at)`,
		`CREATE TABLE IF NOT EXISTS upload_scan_repositories (
			org_id TEXT NOT NULL,
			repository TEXT NOT NULL,
			mode TEXT NOT NULL DEFAULT '' CHECK (mode IN ('', 'off', 'shadow', 'enforce')),
			backfill_completed_at TIMESTAMPTZ,
			actor TEXT NOT NULL DEFAULT '',
			updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (org_id, repository)
		)`,
	} {
		if _, err := s.migExec(stmt); err != nil {
			return fmt.Errorf("upload scan schema: %w", err)
		}
	}
	return nil
}
