package config

import (
	"database/sql"
	"fmt"
)

// repoOwnedTables hold per-repository first-party rules and state keyed by
// (org_id, repository) with no foreign key (core/pgstore/
// migrate_wpt3_first_party.go). A repository dropped from the stored list
// must take them with it: a later repository of the same name would
// otherwise inherit another platform's name claims, digest pins and
// attestation rules.
//
// package_lifecycle is deliberately NOT here. A hosted repository's
// package_versions rows (and blobs) outlive its removal from the list, so a
// repository recreated under the same name serves the same versions again;
// dropping their lifecycle rows would silently un-retire them (fail open).
// The org purge (simulate.PurgeTables) deletes all five tables.
var repoOwnedTables = []string{
	"first_party_repositories",
	"first_party_names",
	"first_party_pins",
	"first_party_attested",
}

// pruneRepoOwnedRowsTx deletes repoOwnedTables rows whose repository is no
// longer one of the org's repositories. Called after a replace, in its
// transaction, so a repository that stays in the list keeps its rows.
func pruneRepoOwnedRowsTx(tx *sql.Tx, orgID string) error {
	for _, tbl := range repoOwnedTables {
		if _, err := tx.Exec(`DELETE FROM `+tbl+` t WHERE t.org_id = ? AND NOT EXISTS (
			SELECT 1 FROM repositories r WHERE r.org_id = t.org_id AND r.name = t.repository)`, orgID); err != nil {
			return fmt.Errorf("prune %s: %w", tbl, err)
		}
	}
	return nil
}
