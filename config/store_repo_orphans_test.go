package config

import "testing"

// A repository dropped by a replace takes its first-party rules, claims,
// pins and attestation memory with it, so a later repository of the same
// name starts clean. A repository that stays keeps its rows.
func TestReplaceRepositoriesPrunesFirstPartyRowsOfDroppedRepos(t *testing.T) {
	store, org := createStore(t)
	db := store.DB()
	clean := func() {
		for _, tbl := range append([]string{"package_lifecycle"}, repoOwnedTables...) {
			_, _ = db.Exec(`DELETE FROM `+tbl+` WHERE org_id=$1`, org)
		}
	}
	clean()
	t.Cleanup(clean)

	if err := ReplaceRepositoriesForOrg(store, org, []RepositoryConfig{sampleRepo("keep"), sampleRepo("drop")}); err != nil {
		t.Fatal(err)
	}
	for _, repo := range []string{"keep", "drop"} {
		for _, stmt := range []string{
			`INSERT INTO first_party_repositories (org_id, repository, config) VALUES ($1, $2, '{}')`,
			`INSERT INTO first_party_names (org_id, repository, package_name) VALUES ($1, $2, 'n')`,
			`INSERT INTO first_party_pins (org_id, repository, package_name, ref, sha256) VALUES ($1, $2, 'n', 'n/1', 'aa')`,
			`INSERT INTO first_party_attested (org_id, repository, sha256, identity) VALUES ($1, $2, 'aa', 'i')`,
			`INSERT INTO package_lifecycle (org_id, repository, format, name_key, package_name, version, state) VALUES ($1, $2, 'npm', 'n', 'n', '1.0.0', 'retired')`,
		} {
			if _, err := db.Exec(stmt, org, repo); err != nil {
				t.Fatal(err)
			}
		}
	}
	count := func(repo string) int {
		total := 0
		for _, tbl := range repoOwnedTables {
			var n int
			if err := db.QueryRow(`SELECT count(*) FROM `+tbl+` WHERE org_id=$1 AND repository=$2`, org, repo).Scan(&n); err != nil {
				t.Fatal(err)
			}
			total += n
		}
		return total
	}

	// Both replace paths: the seed/boot replace and a config save.
	if err := ReplaceRepositoriesForOrg(store, org, []RepositoryConfig{sampleRepo("keep"), sampleRepo("drop")}); err != nil {
		t.Fatal(err)
	}
	if got := count("drop"); got != 4 {
		t.Fatalf("a repository still in the list lost its first-party rows: %d of 4 left", got)
	}
	if err := SaveToStoreForOrg(store, &Config{Repositories: []RepositoryConfig{sampleRepo("keep")}}, org, true); err != nil {
		t.Fatal(err)
	}
	if got := count("drop"); got != 0 {
		t.Fatalf("dropped repository left %d first-party rows; a recreated repository would inherit them", got)
	}
	if got := count("keep"); got != 4 {
		t.Fatalf("kept repository has %d of 4 first-party rows", got)
	}
	var retired int
	if err := db.QueryRow(`SELECT count(*) FROM package_lifecycle WHERE org_id=$1 AND repository='drop'`, org).Scan(&retired); err != nil {
		t.Fatal(err)
	}
	if retired != 1 {
		t.Fatalf("dropped repository lost its lifecycle row (%d of 1): its surviving versions would be un-retired on re-create", retired)
	}
	if err := ReplaceRepositoriesForOrg(store, org, nil); err != nil {
		t.Fatal(err)
	}
	if got := count("keep"); got != 0 {
		t.Fatalf("ReplaceRepositoriesForOrg left %d first-party rows of a dropped repository", got)
	}
}
