package pgstore

// ensureDigestIndexScoping is the migration hook owned by DIGESTIDX (content-
// digest index scoping). It runs after ensureBypassClosureSchema, which
// creates both tables, and is idempotent.
//
//   - blocked_content_digests.global goes. A global row refused its bytes in
//     every org, and the bytes were whatever ONE org's repository fetched
//     from an upstream that org's admin chose: one org could refuse any
//     package in every org. Every row already carries the org that recorded
//     it, so dropping the column leaves each former global row scoped to
//     that org. The table is new in this unreleased wave; production has no
//     rows.
//   - docker_tag_digests keys on (org, image, tag, digest): a tag names an
//     index AND its per-platform manifests, so one tag has several rows.
//     Both tables are small and new: no rewrite of a big one.
func (s *Store) ensureDigestIndexScoping() error {
	for _, stmt := range []string{
		`ALTER TABLE blocked_content_digests DROP COLUMN IF EXISTS global`,
		`ALTER TABLE docker_tag_digests DROP CONSTRAINT IF EXISTS docker_tag_digests_pkey`,
		`CREATE UNIQUE INDEX IF NOT EXISTS uq_docker_tag_digests_alias ON docker_tag_digests (org_id, image, tag, manifest_digest)`,
	} {
		if _, err := s.migExec(stmt); err != nil {
			return err
		}
	}
	return nil
}
