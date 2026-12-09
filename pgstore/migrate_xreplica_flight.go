package pgstore

// ensureXReplicaFlightClaims creates the claim table behind
// core/xreplicaflight's PGFlight. A row is a lease: one replica runs a
// scan for lock_key until expires_at, and the others poll for the row to
// go. It replaced a transaction-scoped advisory lock that kept a pooled
// connection checked out for the whole upstream fan-out (M1-B in
// docs/PLANS_INTELLIGENCE.md#plan-scan-backpressure). No org_id: the key
// is a hash of a public package coordinate, shared by every org.
func (s *Store) ensureXReplicaFlightClaims() error {
	_, err := s.migExec(`CREATE TABLE IF NOT EXISTS xreplica_flight_claims (
		lock_key BIGINT PRIMARY KEY,
		holder TEXT NOT NULL,
		expires_at TIMESTAMPTZ NOT NULL
	)`)
	return err
}
