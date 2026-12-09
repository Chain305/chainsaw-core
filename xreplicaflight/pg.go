package xreplicaflight

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// PGFlight is the Postgres-backed Flight implementation: a claim row with
// a lease, never a lock held across fn.
//
// Coordination protocol (docs/PLANS_INTELLIGENCE.md#plan-scan-backpressure,
// M1-B):
//
//  1. Hash the key to 64 bits (lock_key). A collision is a false
//     contention, not a correctness issue.
//
//  2. Claim: one autocommit INSERT ... ON CONFLICT that takes the row when
//     it is absent or its lease has expired. A returned row makes the
//     caller the leader. The statement returns its connection to the pool
//     at once.
//
//  3. Leader: run fn with NO connection held, then delete its own claim
//     (holder matches), so a follower stops waiting.
//
//  4. Follower: poll the claim with short queries until it is gone or
//     expired, then call peek. Each poll borrows a connection for one
//     statement.
//
// It replaced a transaction-scoped advisory lock: the leader kept its
// transaction, and so one pooled connection, for the whole of fn (the
// upstream fan-out, seconds to a minute), and a follower held another for
// its blocking wait. N concurrent scans pinned N connections, so the pool
// ceiling became a hidden concurrency ceiling for every other caller.
//
// The lease is the caller's timeout. A leader slower than that loses the
// claim to the next caller, which then runs fn too: duplicate upstream
// work, never a wrong answer. A leader that dies leaves its row until the
// lease expires; followers then see ErrLeaderCrashed and retry.
type PGFlight struct {
	db  *sql.DB
	log *slog.Logger
}

// pollInterval is how often a follower re-checks the claim.
var pollInterval = 50 * time.Millisecond

// NewPG constructs a PGFlight. Pass the writable *sql.DB from the
// shared pgstore (its migrations create xreplica_flight_claims). A nil
// logger falls back to slog.Default.
func NewPG(db *sql.DB, log *slog.Logger) *PGFlight {
	if log == nil {
		log = slog.Default()
	}
	return &PGFlight{db: db, log: log}
}

// Do implements Flight against the claim table.
func (p *PGFlight) Do(
	ctx context.Context,
	key string,
	timeout time.Duration,
	fn func(ctx context.Context) (any, error),
	peek func(ctx context.Context) (any, error),
) (any, error) {
	if p == nil || p.db == nil {
		// Belt and suspenders: if the caller wired a nil PGFlight we
		// still want correct behaviour, not a panic.
		return fn(ctx)
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	lockKey := claimKey(key)
	holder := newHolder()

	var got string
	err := p.db.QueryRowContext(ctx, `INSERT INTO xreplica_flight_claims (lock_key, holder, expires_at)
		VALUES ($1, $2, now() + $3 * interval '1 millisecond')
		ON CONFLICT (lock_key) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
		WHERE xreplica_flight_claims.expires_at <= now()
		RETURNING holder`, lockKey, holder, timeout.Milliseconds()).Scan(&got)
	switch {
	case err == nil:
		// Leader. fn runs with no connection checked out.
		defer p.release(lockKey, holder)
		return fn(ctx)
	case errors.Is(err, sql.ErrNoRows):
		return p.waitAndPeek(ctx, lockKey, timeout, peek)
	default:
		// No claim table, pool exhausted, DB down: we'd rather do N
		// upstream fetches than fail the Scan.
		p.log.Debug("xreplicaflight: claim failed, running fn directly", "err", err)
		return fn(ctx)
	}
}

// release drops this caller's claim. A failure leaves the row to expire.
func (p *PGFlight) release(lockKey int64, holder string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := p.db.ExecContext(ctx, `DELETE FROM xreplica_flight_claims WHERE lock_key = $1 AND holder = $2`,
		lockKey, holder); err != nil {
		p.log.Warn("xreplicaflight: release failed; the claim expires on its lease", "err", err)
	}
}

// waitAndPeek is the follower path: poll until the leader's claim is gone
// or expired, then re-read the cache via peek.
func (p *PGFlight) waitAndPeek(
	ctx context.Context,
	lockKey int64,
	timeout time.Duration,
	peek func(ctx context.Context) (any, error),
) (any, error) {
	deadline := time.Now().Add(timeout)
	for {
		var held bool
		err := p.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM xreplica_flight_claims
			WHERE lock_key = $1 AND expires_at > now())`, lockKey).Scan(&held)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			return nil, fmt.Errorf("xreplicaflight: wait for leader: %w", err)
		}
		if !held {
			break
		}
		if !time.Now().Before(deadline) {
			return nil, ErrFlightTimeout
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(min(pollInterval, time.Until(deadline))):
		}
	}

	// Re-read the cache. If peek returns nil, signal ErrLeaderCrashed
	// so callers can distinguish "I asked the follower to wait for
	// the leader and there's nothing to show for it" from a normal
	// cache miss.
	result, err := peek(ctx)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, ErrLeaderCrashed
	}
	return result, nil
}

// claimKey folds hashKey's two halves into the table's BIGINT key.
func claimKey(key string) int64 {
	hi, lo := hashKey(key)
	return int64(hi)<<32 | int64(uint32(lo))
}

// newHolder names one claim, so a leader whose lease was taken over never
// deletes its successor's row.
func newHolder() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// hashKey derives two 32-bit halves from a SHA-256 prefix of the key.
//
// Choice of SHA-256: we don't need cryptographic strength here — any
// well-mixed hash would do — but the stdlib already imports SHA-256 in
// several other places (internal/checksum, artifact digests), so this
// keeps the dependency surface flat. The top 8 bytes provide 2^64
// namespace; at chainsaw scale (~10^5 distinct package@version keys in
// flight), the Birthday-Paradox collision probability is ~3×10^-10.
// A collision causes false serialization, not a correctness bug.
//
// We return int32 (not uint32) because the stdlib's database/sql
// driver layer binds Go int32 → Postgres int4, which is the type
// pg_advisory_xact_lock(int, int) expects. uint32 > 2^31-1 would
// need an explicit cast on the Go side.
func hashKey(key string) (int32, int32) {
	sum := sha256.Sum256([]byte(key))
	hi := int32(binary.BigEndian.Uint32(sum[0:4]))
	lo := int32(binary.BigEndian.Uint32(sum[4:8]))
	return hi, lo
}

// Ensure PGFlight satisfies Flight at compile time.
var _ Flight = (*PGFlight)(nil)
