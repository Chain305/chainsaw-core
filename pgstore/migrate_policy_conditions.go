package pgstore

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/chain305/chainsaw-core/tenancy"
)

// ensurePolicyConditionsSchema is the migration hook owned by WP1 (policy
// conditions and exception expiry). It is registered at the end of
// ensureEnhancedColumns, after every existing migration, so its owner edits
// only this file.
//
// It stamps every org EXCEPT the default org: a non-default org's age lives
// only in the settings table, which SQL can read. The default org's age is
// the config file overlaid by its settings row, which only the binary that
// loaded the config knows, so its rows are stamped by
// StampDefaultOrgExceptionExpiries after config load (cmd/chainsaw-proxy).
// Until then they keep expires_at NULL and the evaluator keeps computing
// created_at + the live age, i.e. exactly today's deadline.
func (s *Store) ensurePolicyConditionsSchema() error {
	if _, err := s.stampExceptionExpiries(0, notDefaultOrgScope); err != nil {
		return err
	}
	return s.ensureExceptionExpiryConstraint()
}

const (
	defaultOrgScope    = `AND p.org_id IN ('', '` + tenancy.DefaultOrgID + `')`
	notDefaultOrgScope = `AND p.org_id NOT IN ('', '` + tenancy.DefaultOrgID + `')`
)

// StampDefaultOrgExceptionExpiries stores created_at + ageDays on the
// default org's exceptions that have no expiry, then validates
// chk_policies_exception_expires if nothing is left unstamped. ageDays is
// the age the evaluator applies to the default org TODAY: the config's
// exceptions.age_days overlaid by the exception.age settings row, through
// the same normalisation as internal/server initialExceptionAge (<= 0
// means the 30-day default). A deadline that is already past stays past:
// the exception is lapsed today and stays lapsed.
//
// Callers that cannot resolve the age (seed tools, the CLI doctor) do not
// call this; the rows stay NULL and age on the evaluator fallback, which
// changes nothing.
func (s *Store) StampDefaultOrgExceptionExpiries(ageDays int) (int64, error) {
	return s.stampDefaultOrgExceptionExpiries(ageDays, "")
}

func (s *Store) stampDefaultOrgExceptionExpiries(ageDays int, scope string, scopeArgs ...any) (int64, error) {
	if ageDays <= 0 {
		ageDays = defaultExceptionAgeDays
	}
	n, err := s.stampExceptionExpiries(ageDays, defaultOrgScope+" "+scope, scopeArgs...)
	if err != nil {
		return n, err
	}
	return n, s.validateExceptionExpiryConstraint()
}

// defaultExceptionAgeDays mirrors policy.DefaultExceptionAgeDays and
// internal/server defaultExceptionAgeDays (pgstore cannot import either).
const defaultExceptionAgeDays = 30

// exceptionExpiryConstraint makes a stored expiry mandatory on every
// exception row that can decide a verdict. Before it, an exception created
// with approval gating off stored expires_at NULL and the evaluator
// computed created_at + the CURRENT org exception age, so changing
// exception.age moved the deadline of every unexpired exception, and
// shortening it lapsed some at once.
//
// Pending rows are exempt: they decide no verdict (the evaluator honours
// only status 'enabled'), and the approve path gives a NULL-expiry request
// the reviewer's window or the org age from the approval, so the reviewer,
// not this migration, chooses the deadline. Approval moves the row to
// 'enabled', where the constraint applies again.
const exceptionExpiryConstraint = "chk_policies_exception_expires"

const exceptionExpiryCheck = "CHECK (kind <> 'exception' OR status = 'pending_approval' OR expires_at IS NOT NULL)"

// exceptionExpiryStampPredicate selects the rows the stamp fills: every
// exception (kind = 'exception', or the retired allow + isVulnerable:true
// shape IsExpiredException also treats as one) with no stored expiry that
// is not pending approval.
const exceptionExpiryStampPredicate = `
	p.expires_at IS NULL
	AND p.status <> 'pending_approval'
	AND (p.kind = 'exception'
	     OR (p.mode = 'allow'
	         AND replace(lower(coalesce(p.conditions, '')), ' ', '') LIKE '%"isvulnerable":true%'))`

// stampExceptionExpiries stores created_at + the org's exception age on
// every row the predicate selects: the deadline the evaluator applies today,
// so no verdict changes. A deadline already past stays past (a lapsed
// exception is never revived); a young row is never lapsed early.
//
// The age: defaultOrgAgeDays for the default org (and its legacy
// empty-string spelling); for any other org its positive exception.age row, else 30 —
// exactly what settingsForOrg resolves, since a non-default org's config
// starts from a zero Config. Idempotent: once every row carries a deadline
// it matches nothing, so it runs on every boot. scope is ANDed onto the
// predicate; its placeholders start at $2 ($1 is defaultOrgAgeDays;
// migExec does not rebind ?).
func (s *Store) stampExceptionExpiries(defaultOrgAgeDays int, scope string, scopeArgs ...any) (int64, error) {
	res, err := s.migExec(`
		UPDATE policies p
		   SET expires_at = p.created_at + make_interval(days => CASE
		           WHEN p.org_id IN ('', '`+tenancy.DefaultOrgID+`') THEN $1::int
		           ELSE COALESCE((
		               SELECT max(CASE WHEN btrim(st.value) ~ '^[0-9]{1,9}$'
		                               THEN NULLIF(btrim(st.value)::int, 0) END)
		                 FROM settings st
		                WHERE st.org_id = p.org_id AND st.key = 'exception.age'
		           ), `+fmt.Sprint(defaultExceptionAgeDays)+`)
		       END)
		 WHERE `+exceptionExpiryStampPredicate+` `+scope,
		append([]any{defaultOrgAgeDays}, scopeArgs...)...)
	if err != nil {
		return 0, fmt.Errorf("stamp exception expiries: %w", err)
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		slog.Info("pgstore: stored an expiry on exceptions that had none", "rows", n)
	}
	return n, nil
}

// ensureExceptionExpiryConstraint adds the CHECK NOT VALID (a brief lock,
// no scan) and then validates it (a scan that does not block writes) once
// no row violates it. A constraint left by an earlier build of this change,
// which also covered pending rows, is replaced.
func (s *Store) ensureExceptionExpiryConstraint() error {
	var def string
	err := s.db.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint
		 WHERE conrelid = 'policies'::regclass AND conname = ?`, exceptionExpiryConstraint).Scan(&def)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check %s: %w", exceptionExpiryConstraint, err)
	}
	if def != "" && !strings.Contains(def, "pending_approval") {
		if _, err := s.migExec(`ALTER TABLE policies DROP CONSTRAINT IF EXISTS ` + exceptionExpiryConstraint); err != nil {
			return fmt.Errorf("drop old %s: %w", exceptionExpiryConstraint, err)
		}
		def = ""
	}
	if def == "" {
		if _, err := s.migExec(`ALTER TABLE policies ADD CONSTRAINT ` + exceptionExpiryConstraint +
			` ` + exceptionExpiryCheck + ` NOT VALID`); err != nil {
			return fmt.Errorf("add %s: %w", exceptionExpiryConstraint, err)
		}
	}
	return s.validateExceptionExpiryConstraint()
}

// validateExceptionExpiryConstraint validates the constraint unless it
// already is, or a row still violates it (a default-org row waiting for
// StampDefaultOrgExceptionExpiries). The NOT VALID constraint already
// refuses every new NULL-expiry write in the meantime.
func (s *Store) validateExceptionExpiryConstraint() error {
	var validated, unstamped bool
	if err := s.db.QueryRow(`SELECT c.convalidated,
		       EXISTS (SELECT 1 FROM policies WHERE kind = 'exception'
		                  AND status <> 'pending_approval' AND expires_at IS NULL)
		  FROM pg_constraint c
		 WHERE c.conrelid = 'policies'::regclass AND c.conname = ?`, exceptionExpiryConstraint).Scan(&validated, &unstamped); err != nil {
		return fmt.Errorf("check %s: %w", exceptionExpiryConstraint, err)
	}
	if validated || unstamped {
		return nil
	}
	if _, err := s.migExec(`ALTER TABLE policies VALIDATE CONSTRAINT ` + exceptionExpiryConstraint); err != nil {
		return fmt.Errorf("validate %s: %w", exceptionExpiryConstraint, err)
	}
	return nil
}
