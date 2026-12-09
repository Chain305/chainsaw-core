package pgstore

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chain305/chainsaw-core/tenancy"
)

// TestSecurityGuard_WP1_ExceptionExpiryIsMandatory (DB): after boot every
// enabled or disabled exception row stores an expiry, the constraint refuses
// one without (pending rows excepted), and the stamp gives each NULL row
// exactly the deadline the evaluator applies today — created_at + the org's
// age — in EVERY org, the default org included:
//
//   - a lapsed exception stays lapsed (stamping a future date would revive
//     a waiver that already expired: a fail-open);
//   - a young one gets created_at + the configured age, not 30 days (a
//     config age above 30 must not lapse it early);
//   - a pending request stays NULL: the reviewer chooses its expiry.
//
// The fixture is legacy-shaped: the constraint is dropped first so
// kind='exception' rows with NULL expiry can exist, as they do on a
// database the previous release wrote.
func TestSecurityGuard_WP1_ExceptionExpiryIsMandatory(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("CHAINSAW_DATABASE_URL"))
	if dsn == "" {
		if os.Getenv("CHAINSAW_TEST_REQUIRE_DB") != "" {
			t.Fatal("CHAINSAW_TEST_REQUIRE_DB is set but CHAINSAW_DATABASE_URL is empty")
		}
		t.Skip("CHAINSAW_DATABASE_URL not set; skipping integration test")
	}
	store, err := Open(dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db := store.DB()

	constraintState := func() (exists, validated bool) {
		t.Helper()
		err := db.QueryRow(`SELECT true, convalidated FROM pg_constraint WHERE conrelid = 'policies'::regclass AND conname = $1`,
			exceptionExpiryConstraint).Scan(&exists, &validated)
		if err != nil && !strings.Contains(err.Error(), "no rows") {
			t.Fatalf("read constraint: %v", err)
		}
		return exists, validated
	}
	if _, v := constraintState(); !v {
		t.Fatalf("%s not validated after boot", exceptionExpiryConstraint)
	}

	nonce := fmt.Sprintf("%d", time.Now().UnixNano())
	org := "wp1exp_org_" + nonce
	agedOrg := "wp1exp_aged_" + nonce
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM policies WHERE id LIKE $1`, "%_"+nonce)
		for _, o := range []string{org, agedOrg} {
			_, _ = db.Exec(`DELETE FROM settings WHERE org_id = $1`, o)
			_, _ = db.Exec(`DELETE FROM orgs WHERE id = $1`, o)
		}
		// Leave the shared database with a validated constraint.
		if err := store.ensureExceptionExpiryConstraint(); err != nil {
			t.Errorf("restore constraint: %v", err)
		}
	})
	for _, o := range []string{org, agedOrg, tenancy.DefaultOrgID} {
		if _, err := db.Exec(`INSERT INTO orgs (id, name, slug) VALUES ($1, $1, $1) ON CONFLICT DO NOTHING`, o); err != nil {
			t.Fatalf("insert org %s: %v", o, err)
		}
	}
	if _, err := db.Exec(`INSERT INTO settings (org_id, key, value) VALUES ($1, 'exception.age', '45')`, agedOrg); err != nil {
		t.Fatalf("insert exception.age: %v", err)
	}

	now := time.Now().UTC()
	precedence := -int(time.Now().UnixNano() % 1_000_000_000)
	insert := func(orgID, id, kind, status, conditions string, created time.Time) error {
		precedence--
		_, err := db.Exec(`
			INSERT INTO policies (id, org_id, name, precedence, mode, status, kind, conditions,
			                      parameter_hash, created_at, updated_at, expires_at)
			VALUES ($1, $2, $1, $7, 'allow', $3, $4, $5, $1, $6, $6, NULL)`,
			id, orgID, status, kind, conditions, created, precedence)
		return err
	}
	p := func(s string) string { return s + "_" + nonce }
	days := func(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

	// The live constraint: an enabled kind='exception' row with no expiry
	// is refused; a pending one is not.
	if err := insert(org, p("nullexc"), "exception", "enabled", `{}`, now); err == nil || !strings.Contains(err.Error(), exceptionExpiryConstraint) {
		t.Fatalf("NULL-expiry exception insert: err=%v, want a %s violation", err, exceptionExpiryConstraint)
	}
	if err := insert(org, p("pendok"), "exception", "pending_approval", `{}`, now); err != nil {
		t.Fatalf("NULL-expiry PENDING exception refused: %v", err)
	}

	// Legacy shape: drop the constraint, as on a pre-upgrade database.
	if _, err := db.Exec(`ALTER TABLE policies DROP CONSTRAINT ` + exceptionExpiryConstraint); err != nil {
		t.Fatalf("drop constraint: %v", err)
	}
	const dfltAge = 45 // the config's exceptions.age_days for the default org
	vuln := `{"isVulnerable":true}`
	rows := []struct {
		org, id, kind, status, cond string
		created                     time.Time
		want                        *time.Duration // nil = stays NULL
	}{
		{org, p("young"), "", "enabled", vuln, now.Add(-days(10)), ptr(days(30))},
		{org, p("lapsed"), "exception", "enabled", `{}`, now.Add(-days(40)), ptr(days(30))},
		{org, p("disabled"), "exception", "disabled", `{}`, now.Add(-days(40)), ptr(days(30))},
		{agedOrg, p("aged"), "exception", "enabled", `{}`, now.Add(-days(40)), ptr(days(45))},
		{org, p("pending"), "exception", "pending_approval", `{}`, now.Add(-days(40)), nil},
		{org, p("pendvuln"), "", "pending_approval", vuln, now.Add(-days(40)), nil},
		// Default org: the age is the config's 45, never now()+7d and never 30.
		{tenancy.DefaultOrgID, p("dfltlapsed"), "exception", "enabled", `{}`, now.Add(-days(70)), ptr(days(dfltAge))},
		{tenancy.DefaultOrgID, p("dfltyoung"), "exception", "enabled", `{}`, now.Add(-days(35)), ptr(days(dfltAge))},
		{"", p("blanklapsed"), "", "enabled", vuln, now.Add(-days(70)), ptr(days(dfltAge))},
		{tenancy.DefaultOrgID, p("dfltpending"), "exception", "pending_approval", `{}`, now.Add(-days(70)), nil},
		{org, p("plain"), "", "enabled", `{}`, now, nil},
	}
	for _, r := range rows {
		if err := insert(r.org, r.id, r.kind, r.status, r.cond, r.created); err != nil {
			t.Fatalf("insert %s: %v", r.id, err)
		}
	}
	expiresOf := func(id string) *time.Time {
		t.Helper()
		var e *time.Time
		if err := db.QueryRow(`SELECT expires_at FROM policies WHERE id = $1`, id).Scan(&e); err != nil {
			t.Fatalf("read %s: %v", id, err)
		}
		return e
	}

	// Boot migration: every org but the default, then the constraint. A
	// default-org row is still unstamped, so the constraint must stay NOT
	// VALID rather than fail the boot.
	scope := `AND p.id LIKE $2`
	if _, err := store.stampExceptionExpiries(0, notDefaultOrgScope+" "+scope, "%_"+nonce); err != nil {
		t.Fatalf("boot stamp: %v", err)
	}
	if err := store.ensureExceptionExpiryConstraint(); err != nil {
		t.Fatalf("boot constraint with default-org rows unstamped: %v", err)
	}
	if ex, v := constraintState(); !ex || v {
		t.Fatalf("constraint exists=%v validated=%v with default-org rows unstamped; want NOT VALID", ex, v)
	}
	for _, id := range []string{p("dfltlapsed"), p("dfltyoung"), p("blanklapsed")} {
		if e := expiresOf(id); e != nil {
			t.Errorf("%s stamped %s by the boot migration, which cannot know the default org's age", id, e.UTC())
		}
	}

	// After config load: the default org, with its resolved age.
	if _, err := store.stampDefaultOrgExceptionExpiries(dfltAge, scope, "%_"+nonce); err != nil {
		t.Fatalf("default-org stamp: %v", err)
	}
	if _, v := constraintState(); !v {
		t.Error("constraint not validated once every row was stamped")
	}
	for _, r := range rows {
		e := expiresOf(r.id)
		if r.want == nil {
			if e != nil {
				t.Errorf("%s (status %s): stamped %s, want NULL", r.id, r.status, e.UTC())
			}
			continue
		}
		want := r.created.Add(*r.want)
		if e == nil {
			t.Errorf("%s: not stamped", r.id)
			continue
		}
		if d := e.Sub(want); d < -time.Minute || d > time.Minute {
			t.Errorf("%s: expires_at %s, want created_at + %v = %s", r.id, e.UTC(), *r.want, want)
		}
		if lapsedToday := now.Sub(r.created) > *r.want; lapsedToday != now.After(*e) {
			t.Errorf("%s: lapsed before the stamp=%v, after=%v — the stamp changed a verdict", r.id, lapsedToday, now.After(*e))
		}
	}

	// Idempotent: nothing left to stamp.
	if n, err := store.stampExceptionExpiries(dfltAge, scope, "%_"+nonce); err != nil || n != 0 {
		t.Errorf("second stamp: n=%d err=%v, want 0", n, err)
	}
	// The validated constraint refuses a new NULL-expiry exception.
	if err := insert(tenancy.DefaultOrgID, p("dfltzero"), "exception", "enabled", `{}`, now.Add(-days(10))); err == nil {
		t.Fatal("NULL-expiry exception accepted by the validated constraint")
	}
}

func ptr(d time.Duration) *time.Duration { return &d }

// TestExceptionExpiryHookIsWired: the hook only helps if boot calls both
// halves, and the proxy stamps the default org after config load.
func TestExceptionExpiryHookIsWired(t *testing.T) {
	b, err := os.ReadFile("migrate_policy_conditions.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	body := src[strings.Index(src, "func (s *Store) ensurePolicyConditionsSchema()"):]
	body = body[:strings.Index(body, "\n}\n")]
	for _, want := range []string{"s.stampExceptionExpiries(0, notDefaultOrgScope)", "s.ensureExceptionExpiryConstraint()"} {
		if !strings.Contains(body, want) {
			t.Errorf("ensurePolicyConditionsSchema no longer calls %s", want)
		}
	}
	if exceptionExpiryCheck != "CHECK (kind <> 'exception' OR status = 'pending_approval' OR expires_at IS NOT NULL)" {
		t.Error("constraint definition changed")
	}
	main, err := os.ReadFile("../../cmd/chainsaw-proxy/main.go")
	if err != nil {
		t.Skipf("proxy source not beside core (open-core checkout): %v", err)
	}
	if !strings.Contains(string(main), "store.StampDefaultOrgExceptionExpiries(cfg.ExceptionAgeDays())") {
		t.Error("cmd/chainsaw-proxy no longer stamps the default org's exceptions after config load")
	}
}
