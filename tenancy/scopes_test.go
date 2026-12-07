package tenancy

import "testing"

// TestRBACScopesFlagDefaultsOff is the headline DARK guard: with the env var
// unset, the feature is OFF. Phase 1 ships in exactly this state.
func TestRBACScopesFlagDefaultsOff(t *testing.T) {
	t.Setenv(rbacScopesFlagEnv, "")
	if rbacScopesEnabled() {
		t.Fatal("CHAINSAW_RBAC_SCOPES_ENABLED must default OFF")
	}
	if RBACScopesEnabled() {
		t.Fatal("exported RBACScopesEnabled must default OFF")
	}
}

func TestRBACScopesFlagParsing(t *testing.T) {
	on := []string{"1", "true", "TRUE", "on", "On", "yes", "enable", "enabled"}
	for _, v := range on {
		t.Setenv(rbacScopesFlagEnv, v)
		if !rbacScopesEnabled() {
			t.Fatalf("value %q should enable the flag", v)
		}
	}
	off := []string{"", "0", "false", "off", "no", "disabled", "garbage", " "}
	for _, v := range off {
		t.Setenv(rbacScopesFlagEnv, v)
		if rbacScopesEnabled() {
			t.Fatalf("value %q should NOT enable the flag", v)
		}
	}
}

func TestDecodeResourceScopesSafeDefaults(t *testing.T) {
	// Empty / null / whitespace / explicit empty object → nil = UNSCOPED
	// (full org-wide access; today's behaviour). This is the compatibility
	// invariant: every existing role row (default '{}') stays unscoped.
	for _, raw := range []string{"", "   ", "{}", "  {}  "} {
		if got := DecodeResourceScopes(raw); got != nil {
			t.Fatalf("DecodeResourceScopes(%q) = %#v, want nil (unscoped)", raw, got)
		}
	}

	// A well-formed object naming only unregistered resources is unscoped:
	// unscopable resources are always org-wide.
	if got := DecodeResourceScopes(`{"policies":{"repo_ids":["r1"]}}`); got != nil {
		t.Fatalf("unregistered resource should decode to nil, got %#v", got)
	}
}

func TestDecodeResourceScopesParsesSample(t *testing.T) {
	got := DecodeResourceScopes(`{"findings":{"repo_ids":["repo-1"," repo-2 ","repo-1",""],"self":true}}`)
	if got == nil {
		t.Fatal("expected a non-nil ResourceScopes for a findings scope")
	}
	s, ok := got[ResourceFindings]
	if !ok {
		t.Fatalf("expected a findings scope, got %#v", got)
	}
	if s.IsDenyAll() {
		t.Fatal("a well-formed scope must not be deny-all")
	}
	if !s.Self {
		t.Fatal("expected self=true")
	}
	// De-duped, trimmed, empties dropped, order preserved.
	want := []string{"repo-1", "repo-2"}
	if len(s.RepoIDs) != len(want) {
		t.Fatalf("repo_ids = %#v, want %#v", s.RepoIDs, want)
	}
	for i := range want {
		if s.RepoIDs[i] != want[i] {
			t.Fatalf("repo_ids = %#v, want %#v", s.RepoIDs, want)
		}
	}
}

func TestDecodeResourceScopesUnparseableFailsClosed(t *testing.T) {
	// Present-but-malformed JSON must fail CLOSED to a deny-all sentinel for
	// every registered resource — NEVER the empty/unscoped default (which
	// would fail OPEN; plan finding 16).
	got := DecodeResourceScopes(`{"findings": this is not json`)
	if got == nil {
		t.Fatal("unparseable scopes must NOT decode to nil (that is fail-open)")
	}
	s, ok := got[ResourceFindings]
	if !ok || !s.IsDenyAll() {
		t.Fatalf("unparseable scopes must be deny-all for findings, got %#v", got)
	}
}

func TestScopableRegistry(t *testing.T) {
	if !IsScopableResource(ResourceFindings) {
		t.Fatal("findings must be a registered scopable resource")
	}
	if IsScopableResource("policies") {
		t.Fatal("policies is not scopable in Phase 1")
	}
	if len(ScopableResources()) == 0 {
		t.Fatal("expected at least one scopable resource")
	}
}

// TestFlagOffNoNewDenial is the ANTI-REGRESSION guard at the tenancy layer.
// It proves that with the feature flag OFF, the presence of a decoded
// resource scope changes NOTHING about the permission model: a permission
// that a role has today is still granted. The scope decode path can never
// strip or gate a granted permission.
//
// The identity.HasPermission counterpart (an identity carrying ResourceScopes
// still authorizes exactly as today) lives in internal/reqctx, which owns the
// Identity type; core/tenancy is the public open-core module and must not
// import the private internal packages.
func TestFlagOffNoNewDenial(t *testing.T) {
	t.Setenv(rbacScopesFlagEnv, "")
	if RBACScopesEnabled() {
		t.Fatal("precondition: flag must be off")
	}

	// A scoped role config exists in the column...
	scopes := DecodeResourceScopes(`{"findings":{"repo_ids":["only-repo-x"]}}`)
	if scopes == nil {
		t.Fatal("expected a decodable scope for the fixture")
	}

	// ...and the built-in permission model is entirely unaffected by it:
	// a member still has findings:read, exactly as today. Nothing in the
	// scope decode path can strip or gate a granted permission.
	if !RoleAllows(RoleMember, PermFindingsRead) {
		t.Fatal("member lost findings:read — scope plumbing changed permission behaviour")
	}
	perms := PermissionsForRole(RoleMember)
	if !perms[PermFindingsRead] {
		t.Fatal("PermissionsForRole changed under scope plumbing")
	}
}

// D2: repositories are scopable. A repos scope narrows to its listed names
// (case-insensitively, as repository names are), an empty list reaches none,
// and a malformed column reaches none.
func TestRepoScopeAllowed(t *testing.T) {
	if !IsScopableResource(ResourceRepos) {
		t.Fatal("repos must be a registered scopable resource")
	}
	var unscoped ResourceScopes
	if names, scoped := unscoped.Repos(); scoped || names != nil {
		t.Fatalf("nil scopes: Repos() = %v, %v; want unscoped", names, scoped)
	}
	if !unscoped.RepoAllowed("anything") {
		t.Fatal("positive control: an unscoped identity reaches every repository")
	}
	if !DecodeResourceScopes(`{"findings":{"repo_ids":["a"]}}`).RepoAllowed("b") {
		t.Fatal("a findings-only scope must not narrow repositories")
	}
	named := DecodeResourceScopes(`{"repos":{"repo_ids":["npm-team"," PyPI-Team "]}}`)
	for repo, want := range map[string]bool{"npm-team": true, "NPM-Team": true, "pypi-team": true, "maven": false, "": false} {
		if got := named.RepoAllowed(repo); got != want {
			t.Errorf("RepoAllowed(%q) = %v, want %v", repo, got, want)
		}
	}
	empty := DecodeResourceScopes(`{"repos":{"repo_ids":[]}}`)
	if names, scoped := empty.Repos(); !scoped || len(names) != 0 || empty.RepoAllowed("npm-team") {
		t.Fatalf("empty repos scope: %v %v; must reach no repository", names, scoped)
	}
	malformed := DecodeResourceScopes(`{"repos": nope`)
	if names, scoped := malformed.Repos(); !scoped || len(names) != 0 || malformed.RepoAllowed("npm-team") {
		t.Fatalf("malformed scopes must deny every repository, got %v %v", names, scoped)
	}
	deny := DenyAllResourceScopes()
	if deny.RepoAllowed("npm-team") || !deny[ResourceRepos].IsDenyAll() {
		t.Fatal("DenyAllResourceScopes must deny repositories")
	}
}

// TestSecurityGuard_ProjectsPredicateDecodeFailsClosed: a repos scope may
// name projects (D1). A stored projects value that is not a list of strings
// must reach no repository, never decode to unscoped; a well-formed one is
// kept for the loader to resolve, and an unresolved project reaches nothing.
func TestSecurityGuard_ProjectsPredicateDecodeFailsClosed(t *testing.T) {
	for _, raw := range []string{
		`{"repos":{"projects":"payments"}}`,
		`{"repos":{"projects":[1]}}`,
		`{"repos":{"repo_ids":["npm-team"],"projects":{"p":true}}}`,
	} {
		rs := DecodeResourceScopes(raw)
		if rs == nil || !rs[ResourceRepos].IsDenyAll() {
			t.Errorf("%s decoded to %+v, want deny-all", raw, rs)
		}
		if rs.RepoAllowed("npm-team") {
			t.Errorf("%s reached npm-team", raw)
		}
	}
	// Positive control: a well-formed predicate keeps its projects, and
	// until resolved they reach nothing but the listed repositories.
	rs := DecodeResourceScopes(`{"repos":{"repo_ids":["npm-team"],"projects":[" payments ","payments",""]}}`)
	if got := rs[ResourceRepos].Projects; len(got) != 1 || got[0] != "payments" {
		t.Fatalf("projects = %v, want [payments]", got)
	}
	if rs[ResourceRepos].IsDenyAll() || !rs.RepoAllowed("npm-team") || rs.RepoAllowed("payments") {
		t.Errorf("well-formed predicate: %+v", rs)
	}
	if only := DecodeResourceScopes(`{"repos":{"projects":["payments"]}}`); only.RepoAllowed("npm-team") {
		t.Error("an unresolved projects-only scope reached a repository")
	}
}
