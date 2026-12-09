package policy

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chain305/chainsaw-core/pgstore"
)

// nameCases: a rule written as `rule` against a download the resolver
// names `req`. block is whether a BLOCK rule matches (restrictive: it keeps
// the old case-insensitive match plus the registry's identity folds);
// exc is whether an EXCEPTION matches (permissive: identity only).
var nameCases = []struct {
	format, rule, req string
	block, exc        bool
}{
	// PyPI: PEP 503.
	{"pip", "foo_bar", "foo-bar", true, true},
	{"pypi", "Foo.Bar", "foo-bar", true, true},
	{"pip", "foobar", "foo-bar", false, false},
	// Cargo: case and -/_ are one crate on crates.io.
	{"cargo", "my_crate", "my-crate", true, true},
	{"cargo", "My-Crate", "my_crate", true, true},
	{"cargo", "mycrate", "my-crate", false, false},
	// Docker Hub ("docker-hub": format docker, ctx.DockerHub): implicit
	// library/ and the Docker Hub host.
	{"docker-hub", "nginx", "library/nginx", true, true},
	{"docker-hub", "library/nginx", "nginx", true, true},
	{"docker-hub", "docker.io/library/nginx", "nginx", true, true},
	{"docker-hub", "docker.io/library/nginx", "library/nginx", true, true},
	{"docker-hub", "index.docker.io/acme/app", "acme/app", true, true},
	{"docker-hub", "NGINX", "library/nginx", true, true},
	{"docker-hub", "nginx", "acme/nginx", false, false},
	{"docker-hub", "ghcr.io/acme/app", "acme/app", false, false},
	// Any other upstream (ghcr.io, quay.io, ECR, hosted, group, unknown):
	// nginx and library/nginx are two images. A block still folds them
	// (over-block); an exception or allow must not.
	{"docker", "nginx", "library/nginx", true, false},
	{"docker", "library/nginx", "nginx", true, false},
	{"docker", "docker.io/library/nginx", "library/nginx", true, false},
	{"docker", "NGINX", "nginx", true, true},
	{"docker", "acme/app", "acme/app", true, true},
	// Go: the !-escaped path is its decoded path; case is the module's.
	{"go", "github.com/!burnt!sushi/toml", "github.com/BurntSushi/toml", true, true},
	{"go", "github.com/BurntSushi/toml", "github.com/!burnt!sushi/toml", true, true},
	{"go", "github.com/burntsushi/toml", "github.com/BurntSushi/toml", true, false},
	{"go", "github.com/!burnt!sushi/toml", "github.com/burntsushi/toml", true, false},
	{"go", "github.com/foo/x", "github.com/foo/y", false, false},
	// Maven/Gradle: the repository path and group/artifact forms.
	{"maven", "org/apache/logging/log4j/log4j-core", "org.apache.logging.log4j:log4j-core", true, true},
	{"maven", "org.apache.logging.log4j/log4j-core", "org.apache.logging.log4j:log4j-core", true, true},
	{"gradle", "org/apache/logging/log4j/log4j-core", "org.apache.logging.log4j:log4j-core", true, true},
	{"maven", "org/apache/logging/log4j/log4j-api", "org.apache.logging.log4j:log4j-core", false, false},
	{"maven", "Org.Apache:Foo", "org.apache:foo", true, false},
	// npm: scope encoding; case-sensitive; separators distinct.
	{"npm", "@scope%2fname", "@scope/name", true, true},
	{"npm", "%40scope%2Fname", "@scope/name", true, true},
	{"npm", "JSONStream", "jsonstream", true, false},
	{"npm", "foo_bar", "foo-bar", false, false},
	{"npm", "@scope/name", "@other/name", false, false},
	// NuGet, Composer: case-insensitive.
	{"nuget", "Newtonsoft.Json", "newtonsoft.json", true, true},
	{"composer", "Monolog/Monolog", "monolog/monolog", true, true},
	// RubyGems: case-sensitive, - and _ distinct.
	{"rubygems", "foo_bar", "foo-bar", false, false},
	{"rubygems", "Rails", "rails", true, false},
	{"rubygems", "rails", "rails", true, true},
	// Others keep the old case-insensitive equality.
	{"apk", "Curl", "curl", true, true},
	{"helm", "nginx-ingress", "nginx-ingress", true, true},
	{"apt", "libssl3", "libssl3", true, true},
	{"yum", "openssl", "openssl-libs", false, false},
	{"", "Foo_Bar", "foo_bar", true, true},
}

// TestSecurityGuard_POLICY_NameCanonicalPerEcosystem: a block rule or
// reserved namespace written in any spelling the registry treats as the
// same package matches the download (else the block is a silent no-op:
// fail-open), and an exception never matches a DIFFERENT package (Go
// case variants, RubyGems/npm `-` vs `_`, npm case). Runs through the real
// evaluator, not the helper, so a call site bypassing it goes red too.
func TestSecurityGuard_POLICY_NameCanonicalPerEcosystem(t *testing.T) {
	for _, c := range nameCases {
		format, hub := splitHub(c.format)
		ctx := EvaluationContext{Repository: "r", RepositoryFormat: format, DockerHub: hub, PackageName: c.req, PackageVersion: "1.0.0"}
		block := Policy{ID: "b", Status: StatusEnabled, Mode: ModeBlock,
			Identifier: Identifier{TargetPackageName: c.rule}}
		if got := verdict(t, []Policy{block}, ctx) == ModeBlock; got != c.block {
			t.Errorf("%s: block rule %q vs request %q matched=%v, want %v", c.format, c.rule, c.req, got, c.block)
		}
		exc := Policy{ID: "e", Kind: KindException, Status: StatusEnabled, Mode: ModeAllow,
			Identifier: Identifier{TargetPackageName: c.rule, TargetPackageVersion: "1.0.0"}}
		if got := MatchesPolicyIdentifier(ctx, exc); got != c.exc {
			t.Errorf("%s: exception %q vs request %q matched=%v, want %v", c.format, c.rule, c.req, got, c.exc)
		}
		allow := Policy{ID: "a", Status: StatusEnabled, Mode: ModeAllow,
			Identifier: Identifier{TargetPackageName: c.rule}}
		if got := MatchesPolicyIdentifier(ctx, allow); got != c.exc {
			t.Errorf("%s: allow rule %q vs request %q matched=%v, want %v", c.format, c.rule, c.req, got, c.exc)
		}
		// Storing the canonical spelling must not change what matches.
		stored := CanonicalPackageName(format, c.rule, hub)
		exc.Identifier.TargetPackageName = stored
		if got := MatchesPolicyIdentifier(ctx, exc); got != c.exc {
			t.Errorf("%s: stored exception %q (typed %q) vs %q matched=%v, want %v", c.format, stored, c.rule, c.req, got, c.exc)
		}
		if CanonicalPackageName(format, stored, hub) != stored {
			t.Errorf("%s: CanonicalPackageName not idempotent on %q", c.format, c.rule)
		}
	}

	reserved := []struct {
		format, pattern, req string
		want                 bool
	}{
		{"cargo", "my_corp_*", "my-corp-app", true},
		{"pip", "acme_*", "acme-tools", true},
		{"docker-hub", "docker.io/acme/*", "acme/app", true},
		{"docker-hub", "nginx", "library/nginx", true},
		{"docker-hub", "acme*", "acme/app", true},
		{"docker", "nginx", "library/nginx", false},
		{"docker", "acme/*", "acme/app", true},
		{"maven", "com/acme/*", "com.acme:lib", true},
		{"go", "github.com/!acme/*", "github.com/Acme/x", true},
		{"npm", "@acme/", "@other/x", false},
		{"rubygems", "acme_*", "acme-x", false},
	}
	for _, c := range reserved {
		format, hub := splitHub(c.format)
		ctx := EvaluationContext{Repository: "r", RepositoryFormat: format, DockerHub: hub, PackageName: c.req, PackageVersion: "1.0.0"}
		pol := Policy{ID: "n", Status: StatusEnabled, Mode: ModeBlock,
			Conditions: Conditions{ReservedNamespaces: []string{c.pattern}}}
		if got := verdict(t, []Policy{pol}, ctx) == ModeBlock; got != c.want {
			t.Errorf("%s: reserved %q vs %q matched=%v, want %v", c.format, c.pattern, c.req, got, c.want)
		}
	}
}

func splitHub(format string) (string, bool) {
	if format == "docker-hub" {
		return "docker", true
	}
	return format, false
}

// The save path stores the canonical spelling (and the API echoes it), with
// the format taken from the target repository's row.
func TestStore_CanonicalTargetNameOnSave(t *testing.T) {
	dsn := os.Getenv("CHAINSAW_DATABASE_URL")
	if dsn == "" {
		t.Skip("CHAINSAW_DATABASE_URL not set; skipping database test")
	}
	db, err := pgstore.Open(dsn)
	if err != nil {
		t.Fatalf("open pgstore: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	root, err := NewStore(db)
	if err != nil {
		t.Fatalf("new policy store: %v", err)
	}
	orgID := "test-canonname-" + strings.ReplaceAll(time.Now().UTC().Format("20060102150405.000000000"), ".", "")
	t.Cleanup(func() {
		_, _ = db.DB().Exec(`DELETE FROM policies WHERE org_id=?`, orgID)
		_, _ = db.DB().Exec(`DELETE FROM repositories WHERE org_id=?`, orgID)
	})
	for _, r := range [][4]string{
		{"hub", "docker", "proxy", "https://registry-1.docker.io"},
		{"ghcr", "docker", "proxy", "https://ghcr.io"},
		{"dockerlocal", "docker", "hosted", "https://registry-1.docker.io"},
		{"gomods", "go", "proxy", "https://proxy.golang.org"},
		{"central", "maven", "proxy", "https://repo1.maven.org/maven2"},
	} {
		if _, err := db.DB().Exec(`INSERT INTO repositories(org_id, name, format, type, remote_url) VALUES(?,?,?,?,?)`,
			orgID, r[0], r[1], r[2], r[3]); err != nil {
			t.Fatalf("seed repository: %v", err)
		}
	}
	store := root.ForOrg(orgID)
	cases := []struct {
		repo, eco, typed, want string
	}{
		{"hub", "", "docker.io/library/nginx", "library/nginx"},
		{"hub", "", "Redis", "library/redis"},
		{"ghcr", "", "Nginx", "nginx"},
		{"dockerlocal", "", "nginx", "nginx"},
		{"", "docker", "nginx", "nginx"},
		{"gomods", "", "github.com/!burnt!sushi/toml", "github.com/BurntSushi/toml"},
		{"Central", "", "org/apache/logging/log4j/log4j-core", "org.apache.logging.log4j:log4j-core"},
		{"", "pypi", "Foo_Bar", "foo-bar"},
		{"unknown-repo", "", "Foo_Bar", "Foo_Bar"},
	}
	for i, c := range cases {
		p := Policy{Name: "canon-" + c.repo + c.typed, Mode: ModeBlock, Status: StatusEnabled, Precedence: 100 + i,
			Identifier: Identifier{TargetPackageRepo: c.repo, TargetPackageName: c.typed}}
		if c.eco != "" {
			p.Conditions.Ecosystems = []string{c.eco}
		}
		created, err := store.Create(p)
		if err != nil {
			t.Fatalf("create %q: %v", c.typed, err)
		}
		if created.Identifier.TargetPackageName != c.want {
			t.Errorf("create %q: stored %q, want %q", c.typed, created.Identifier.TargetPackageName, c.want)
		}
		// An update re-canonicalises what it is given.
		created.Identifier.TargetPackageName = c.typed
		updated, err := store.Update(created.ID, created)
		if err != nil {
			t.Fatalf("update %q: %v", c.typed, err)
		}
		if updated.Identifier.TargetPackageName != c.want {
			t.Errorf("update %q: stored %q, want %q", c.typed, updated.Identifier.TargetPackageName, c.want)
		}
	}
}
