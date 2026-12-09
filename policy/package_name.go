package policy

import (
	"net/url"
	"strings"

	"github.com/chain305/chainsaw-core/tenancy"
	"github.com/chain305/chainsaw-core/typosquat"
)

// Package-name identity, one rule per ecosystem. The proxy checks a
// download under the name its repository resolver gives the request
// (pip PEP 503-normalised, NuGet lowercased, Go decoded, Maven
// group:artifact, npm @scope/name, Docker as the client sent it). A rule
// or exception may be typed in any spelling the registry treats as the
// same package; these functions turn both sides into one comparable form,
// so a block written `my_crate`, `nginx` or `org/apache/...` matches the
// coordinate it names, and nothing else.
//
// dockerHub says the repository's upstream is Docker Hub. Only there is a
// bare image `nginx` the same image as `library/nginx`; on ghcr.io, quay.io,
// ECR, a hosted repository or a group they are two images, so the fold is
// skipped. Pass false when the upstream is unknown: for an exception or an
// allow rule that over-blocks, never the reverse.
//
// The root binary uses PackageNameKey for the quarantine and publish
// identity (internal/server canonicalPackageName / repoPackageName), so all
// three surfaces share one rule.

// CanonicalPackageName returns name in the spelling the store keeps and
// the API echoes: alternative encodings undone (Go `!`-escaping, Maven's
// directory form, npm's `%2f` scope separator, and on Docker Hub the host
// prefix and implicit `library/`) and the registry's own normal form
// applied where it has one (PEP 503 for PyPI; lowercase for NuGet,
// Composer and Docker). Case-sensitive registries keep their case, and
// Cargo keeps the crate's own `-`/`_` spelling. An unknown or empty format
// returns name trimmed.
func CanonicalPackageName(format, name string, dockerHub bool) string {
	name = strings.TrimSpace(name)
	if name == "" || name == "*" {
		return name
	}
	switch EcosystemForFormat(strings.ToLower(strings.TrimSpace(format))) {
	case EcoPyPI:
		return typosquat.NormalizePyPI(name)
	case EcoNuGet, EcoComposer:
		return strings.ToLower(name)
	case EcoDocker:
		// OCI repository names are lowercase on every registry.
		name = strings.ToLower(name)
		if dockerHub {
			return canonicalDockerHubName(name)
		}
		return name
	case EcoGo:
		return decodeGoCase(name)
	case EcoMaven:
		// org/apache/x/artifact (the repository path) and
		// org.apache.x/artifact are org.apache.x:artifact. An artifactId
		// never holds a `/`, so the last one splits group from artifact.
		if i := strings.LastIndex(name, "/"); !strings.Contains(name, ":") && i > 0 && i < len(name)-1 {
			return strings.ReplaceAll(name[:i], "/", ".") + ":" + name[i+1:]
		}
	case EcoNPM:
		// @scope%2fname is how npm puts a scoped name in one path segment.
		// Only these two escapes: a decode must be idempotent, and no npm
		// name holds a `%`.
		return npmUnescaper.Replace(name)
	}
	return name
}

var npmUnescaper = strings.NewReplacer("%2f", "/", "%2F", "/", "%40", "@")

// PackageNameKey is the identity key: two names name the same package in
// format exactly when their keys are equal. It is CanonicalPackageName
// plus the folds the registry applies but does not spell: case on Swift
// and CocoaPods, and case and `-`/`_` on Cargo (crates.io refuses a crate
// that differs from an existing one only there). npm, Maven, Go, RubyGems
// and every other format keep their case: `JSONStream` and `jsonstream`,
// or github.com/Foo/x and github.com/foo/x, are different packages.
func PackageNameKey(format, name string, dockerHub bool) string {
	n := CanonicalPackageName(format, name, dockerHub)
	switch EcosystemForFormat(strings.ToLower(strings.TrimSpace(format))) {
	case EcoSwift, EcoCocoaPods:
		return strings.ToLower(n)
	case EcoCargo:
		return strings.ReplaceAll(strings.ToLower(n), "_", "-")
	}
	return n
}

// IsDockerHubHost reports whether host (optionally with :443) is Docker Hub.
func IsDockerHubHost(host string) bool {
	switch strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ":443") {
	case "docker.io", "registry-1.docker.io", "index.docker.io", "registry.hub.docker.com":
		return true
	}
	return false
}

// DockerHubUpstream reports whether a repository of this type and remote
// URL proxies Docker Hub. Hosted and group repositories never do (a group's
// members are not known here, and an unknown upstream must not fold).
func DockerHubUpstream(repoType, remoteURL string) bool {
	if !strings.EqualFold(strings.TrimSpace(repoType), "proxy") {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(remoteURL))
	return err == nil && IsDockerHubHost(u.Host)
}

// caseSensitiveRegistry reports the ecosystems where two names differing
// only in case are, or can be, two packages with two owners.
func caseSensitiveRegistry(format string) bool {
	switch EcosystemForFormat(strings.ToLower(strings.TrimSpace(format))) {
	case EcoNPM, EcoMaven, EcoGo, EcoRubyGems:
		return true
	}
	return false
}

// canonicalDockerHubName drops a Docker Hub host and gives a bare official
// image its implicit `library/` namespace. A pattern with a wildcard is not
// given `library/`: `acme*` must keep reaching `acme/app`.
func canonicalDockerHubName(name string) string {
	for _, host := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/", "registry.hub.docker.com/"} {
		if rest, ok := strings.CutPrefix(name, host); ok && rest != "" {
			name = rest
			break
		}
	}
	if !strings.Contains(name, "/") && !strings.ContainsAny(name, "*?[") {
		return "library/" + name
	}
	return name
}

// decodeGoCase undoes the module proxy's case encoding: `!` followed by a
// lowercase letter is that letter uppercased (golang.org/x/mod/module
// EscapePath). Anything else is kept as written, so a wildcard pattern
// survives, which module.UnescapePath would refuse.
func decodeGoCase(name string) string {
	if !strings.Contains(name, "!") {
		return name
	}
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); i++ {
		if name[i] == '!' && i+1 < len(name) && name[i+1] >= 'a' && name[i+1] <= 'z' {
			b.WriteByte(name[i+1] - 'a' + 'A')
			i++
			continue
		}
		b.WriteByte(name[i])
	}
	return b.String()
}

// RepoNameLookup resolves a repository name to its format and whether it
// proxies Docker Hub; ok=false when the repository is not known.
type RepoNameLookup func(repo string) (format string, dockerHub bool, ok bool)

// WithCanonicalTargetName returns p with its identifier's package name in
// the spelling it will be matched as (CanonicalPackageName), so the API
// echoes and the UI shows what the rule covers. The format comes from the
// target repository (lookup), else from a one-entry ecosystems condition
// (upstream unknown, so no Docker Hub fold); when neither resolves the name
// is kept as typed. The store applies it on save and `chainsaw policy
// apply` on the file's side of its diff, with the same lookup data, so the
// two agree. Rows saved before this ran need no migration:
// matchesPackageName canonicalises both sides.
func WithCanonicalTargetName(p Policy, lookup RepoNameLookup) Policy {
	name := p.Identifier.TargetPackageName
	if name == "" || name == "*" {
		return p
	}
	if repo := p.Identifier.TargetPackageRepo; repo != "" && repo != "*" && lookup != nil {
		if format, hub, ok := lookup(repo); ok {
			p.Identifier.TargetPackageName = CanonicalPackageName(format, name, hub)
			return p
		}
	}
	if len(p.Conditions.Ecosystems) == 1 {
		p.Identifier.TargetPackageName = CanonicalPackageName(p.Conditions.Ecosystems[0], name, false)
	}
	return p
}

func (s *Store) withCanonicalTargetName(p Policy) Policy {
	return WithCanonicalTargetName(p, s.repoNameLookup)
}

// repoNameLookup reads the org's repository row. Several rows (names that
// differ only in case) with different answers resolve to not-known.
func (s *Store) repoNameLookup(repo string) (string, bool, bool) {
	if s == nil || s.sql == nil {
		return "", false, false
	}
	rows, err := s.sql.DB().Query(`SELECT format, type, remote_url FROM repositories WHERE org_id=? AND LOWER(name)=LOWER(?)`,
		tenancy.NormalizeOrgID(s.orgID), repo)
	if err != nil {
		return "", false, false
	}
	defer rows.Close()
	seen := 0
	var format string
	var hub bool
	for rows.Next() {
		var f, t, u string
		if rows.Scan(&f, &t, &u) != nil {
			return "", false, false
		}
		h := DockerHubUpstream(t, u)
		if seen > 0 && (f != format || h != hub) {
			return "", false, false
		}
		format, hub = f, h
		seen++
	}
	return format, hub, seen > 0
}
