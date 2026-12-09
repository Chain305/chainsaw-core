package policy

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// VersionCompareFunc orders two versions of one ecosystem: negative, zero
// or positive as a sorts before, equal to or after b. An error means one
// of them is not a version in that ecosystem.
type VersionCompareFunc func(a, b string) (int, error)

// versionComparators holds the per-ecosystem orderings identifier.
// targetPackageVersion is evaluated with. core cannot import the root
// module's comparators (PEP 440, Maven, deb, rpm, apk, ...), so the root
// binary registers them at startup (internal/vulnscan
// RegisterPolicyVersionComparators). An ecosystem with none registered,
// and every core-only binary such as the CLI, keeps the Masterminds
// semver path.
var (
	versionComparatorsMu sync.RWMutex
	versionComparators   = map[Ecosystem]VersionCompareFunc{}
)

// RegisterVersionComparator installs (nil removes) the ordering for eco.
func RegisterVersionComparator(eco Ecosystem, cmp VersionCompareFunc) {
	versionComparatorsMu.Lock()
	defer versionComparatorsMu.Unlock()
	if cmp == nil {
		delete(versionComparators, eco)
		return
	}
	versionComparators[eco] = cmp
}

func versionComparatorFor(format string) (Ecosystem, VersionCompareFunc) {
	eco := EcosystemForFormat(strings.ToLower(strings.TrimSpace(format)))
	if eco == "" {
		return "", nil
	}
	versionComparatorsMu.RLock()
	defer versionComparatorsMu.RUnlock()
	return eco, versionComparators[eco]
}

// versionUnparseableRecorder counts version constraints the ecosystem's
// comparator could not decide, which then fell back to the semver /
// exact-match path. Installed by cmd/chainsaw-proxy alongside the other
// recorders; nil-safe.
var versionUnparseableRecorder func(ecosystem string)

// SetVersionUnparseableRecorder installs (nil clears) the recorder.
func SetVersionUnparseableRecorder(rec func(ecosystem string)) {
	versionUnparseableRecorder = rec
}

// versionUnparseableLogged dedupes the warning per (ecosystem, constraint).
// Constraints come from policies, so the set is bounded by the policy
// count; the version is request input and is deliberately not in the key.
var versionUnparseableLogged sync.Map

func reportVersionUnparseable(eco Ecosystem, version, constraint string, err error) {
	if rec := versionUnparseableRecorder; rec != nil {
		rec(string(eco))
	}
	if _, seen := versionUnparseableLogged.LoadOrStore(string(eco)+"\x00"+constraint, struct{}{}); !seen {
		slog.Warn("policy: version constraint not decidable by the ecosystem comparator; using semver / exact match",
			"ecosystem", eco, "constraint", constraint, "version", version, "error", err)
	}
}

// errSemverRangeSyntax marks a constraint written in Masterminds range
// syntax (^, ~, x-ranges, hyphen ranges) that the clause grammar below
// does not model. It is routed to the semver path unchanged, as it was
// before comparators existed, and is not counted as unparseable.
var errSemverRangeSyntax = errors.New("semver range syntax")

var (
	semverRangeSyntax = regexp.MustCompile(`(^|[\s,|])[\^~]|(^|[.\s,|])[xX*](\.|$|[\s,|])|\s-\s`)
	clauseToken       = regexp.MustCompile(`(<=|>=|!=|==|=|<|>)?\s*([^\s,<>=]+)`)
)

// matchWithComparator evaluates constraint against version with cmp.
// Grammar: OR-groups split on "||"; within a group, clauses separated by
// commas and/or whitespace are ANDed; a clause is an optional operator
// (<, <=, >, >=, =, ==, !=) and a version; a bare version means equal.
// Any error leaves the decision to the caller's fallback.
func matchWithComparator(cmp VersionCompareFunc, version, constraint string) (bool, error) {
	if semverRangeSyntax.MatchString(constraint) {
		return false, errSemverRangeSyntax
	}
	for _, group := range strings.Split(constraint, "||") {
		ok, err := matchClauseGroup(cmp, version, group)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func matchClauseGroup(cmp VersionCompareFunc, version, group string) (bool, error) {
	locs := clauseToken.FindAllStringSubmatchIndex(group, -1)
	if len(locs) == 0 {
		return false, fmt.Errorf("empty constraint clause %q", group)
	}
	// Everything between tokens must be separators, or the group holds
	// something the grammar does not model.
	prev := 0
	for _, l := range locs {
		if strings.Trim(group[prev:l[0]], " \t,") != "" {
			return false, fmt.Errorf("unrecognised text %q in %q", group[prev:l[0]], group)
		}
		prev = l[1]
	}
	if strings.Trim(group[prev:], " \t,") != "" {
		return false, fmt.Errorf("unrecognised text %q in %q", group[prev:], group)
	}
	all := true
	for _, l := range locs {
		op := ""
		if l[2] >= 0 {
			op = group[l[2]:l[3]]
		}
		sat, err := clauseHolds(cmp, version, op, group[l[4]:l[5]])
		if err != nil {
			return false, err
		}
		// Keep comparing after a miss: a clause that does not parse must
		// still surface as an error rather than hide behind an earlier
		// false.
		all = all && sat
	}
	return all, nil
}

// partialVersion is a constraint version Masterminds semver reads as a
// prefix wildcard: one or two numeric segments ("2", "1.0", "v2.14").
var partialVersion = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?$`)

// releasePrefix is the leading numeric release of a version: "1.1" of
// "1.1rc1", "1.1-alpha", "1.1~rc1".
var releasePrefix = regexp.MustCompile(`^v?\d+(?:\.\d+)*`)

// clauseHolds decides one clause. A one- or two-segment version is read
// the way Masterminds semver — the only matcher before per-ecosystem
// comparators — read it: as the prefix range [1.0, 1.1). So `1.0` and
// `=1.0` match 1.0.5, `!=1.0` excludes the 1.0 line, `<=1.0` means below
// 1.1 and `>1.0` means 1.1 or later; `<1.0` and `>=1.0` are unchanged.
// Reading `1.0` as one exact version silently stopped every existing
// block rule pinned that way from covering 1.0.x.
func clauseHolds(cmp VersionCompareFunc, version, op, target string) (bool, error) {
	m := partialVersion.FindStringSubmatch(target)
	if m == nil {
		c, err := cmp(version, target)
		if err != nil {
			return false, err
		}
		return opHolds(op, c), nil
	}
	last := m[1]
	if m[2] != "" {
		last = m[2]
	}
	n, err := strconv.ParseUint(last, 10, 63)
	if err != nil {
		return false, err
	}
	lo := strings.TrimPrefix(target, "v")
	hi := strconv.FormatUint(n+1, 10)
	if m[2] != "" {
		hi = m[1] + "." + hi
	}
	cLo, err := cmp(version, lo)
	if err != nil {
		return false, err
	}
	belowHi, err := belowRangeEnd(cmp, version, hi)
	if err != nil {
		return false, err
	}
	inRange := cLo >= 0 && belowHi
	switch op {
	case "", "=", "==":
		return inRange, nil
	case "!=":
		return !inRange, nil
	case "<":
		return cLo < 0, nil
	case "<=":
		return belowHi, nil
	case ">":
		return !belowHi, nil
	default: // ">="
		return cLo >= 0, nil
	}
}

// belowRangeEnd reports whether version sorts before hi without being a
// pre-release of hi: 1.1rc1, 1.1-alpha and 1.1~rc1 sort below 1.1 but are
// not on the 1.0 line, and Masterminds never matched a pre-release
// against a constraint without one.
func belowRangeEnd(cmp VersionCompareFunc, version, hi string) (bool, error) {
	c, err := cmp(version, hi)
	if err != nil || c >= 0 {
		return false, err
	}
	if rel := releasePrefix.FindString(version); rel != "" && rel != version {
		if r, err := cmp(rel, hi); err == nil && r == 0 {
			return false, nil
		}
	}
	return true, nil
}

func opHolds(op string, c int) bool {
	switch op {
	case "", "=", "==":
		return c == 0
	case "!=":
		return c != 0
	case "<":
		return c < 0
	case "<=":
		return c <= 0
	case ">":
		return c > 0
	default: // ">="
		return c >= 0
	}
}
