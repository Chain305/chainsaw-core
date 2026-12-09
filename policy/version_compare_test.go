package policy

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

// intCmp orders plain integers; anything else does not parse.
func intCmp(a, b string) (int, error) {
	x, err := strconv.Atoi(a)
	if err != nil {
		return 0, err
	}
	y, err := strconv.Atoi(b)
	if err != nil {
		return 0, err
	}
	return x - y, nil
}

func TestMatchWithComparatorGrammar(t *testing.T) {
	cases := []struct {
		version, constraint string
		want                bool
	}{
		{"5", "5", true},
		{"5", "=5", true},
		{"5", "==5", true},
		{"5", "!=5", false},
		{"5", "<6", true},
		{"5", "<=5", true},
		{"5", ">5", false},
		{"5", ">=2, <6", true},
		{"5", ">=2 <6", true},
		{"7", ">=2, <6", false},
		{"7", "<3 || >6", true},
		{"4", "<3 || >6", false},
	}
	for _, tc := range cases {
		got, err := matchWithComparator(intCmp, tc.version, tc.constraint)
		if err != nil || got != tc.want {
			t.Errorf("%s vs %q: got %v, %v; want %v", tc.version, tc.constraint, got, err, tc.want)
		}
	}
	for _, c := range []string{"^5", "~5", "5.x", "1 - 5"} {
		if _, err := matchWithComparator(intCmp, "5", c); !errors.Is(err, errSemverRangeSyntax) {
			t.Errorf("%q: err = %v, want semver range syntax", c, err)
		}
	}
	for _, c := range []string{"<abc", "5 <x", ">=2, <<6"} {
		if _, err := matchWithComparator(intCmp, "5", c); err == nil || errors.Is(err, errSemverRangeSyntax) {
			t.Errorf("%q: err = %v, want a parse error", c, err)
		}
	}
}

// TestVersionComparatorRegistryRouting: a registered comparator decides
// the identifier version leg for its ecosystem only; a constraint it
// cannot decide falls back to semver / exact match and is counted.
func TestVersionComparatorRegistryRouting(t *testing.T) {
	RegisterVersionComparator(EcoPyPI, intCmp)
	defer RegisterVersionComparator(EcoPyPI, nil)
	var counted []string
	SetVersionUnparseableRecorder(func(eco string) { counted = append(counted, eco) })
	defer SetVersionUnparseableRecorder(nil)

	id := Identifier{TargetPackageName: "*", TargetPackageVersion: "<10"}
	if !MatchesIdentifier(EvaluationContext{RepositoryFormat: "pypi", PackageName: "x", PackageVersion: "9"}, id) {
		t.Error("pypi 9 <10 did not match through the registered comparator")
	}
	// npm has none registered: Masterminds decides, as before.
	if !MatchesIdentifier(EvaluationContext{RepositoryFormat: "npm", PackageName: "x", PackageVersion: "9.0.0"}, id) {
		t.Error("npm semver path broken")
	}
	// Not an int: comparator fails, semver fails, exact match fails.
	if MatchesIdentifier(EvaluationContext{RepositoryFormat: "pypi", PackageName: "x", PackageVersion: "nine"}, id) {
		t.Error("unparseable version matched")
	}
	if strings.Join(counted, ",") != string(EcoPyPI) {
		t.Errorf("unparseable recorder saw %v, want [pypi]", counted)
	}
	// The fallback keeps exact match: never less than before.
	exact := Identifier{TargetPackageName: "*", TargetPackageVersion: "nine"}
	if !MatchesIdentifier(EvaluationContext{RepositoryFormat: "pypi", PackageName: "x", PackageVersion: "NINE"}, exact) {
		t.Error("exact-match fallback lost")
	}
}
