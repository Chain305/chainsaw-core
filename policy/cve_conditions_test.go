package policy

import (
	"strings"
	"testing"
)

func TestCVEIDsMatcher(t *testing.T) {
	ctx := EvaluationContext{IsVulnerable: true, CVEs: []string{"CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"}}
	cases := []struct {
		name string
		ids  []string
		want bool
	}{
		{"exact CVE", []string{"CVE-2021-44228"}, true},
		{"lower-case CVE", []string{"cve-2021-44228"}, true},
		{"GHSA any case", []string{"ghsa-JFH8-c2jp-5v3q"}, true},
		{"any of several", []string{"CVE-1999-0001", "CVE-2021-44228"}, true},
		{"none listed", []string{"CVE-1999-0001"}, false},
	}
	for _, tc := range cases {
		if got := matchesConditions(ctx, Conditions{CVEIDs: tc.ids}); got != tc.want {
			t.Errorf("%s: matched=%v, want %v", tc.name, got, tc.want)
		}
	}
	if matchesConditions(EvaluationContext{}, Conditions{CVEIDs: []string{"CVE-2021-44228"}}) {
		t.Error("a package with no CVEs matched a cveIds rule")
	}
}

func TestCVEIDsValidation(t *testing.T) {
	for _, ok := range []string{"CVE-2021-44228", "cve-2024-123456", "GHSA-jfh8-c2jp-5v3q", " CVE-2021-44228 "} {
		if err := validateCVEIDs([]string{ok}); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "x", "CVE-21-1", "GHSA-1111-2222-3333", "PYSEC-2021-1", "CVE-2021-44228,CVE-2021-45046"} {
		if err := validateCVEIDs([]string{bad}); err == nil {
			t.Errorf("%q accepted; a rule naming it could never match", bad)
		}
	}
	err := validatePolicy(Policy{Mode: ModeBlock, Status: StatusEnabled, Conditions: Conditions{CVEIDs: []string{"log4shell"}}})
	if err == nil || !strings.Contains(err.Error(), "conditions.cveIds") {
		t.Errorf("enabled policy with a malformed id: err = %v", err)
	}
	if err := validatePolicy(Policy{Mode: ModeBlock, Status: StatusEnabled, Conditions: Conditions{CVEIDs: []string{"CVE-2021-44228"}}}); err != nil {
		t.Errorf("enabled cveIds policy refused: %v", err)
	}
}

// TestSecurityGuard_WP1_FixAvailableUnknownFailsClosed: with fix data
// missing, a "block when a fix exists" rule keeps blocking and a "relax
// when no fix exists" rule does not relax. Neither matches a package with
// no vulnerability.
func TestSecurityGuard_WP1_FixAvailableUnknownFailsClosed(t *testing.T) {
	yes, no := true, false
	vuln := func(fix *bool) EvaluationContext {
		return EvaluationContext{IsVulnerable: true, CVSSScore: 9.8, CVEFixAvailable: fix}
	}
	cases := []struct {
		name string
		ctx  EvaluationContext
		want bool // condition value
		m    bool // matched
	}{
		{"unknown, want fix", vuln(nil), true, true},
		{"unknown, want no fix", vuln(nil), false, false},
		{"fixed, want fix", vuln(&yes), true, true},
		{"fixed, want no fix", vuln(&yes), false, false},
		{"unfixed, want fix", vuln(&no), true, false},
		{"unfixed, want no fix", vuln(&no), false, true},
		{"not vulnerable, want fix", EvaluationContext{CVEFixAvailable: &yes}, true, false},
		{"not vulnerable, want no fix", EvaluationContext{CVEFixAvailable: &no}, false, false},
	}
	for _, tc := range cases {
		v := tc.want
		if got := matchesConditions(tc.ctx, Conditions{FixAvailable: &v}); got != tc.m {
			t.Errorf("%s: matched=%v, want %v", tc.name, got, tc.m)
		}
	}

	// The documented recipe: block CVSS>=7 when a fix exists, monitor when
	// none does. Unknown fix data must land on block.
	seven := 7.0
	policies := []Policy{
		{ID: "block-fixable", Name: "block-fixable", Precedence: 1, Mode: ModeBlock, Status: StatusEnabled, Conditions: Conditions{CVSSMin: &seven, FixAvailable: &yes}},
		{ID: "monitor-unfixable", Name: "monitor-unfixable", Precedence: 2, Mode: ModeMonitor, Status: StatusEnabled, Conditions: Conditions{CVSSMin: &seven, FixAvailable: &no}},
	}
	e := NewEvaluator(nil)
	for _, tc := range []struct {
		fix  *bool
		mode Mode
	}{{nil, ModeBlock}, {&yes, ModeBlock}, {&no, ModeMonitor}} {
		res := e.EvaluateWithPolicies(vuln(tc.fix), policies, 0)
		if res.Action != tc.mode {
			t.Errorf("fix=%v: action %s, want %s", tc.fix, res.Action, tc.mode)
		}
	}
}
