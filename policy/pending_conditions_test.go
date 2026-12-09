package policy

import (
	"strings"
	"testing"
)

// pendingCases sets each pending condition alongside isVulnerable=true, so
// the rule's OTHER condition matches the context below.
func pendingCases() map[string]Conditions {
	// Empty: cveIds, fixAvailable, endOfLife and eolWithinDays are all
	// evaluated now. A newly declared, not-yet-evaluated field adds its case
	// here (set alongside IsVulnerable: true) with its pendingConditionFields line.
	return map[string]Conditions{}
}

// TestSecurityGuard_WP0_PendingConditionsAreInert: a condition declared
// before its matcher is refused on a live policy, accepted only disabled,
// never matches at evaluation (an ignored condition would let the rule fire
// on its other fields alone), and is SupportNone on every ecosystem row.
func TestSecurityGuard_WP0_PendingConditionsAreInert(t *testing.T) {
	if got := len(pendingConditionFields); got != len(pendingCases()) {
		t.Fatalf("pendingConditionFields has %d entries, test covers %d", got, len(pendingCases()))
	}
	ctx := EvaluationContext{IsVulnerable: true, CVEs: []string{"CVE-2024-0001"}}
	for key, cond := range pendingCases() {
		t.Run(key, func(t *testing.T) {
			err := validatePolicy(Policy{Mode: ModeBlock, Status: StatusEnabled, Conditions: cond})
			if err == nil || !strings.Contains(err.Error(), "conditions."+key+" is not evaluated yet") {
				t.Errorf("enabled policy with %s: err = %v, want refusal naming it", key, err)
			}
			if err := validatePolicy(Policy{Mode: ModeBlock, Status: StatusDisabled, Conditions: cond}); err != nil {
				t.Errorf("disabled policy with %s refused: %v", key, err)
			}
			if matchesConditions(ctx, cond) {
				t.Errorf("rule with %s matched on its other conditions alone", key)
			}
			for _, eco := range AllEcosystems() {
				for _, c := range ConditionsUsedBy(Conditions{EndOfLife: cond.EndOfLife, EOLWithinDays: cond.EOLWithinDays}) {
					if !IsUnsupported(eco, c) {
						t.Errorf("%s/%s is %s; a pending condition must be SupportNone", eco, c, Support(eco, c))
					}
				}
			}
		})
	}
	// Positive control: the same rule without the pending field matches.
	yes := true
	if !matchesConditions(ctx, Conditions{IsVulnerable: &yes}) {
		t.Fatal("control rule did not match; the test proves nothing")
	}
}
