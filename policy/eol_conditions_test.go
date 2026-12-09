package policy

import (
	"testing"
	"time"
)

func eolCtx(f *EOLFacts) EvaluationContext {
	return EvaluationContext{OrgID: "org-1", Repository: "pypi-proxy", RepositoryFormat: "pip",
		PackageName: "django", PackageVersion: "4.2.11", EOL: f}
}

// TestSecurityGuard_WP6_EOLConditions: endOfLife and eolWithinDays match
// on lifecycle facts; unknown lifecycle (ctx.EOL nil) matches neither
// polarity and records eol_unknown with the rule evaluated.
func TestSecurityGuard_WP6_EOLConditions(t *testing.T) {
	yes, no := true, false
	days := func(n int) *int { return &n }
	now := time.Now()
	past := &EOLFacts{EndOfLife: true, EOLDate: now.AddDate(0, -8, 0), Product: "django", Cycle: "4.2"}
	soon := &EOLFacts{EOLDate: now.AddDate(0, 0, 30), Product: "django", Cycle: "5.2"}
	later := &EOLFacts{EOLDate: now.AddDate(0, 0, 400), Product: "django", Cycle: "6.1"}
	undated := &EOLFacts{Product: "nodejs", Cycle: "26"}

	cases := []struct {
		name string
		cond Conditions
		eol  *EOLFacts
		want bool
	}{
		{"eol true on past", Conditions{EndOfLife: &yes}, past, true},
		{"eol true on supported", Conditions{EndOfLife: &yes}, later, false},
		{"eol false on supported", Conditions{EndOfLife: &no}, later, true},
		{"eol false on past", Conditions{EndOfLife: &no}, past, false},
		{"within 90 of 30", Conditions{EOLWithinDays: days(90)}, soon, true},
		{"within 90 of 400", Conditions{EOLWithinDays: days(90)}, later, false},
		{"within 0 already eol", Conditions{EOLWithinDays: days(0)}, past, true},
		{"within 90 undated", Conditions{EOLWithinDays: days(90)}, undated, false},
		{"eol true unknown", Conditions{EndOfLife: &yes}, nil, false},
		{"eol false unknown", Conditions{EndOfLife: &no}, nil, false},
		{"within unknown", Conditions{EOLWithinDays: days(3650)}, nil, false},
	}
	for _, c := range cases {
		if got := matchesConditions(eolCtx(c.eol), c.cond); got != c.want {
			t.Errorf("%s: matched=%v, want %v", c.name, got, c.want)
		}
	}

	block := Policy{ID: "eol-block", Status: StatusEnabled, Mode: ModeBlock, Conditions: Conditions{EndOfLife: &yes}}
	if err := validatePolicy(block); err != nil {
		t.Fatalf("enabled endOfLife policy refused: %v", err)
	}
	a, res := evalWithAuditor([]Policy{block}, eolCtx(past))
	if res.Action != ModeBlock || len(a.byReason(SkipReasonEOLUnknown)) != 0 {
		t.Fatalf("EOL package: action=%s unknown-events=%d, want block and none", res.Action, len(a.byReason(SkipReasonEOLUnknown)))
	}
	a, res = evalWithAuditor([]Policy{block}, eolCtx(nil))
	if res.Action == ModeBlock {
		t.Fatal("unknown lifecycle was blocked")
	}
	got := a.byReason(SkipReasonEOLUnknown)
	if len(got) != 1 || !got[0].RuleEvaluated || got[0].Condition != string(ConditionEndOfLife) {
		t.Fatalf("unknown lifecycle recorded %+v, want one eol_unknown event with the rule evaluated", got)
	}
	// An ecosystem with no identifiers is unsupported: the policy is
	// skipped as such, not reported twice.
	hf := eolCtx(nil)
	hf.RepositoryFormat = "huggingface"
	if a, _ := evalWithAuditor([]Policy{block}, hf); len(a.byReason(SkipReasonEOLUnknown)) != 0 || len(a.byReason(SkipReasonUnsupportedEcosystem)) == 0 {
		t.Fatalf("huggingface: eol_unknown=%d unsupported=%d", len(a.byReason(SkipReasonEOLUnknown)), len(a.byReason(SkipReasonUnsupportedEcosystem)))
	}

	for _, d := range []int{-1, 3651} {
		bad := Policy{ID: "x", Status: StatusEnabled, Mode: ModeBlock, Conditions: Conditions{EOLWithinDays: days(d)}}
		if err := validatePolicy(bad); err == nil {
			t.Errorf("eolWithinDays %d accepted", d)
		}
	}
}
