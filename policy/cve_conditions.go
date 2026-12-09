package policy

import (
	"fmt"
	"regexp"
	"strings"
)

// cveIDPattern accepts the two id shapes conditions.cveIds names: a CVE id
// (CVE-YYYY-NNNN…) and a GitHub advisory id (GHSA-xxxx-xxxx-xxxx).
// Case-insensitive, like the matcher.
var cveIDPattern = regexp.MustCompile(`(?i)^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$`)

// validateCVEIDs refuses an id the matcher could never meet. A typo in a
// block rule's id list is a rule that silently never fires.
func validateCVEIDs(ids []string) error {
	for _, id := range ids {
		if !cveIDPattern.MatchString(strings.TrimSpace(id)) {
			return fmt.Errorf("conditions.cveIds: %q is not a CVE id (CVE-2021-44228) or a GitHub advisory id (GHSA-jfh8-c2jp-5v3q)", id)
		}
	}
	return nil
}

// matchesCVEIDs reports whether the package carries any of want.
//
// have is EvaluationContext.CVEs: one id per matched advisory, its CVE
// alias when it has one, else the advisory's own id
// (osv.Advisory.PreferredCVE). Aliases are not carried further, so a GHSA
// id matches only an advisory with no CVE alias.
func matchesCVEIDs(have, want []string) bool {
	for _, w := range want {
		w = strings.TrimSpace(w)
		for _, h := range have {
			if strings.EqualFold(strings.TrimSpace(h), w) {
				return true
			}
		}
	}
	return false
}

// matchesFixAvailable decides conditions.fixAvailable. It only ever
// matches a vulnerable package: "a fix exists" says nothing about one with
// no vulnerability.
//
// Unknown (CVEFixAvailable nil) fails CLOSED: fixAvailable:true matches,
// so a "block when a fix exists" rule keeps blocking, and
// fixAvailable:false does not, so a "relax when no fix exists" rule never
// relaxes on missing data.
func matchesFixAvailable(ctx EvaluationContext, want bool) bool {
	if !ctx.IsVulnerable {
		return false
	}
	if ctx.CVEFixAvailable == nil {
		return want
	}
	return *ctx.CVEFixAvailable == want
}
