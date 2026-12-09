package policy

// ValidateForSave runs, without a database, the checks Store.Create (prev
// nil) or Store.Update (prev = the stored row) applies before it writes:
// normalization, validatePolicy, the retired exception shape, and the
// numeric ranges (on an update only a violation the edit introduces).
// `chainsaw policy apply` uses it to refuse a file before writing any of it.
func ValidateForSave(p Policy, prev *Policy) error {
	p, err := normalizePolicy(p)
	if err != nil {
		return err
	}
	if err := validatePolicy(p); err != nil {
		return err
	}
	if IsLegacyExceptionShape(p) && (prev == nil || !IsLegacyExceptionShape(*prev)) {
		return ErrLegacyExceptionShape
	}
	violations := policyRangeViolations(p)
	if prev != nil {
		violations = introducedRangeViolations(*prev, p)
	}
	if len(violations) > 0 {
		return violations[0]
	}
	return nil
}

// Normalize returns p in the form the store saves it (trimmed, lower-cased
// lists and the like), so a file and the server's copy of the same policy
// compare equal.
func Normalize(p Policy) (Policy, error) {
	return normalizePolicy(p)
}
