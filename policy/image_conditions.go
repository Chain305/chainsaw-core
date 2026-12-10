package policy

// First-party image conditions (WP-D1): judged when an image is pushed to a
// hosted docker repository, from what that push stored, never from a public
// registry and never from the image's own claims about its base
// (org.opencontainers.image.base.* annotations are not read).

import (
	"errors"
	"fmt"
	"strings"
)

// ImageFacts are what a docker manifest push knows about the image it
// stores. EvaluationContext.Image is nil everywhere else (a pull, any other
// format), and an image condition then never matches: the rule is a
// push-time rule.
type ImageFacts struct {
	// Labels are the image config's labels (config.Labels). nil = unknown:
	// the config blob was absent, over the 1 MiB read cap, not an image
	// config, or did not parse. imageLabelsRequired treats unknown as
	// missing, so a block rule refuses it (fail closed).
	Labels map[string]string
	// BaseImageFrom names the repositories, among those an evaluated
	// baseImageFrom condition asked about, that hold a manifest whose
	// layers are the leading layers of this image.
	BaseImageFrom []string
	// BaseImageUnknown: the golden repositories could not be read in full,
	// so a baseImageFrom condition matches (fail closed).
	BaseImageUnknown bool
}

// UsesImageConditions reports whether c sets an image condition. Only such
// policies are judged at a docker push: every other stored policy was
// authored for the install path, and running it against a push would be a
// silent behaviour change for every org.
func UsesImageConditions(c Conditions) bool {
	return len(c.ImageLabelsRequired) > 0 || len(c.BaseImageFrom) > 0
}

// matchesImageConditions is the matchesConditions arm for the image
// conditions. Like requireSlsaLevel they are MATCH conditions that fire on
// the violation: a block rule with imageLabelsRequired refuses an image
// missing a label; one with baseImageFrom refuses an image not built on a
// golden repository's manifest.
func matchesImageConditions(ctx EvaluationContext, cond Conditions) bool {
	if !UsesImageConditions(cond) {
		return true
	}
	if ctx.Image == nil {
		return false // not a docker push: the rule does not apply here
	}
	if len(cond.ImageLabelsRequired) > 0 && !imageLabelMissing(ctx.Image.Labels, cond.ImageLabelsRequired) {
		return false
	}
	if len(cond.BaseImageFrom) > 0 && !ctx.Image.BaseImageUnknown && hasAnyIntersection(cond.BaseImageFrom, ctx.Image.BaseImageFrom) {
		return false
	}
	return true
}

// imageLabelMissing reports whether labels lacks one of required: "key"
// needs a non-empty value, "key=value" that exact value. nil labels
// (unknown) lack everything.
func imageLabelMissing(labels map[string]string, required []string) bool {
	for _, req := range required {
		key, want, exact := strings.Cut(req, "=")
		got, ok := labels[key]
		if !ok || (exact && got != want) || (!exact && got == "") {
			return true
		}
	}
	return false
}

// imageLabels is the Input projection of ImageFacts.Labels.
func imageLabels(f *ImageFacts) map[string]string {
	if f == nil {
		return nil
	}
	return f.Labels
}

// validateImageConditions bounds the image conditions at save.
func validateImageConditions(c Conditions) error {
	if len(c.ImageLabelsRequired) > 64 {
		return errors.New("conditions.imageLabelsRequired takes at most 64 labels")
	}
	for _, l := range c.ImageLabelsRequired {
		key, _, _ := strings.Cut(l, "=")
		if strings.TrimSpace(key) == "" || strings.TrimSpace(l) != l || len(l) > 512 {
			return fmt.Errorf("conditions.imageLabelsRequired entry %q must be key or key=value, 1-512 characters, no surrounding spaces", l)
		}
	}
	if len(c.BaseImageFrom) > 16 {
		return errors.New("conditions.baseImageFrom takes at most 16 repositories")
	}
	for _, r := range c.BaseImageFrom {
		if strings.TrimSpace(r) == "" || strings.TrimSpace(r) != r || len(r) > 64 {
			return fmt.Errorf("conditions.baseImageFrom entry %q must name a hosted docker repository", r)
		}
	}
	return nil
}
