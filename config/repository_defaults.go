package config

import "strings"

// DefaultDockerProtectedTags are the protected_tags a NEW hosted docker
// repository gets when its creator does not set them: semver-shaped tags
// ("1.2.3", "v1.2.3") are never re-pointed to another digest once pushed,
// while "latest" and other names stay movable. Cosign / referrers tags
// (sha256-<hex>[.sig|.att|.sbom]) are exempt from every pattern by the push
// path. An explicit empty list keeps a repository with no protected tags.
var DefaultDockerProtectedTags = []string{"[0-9]*", "v[0-9]*"}

// withCreationDefaults applies the defaults a repository takes only when it
// is created. Never call it on a reload or a save of an existing repository:
// those keep exactly what is stored.
func withCreationDefaults(repo RepositoryConfig) RepositoryConfig {
	if repo.ProtectedTags == nil && strings.EqualFold(strings.TrimSpace(repo.Format), "docker") &&
		strings.EqualFold(strings.TrimSpace(repo.Type), "hosted") {
		repo.ProtectedTags = append([]string(nil), DefaultDockerProtectedTags...)
	}
	return repo
}

// WithCreationDefaults is withCreationDefaults over the repositories that
// seed an org (each is created by the seed).
func WithCreationDefaults(repos []RepositoryConfig) []RepositoryConfig {
	out := make([]RepositoryConfig, len(repos))
	for i, r := range repos {
		out[i] = withCreationDefaults(r)
	}
	return out
}
