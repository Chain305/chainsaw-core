package cli

import (
	"strings"
	"testing"
)

// The server stores a rule's package name canonicalised by its repository
// (core/policy WithCanonicalTargetName); apply compares the file in the same
// spelling, so `docker.io/library/nginx` against the stored `library/nginx`
// on a Docker Hub proxy is no change, while on ghcr.io `library/nginx`
// against a stored `nginx` is a real one (two images there).
func TestPolicyApply_NoPhantomDiffOnCanonicalName(t *testing.T) {
	f, _ := newFakeApplyServer(t)
	f.repos = []map[string]any{
		{"name": "hub", "format": "docker", "type": "proxy", "remote": map[string]any{"base_url": "https://registry-1.docker.io"}},
		{"name": "ghcr", "format": "docker", "type": "proxy", "remote": map[string]any{"base_url": "https://ghcr.io"}},
	}
	f.policies["p-h"] = map[string]any{"id": "p-h", "name": "H", "mode": "block", "status": "enabled", "precedence": 10,
		"identifier": map[string]any{"targetPackageRepo": "hub", "targetPackageName": "library/nginx"}, "conditions": map[string]any{}, "scope": map[string]any{}}
	f.policies["p-g"] = map[string]any{"id": "p-g", "name": "G", "mode": "block", "status": "enabled", "precedence": 20,
		"identifier": map[string]any{"targetPackageRepo": "ghcr", "targetPackageName": "nginx"}, "conditions": map[string]any{}, "scope": map[string]any{}}
	file := writeApplyFile(t, `policies:
  - name: H
    mode: block
    status: enabled
    precedence: 10
    identifier: {targetPackageRepo: hub, targetPackageName: docker.io/library/nginx}
  - name: G
    mode: block
    status: enabled
    precedence: 20
    identifier: {targetPackageRepo: ghcr, targetPackageName: library/nginx}
`)
	out, err := runApply(t, runPolicyApply, file)
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	if got := strings.Join(f.writes, ","); got != "update G" {
		t.Fatalf("writes %q, want only update G (H is the stored name in another spelling)\n%s", got, out)
	}
}
