package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// runDistroPreflight runs `policy preflight --ecosystem apt` over one
// policy against a fake proxy with a real /api/repos: repos == nil makes
// that route answer 403, as it does for a token without repos:read.
func runDistroPreflight(t *testing.T, policyJSON string, repos []map[string]string) (error, string) {
	t.Helper()
	dir := writePreflightPolicy(t, policyJSON)
	var buf bytes.Buffer
	cmd := newPreflightTestCmd(t, &buf, darkLaneConditionMatrix())
	matrix := darkLaneConditionMatrix()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/repos" {
			if repos == nil {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"repositories": repos})
			return
		}
		_ = json.NewEncoder(w).Encode(matrix)
	}))
	t.Cleanup(srv.Close)
	viper.Set("server_url", srv.URL)
	_ = cmd.Flags().Set("policy", dir)
	_ = cmd.Flags().Set("ecosystem", "apt")
	err := runPolicyPreflight(cmd, nil)
	return err, buf.String()
}

const cvssRule = `{"id":"p1","name":"block-criticals","mode":"block","status":"enabled","precedence":100,"conditions":{"cvssMin":7.0}}`

func wantDark(t *testing.T, err error, out string, hint string) {
	t.Helper()
	var coded *ExitCodeError
	if !errors.As(err, &coded) || coded.Code != preflightUnsupportedExitCode {
		t.Fatalf("expected ExitCodeError{%d}, got %v\n%s", preflightUnsupportedExitCode, err, out)
	}
	if !strings.Contains(out, "CANNOT BE EVALUATED") || !strings.Contains(out, hint) {
		t.Fatalf("report must stay dark and carry %q:\n%s", hint, out)
	}
}

// Every apt repository declares advisory_release: the distro CVE lane
// judges the rule, so preflight must not call it dark.
func TestPreflightDistroLane_AllReposCoveredIsNotDark(t *testing.T) {
	err, out := runDistroPreflight(t, cvssRule, []map[string]string{
		{"name": "apt-bookworm", "format": "apt", "type": "proxy", "advisory_release": "debian:12"},
		{"name": "apt-jammy", "format": "apt", "type": "proxy", "advisory_release": "ubuntu:22.04"},
		{"name": "npm-public", "format": "npm", "type": "proxy"},
	})
	if err != nil {
		t.Fatalf("every apt repo has advisory_release; the gate must pass, got %v\n%s", err, out)
	}
	if strings.Contains(out, "CANNOT BE EVALUATED") {
		t.Errorf("must not warn when every targeted repo has advisory_release:\n%s", out)
	}
	for _, want := range []string{"distro CVE lane", "apt-bookworm=debian:12", "every condition used by"} {
		if !strings.Contains(out, want) {
			t.Errorf("report must contain %q:\n%s", want, out)
		}
	}
}

// One apt repository without it keeps the warning and names that repo.
func TestPreflightDistroLane_OneRepoMissingStaysDark(t *testing.T) {
	err, out := runDistroPreflight(t, cvssRule, []map[string]string{
		{"name": "apt-bookworm", "format": "apt", "type": "proxy", "advisory_release": "debian:12"},
		{"name": "apt-bare", "format": "apt", "type": "proxy"},
	})
	wantDark(t, err, out, "set format_options advisory_release on repository apt-bare")
}

// A rule scoped to the covered repo is lit even though another apt repo
// is dark: the rule never runs there.
func TestPreflightDistroLane_ScopedToCoveredRepo(t *testing.T) {
	scoped := `{"id":"p1","name":"block-criticals","mode":"block","status":"enabled","precedence":100,
		"conditions":{"cvssMin":7.0},"scope":{"targetRepos":["APT-Bookworm"]}}`
	err, out := runDistroPreflight(t, scoped, []map[string]string{
		{"name": "apt-bookworm", "format": "apt", "type": "proxy", "advisory_release": "debian:12"},
		{"name": "apt-bare", "format": "apt", "type": "proxy"},
	})
	if err != nil || strings.Contains(out, "CANNOT BE EVALUATED") {
		t.Fatalf("rule targets only the covered repo; got %v\n%s", err, out)
	}
}

// A targeted repo this token cannot see is not evidence of coverage.
func TestPreflightDistroLane_InvisibleTargetStaysDark(t *testing.T) {
	scoped := `{"id":"p1","name":"block-criticals","mode":"block","status":"enabled","precedence":100,
		"conditions":{"cvssMin":7.0},"scope":{"targetRepos":["apt-bookworm","apt-secret"]}}`
	err, out := runDistroPreflight(t, scoped, []map[string]string{
		{"name": "apt-bookworm", "format": "apt", "type": "proxy", "advisory_release": "debian:12"},
	})
	wantDark(t, err, out, "apt-secret (not visible to this token)")
}

// No repository list (403, old server) and no apt repository at all are
// both "unknown", never a lift.
func TestPreflightDistroLane_UnknownStaysDark(t *testing.T) {
	err, out := runDistroPreflight(t, cvssRule, nil)
	wantDark(t, err, out, "the repository list could not be read")

	err, out = runDistroPreflight(t, cvssRule, []map[string]string{
		{"name": "npm-public", "format": "npm", "type": "proxy"},
	})
	wantDark(t, err, out, "no apt repository is visible to this token")
}
