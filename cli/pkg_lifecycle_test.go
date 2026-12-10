package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// `chainsaw pkg retire <repo> <pkg>@<version>` PUTs the lifecycle change,
// splitting a scoped npm name at its version's @, and carries the flags.
func TestPkgRetireSendsLifecycleChange(t *testing.T) {
	var method, path string
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"repository":"npm-internal","package":"@acme/sdk","version":"1.0.0","state":"active","effective_state":"active","retire_at":"2027-01-01T00:00:00Z","replacement_version":"1.1.0"}`))
	}))
	t.Cleanup(srv.Close)
	setViperServer(t, srv.URL)

	cmd := newPkgLifecycleCmd("retired", "retire", "Retire")
	out := &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"npm-internal", "@acme/sdk@1.0.0", "--replacement", "1.1.0", "--at", "2027-01-01", "--reason", "EOL"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("retire: %v", err)
	}
	want := map[string]string{"repository": "npm-internal", "package": "@acme/sdk", "version": "1.0.0", "state": "retired",
		"replacement_version": "1.1.0", "at": "2027-01-01", "reason": "EOL"}
	if method != http.MethodPut || path != "/api/package-lifecycle" || len(body) != len(want) {
		t.Fatalf("sent %s %s %v; want PUT /api/package-lifecycle %v", method, path, body, want)
	}
	for k, v := range want {
		if body[k] != v {
			t.Fatalf("body[%s] = %q, want %q (%v)", k, body[k], v, body)
		}
	}
	if !strings.Contains(out.String(), "retired from 2027-01-01") || !strings.Contains(out.String(), "replacement 1.1.0") {
		t.Fatalf("output %q", out.String())
	}
	// activate takes no date or replacement.
	if newPkgLifecycleCmd("active", "activate", "Activate").Flags().Lookup("at") != nil {
		t.Fatal("activate must not take --at")
	}
}
