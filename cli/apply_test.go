package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

// fakeApplyServer keeps policies and exceptions in memory and records every
// real (non-dry-run) write.
type fakeApplyServer struct {
	mu         sync.Mutex
	policies   map[string]map[string]any // id -> policy
	exceptions map[string]map[string]any // id -> entry
	writes     []string
	refuseDry  string           // policy name the server's dry-run refuses
	failReal   string           // policy name whose real write fails
	repos      []map[string]any // GET /api/repos
	next       int
}

func newFakeApplyServer(t *testing.T) (*fakeApplyServer, *httptest.Server) {
	f := &fakeApplyServer{policies: map[string]map[string]any{}, exceptions: map[string]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	setViperServer(t, srv.URL)
	return f, srv
}

func (f *fakeApplyServer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	dry := r.Header.Get(DryRunHeader) == "true"
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	w.Header().Set("Content-Type", "application/json")
	fail := func(name string) bool {
		if dry && name != "" && name == f.refuseDry || !dry && name != "" && name == f.failReal {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"CHW-4101","message":"refused"}`))
			return true
		}
		return false
	}
	switch {
	case r.URL.Path == "/api/repos" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"repositories": f.repos})
	case r.URL.Path == "/api/policies" && r.Method == http.MethodGet:
		list := []map[string]any{}
		for _, p := range f.policies {
			list = append(list, p)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"policies": list})
	case r.URL.Path == "/api/policies" && r.Method == http.MethodPost:
		name, _ := body["name"].(string)
		if fail(name) || dry {
			if !dry {
				return
			}
			_, _ = w.Write([]byte(`{"dry_run":true}`))
			return
		}
		f.next++
		body["id"] = fmt.Sprintf("p%d", f.next)
		f.policies[body["id"].(string)] = body
		f.writes = append(f.writes, "create "+name)
		_, _ = w.Write([]byte(`{}`))
	case strings.HasPrefix(r.URL.Path, "/api/policies/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/policies/")
		cur := f.policies[id]
		name, _ := cur["name"].(string)
		if fail(name) {
			return
		}
		if dry {
			_, _ = w.Write([]byte(`{"dry_run":true}`))
			return
		}
		if r.Method == http.MethodDelete {
			delete(f.policies, id)
			f.writes = append(f.writes, "delete "+name)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body["id"] = id
		f.policies[id] = body
		f.writes = append(f.writes, "update "+name)
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/api/exceptions" && r.Method == http.MethodGet:
		list := []map[string]any{}
		for _, e := range f.exceptions {
			list = append(list, e)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": list})
	case r.URL.Path == "/api/exceptions" && r.Method == http.MethodPost:
		f.next++
		id := fmt.Sprintf("e%d", f.next)
		f.exceptions[id] = exceptionFromBody(id, body)
		f.writes = append(f.writes, "create "+fmt.Sprint(body["package"]))
		_, _ = w.Write([]byte(`{}`))
	case strings.HasPrefix(r.URL.Path, "/api/exceptions/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/exceptions/")
		if dry {
			_, _ = w.Write([]byte(`{"dry_run":true}`))
			return
		}
		pkg := fmt.Sprint(f.exceptions[id]["package"])
		if r.Method == http.MethodDelete {
			delete(f.exceptions, id)
			f.writes = append(f.writes, "delete "+pkg)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		f.exceptions[id] = exceptionFromBody(id, body)
		f.writes = append(f.writes, "update "+pkg)
		_, _ = w.Write([]byte(`{}`))
	default:
		http.NotFound(w, r)
	}
}

func exceptionFromBody(id string, b map[string]any) map[string]any {
	e := map[string]any{"id": id, "repository": b["repository"], "package": b["package"], "version": b["version"],
		"decision": b["decision"], "cve": b["cve"], "note": b["note"], "status": "active"}
	if s, ok := b["expires_at"].(string); ok {
		e["expiresAt"] = s
	} else {
		e["expiresAt"] = time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	return e
}

func runApply(t *testing.T, run func(*cobra.Command, []string) error, file string, args ...string) (string, error) {
	t.Helper()
	c := &cobra.Command{Use: "apply", RunE: run, SilenceUsage: true}
	c.Flags().StringP("file", "f", "", "")
	c.Flags().Bool("prune", false, "")
	c.Flags().Bool("dry-run", false, "")
	c.SetArgs(append([]string{"-f", file}, args...))
	var buf bytes.Buffer
	c.SetOut(&buf)
	c.SetErr(&buf)
	err := c.Execute()
	return buf.String(), err
}

func writeApplyFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "apply.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func seedPolicies(f *fakeApplyServer) {
	f.policies["p-a"] = map[string]any{"id": "p-a", "name": "A", "mode": "block", "status": "enabled", "precedence": 10,
		"identifier": map[string]any{}, "conditions": map[string]any{"cvssMin": 7}, "scope": map[string]any{}}
	f.policies["p-b"] = map[string]any{"id": "p-b", "name": "B", "mode": "monitor", "status": "enabled", "precedence": 20,
		"identifier": map[string]any{}, "conditions": map[string]any{"isKnownMalicious": true}, "scope": map[string]any{}}
	f.policies["p-e"] = map[string]any{"id": "p-e", "name": "Exception: x@1", "mode": "allow", "status": "enabled", "precedence": -5,
		"kind": "exception", "identifier": map[string]any{"targetPackageName": "x", "targetPackageVersion": "1"}, "conditions": map[string]any{}, "scope": map[string]any{}}
}

const applyFileAC = `policies:
  - name: A
    mode: block
    status: enabled
    precedence: 10
    conditions: {cvssMin: 9}
  - name: C
    mode: block
    status: enabled
    precedence: 30
    conditions: {cveIds: [CVE-2021-44228]}
`

func TestPolicyApply_UpsertsByNameAndPrunesOnlyWhenAsked(t *testing.T) {
	f, _ := newFakeApplyServer(t)
	seedPolicies(f)
	file := writeApplyFile(t, applyFileAC)

	out, err := runApply(t, runPolicyApply, file)
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	if got := strings.Join(f.writes, ","); got != "update A,create C" {
		t.Fatalf("writes %q, want update A then create C\n%s", got, out)
	}
	if !strings.Contains(out, "~ update A (conditions)") {
		t.Errorf("plan did not name the changed field:\n%s", out)
	}

	// Idempotent: the same file again writes nothing.
	f.writes = nil
	if out, err := runApply(t, runPolicyApply, file); err != nil || len(f.writes) != 0 {
		t.Fatalf("second apply wrote %v (err %v)\n%s", f.writes, err, out)
	}

	// --prune deletes B, never the exception row.
	if out, err := runApply(t, runPolicyApply, file, "--prune"); err != nil {
		t.Fatalf("prune: %v\n%s", err, out)
	}
	if got := strings.Join(f.writes, ","); got != "delete B" {
		t.Fatalf("prune writes %q, want delete B", got)
	}
	if _, ok := f.policies["p-e"]; !ok {
		t.Fatal("--prune deleted an exception row")
	}
}

func TestPolicyApply_DryRunWritesNothing(t *testing.T) {
	f, _ := newFakeApplyServer(t)
	seedPolicies(f)
	out, err := runApply(t, runPolicyApply, writeApplyFile(t, applyFileAC), "--prune", "--dry-run")
	if err != nil || len(f.writes) != 0 {
		t.Fatalf("dry-run wrote %v (err %v)\n%s", f.writes, err, out)
	}
	for _, want := range []string{"~ update A", "+ create C", "- delete B", "1 to create, 1 to update, 1 to delete"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan missing %q:\n%s", want, out)
		}
	}
}

// A file with one bad policy changes nothing, including its good ones:
// locally invalid, and refused by the server's dry-run.
func TestPolicyApply_BadFileWritesNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		file      string
		refuseDry string
	}{
		"invalid mode": {file: applyFileAC + "  - name: D\n    mode: bogus\n    status: enabled\n    conditions: {cvssMin: 1}\n"},
		"bad cve id":   {file: applyFileAC + "  - name: D\n    mode: block\n    status: enabled\n    conditions: {cveIds: [log4shell]}\n"},
		"duplicate":    {file: applyFileAC + "  - name: A\n    mode: block\n    status: enabled\n    conditions: {cvssMin: 1}\n"},
		"server dry":   {file: applyFileAC, refuseDry: "C"},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := newFakeApplyServer(t)
			seedPolicies(f)
			f.refuseDry = tc.refuseDry
			out, err := runApply(t, runPolicyApply, writeApplyFile(t, tc.file))
			if err == nil || !strings.Contains(err.Error(), "nothing applied") {
				t.Fatalf("err = %v, want a refusal\n%s", err, out)
			}
			if len(f.writes) != 0 {
				t.Fatalf("a refused file still wrote %v", f.writes)
			}
		})
	}
}

// A write that fails after preflight stops the run and names the rest.
func TestPolicyApply_StopsAtFirstFailedWrite(t *testing.T) {
	f, _ := newFakeApplyServer(t)
	seedPolicies(f)
	f.failReal = "A"
	out, err := runApply(t, runPolicyApply, writeApplyFile(t, applyFileAC))
	if err == nil || len(f.writes) != 0 {
		t.Fatalf("err=%v writes=%v", err, f.writes)
	}
	if !strings.Contains(out, "Applied 0 of 2; stopped at update A") || !strings.Contains(out, "Not applied: create C") {
		t.Errorf("report:\n%s", out)
	}
}

func TestPolicyApply_RefusesExceptionsAsPolicies(t *testing.T) {
	f, _ := newFakeApplyServer(t)
	file := writeApplyFile(t, "- name: X\n  mode: allow\n  status: enabled\n  kind: exception\n  identifier: {targetPackageName: x, targetPackageVersion: '1'}\n")
	if _, err := runApply(t, runPolicyApply, file); err == nil || len(f.writes) != 0 {
		t.Fatalf("an exception was applied as a policy (err %v, writes %v)", err, f.writes)
	}
}

func TestExceptionApply(t *testing.T) {
	f, _ := newFakeApplyServer(t)
	later := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
	f.exceptions["e-keep"] = map[string]any{"id": "e-keep", "repository": "npmjs", "package": "keep", "version": "1.0.0",
		"note": "old", "expiresAt": later.Format(time.RFC3339), "status": "active"}
	f.exceptions["e-gone"] = map[string]any{"id": "e-gone", "repository": "npmjs", "package": "gone", "version": "1.0.0",
		"expiresAt": later.Format(time.RFC3339), "status": "active"}
	file := writeApplyFile(t, fmt.Sprintf(`exceptions:
  - {repository: npmjs, package: keep, version: 1.0.0, note: new}
  - {repository: npmjs, package: fresh, version: 2.0.0, expiresAt: "%s", cve: CVE-2021-44228}
`, later.Format(time.RFC3339)))
	out, err := runApply(t, runExceptionApply, file, "--prune")
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	if got := strings.Join(f.writes, ","); got != "update keep,create fresh,delete gone" {
		t.Fatalf("writes %q\n%s", got, out)
	}
	f.writes = nil
	if _, err := runApply(t, runExceptionApply, file, "--prune"); err != nil || len(f.writes) != 0 {
		t.Fatalf("second apply wrote %v (err %v)", f.writes, err)
	}

	// Bad entries refuse the whole file.
	bad := writeApplyFile(t, `- {repository: npmjs, package: ok, version: 1.0.0}
- {repository: npmjs, package: "*", version: 1.0.0}
- {repository: npmjs, package: past, version: 1.0.0, expiresAt: "2020-01-01T00:00:00Z"}
`)
	f.writes = nil
	if out, err := runApply(t, runExceptionApply, bad); err == nil || len(f.writes) != 0 {
		t.Fatalf("bad file: err %v writes %v\n%s", err, f.writes, out)
	}
}
