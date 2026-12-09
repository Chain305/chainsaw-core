package cli

// apply.go: declarative `chainsaw policy apply` and `chainsaw exception
// apply`. A file states the org's policies (or exceptions); apply diffs it
// against the server, upserts by stable key (policy name; exception
// repository + package + version), and deletes what the file omits only
// with --prune.
//
// The API has no multi-write transaction, so "all or nothing" is
// approximated: every planned write is validated first — locally with the
// same checks the store runs (policy.ValidateForSave), then by the server's
// dry-run where the route has one — and nothing is written unless every
// write passes. Writes then run in order (updates, creates, deletes) and a
// failure stops the run and names what was and was not applied.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/chain305/chainsaw-core/policy"
)

var policyApplyCmd = &cobra.Command{
	Use:   "apply -f <file>",
	Short: "Make the org's policies match a YAML/JSON file (upsert by name; --prune deletes the rest)",
	Long: `Make the org's policies match a file.

The file is a list of policies (the ` + "`chainsaw policy export`" + ` shape) or a
document with a ` + "`policies:`" + ` key (` + "`chainsaw org export`" + `). Each policy is keyed
by its name: a name the org lacks is created, one whose fields differ is
replaced (PUT), one that matches is left alone. Server-assigned fields (id,
createdAt, updatedAt, createdBy, approverId) are ignored. A policy the file
omits is deleted only with --prune. Exceptions are not policies here: use
` + "`chainsaw exception apply`" + `.

Every write is validated before any is made (local checks, then the server's
dry-run), so a bad file changes nothing. The API has no multi-write
transaction: if a write still fails mid-run, the run stops and names what
was applied and what was not.

  chainsaw policy apply -f policies.yaml --dry-run
  chainsaw policy apply -f policies.yaml --prune`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runPolicyApply,
}

var exceptionApplyCmd = &cobra.Command{
	Use:   "apply -f <file>",
	Short: "Make the org's exceptions match a YAML/JSON file (upsert by repository+package+version; --prune deletes the rest)",
	Long: `Make the org's exceptions match a file.

The file is a list of exceptions or a document with an ` + "`exceptions:`" + ` key
(` + "`chainsaw org export`" + `). Each entry names repository, package and version,
and may set expiresAt (RFC 3339), decision, cve and note. That triple is the
key: a missing exception is created, one whose decision, cve, note or
expiresAt differs is updated, a matching one is left alone. An exception the
file omits is deleted only with --prune.

The server clamps expiresAt to the org's exception age, and with two-person
approval on a new exception is created pending_approval. Every entry is
validated before any write; the run stops at the first failed write and
names what was and was not applied.

  chainsaw exception apply -f exceptions.yaml --dry-run`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runExceptionApply,
}

func init() {
	for _, c := range []*cobra.Command{policyApplyCmd, exceptionApplyCmd} {
		c.Flags().StringP("file", "f", "", "YAML or JSON file to apply (required)")
		c.Flags().Bool("prune", false, "Delete what the file omits")
		c.Flags().Bool("dry-run", false, "Show the plan and validate it; write nothing")
		_ = c.MarkFlagRequired("file")
	}
	policyCmd.AddCommand(policyApplyCmd)
	exceptionCmd.AddCommand(exceptionApplyCmd)
}

// applyOp is one planned write.
type applyOp struct {
	verb    string // create | update | delete
	key     string // policy name, or repository/package@version
	id      string
	body    map[string]any
	changed []string
}

// readApplySection loads file and returns the list under section, or the
// whole file when it is a bare list.
func readApplySection(file, section string) ([]map[string]any, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	// YAML is a superset of JSON; yaml.v3 also keeps int64s as integers.
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	if m, ok := doc.(map[string]any); ok {
		v, present := m[section]
		if !present {
			return nil, fmt.Errorf("%s has no %q list (and is not a bare list)", file, section)
		}
		doc = v
	}
	list, ok := doc.([]any)
	if !ok && doc != nil {
		return nil, fmt.Errorf("%s: %q must be a list", file, section)
	}
	out := make([]map[string]any, 0, len(list))
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: %s[%d] is not an object", file, section, i)
		}
		out = append(out, m)
	}
	return out, nil
}

// toPolicy decodes a JSON-shaped map into a policy.Policy.
func toPolicy(m map[string]any) (policy.Policy, error) {
	var p policy.Policy
	raw, err := json.Marshal(m)
	if err != nil {
		return p, err
	}
	err = json.Unmarshal(raw, &p)
	return p, err
}

// policyServerFields are server-assigned: never compared, never sent.
var policyServerFields = []string{"id", "createdAt", "updatedAt", "createdBy", "createdByPrincipal", "approverId"}

// canonicalPolicy is p as a JSON object without server-assigned fields, so
// two spellings of the same policy compare equal.
func canonicalPolicy(p policy.Policy) map[string]any {
	if n, err := policy.Normalize(p); err == nil {
		p = n
	}
	raw, _ := json.Marshal(p)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, f := range policyServerFields {
		delete(m, f)
	}
	return m
}

// fetchRepoNameLookup reads GET /api/repos once for
// policy.WithCanonicalTargetName. A failed read knows no repository, which
// leaves names as typed: at worst a diff the server then makes a no-op.
func fetchRepoNameLookup(client *APIClient) policy.RepoNameLookup {
	var resp struct {
		Repositories []struct {
			Name   string `json:"name"`
			Format string `json:"format"`
			Type   string `json:"type"`
			Remote struct {
				BaseURL string `json:"base_url"`
			} `json:"remote"`
		} `json:"repositories"`
	}
	_ = client.Get("/api/repos", &resp)
	return func(repo string) (string, bool, bool) {
		found := 0
		var format string
		var hub bool
		for _, r := range resp.Repositories {
			if !strings.EqualFold(r.Name, repo) {
				continue
			}
			h := policy.DockerHubUpstream(r.Type, r.Remote.BaseURL)
			if found > 0 && (r.Format != format || h != hub) {
				return "", false, false
			}
			format, hub = r.Format, h
			found++
		}
		return format, hub, found > 0
	}
}

func changedKeys(a, b map[string]any) []string {
	var out []string
	seen := map[string]bool{}
	for k := range a {
		seen[k] = true
	}
	for k := range b {
		seen[k] = true
	}
	for k := range seen {
		if !reflect.DeepEqual(a[k], b[k]) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func runPolicyApply(cmd *cobra.Command, _ []string) error {
	client := newClient()
	if client.baseURL == "" {
		return errServerNotConfigured(cmd)
	}
	file, _ := cmd.Flags().GetString("file")
	prune, _ := cmd.Flags().GetBool("prune")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	out := cmd.OutOrStdout()

	desired, err := readApplySection(file, "policies")
	if err != nil {
		return err
	}
	var listResp struct {
		Policies []json.RawMessage `json:"policies"`
	}
	if err := client.Get("/api/policies", &listResp); err != nil {
		return err
	}
	current := map[string]policy.Policy{}
	for _, raw := range listResp.Policies {
		var p policy.Policy
		if err := json.Unmarshal(raw, &p); err != nil {
			return fmt.Errorf("decode server policy: %w", err)
		}
		if policy.IsException(p) {
			continue // exceptions are `chainsaw exception apply`'s
		}
		current[p.Name] = p
	}

	var ops []applyOp
	var problems []string
	named := map[string]bool{}
	var lookup policy.RepoNameLookup
	repoLookup := func() policy.RepoNameLookup {
		if lookup == nil {
			lookup = fetchRepoNameLookup(client)
		}
		return lookup
	}
	for i, m := range desired {
		name, _ := m["name"].(string)
		name = strings.TrimSpace(name)
		label := fmt.Sprintf("policies[%d] %q", i, name)
		if name == "" {
			problems = append(problems, fmt.Sprintf("policies[%d]: name is required (it is the key apply matches on)", i))
			continue
		}
		if named[name] {
			problems = append(problems, label+": the name appears twice in the file")
			continue
		}
		named[name] = true
		for _, f := range policyServerFields {
			delete(m, f)
		}
		if ferr := checkPolicyNumberFidelity(file, m); ferr != nil {
			problems = append(problems, label+": "+ferr.Error())
			continue
		}
		cur, exists := current[name]
		if exists {
			// Omitted fields a full replace would zero: keep the server's.
			if _, ok := m["precedence"]; !ok {
				m["precedence"] = cur.Precedence
			}
			if _, ok := m["status"]; !ok {
				m["status"] = string(cur.Status)
			}
		}
		want, err := toPolicy(m)
		if err != nil {
			problems = append(problems, label+": "+err.Error())
			continue
		}
		if policy.IsException(want) {
			problems = append(problems, label+": exceptions are applied with `chainsaw exception apply`, not as policies")
			continue
		}
		var prev *policy.Policy
		if exists {
			prev = &cur
		}
		if err := policy.ValidateForSave(want, prev); err != nil {
			problems = append(problems, label+": "+err.Error())
			continue
		}
		if !exists {
			ops = append(ops, applyOp{verb: "create", key: name, body: m})
			continue
		}
		// The server stores the package name canonicalised by the target
		// repository's format; compare the file's in that spelling too, or
		// `nginx` vs the stored `library/nginx` is a diff on every run.
		want = policy.WithCanonicalTargetName(want, repoLookup())
		if changed := changedKeys(canonicalPolicy(cur), canonicalPolicy(want)); len(changed) > 0 {
			ops = append(ops, applyOp{verb: "update", key: name, id: cur.ID, body: m, changed: changed})
		}
	}
	if prune {
		for name, cur := range current {
			if !named[name] {
				ops = append(ops, applyOp{verb: "delete", key: name, id: cur.ID})
			}
		}
	}
	sortApplyOps(ops)
	printApplyPlan(out, "policies", ops, len(desired))
	if len(problems) == 0 {
		problems = preflightPolicyOps(client, ops)
	}
	if len(problems) > 0 {
		return applyRefused(out, file, problems)
	}
	if dryRun || len(ops) == 0 {
		return nil
	}
	return runApplyOps(cmd, ops, func(op applyOp) error {
		switch op.verb {
		case "create":
			return client.Post("/api/policies", op.body, nil)
		case "update":
			return client.do(http.MethodPut, "/api/policies/"+url.PathEscape(op.id), op.body, nil)
		default:
			return client.Delete("/api/policies/" + url.PathEscape(op.id))
		}
	})
}

// preflightPolicyOps asks the server to dry-run every write. The dry-run
// covers what the local checks cannot: the org's support matrix and the
// route's own refusals.
func preflightPolicyOps(client *APIClient, ops []applyOp) []string {
	dry := client.WithHeader(DryRunHeader, "true")
	var problems []string
	for _, op := range ops {
		var err error
		switch op.verb {
		case "create":
			err = dry.Post("/api/policies", op.body, nil)
		case "update":
			err = dry.do(http.MethodPut, "/api/policies/"+url.PathEscape(op.id), op.body, nil)
		default:
			err = dry.DeleteInto("/api/policies/"+url.PathEscape(op.id), nil)
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s %q: %v", op.verb, op.key, err))
		}
	}
	return problems
}

// exceptionKey is the stable key of an exception.
func exceptionKey(repo, pkg, version string) string {
	return strings.ToLower(strings.TrimSpace(repo)) + "/" + strings.TrimSpace(pkg) + "@" + strings.TrimSpace(version)
}

type serverException struct {
	ID         string    `json:"id"`
	Repository string    `json:"repository"`
	Package    string    `json:"package"`
	Version    string    `json:"version"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Decision   string    `json:"decision"`
	CVE        string    `json:"cve"`
	Note       string    `json:"note"`
	Status     string    `json:"status"`
}

func runExceptionApply(cmd *cobra.Command, _ []string) error {
	client := newClient()
	if client.baseURL == "" {
		return errServerNotConfigured(cmd)
	}
	file, _ := cmd.Flags().GetString("file")
	prune, _ := cmd.Flags().GetBool("prune")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	out := cmd.OutOrStdout()

	desired, err := readApplySection(file, "exceptions")
	if err != nil {
		return err
	}
	var listResp struct {
		Entries []serverException `json:"entries"`
	}
	if err := client.Get("/api/exceptions", &listResp); err != nil {
		return err
	}
	current := map[string]serverException{}
	for _, e := range listResp.Entries {
		current[exceptionKey(e.Repository, e.Package, e.Version)] = e
	}

	str := func(m map[string]any, k string) string {
		switch v := m[k].(type) {
		case string:
			return strings.TrimSpace(v)
		case nil:
			return ""
		default:
			return strings.TrimSpace(fmt.Sprint(v))
		}
	}
	var ops []applyOp
	var problems []string
	keyed := map[string]bool{}
	now := time.Now()
	for i, m := range desired {
		repo, pkg, ver := str(m, "repository"), str(m, "package"), str(m, "version")
		key := exceptionKey(repo, pkg, ver)
		label := fmt.Sprintf("exceptions[%d] %s", i, key)
		if repo == "" || pkg == "" || ver == "" {
			problems = append(problems, fmt.Sprintf("exceptions[%d]: repository, package and version are required", i))
			continue
		}
		if strings.ContainsAny(pkg+ver, "*") {
			problems = append(problems, label+": an exception names one exact package version, not a wildcard")
			continue
		}
		if keyed[key] {
			problems = append(problems, label+": appears twice in the file")
			continue
		}
		keyed[key] = true
		switch d := strings.ToLower(str(m, "decision")); d {
		case "", "allow", "deny", "monitor":
		default:
			problems = append(problems, fmt.Sprintf("%s: decision %q must be allow, deny or monitor", label, d))
			continue
		}
		var expires *time.Time
		switch v := m["expiresAt"].(type) {
		case time.Time:
			expires = &v
		case string:
			if strings.TrimSpace(v) != "" {
				t, err := time.Parse(time.RFC3339, strings.TrimSpace(v))
				if err != nil {
					problems = append(problems, fmt.Sprintf("%s: expiresAt %q is not RFC 3339", label, v))
					continue
				}
				expires = &t
			}
		case nil:
		default:
			problems = append(problems, fmt.Sprintf("%s: expiresAt must be an RFC 3339 time", label))
			continue
		}
		body := map[string]any{"repository": repo, "package": pkg, "version": ver,
			"decision": str(m, "decision"), "cve": str(m, "cve"), "note": str(m, "note")}
		if expires != nil {
			body["expires_at"] = expires.UTC().Format(time.RFC3339)
		}
		cur, exists := current[key]
		var changed []string
		if exists {
			if cur.Decision != body["decision"] {
				changed = append(changed, "decision")
			}
			if cur.CVE != body["cve"] {
				changed = append(changed, "cve")
			}
			if cur.Note != body["note"] {
				changed = append(changed, "note")
			}
			if expires != nil && (cur.ExpiresAt.Sub(*expires) > time.Minute || expires.Sub(cur.ExpiresAt) > time.Minute) {
				changed = append(changed, "expiresAt")
			}
			if len(changed) == 0 {
				continue
			}
		}
		if expires != nil && expires.Before(now) {
			problems = append(problems, fmt.Sprintf("%s: expiresAt %s is in the past", label, expires.UTC().Format(time.RFC3339)))
			continue
		}
		if exists {
			ops = append(ops, applyOp{verb: "update", key: key, id: cur.ID, body: body, changed: changed})
		} else {
			ops = append(ops, applyOp{verb: "create", key: key, body: body})
		}
	}
	if prune {
		for key, cur := range current {
			if !keyed[key] {
				ops = append(ops, applyOp{verb: "delete", key: key, id: cur.ID})
			}
		}
	}
	sortApplyOps(ops)
	printApplyPlan(out, "exceptions", ops, len(desired))
	if len(problems) == 0 {
		// Only the delete route has a dry-run; creates and updates were
		// validated locally above.
		dry := client.WithHeader(DryRunHeader, "true")
		for _, op := range ops {
			if op.verb == "delete" {
				if err := dry.DeleteInto("/api/exceptions/"+url.PathEscape(op.id), nil); err != nil {
					problems = append(problems, fmt.Sprintf("delete %q: %v", op.key, err))
				}
			}
		}
	}
	if len(problems) > 0 {
		return applyRefused(out, file, problems)
	}
	if dryRun || len(ops) == 0 {
		return nil
	}
	return runApplyOps(cmd, ops, func(op applyOp) error {
		switch op.verb {
		case "create":
			return client.Post("/api/exceptions", op.body, nil)
		case "update":
			return client.do(http.MethodPut, "/api/exceptions/"+url.PathEscape(op.id), op.body, nil)
		default:
			return client.Delete("/api/exceptions/" + url.PathEscape(op.id))
		}
	})
}

// sortApplyOps orders writes: updates, creates, deletes; by key within each.
func sortApplyOps(ops []applyOp) {
	rank := map[string]int{"update": 0, "create": 1, "delete": 2}
	sort.SliceStable(ops, func(i, j int) bool {
		if rank[ops[i].verb] != rank[ops[j].verb] {
			return rank[ops[i].verb] < rank[ops[j].verb]
		}
		return ops[i].key < ops[j].key
	})
}

func printApplyPlan(w io.Writer, what string, ops []applyOp, inFile int) {
	counts := map[string]int{}
	for _, op := range ops {
		counts[op.verb]++
		switch op.verb {
		case "create":
			fmt.Fprintf(w, "+ create %s\n", op.key)
		case "update":
			fmt.Fprintf(w, "~ update %s (%s)\n", op.key, strings.Join(op.changed, ", "))
		default:
			fmt.Fprintf(w, "- delete %s\n", op.key)
		}
	}
	fmt.Fprintf(w, "Plan for %d %s in the file: %d to create, %d to update, %d to delete.\n",
		inFile, what, counts["create"], counts["update"], counts["delete"])
}

func applyRefused(w io.Writer, file string, problems []string) error {
	for _, p := range problems {
		fmt.Fprintf(w, "  refuse %s\n", p)
	}
	return fmt.Errorf("nothing applied: %d problem(s) in %s (see the refuse lines above)", len(problems), file)
}

// runApplyOps makes the writes in order and stops at the first failure.
func runApplyOps(cmd *cobra.Command, ops []applyOp, write func(applyOp) error) error {
	out := cmd.OutOrStdout()
	for i, op := range ops {
		if err := write(op); err != nil {
			var rest []string
			for _, r := range ops[i+1:] {
				rest = append(rest, r.verb+" "+r.key)
			}
			fmt.Fprintf(out, "Applied %d of %d; stopped at %s %s: %v\n", i, len(ops), op.verb, op.key, err)
			if len(rest) > 0 {
				fmt.Fprintf(out, "Not applied: %s\n", strings.Join(rest, "; "))
			}
			return errors.Join(fmt.Errorf("apply stopped after %d of %d writes", i, len(ops)), err)
		}
	}
	printSuccess(out, cmd, fmt.Sprintf("Applied %d change(s)", len(ops)))
	return nil
}
