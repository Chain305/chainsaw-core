package cli

// auth_client.go exposes the `/api/clients` management surface on the
// CLI as `chainsaw auth client {create,list,delete,rotate}`. These are
// the registry-side credentials that go into a developer's .npmrc /
// pip.conf so the package proxy can attribute requests back to a
// specific CI job or workstation. They are DISTINCT from the
// management-API tokens minted by `chainsaw token create` (those go
// into Authorization headers against /api/* and /mcp).
//
// Before this command existed, operators had to round-trip through
// the dashboard at /chainsaw/settings/clients/new to mint a credential
// — that broke the headless-CLI promise for CI/agent users who never
// open a browser. The bearer auth here is the same one `chainsaw auth
// login` already provides, so authentication is solved end-to-end.
//
// Cleartext handling: `auth client create` (and `auth client rotate`)
// are the only commands that ever receive a cleartext secret. It is
// shown ONCE on stdout (with a loud stderr banner) or surfaced via
// --json so CI callers can capture it. The server never re-emits the
// secret on any other endpoint.

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// clientCredItem mirrors the clientCredentialPayload DTO returned by
// /api/clients (see internal/server/server_clients.go). Kept in lockstep
// so the CLI never has to round-trip through a generic map. Names mirror
// JSON tags rather than Go's screaming-camel preference so a JSON dump
// is greppable against the server's contract.
type clientCredItem struct {
	ClientID               string         `json:"client_id"`
	Name                   string         `json:"name,omitempty"`
	ClientType             string         `json:"client_type"`
	CreatedBy              string         `json:"created_by_user_id,omitempty"`
	Enabled                bool           `json:"enabled"`
	Status                 string         `json:"status"`
	CreatedAt              time.Time      `json:"created_at"`
	DisabledAt             *time.Time     `json:"disabled_at,omitempty"`
	Expiry                 *time.Time     `json:"expiry,omitempty"`
	AuthorizedRepositories any            `json:"authorized_repositories"`
	VulnerabilityCounts    map[string]int `json:"vulnerability_counts,omitempty"`
}

// configSnippetItem mirrors the server's configSnippetResponse shape
// (internal/server/server_configsnippets.go). The server returns
// `config_snippets` as map[format]configSnippetResponse — an object per
// ecosystem with format/filename/content/install_instructions/secret_
// rendered/host_base fields. Earlier CLI versions declared this as
// map[string]string and silently 200→ decode-fail'd on every client
// create response. Path B smoke 2026-05-22 caught this (drift D-D5)
// once the auth half (B-D2) stopped 403'ing first.
type configSnippetItem struct {
	Format              string `json:"format"`
	Filename            string `json:"filename"`
	Content             string `json:"content"`
	InstallInstructions string `json:"install_instructions"`
	SecretRendered      bool   `json:"secret_rendered"`
	HostBase            string `json:"host_base"`
}

// authClientCmd is the parent command, registered from auth.go's init().
// We expose it as a func so the existing auth.go registration call site
// keeps working without exporting any package-level state.
func authClientCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "client",
		Short:        "Manage registry client_credentials (.npmrc / pip.conf credentials)",
		Long:         "Mint, list, delete, and rotate registry client_credentials — the credentials that authenticate developer machines and CI jobs against the package proxy. These are DISTINCT from management-API tokens (see `chainsaw token`). Every subcommand here talks to your Chain305 server, so run `chainsaw auth login` first; the session it establishes authorises all of them.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Bare `chainsaw auth client` (no subcommand) is the only spot
			// where we can still surface the "no server configured" hint
			// the original D1b fix established — the existing test pins
			// this behaviour. Once a subcommand is invoked, each subcommand
			// performs its own newClient() / errServerNotConfigured check.
			if cfgServerURL() == "" {
				return errors.New("no server configured; run `chainsaw auth login` first, or set --server or CHAINSAW_SERVER before `chainsaw auth client`")
			}
			return cmd.Help()
		},
	}
	cmd.AddCommand(authClientCreateCmd(), authClientListCmd(), authClientDeleteCmd(), authClientRotateCmd())
	return cmd
}

// ── create ────────────────────────────────────────────────────────────────────

func authClientCreateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Mint a new registry client_credential (CLIENT_SECRET shown once)",
		Long: "Mint a new registry client_credential and print the CLIENT_ID and CLIENT_SECRET. " +
			"The secret is shown ONCE — save it immediately. " +
			"Use --json for CI consumption. Default expiry is 90 days (max 365); " +
			"default client type is 'end-user' (matches the dashboard).",
		RunE: runAuthClientCreate,
	}
	cmd.Flags().String("name", "", "Client ID (required, e.g. ci-frontend, alice-laptop)")
	cmd.Flags().String("description", "", "Human-readable description shown in the dashboard")
	cmd.Flags().String("client-type", "end-user", "Client type: end-user, service-token, or ai-agent")
	cmd.Flags().String("expires-at", "", "Expiry as RFC3339 (e.g. 2026-12-31T00:00:00Z). Default: 90 days from now (max 365).")
	cmd.Flags().StringSlice("repos", nil, "Restrict to these repositories (e.g. npm:lodash,pypi:requests). Omit for unrestricted.")
	cmd.Flags().Bool("json", false, "Print the created credential as JSON (cleartext included once)")
	return cmd
}

func runAuthClientCreate(cmd *cobra.Command, _ []string) error {
	client := newClient()
	if client.baseURL == "" {
		return errServerNotConfigured(cmd)
	}

	name, _ := cmd.Flags().GetString("name")
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("--name is required (a stable client_id; e.g. ci-frontend or alice-laptop)")
	}
	desc, _ := cmd.Flags().GetString("description")
	clientType, _ := cmd.Flags().GetString("client-type")
	expiresAtStr, _ := cmd.Flags().GetString("expires-at")
	repos, _ := cmd.Flags().GetStringSlice("repos")

	// Default to 90 days out — matches ui_new/src/app/settings/clients/new/create-wizard.tsx
	// and is well inside the server's 365-day cap.
	expiry := time.Now().UTC().Add(90 * 24 * time.Hour)
	if strings.TrimSpace(expiresAtStr) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(expiresAtStr))
		if err != nil {
			return fmt.Errorf("--expires-at must be RFC3339: %w", err)
		}
		expiry = t
	}

	body := map[string]any{
		"client_id":   name,
		"name":        strings.TrimSpace(desc),
		"client_type": strings.TrimSpace(clientType),
		"expiry_date": expiry.Format(time.RFC3339),
	}
	// No --repos means every repository; say so, because the server stops
	// reading an omitted scope as "all".
	body["authorized_repositories"] = "all"
	if len(repos) > 0 {
		body["authorized_repositories"] = repos
	}

	var resp struct {
		Client         clientCredItem               `json:"client"`
		ClientSecret   string                       `json:"client_secret"`
		ConfigSnippets map[string]configSnippetItem `json:"config_snippets,omitempty"`
	}
	if err := client.Post("/api/clients", body, &resp); err != nil {
		return err
	}

	if useJSON(cmd) {
		// JSON output carries the cleartext once. The shape is stable so
		// CI callers can do `chainsaw auth client create --json | jq -r .client_secret`.
		return PrintJSONTo(cmd, map[string]any{
			"client_id":       resp.Client.ClientID,
			"client_secret":   resp.ClientSecret,
			"client":          resp.Client,
			"config_snippets": resp.ConfigSnippets,
		})
	}

	out := cmd.OutOrStdout()
	fmt.Fprintln(os.Stderr, "Created client_credential "+resp.Client.ClientID+".")
	fmt.Fprintln(os.Stderr, "Save the CLIENT_SECRET below NOW — it will not be shown again.")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintf(out, "CLIENT_ID=%s\n", resp.Client.ClientID)
	fmt.Fprintf(out, "CLIENT_SECRET=%s\n", resp.ClientSecret)
	printRegistrationHint(out, resp.ConfigSnippets)
	return nil
}

// printRegistrationHint echoes a slug-correct .npmrc/pip.conf registration
// snippet so the CLI path is copy-paste-correct. The server's config_snippets
// carry the org's REAL slug in the registry path (repository/@<orgSlug>/...);
// a bare @default is correct ONLY for a fresh single-tenant self-host and on
// SaaS returns HTTP 400 (CHW-4314) so the firewall silently never fires.
//
// We prefer npm, then pip, then any remaining format so there's always a
// concrete, slug-correct line to paste. If the server returned no snippets
// (older proxy, or it couldn't render one), we point the operator at the
// dashboard — which always carries the real slug — rather than printing a
// misleading @default hint.
func printRegistrationHint(out io.Writer, snippets map[string]configSnippetItem) {
	snippet, ok := firstRegistrationSnippet(snippets)
	if !ok {
		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "# Registration snippet: copy the ready-made config (with your org slug)")
		fmt.Fprintln(out, "# from the dashboard — Settings → Client Credentials → New.")
		fmt.Fprintln(out, "# Do NOT hand-write a placeholder slug on SaaS: the wrong slug")
		fmt.Fprintln(out, "# returns HTTP 400 (CHW-4314) and the firewall silently never fires.")
		return
	}
	fmt.Fprintln(out, "")
	if label := strings.TrimSpace(snippet.Filename); label != "" {
		fmt.Fprintf(out, "# Registration snippet (%s) — carries your org slug, ready to paste:\n", label)
	} else {
		fmt.Fprintln(out, "# Registration snippet — carries your org slug, ready to paste:")
	}
	fmt.Fprintln(out, strings.TrimRight(snippet.Content, "\n"))
}

// firstRegistrationSnippet picks a single representative snippet to echo,
// preferring the ecosystems most operators reach for first. Returns false
// when no usable snippet (non-empty Content) is available.
func firstRegistrationSnippet(snippets map[string]configSnippetItem) (configSnippetItem, bool) {
	for _, format := range []string{"npm", "npmjs", "pip", "pypi"} {
		if s, ok := snippets[format]; ok && strings.TrimSpace(s.Content) != "" {
			return s, true
		}
	}
	for _, s := range snippets {
		if strings.TrimSpace(s.Content) != "" {
			return s, true
		}
	}
	return configSnippetItem{}, false
}

// ── list ──────────────────────────────────────────────────────────────────────

func authClientListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List registry client_credentials in the current org (secrets are never shown)",
		RunE:  runAuthClientList,
	}
	cmd.Flags().Bool("json", false, "Output as JSON")
	return cmd
}

func runAuthClientList(cmd *cobra.Command, _ []string) error {
	client := newClient()
	if client.baseURL == "" {
		return errServerNotConfigured(cmd)
	}

	var resp struct {
		Clients []clientCredItem `json:"clients"`
	}
	if err := client.Get("/api/clients", &resp); err != nil {
		return err
	}

	if useJSON(cmd) {
		return PrintJSONTo(cmd, jsonArray(resp.Clients))
	}

	if len(resp.Clients) == 0 {
		// A10: was a bare fmt.Println straight to os.Stdout, so cobra's
		// SetOut redirection (and every test that captures it) was bypassed.
		fmt.Fprintln(cmd.OutOrStdout(), "No client_credentials found.")
		return nil
	}
	rows := make([][]string, len(resp.Clients))
	for i, c := range resp.Clients {
		expires := "-"
		if c.Expiry != nil {
			expires = c.Expiry.Format("2006-01-02")
		}
		status := c.Status
		if status == "" {
			if c.Enabled {
				status = "active"
			} else {
				status = "inactive"
			}
		}
		rows[i] = []string{
			c.ClientID,
			c.Name,
			c.ClientType,
			status,
			expires,
			c.CreatedAt.Format("2006-01-02"),
		}
	}
	PrintTable([]string{"CLIENT_ID", "DESCRIPTION", "TYPE", "STATUS", "EXPIRES", "CREATED"}, rows)
	return nil
}

// ── delete ────────────────────────────────────────────────────────────────────

func authClientDeleteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "delete <client_id>",
		Short: "Delete a registry client_credential (irreversible)",
		Long: "Delete a registry client_credential by id. The credential stops " +
			"authenticating immediately and any package-manager configs using " +
			"its secret will start failing with 401. This is irreversible — " +
			"use --yes to skip the confirmation prompt in scripts.",
		Args: cobra.ExactArgs(1),
		RunE: runAuthClientDelete,
	}
	cmd.Flags().Bool("yes", false, "Skip confirmation prompt")
	return cmd
}

func runAuthClientDelete(cmd *cobra.Command, args []string) error {
	client := newClient()
	if client.baseURL == "" {
		return errServerNotConfigured(cmd)
	}
	id := strings.TrimSpace(args[0])
	if id == "" {
		return fmt.Errorf("client_id is required")
	}
	// Auth BEFORE the confirmation prompt (see requireAuth, root.go).
	if err := requireAuth(cmd); err != nil {
		return err
	}

	yes, _ := cmd.Flags().GetBool("yes")
	if !yes {
		// A5 (kept, now inside confirmDestructive) + L-30: resolve via the
		// list-and-filter that `auth client rotate` already performs. The
		// server exposes no GET /api/clients/{id}, and adding one was
		// explicitly out of scope for this wave.
		ok, err := confirmDestructive(cmd, id, "delete client_credential", "This cannot be undone.",
			func() (string, error) {
				existing, err := findClientCredential(client, id)
				if err != nil {
					return "", err
				}
				return describeTarget(existing.Name, id), nil
			})
		if err != nil || !ok {
			return err
		}
	}

	if err := client.Delete("/api/clients/" + id); err != nil {
		return err
	}
	printSuccess(cmd.OutOrStdout(), cmd, "Deleted client_credential "+id)
	return nil
}

// ── rotate ────────────────────────────────────────────────────────────────────

// This uses the server's atomic rotate verb, POST /api/clients/{id}/rotate
// (added 2026-09-06). The row survives, so there is no window where the
// credential cannot authenticate and created_at / first_request_at are
// preserved — the credential's history is continuous rather than restarting
// on every rotation.
//
// The A7 decision below is preserved across the migration, and it is the
// reason expiry_date is sent EXPLICITLY rather than omitted. The endpoint
// preserves expiry when the field is absent, which is right for its own
// default case (rotate a leaked secret, change nothing else). This command
// means the opposite: a fresh 90-day window, because rotation usually
// happens because a credential is near expiry. Omitting the field would
// have silently changed what `auth client rotate` does.
//
// The old delete+recreate survives as legacyRotateByRecreate, used only
// when the server answers 404 — a current CLI against an older self-hosted
// server. That path still has the window, and the command says so out loud
// when it takes it.

func authClientRotateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rotate <client_id>",
		Short: "Rotate a client_credential's secret in place",
		// A7 — DOCS FIX, deliberately not a code change. The list below used
		// to include "expiry" among the preserved metadata, which the code
		// never read. Making the code match the doc was rejected as net
		// negative: rotation is most often performed BECAUSE a credential is
		// near expiry, so preserving the absolute expiry would mint a
		// replacement that expires tomorrow — silently, with the old
		// credential already deleted and no undo. The 90-day reset is the
		// safer default and matches --expires-at's own help text; the doc is
		// what was wrong.
		Long: "Rotate a registry client_credential's secret in place. The id, " +
			"name, type and authorized_repositories are preserved, and the " +
			"credential keeps authenticating right up to the moment the new " +
			"secret replaces the old one — there is no window where it is " +
			"unusable.\n\n" +
			"The rotated credential gets a FRESH 90-day window; the previous " +
			"expiry is deliberately not carried over (rotation usually happens " +
			"because a credential is near expiry). Override with --expires-at.\n\n" +
			"Against a server older than 2026-09-06 this falls back to the " +
			"previous delete-and-recreate, which DOES have a brief window " +
			"where the credential cannot authenticate; the command says so " +
			"when that happens.\n\n" +
			"The new secret is shown ONCE — save it immediately. Use --yes to " +
			"skip the confirmation prompt.",
		Args: cobra.ExactArgs(1),
		RunE: runAuthClientRotate,
	}
	cmd.Flags().Bool("yes", false, "Skip confirmation prompt")
	cmd.Flags().Bool("json", false, "Print the rotated credential as JSON (cleartext included once)")
	cmd.Flags().String("expires-at", "", "New expiry as RFC3339. Default: 90 days from now (max 365).")
	return cmd
}

// findClientCredential looks up one client_credential by id.
//
// The server has no GET /api/clients/{id} (internal/server routes only the
// collection plus PATCH/DELETE on the item), so this lists the org's
// credentials and filters. Cheap, because the list is org-scoped.
//
// L-30: extracted from runAuthClientRotate so `auth client delete` can reuse
// it as its pre-confirmation probe without inventing a new endpoint. Absence
// is reported as a 404-shaped error so confirmDestructive can tell "no such
// credential" apart from "you may not list credentials" — the second must
// still let a permitted delete proceed.
func findClientCredential(client *APIClient, id string) (*clientCredItem, error) {
	var listResp struct {
		Clients []clientCredItem `json:"clients"`
	}
	if err := client.Get("/api/clients", &listResp); err != nil {
		return nil, fmt.Errorf("look up existing client: %w", err)
	}
	for i := range listResp.Clients {
		if listResp.Clients[i].ClientID == id {
			return &listResp.Clients[i], nil
		}
	}
	return nil, notFoundError(fmt.Sprintf("client_credential %q not found in current org", id))
}

func runAuthClientRotate(cmd *cobra.Command, args []string) error {
	client := newClient()
	if client.baseURL == "" {
		return errServerNotConfigured(cmd)
	}
	id := strings.TrimSpace(args[0])
	if id == "" {
		return fmt.Errorf("client_id is required")
	}
	// Auth BEFORE the confirmation prompt (see requireAuth, root.go). This
	// path already checked auth incidentally, via the metadata fetch below —
	// make the ordering a property of the command, not of the fetch.
	if err := requireAuth(cmd); err != nil {
		return err
	}

	// The atomic endpoint preserves metadata server-side, so this fetch is
	// no longer needed to CARRY anything. It is kept for two reasons: it
	// fails early and clearly when the id does not exist, so the operator is
	// never asked to confirm rotating a credential that isn't there; and
	// legacyRotateByRecreate still needs the metadata when falling back to
	// an older server.
	existing, err := findClientCredential(client, id)
	if err != nil {
		return err
	}

	yes, _ := cmd.Flags().GetBool("yes")
	if !yes {
		fmt.Fprintln(os.Stderr, "Rotation replaces this credential's secret immediately. The current secret stops working.")
		// A5 — see the identical guard on policy delete. A scripted rotate
		// without --yes silently no-op'd at exit 0, so the operator believed
		// the secret had been replaced when it had not.
		if !stdinIsTerminal() {
			return fmt.Errorf("refusing to rotate client_credential %s without --yes (stdin is not a TTY, so there is no confirmation prompt to display). Re-run with --yes to confirm.", id)
		}
		if !PromptConfirm(fmt.Sprintf("Rotate client_credential %q?", id)) {
			fmt.Fprintln(cmd.OutOrStdout(), "Aborted.")
			return nil
		}
	}

	// Default expiry: 90 days. Honour explicit --expires-at if supplied.
	expiry := time.Now().UTC().Add(90 * 24 * time.Hour)
	if expStr, _ := cmd.Flags().GetString("expires-at"); strings.TrimSpace(expStr) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(expStr))
		if err != nil {
			return fmt.Errorf("--expires-at must be RFC3339: %w", err)
		}
		expiry = t
	}

	var resp struct {
		Client         clientCredItem               `json:"client"`
		ClientSecret   string                       `json:"client_secret"`
		ConfigSnippets map[string]configSnippetItem `json:"config_snippets,omitempty"`
	}

	// Atomic rotate. The server keeps the row — id, name, client_type,
	// enabled and authorized_repositories all survive — so nothing has to
	// be echoed back from `existing`, and there is no window where the
	// credential cannot authenticate.
	//
	// expiry_date is sent EXPLICITLY rather than omitted. The endpoint
	// preserves expiry when the field is absent, which is right for
	// "rotate a leaked secret and change nothing else" — but this command's
	// contract is the opposite (see A7 above): rotation usually happens
	// because a credential is near expiry, so it resets to a fresh 90-day
	// window. Omitting the field here would silently change what
	// `auth client rotate` does.
	rotateErr := client.Post("/api/clients/"+id+"/rotate", map[string]any{
		"expiry_date": expiry.Format(time.RFC3339),
	}, &resp)

	if rotateErr != nil {
		if !serverLacksRotateEndpoint(rotateErr) {
			return fmt.Errorf("rotate credential: %w", rotateErr)
		}
		// The server predates POST /api/clients/{id}/rotate (added
		// 2026-09-06). Fall back to the old delete+recreate so a current
		// CLI still works against an older self-hosted server — but say so,
		// because the fallback reintroduces a real window where the
		// credential cannot authenticate, and the operator should know
		// which one they got.
		fmt.Fprintln(os.Stderr, "note: this server has no atomic rotate endpoint; falling back to delete+recreate.")
		fmt.Fprintln(os.Stderr, "      There is a brief window where the credential cannot authenticate.")
		fmt.Fprintln(os.Stderr, "      Upgrade the server to remove that window.")
		if err := legacyRotateByRecreate(client, id, existing, expiry, &resp); err != nil {
			return err
		}
	}

	if useJSON(cmd) {
		return PrintJSONTo(cmd, map[string]any{
			"client_id":     resp.Client.ClientID,
			"client_secret": resp.ClientSecret,
			"client":        resp.Client,
		})
	}

	out := cmd.OutOrStdout()
	fmt.Fprintln(os.Stderr, "Rotated client_credential "+resp.Client.ClientID+".")
	fmt.Fprintln(os.Stderr, "Save the NEW CLIENT_SECRET below NOW — it will not be shown again. The old secret is invalid.")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintf(out, "CLIENT_ID=%s\n", resp.Client.ClientID)
	fmt.Fprintf(out, "CLIENT_SECRET=%s\n", resp.ClientSecret)
	return nil
}

// serverLacksRotateEndpoint reports whether an error means "this server has
// no /rotate route", as opposed to any other failure.
//
// Keyed on the HTTP status the transport stamped, not on the CHW code or the
// message text: a 404 from an unrouted path does not carry a stable code,
// and matching on prose is how a rename turns a compatibility shim into a
// silent misclassification.
//
// Only 404 falls back. A 403 means the caller may not manage this
// credential and a 401 means they are not authenticated — retrying either
// through delete+recreate would just fail again, later, after an alarming
// message.
func serverLacksRotateEndpoint(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		return false
	}
	return ae.Status == http.StatusNotFound
}

// legacyRotateByRecreate is the pre-2026-09-06 rotation: delete the
// credential, then recreate it under the same id with its metadata echoed
// back from the client.
//
// Kept only for older servers. It has two properties the atomic endpoint
// does not: a window between the delete and the create where the credential
// cannot authenticate, and a failure mode where the delete succeeds and the
// create does not — leaving the operator with NO credential. The error text
// for that case tells them how to recover, because at that point the old
// secret is already gone.
func legacyRotateByRecreate(client *APIClient, id string, existing *clientCredItem, expiry time.Time, resp any) error {
	if err := client.Delete("/api/clients/" + id); err != nil {
		return fmt.Errorf("delete old credential: %w", err)
	}
	body := map[string]any{
		"client_id":   id,
		"name":        existing.Name,
		"client_type": existing.ClientType,
		"expiry_date": expiry.Format(time.RFC3339),
	}
	if existing.AuthorizedRepositories != nil {
		body["authorized_repositories"] = existing.AuthorizedRepositories
	}
	if err := client.Post("/api/clients", body, resp); err != nil {
		return fmt.Errorf("recreate credential (the old credential was already deleted; re-run `chainsaw auth client create --name %s` to recover): %w", id, err)
	}
	return nil
}
