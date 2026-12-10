package cli

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"
)

// pkgLifecycle mirrors the server's lifecycle row (PUT /api/package-lifecycle).
type pkgLifecycle struct {
	Repository         string `json:"repository"`
	Package            string `json:"package"`
	Version            string `json:"version"`
	State              string `json:"state"`
	EffectiveState     string `json:"effective_state"`
	ReplacementVersion string `json:"replacement_version,omitempty"`
	DeprecateAt        string `json:"deprecate_at,omitempty"`
	RetireAt           string `json:"retire_at,omitempty"`
	Reason             string `json:"reason,omitempty"`
}

// ── pkg deprecate | retire | activate ─────────────────────────────────────────

func newPkgLifecycleCmd(state, verb, short string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   verb + " <repo> <package>@<version>",
		Short: short,
		Long: short + `.

The version is one your hosted repository holds; for a docker image it is a
tag or a manifest digest (image@sha256:…), and the manifest's digest is what
changes state, with every per-platform manifest of an index.

  deprecated  still served; npm warns on install, the response carries
              X-Chainsaw-Lifecycle: deprecated, and deprecatedByMaintainer
              policies match it
  retired     refused (403 CHW-7301, naming --replacement); PyPI, Cargo and
              NuGet listings mark it yanked/unlisted; an exception pinned to
              this exact version overrides the refusal
  active      back to normal, now

--at schedules deprecate/retire for a later date (YYYY-MM-DD or RFC 3339);
it takes effect at that date with no further action, and a scheduled
retirement is the version's end of life for endOfLife / eolWithinDays rules.
Needs packages:manage on the repository; an API key works. Every change is
audited.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error { return runPkgLifecycle(cmd, args, state) },
	}
	if state != "active" {
		cmd.Flags().String("replacement", "", "The version users should move to (must be published in the same repository)")
		cmd.Flags().String("at", "", "Take effect at this date (YYYY-MM-DD, 00:00 UTC) or RFC 3339 time instead of now")
	}
	cmd.Flags().String("reason", "", "Why; shown to clients and kept in the audit log")
	cmd.Flags().Bool("json", false, "Output as JSON")
	return cmd
}

func init() {
	pkgCmd.AddCommand(
		newPkgLifecycleCmd("deprecated", "deprecate", "Deprecate a version your hosted repository publishes"),
		newPkgLifecycleCmd("retired", "retire", "Retire a version your hosted repository publishes, so installs of it are refused"),
		newPkgLifecycleCmd("active", "activate", "Return a deprecated or retired version to active"),
	)
}

func runPkgLifecycle(cmd *cobra.Command, args []string, state string) error {
	client := newClient()
	if client.baseURL == "" {
		return errServerNotConfigured(cmd)
	}
	if err := requireAuth(cmd); err != nil {
		return err
	}
	repo := strings.TrimSpace(args[0])
	name, version := splitPackageArg(strings.TrimSpace(args[1]))
	if repo == "" || name == "" || version == "" {
		return fmt.Errorf("expected <repo> <package>@<version>, e.g. npm-internal @acme/sdk@1.0.0")
	}
	body := map[string]string{"repository": repo, "package": name, "version": version, "state": state}
	for flag, key := range map[string]string{"replacement": "replacement_version", "at": "at", "reason": "reason"} {
		if f := cmd.Flags().Lookup(flag); f != nil && f.Value.String() != "" {
			body[key] = f.Value.String()
		}
	}
	var out pkgLifecycle
	if err := client.do(http.MethodPut, "/api/package-lifecycle", body, &out); err != nil {
		return err
	}
	if useJSON(cmd) {
		return PrintJSONTo(cmd, out)
	}
	line := fmt.Sprintf("%s %s@%s: %s", out.Repository, out.Package, out.Version, out.EffectiveState)
	if out.DeprecateAt != "" && out.EffectiveState == "active" {
		line += ", deprecated from " + out.DeprecateAt
	}
	if out.RetireAt != "" && out.EffectiveState != "retired" {
		line += ", retired from " + out.RetireAt
	}
	if out.ReplacementVersion != "" {
		line += " (replacement " + out.ReplacementVersion + ")"
	}
	fmt.Fprintln(cmd.OutOrStdout(), line)
	return nil
}
