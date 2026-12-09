package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var orgExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export the org's configuration (policies, exceptions, repositories, settings, integrations) without secrets",
	Long: `Export the active org's configuration as one document
(apiVersion chainsaw/org-config/v1): policies, exceptions, repositories
(proxies, hosted and groups), general settings, CI trust rules, SIEM
integrations and webhook connectors.

Secrets are never exported. Credential-shaped fields, every upstream header
value, URL credentials and query strings, and the path of a webhook URL are
replaced with [REDACTED]; the document's "redacted" list names each one.

The file round-trips its policies and exceptions:

  chainsaw org export -o org.yaml
  chainsaw policy apply -f org.yaml --dry-run
  chainsaw exception apply -f org.yaml --dry-run

Needs every section's permission (org-admin or org-owner). A
repository-scoped role is refused.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runOrgExport,
}

func init() {
	orgExportCmd.Flags().String("format", "yaml", "Output format: yaml|json")
	// --output / -o is the root persistent flag (see policy export).
	orgCmd.AddCommand(orgExportCmd)
}

func runOrgExport(cmd *cobra.Command, _ []string) error {
	client := newClient()
	if client.baseURL == "" {
		return errServerNotConfigured(cmd)
	}
	format, _ := cmd.Flags().GetString("format")
	data, err := client.GetText("/api/org/config/export?format=" + resolvedExportFormat(format))
	if err != nil {
		return err
	}
	outputFile, _ := cmd.Flags().GetString("output")
	if outputFile == "" {
		_, err = cmd.OutOrStdout().Write(data)
		return err
	}
	// 0600: the export holds no secrets, but it maps the org's whole
	// configuration.
	if err := os.WriteFile(outputFile, data, 0o600); err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	printSuccess(cmd.OutOrStdout(), cmd, fmt.Sprintf("Exported the org configuration to %s", outputFile))
	return nil
}
