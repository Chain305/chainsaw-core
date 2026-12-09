package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

func TestOrgExportWritesTheServerDocument(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/org/config/export" {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte("apiVersion: chainsaw/org-config/v1\nkind: OrgConfig\n"))
	}))
	t.Cleanup(srv.Close)
	setViperServer(t, srv.URL)

	cmd := &cobra.Command{Use: "export", RunE: runOrgExport, SilenceUsage: true}
	cmd.Flags().String("format", "yaml", "")
	cmd.Flags().String("output", "", "")
	path := filepath.Join(t.TempDir(), "org.yaml")
	cmd.SetArgs([]string{"--output", path})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("export: %v\n%s", err, buf.String())
	}
	if gotQuery != "format=yaml" {
		t.Errorf("query %q, want format=yaml", gotQuery)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte("kind: OrgConfig")) {
		t.Fatalf("file: %v %q", err, data)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("export file mode %v, want 0600", fi.Mode().Perm())
	}
}
