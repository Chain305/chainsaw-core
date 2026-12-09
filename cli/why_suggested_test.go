package cli

import (
	"os"
	"strings"
	"testing"
)

func TestRenderWhyTable_SuggestedVersion(t *testing.T) {
	render := func(v *blockedViolation) string {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "why")
		if err != nil {
			t.Fatal(err)
		}
		renderWhyTable(f, "npm", v, "", "violations")
		_ = f.Close()
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	out := render(&blockedViolation{PackageID: "lodash", Version: "4.17.20", SuggestedVersion: "4.17.21\x1b[2K"})
	if !strings.Contains(out, "Use lodash@4.17.21") {
		t.Fatalf("suggested version not offered:\n%s", out)
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("suggested version printed unsanitised:\n%q", out)
	}
	if out := render(&blockedViolation{PackageID: "lodash", Version: "4.17.20"}); !strings.Contains(out, "Pin to a patched version") {
		t.Fatalf("no suggestion: want the generic next step:\n%s", out)
	}
}
