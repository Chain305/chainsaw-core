package cli

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/viper"
	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"
)

// gitT runs git in dir with the user's global/system config ignored, so a
// tag.gpgSign or hook on the dev machine cannot change the test.
func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	// gitCleanEnv: under the pre-push hook GIT_DIR would aim this at the real repo.
	cmd.Env = append(gitCleanEnv(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func zipEntries(t *testing.T, path string) []string {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	return names
}

func TestGoPublishTagPrefix(t *testing.T) {
	for _, c := range []struct{ subdir, mod, want string }{
		{"", "example.com/m", ""},
		{"sub", "example.com/m/sub", "sub/"},
		{"a/b", "example.com/m/a/b", "a/b/"},
		// Major-subdirectory layout: example.com/m/v2 in v2/ is tagged v2.x.y.
		{"v2", "example.com/m/v2", ""},
		{"sub/v3", "example.com/m/sub/v3", "sub/"},
		// A directory named v2 holding a v1 module is an ordinary subdir.
		{"v2", "example.com/m", "v2/"},
	} {
		if got := goTagPrefix(c.subdir, c.mod); got != c.want {
			t.Errorf("goTagPrefix(%q, %q) = %q, want %q", c.subdir, c.mod, got, c.want)
		}
	}
}

func TestGoPublishVersionFromTags(t *testing.T) {
	tags := []string{"v1.2.0", "sub/v1.3.0", "other", "sub/v1.4"}
	if v, err := goVersionFromTags(tags, ""); err != nil || v != "v1.2.0" {
		t.Errorf("root: got %q, %v", v, err)
	}
	if v, err := goVersionFromTags(tags, "sub/"); err != nil || v != "v1.3.0" {
		t.Errorf("sub: got %q, %v", v, err)
	}
	if _, err := goVersionFromTags([]string{"sub/v1.0.0"}, ""); err == nil {
		t.Error("a subdirectory tag must not publish the root module")
	}
	if _, err := goVersionFromTags(nil, ""); err == nil {
		t.Error("untagged HEAD must be refused")
	}
	if _, err := goVersionFromTags([]string{"v1.0.0", "v1.1.0"}, ""); err == nil || !strings.Contains(err.Error(), "--version") {
		t.Errorf("two tags must be refused and name --version, got %v", err)
	}
}

func TestCheckGoPublishVersion(t *testing.T) {
	for _, c := range []struct {
		mod, v string
		ok     bool
	}{
		{"example.com/m", "v1.2.0", true},
		{"example.com/m", "v0.1.0-rc.1", true},
		{"example.com/m", "v1.2", false},
		{"example.com/m", "1.2.0", false},
		{"example.com/m", "v1.2.0+meta", false},
		{"example.com/m", "v2.0.0+incompatible", false},
		{"example.com/m", "v2.0.0", false},    // needs /v2
		{"example.com/m/v2", "v1.0.0", false}, // /v2 needs v2.x
		{"example.com/m/v2", "v2.0.0", true},
		{"github.com/Azure/Thing", "v1.0.0", true},
	} {
		err := checkGoPublishVersion(c.mod, c.v)
		if (err == nil) != c.ok {
			t.Errorf("checkGoPublishVersion(%q, %q) = %v, want ok=%v", c.mod, c.v, err, c.ok)
		}
	}
}

func TestGoModuleUploadURL(t *testing.T) {
	got, err := goModuleUploadURL("https://h/chainproxy/repository/@acme/go-hosted/", "github.com/Azure/Thing", "v1.0.0-RC")
	if err != nil {
		t.Fatal(err)
	}
	want := "https://h/chainproxy/repository/@acme/go-hosted/github.com/!azure/!thing/@v/v1.0.0-!r!c.zip"
	if got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
}

func TestGoModulePath(t *testing.T) {
	dir := t.TempDir()
	if _, err := goModulePath(dir); err == nil || !strings.Contains(err.Error(), "go.mod") {
		t.Errorf("no go.mod: got %v", err)
	}
	writeFiles(t, dir, map[string]string{"go.mod": "module example.com/m/v2\n\ngo 1.22\n"})
	if p, err := goModulePath(dir); err != nil || p != "example.com/m/v2" {
		t.Errorf("got %q, %v", p, err)
	}
}

var moduleWithExtras = map[string]string{
	"go.mod":               "module example.com/m\n\ngo 1.22\n",
	"m.go":                 "package m\n",
	"vendor/modules.txt":   "# example.com/dep v1.0.0\n",
	"vendor/x/dep/dep.go":  "package dep\n",
	"nested/go.mod":        "module example.com/m/nested\n",
	"nested/n.go":          "package nested\n",
	"internal/i/i.go":      "package i\n",
	"testdata/fixture.txt": "data\n",
}

// TestBuildGoModuleZip_DirExcludesVendorAndNested: outside a git work tree
// the zip is CreateFromDir's, so vendor/ and the nested module are left out.
func TestBuildGoModuleZip_DirExcludesVendorAndNested(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, moduleWithExtras)
	m := module.Version{Path: "example.com/m", Version: "v1.0.0"}
	z, err := buildGoModuleZip(dir, m, false)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	// vendor/modules.txt is kept: Go's rules omit vendored package files only.
	want := []string{"example.com/m@v1.0.0/go.mod", "example.com/m@v1.0.0/internal/i/i.go", "example.com/m@v1.0.0/m.go", "example.com/m@v1.0.0/testdata/fixture.txt", "example.com/m@v1.0.0/vendor/modules.txt"}
	if got := zipEntries(t, z.Path); !slices.Equal(got, want) {
		t.Errorf("entries = %v\nwant %v", got, want)
	}
	if _, err := modzip.CheckZip(m, z.Path); err != nil {
		t.Errorf("CheckZip: %v", err)
	}
	if !strings.HasPrefix(z.H1, "h1:") || len(z.SHA256) != 64 {
		t.Errorf("hashes: h1=%q sha256=%q", z.H1, z.SHA256)
	}
}

// TestSecurityGuard_GoPublishOnlyTrackedFiles: in a git work tree only files
// git tracks are published. An untracked or ignored file in the directory
// (a .env, a build output) never reaches the hosted repository.
func TestSecurityGuard_GoPublishOnlyTrackedFiles(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, moduleWithExtras)
	writeFiles(t, dir, map[string]string{".gitignore": ".env\n"})
	gitT(t, dir, "init", "-q")
	gitT(t, dir, "add", ".")
	gitT(t, dir, "commit", "-q", "-m", "init")
	writeFiles(t, dir, map[string]string{".env": "SECRET=1\n", "untracked.go": "package m\n"})

	// Through the command, so the caller's choice of file list is covered too.
	f := &fakeGoRepo{status: http.StatusCreated, proxies: fakeProxies, resp: `{}`}
	srv := httptest.NewServer(f)
	defer srv.Close()
	t.Setenv("CHAINSAW_CLIENT_CREDENTIALS", "ci-bot:s3cret")
	if out, err := runPublishGoForTest(t, srv.URL, "--version", "v1.0.0", "--repository", "go-hosted", dir); err != nil || len(f.bodies) != 1 {
		t.Fatalf("publish: %v (%d uploads)\n%s", err, len(f.bodies), out)
	}
	up := filepath.Join(t.TempDir(), "up.zip")
	if err := os.WriteFile(up, f.bodies[0], 0o644); err != nil {
		t.Fatal(err)
	}
	got := zipEntries(t, up)
	for _, bad := range []string{".env", "untracked.go", "vendor/x/", "nested/"} {
		for _, e := range got {
			if strings.Contains(e, "@v1.0.0/"+bad) {
				t.Errorf("zip contains %s: %v", e, got)
			}
		}
	}
	// Positive control: tracked files are there.
	if !slices.Contains(got, "example.com/m@v1.0.0/m.go") || !slices.Contains(got, "example.com/m@v1.0.0/.gitignore") {
		t.Errorf("tracked files missing: %v", got)
	}
}

func TestGoPublishVersionFromGit(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":        "module example.com/r\n",
		"r.go":          "package r\n",
		"sub/go.mod":    "module example.com/r/sub\n",
		"sub/s.go":      "package sub\n",
		"v2/go.mod":     "module example.com/r/v2\n",
		"v2/r.go":       "package r\n",
		"other/note.md": "x\n",
	})
	gitT(t, root, "init", "-q")
	gitT(t, root, "add", ".")
	gitT(t, root, "commit", "-q", "-m", "init")

	if _, err := goVersionFromGit(root, "example.com/r"); err == nil || !strings.Contains(err.Error(), "no tag") {
		t.Errorf("untagged: got %v", err)
	}
	gitT(t, root, "tag", "sub/v1.4.0")
	gitT(t, root, "tag", "v2.1.0")
	if v, err := goVersionFromGit(filepath.Join(root, "sub"), "example.com/r/sub"); err != nil || v != "v1.4.0" {
		t.Errorf("sub: got %q, %v", v, err)
	}
	if v, err := goVersionFromGit(filepath.Join(root, "v2"), "example.com/r/v2"); err != nil || v != "v2.1.0" {
		t.Errorf("v2 major subdir: got %q, %v", v, err)
	}
	writeFiles(t, root, map[string]string{"sub/s.go": "package sub // edited\n"})
	if _, err := goVersionFromGit(filepath.Join(root, "sub"), "example.com/r/sub"); err == nil || !strings.Contains(err.Error(), "uncommitted") {
		t.Errorf("dirty: got %v", err)
	}
	if _, err := goVersionFromGit(t.TempDir(), "example.com/x"); err == nil || !strings.Contains(err.Error(), "--version") {
		t.Errorf("not a git tree: got %v", err)
	}
}

type fakeGoRepo struct {
	mu      sync.Mutex
	puts    []*http.Request
	bodies  [][]byte
	status  int
	resp    string
	proxies string
}

func (f *fakeGoRepo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && r.URL.Path == "/api/proxies" {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, f.proxies)
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.puts = append(f.puts, r)
	f.bodies = append(f.bodies, body)
	w.WriteHeader(f.status)
	_, _ = io.WriteString(w, f.resp)
}

const fakeProxies = `{"repositories":[
 {"name":"gomod","format":"go","type":"proxy","proxy_path":"/repository/@acme/gomod"},
 {"name":"go-hosted","format":"go","type":"hosted","uploads_enabled":true,"proxy_path":"/repository/@acme/go-hosted"},
 {"name":"npm-hosted","format":"npm","type":"hosted","proxy_path":"/repository/@acme/npm-hosted"}]}`

func runPublishGoForTest(t *testing.T, server string, args ...string) (string, error) {
	t.Helper()
	prevURL, prevTok := viper.GetString("server_url"), viper.GetString("token")
	t.Cleanup(func() { viper.Set("server_url", prevURL); viper.Set("token", prevTok) })
	viper.Set("server_url", server)
	viper.Set("token", "test-token")
	cmd := newPublishGoCmd()
	cmd.Flags().Bool("json", false, "")
	cmd.Flags().String("format", "table", "")
	cmd.Flags().String("output", "", "")
	out := &strings.Builder{}
	cmd.SetOut(out)
	cmd.SetErr(out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func newGoModuleDir(t *testing.T, mod string) string {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"go.mod": "module " + mod + "\n\ngo 1.22\n", "m.go": "package m\n"})
	return dir
}

func TestPublishGo_PutsOnlyTheZip(t *testing.T) {
	f := &fakeGoRepo{status: http.StatusCreated, proxies: fakeProxies,
		resp: `{"package_name":"example.com/Mod","version":"v1.0.0","repository":"go-hosted","sha256":"abc","size_bytes":1}`}
	srv := httptest.NewServer(f)
	defer srv.Close()
	t.Setenv("CHAINSAW_CLIENT_CREDENTIALS", "ci-bot:s3cret")
	dir := newGoModuleDir(t, "example.com/Mod")

	out, err := runPublishGoForTest(t, srv.URL, "--version", "v1.0.0", "--repository", "go-hosted", dir)
	if err != nil {
		t.Fatalf("publish: %v\n%s", err, out)
	}
	if len(f.puts) != 1 {
		t.Fatalf("want exactly one upload, got %d", len(f.puts))
	}
	r := f.puts[0]
	if r.Method != http.MethodPut || r.URL.Path != "/repository/@acme/go-hosted/example.com/!mod/@v/v1.0.0.zip" {
		t.Errorf("upload = %s %s", r.Method, r.URL.Path)
	}
	if u, p, ok := r.BasicAuth(); !ok || u != "ci-bot" || p != "s3cret" {
		t.Errorf("basic auth = %q %q %v", u, p, ok)
	}
	tmp := filepath.Join(t.TempDir(), "up.zip")
	_ = os.WriteFile(tmp, f.bodies[0], 0o644)
	if _, err := modzip.CheckZip(module.Version{Path: "example.com/Mod", Version: "v1.0.0"}, tmp); err != nil {
		t.Errorf("uploaded zip fails CheckZip: %v", err)
	}
	for _, want := range []string{
		"go get example.com/Mod@v1.0.0",
		"GOPROXY=" + srv.URL + "/repository/@acme/go-hosted",
		"GONOSUMDB=example.com/Mod",
		"GOSUMDB=sum.golang.org",
		"h1:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "s3cret") {
		t.Errorf("secret printed:\n%s", out)
	}
}

func TestPublishGo_RepositoryChecks(t *testing.T) {
	f := &fakeGoRepo{status: http.StatusCreated, proxies: fakeProxies, resp: `{}`}
	srv := httptest.NewServer(f)
	defer srv.Close()
	t.Setenv("CHAINSAW_CLIENT_CREDENTIALS", "ci-bot:s3cret")
	dir := newGoModuleDir(t, "example.com/m")

	// No --repository: the org's one hosted Go repository is used.
	if out, err := runPublishGoForTest(t, srv.URL, "--version", "v1.0.0", dir); err != nil {
		t.Fatalf("default repo: %v\n%s", err, out)
	}
	if got := f.puts[0].URL.Path; got != "/repository/@acme/go-hosted/example.com/m/@v/v1.0.0.zip" {
		t.Errorf("default repo path = %s", got)
	}
	for _, name := range []string{"gomod", "npm-hosted", "nope"} {
		if _, err := runPublishGoForTest(t, srv.URL, "--version", "v1.0.0", "--repository", name, dir); err == nil {
			t.Errorf("--repository %s must be refused", name)
		}
	}
	// A repository URL needs no API lookup (CI with only a client credential).
	viper.Set("token", "")
	if out, err := runPublishGoForTest(t, "", "--version", "v1.0.1", "--repository", srv.URL+"/repository/@acme/go-hosted/", dir); err != nil {
		t.Fatalf("url repo: %v\n%s", err, out)
	}
	if got := f.puts[len(f.puts)-1].URL.Path; got != "/repository/@acme/go-hosted/example.com/m/@v/v1.0.1.zip" {
		t.Errorf("url repo path = %s", got)
	}
}

func TestPublishGo_ServerErrors(t *testing.T) {
	dir := newGoModuleDir(t, "example.com/m")
	t.Setenv("CHAINSAW_CLIENT_CREDENTIALS", "ci-bot:s3cret")
	for _, c := range []struct {
		status   int
		body     string
		wantCode int
		wantMsg  string
	}{
		{409, `{"error":{"code":"CHW-4812","message":"version already exists"}}`, ExitOpError, "already published"},
		{401, `{"error":"authentication required"}`, ExitConfigAuth, "CHAINSAW_CLIENT_CREDENTIALS"},
		{403, `{"error":{"code":"CHW-4010","message":"forbidden"}}`, ExitConfigAuth, "CHAINSAW_CLIENT_CREDENTIALS"},
		{413, `{"error":{"code":"CHW-4813","message":"too large"}}`, ExitOpError, "too large"},
		{400, `{"error":{"code":"CHW-4811","message":"zip contains vendor/x.go"}}`, ExitOpError, "vendor/x.go"},
	} {
		f := &fakeGoRepo{status: c.status, proxies: fakeProxies, resp: c.body}
		srv := httptest.NewServer(f)
		_, err := runPublishGoForTest(t, srv.URL, "--version", "v1.0.0", "--repository", "go-hosted", dir)
		srv.Close()
		var ec *ExitCodeError
		if !errors.As(err, &ec) || ec.Code != c.wantCode || !strings.Contains(err.Error(), c.wantMsg) {
			t.Errorf("status %d: got %v (code %v), want code %d containing %q", c.status, err, ec, c.wantCode, c.wantMsg)
		}
	}
}

func TestPublishGo_RefusesBeforeUpload(t *testing.T) {
	f := &fakeGoRepo{status: http.StatusCreated, proxies: fakeProxies, resp: `{}`}
	srv := httptest.NewServer(f)
	defer srv.Close()
	t.Setenv("CHAINSAW_CLIENT_CREDENTIALS", "ci-bot:s3cret")
	v2 := newGoModuleDir(t, "example.com/m/v2")
	if _, err := runPublishGoForTest(t, srv.URL, "--version", "v1.0.0", "--repository", "go-hosted", v2); err == nil {
		t.Error("/v2 module at v1.0.0 must be refused")
	}
	if _, err := runPublishGoForTest(t, srv.URL, "--version", "v2.0", "--repository", "go-hosted", v2); err == nil {
		t.Error("non-canonical version must be refused")
	}
	if _, err := runPublishGoForTest(t, srv.URL, "--version", "v1.0.0", "--repository", "go-hosted", t.TempDir()); err == nil {
		t.Error("missing go.mod must be refused")
	}
	t.Setenv("CHAINSAW_CLIENT_CREDENTIALS", "")
	_, err := runPublishGoForTest(t, srv.URL, "--version", "v2.0.0", "--repository", "go-hosted", v2)
	var ec *ExitCodeError
	if !errors.As(err, &ec) || ec.Code != ExitConfigAuth {
		t.Errorf("missing credential: got %v", err)
	}
	if len(f.puts) != 0 {
		t.Errorf("nothing may be uploaded, got %d", len(f.puts))
	}
}

func TestPublishGo_DryRunUploadsNothing(t *testing.T) {
	f := &fakeGoRepo{status: http.StatusCreated, proxies: fakeProxies, resp: `{}`}
	srv := httptest.NewServer(f)
	defer srv.Close()
	dir := newGoModuleDir(t, "example.com/m")
	out, err := runPublishGoForTest(t, srv.URL, "--dry-run", "--version", "v1.0.0", dir)
	if err != nil {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	if len(f.puts) != 0 {
		t.Errorf("dry run uploaded %d", len(f.puts))
	}
	if !strings.Contains(out, "h1:") || !strings.Contains(out, "sha256") || !strings.Contains(out, "example.com/m@v1.0.0") {
		t.Errorf("dry-run output:\n%s", out)
	}

	// --json carries the same facts.
	cmd := newPublishGoCmd()
	cmd.Flags().Bool("json", true, "")
	cmd.Flags().String("format", "json", "")
	cmd.Flags().String("output", "", "")
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"--dry-run", "--version", "v1.0.0", dir})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(buf.String()), &res); err != nil || res["h1"] == nil || res["dry_run"] != true {
		t.Errorf("json = %s (%v)", buf.String(), err)
	}
}

// TestPublishGo_RealGoToolchainAcceptsZip lays the built zip out as a file://
// GOPROXY and runs the real `go mod download` against it: the zip is one `go`
// accepts, and the h1: this command prints is the hash `go` computes. Local
// only (GOPROXY=file://, GOTOOLCHAIN=local, no sumdb), temp caches.
func TestPublishGo_RealGoToolchainAcceptsZip(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil || testing.Short() {
		t.Skip("needs the go toolchain")
	}
	dir := newGoModuleDir(t, "example.com/Up/v2")
	m := module.Version{Path: "example.com/Up/v2", Version: "v2.1.0"}
	z, err := buildGoModuleZip(dir, m, false)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()

	proxy := t.TempDir()
	data, _ := os.ReadFile(z.Path)
	gomod, _ := os.ReadFile(filepath.Join(dir, "go.mod"))
	writeFiles(t, filepath.Join(proxy, "example.com", "!up", "v2", "@v"), map[string]string{
		"list": "v2.1.0\n", "v2.1.0.info": `{"Version":"v2.1.0"}`, "v2.1.0.mod": string(gomod), "v2.1.0.zip": string(data),
	})
	tmp := t.TempDir()
	cmd := exec.Command(goBin, "mod", "download", "-json", "example.com/Up/v2@v2.1.0")
	cmd.Dir = tmp
	cmd.Env = append(gitCleanEnv(), "GOPROXY=file://"+filepath.ToSlash(proxy), "GOSUMDB=off", "GOFLAGS=-modcacherw",
		"GOTOOLCHAIN=local", "GOPATH="+filepath.Join(tmp, "gopath"), "GOMODCACHE="+filepath.Join(tmp, "modcache"))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go mod download: %v\n%s", err, out)
	}
	var res struct{ Sum, Error string }
	if err := json.Unmarshal(out, &res); err != nil || res.Error != "" || res.Sum != z.H1 {
		t.Errorf("go computed %q (err %q), publish printed %q", res.Sum, res.Error, z.H1)
	}
}
