package cli

// publish_go.go: `chainsaw publish go`, the client half of hosted Go modules
// (B6.3, qa/artifact-repo-gap-2026-11/PLAN_FORMATS.md). Go has no publish
// command: a version is published by PUTting its module zip to
// {repo}/{module}/@v/{version}.zip. The server validates the zip, derives
// .mod from it and generates .info, @v/list and @latest, so the zip is the
// only upload.
//
// The zip is built with golang.org/x/mod/zip, so it leaves out exactly what
// `go` leaves out (vendor/, nested modules, symlinks). It reads the local
// directory only and never clones or fetches. In a git work tree only files
// git tracks go in, so an untracked .env or build output beside the code is
// never published; outside one, the whole directory is zipped
// (zip.CreateFromDir).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

// goPublishTimeout bounds one zip upload. Module zips can reach 500 MiB.
const goPublishTimeout = 10 * time.Minute

var publishCmd = &cobra.Command{
	Use:          "publish",
	Short:        "Publish packages to a hosted repository",
	GroupID:      GrpConfig,
	SilenceUsage: true,
}

func init() {
	publishCmd.AddCommand(newPublishGoCmd())
	rootCmd.AddCommand(publishCmd)
}

func newPublishGoCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "go [dir]",
		Short: "Publish a Go module version to a hosted Go repository",
		Long: `Publish one version of the Go module in dir (default: the current
directory) to a hosted Go repository.

The module path comes from go.mod. The version comes from --version or,
without it, from the git tag at HEAD: vX.Y.Z for a module at the repository
root, sub/vX.Y.Z for a module in subdirectory sub. Without --version the
module's files must be committed and HEAD must carry exactly one such tag.
The version must be canonical (vX.Y.Z, no +incompatible) and agree with the
path's major-version suffix (example.com/lib/v2 publishes v2.x.y only).

The zip is built with Go's own module zip rules: vendor/, nested modules and
symbolic links are left out. In a git work tree only tracked files go in.
Nothing is cloned or fetched.

Uploading needs a registry client credential in CHAINSAW_CLIENT_CREDENTIALS
(client_id:client_secret; mint one with 'chainsaw auth client create').
--repository names the hosted Go repository; it is looked up with your login.
Pass its full URL instead to publish with the client credential alone, as in
CI. Without --repository the org's only hosted Go repository is used.

Only the zip is uploaded: the server takes the version's go.mod from it.
A version that is already published is refused, because versions are
immutable.`,
		Example: `  chainsaw publish go --dry-run
  chainsaw publish go --repository go-hosted
  chainsaw publish go --version v1.4.0 --repository https://chain305.com/chainproxy/repository/@default/go-hosted ./lib`,
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE:         runPublishGo,
	}
	cmd.Flags().String("version", "", "Version to publish (vX.Y.Z); default: the git tag at HEAD")
	cmd.Flags().String("repository", "", "Hosted Go repository: its name, or its full URL")
	cmd.Flags().Bool("dry-run", false, "Build and check the zip and print its hashes; upload nothing")
	return cmd
}

func runPublishGo(cmd *cobra.Command, args []string) error {
	dir := "."
	if len(args) == 1 {
		dir = args[0]
	}
	version := strings.TrimSpace(mustString(cmd, "version"))
	repoFlag := strings.TrimSpace(mustString(cmd, "repository"))
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	usage := func(err error) error { return &ExitCodeError{Code: ExitUsage, Err: err} }

	mod, err := goModulePath(dir)
	if err != nil {
		return usage(err)
	}
	_, gitErr := gitOutput(dir, "rev-parse", "--show-prefix")
	if version == "" {
		if version, err = goVersionFromGit(dir, mod); err != nil {
			return usage(err)
		}
	}
	if err := checkGoPublishVersion(mod, version); err != nil {
		return usage(err)
	}

	var id, secret, repoURL string
	if !dryRun {
		var ok bool
		if id, secret, ok = splitCargoCreds(os.Getenv("CHAINSAW_CLIENT_CREDENTIALS")); !ok {
			return &ExitCodeError{Code: ExitConfigAuth, Err: errors.New(
				"publishing needs a registry client credential: set CHAINSAW_CLIENT_CREDENTIALS=client_id:client_secret " +
					"(mint one with 'chainsaw auth client create'; a login token can only read from repositories)")}
		}
		if repoURL, err = resolveGoPublishRepo(cmd, repoFlag); err != nil {
			return err
		}
	}

	m := module.Version{Path: mod, Version: version}
	z, err := buildGoModuleZip(dir, m, gitErr == nil)
	if err != nil {
		return usage(err)
	}
	defer z.Close()

	res := map[string]any{
		"module": mod, "version": version, "files": z.Files, "size_bytes": z.Size,
		"sha256": z.SHA256, "h1": z.H1, "dry_run": dryRun,
	}
	out := outWriterOr(cmd, cmd.OutOrStdout())
	if dryRun {
		if useJSON(cmd) {
			return json.NewEncoder(out).Encode(res)
		}
		fmt.Fprintf(out, "Dry run: %s@%s, nothing uploaded\n", mod, version)
		printGoZipFacts(out, z)
		return nil
	}

	target, err := goModuleUploadURL(repoURL, mod, version)
	if err != nil {
		return usage(err)
	}
	body, err := putGoModuleZip(target, id, secret, z)
	if err != nil {
		return goPublishError(err, m, repoURL, z)
	}
	res["repository_url"] = repoURL
	if json.Valid(body) {
		res["server"] = json.RawMessage(body)
	}
	if useJSON(cmd) {
		return json.NewEncoder(out).Encode(res)
	}
	fmt.Fprintf(out, "Published %s@%s to %s\n", mod, version, repoURL)
	printGoZipFacts(out, z)
	fmt.Fprintf(out, "  server   %s\n", strings.TrimSpace(string(body)))
	// The lines the server's hosted Go config snippet gives, for this module.
	fmt.Fprintf(out, `
Use it with:
  export GOPROXY=%s
  export GOSUMDB=sum.golang.org
  export GONOSUMDB=%s
  go get %s@%s
GOPROXY needs your client credential, in the URL (https://CLIENT_ID:SECRET@...)
or in ~/.netrc. Do not use GOPRIVATE for this module: Go would fetch it from
version control and bypass Chainsaw.
`, repoURL, mod, mod, version)
	return nil
}

func printGoZipFacts(out io.Writer, z *goModuleZip) {
	fmt.Fprintf(out, "  zip      %d files, %d bytes\n  sha256   %s\n  go.sum   %s\n", z.Files, z.Size, z.SHA256, z.H1)
}

// goModulePath reads the module path from dir/go.mod.
func goModulePath(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return "", fmt.Errorf("no go.mod in %s: run this in the module's directory or pass it as an argument (%v)", dir, err)
	}
	mod := modfile.ModulePath(data)
	if mod == "" {
		return "", fmt.Errorf("%s has no module line", filepath.Join(dir, "go.mod"))
	}
	if err := module.CheckPath(mod); err != nil {
		return "", err
	}
	return mod, nil
}

func gitOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = gitCleanEnv()
	out, err := cmd.Output()
	return string(out), err
}

// gitCleanEnv is the environment without GIT_* variables: inside a git hook
// GIT_DIR and GIT_INDEX_FILE would point `git -C dir` at the calling repo.
func gitCleanEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	return env
}

// goVersionFromGit returns the version tagged at HEAD for the module in dir.
// The module's tracked files must be committed: what is published is what
// the tag names.
func goVersionFromGit(dir, mod string) (string, error) {
	prefix, err := gitOutput(dir, "rev-parse", "--show-prefix")
	if err != nil {
		return "", fmt.Errorf("%s is not in a git work tree, so no tag names the version: pass --version vX.Y.Z", dir)
	}
	dirty, err := gitOutput(dir, "status", "--porcelain", "--untracked-files=no", "--", ".")
	if err != nil {
		return "", fmt.Errorf("git status in %s: %v", dir, err)
	}
	if strings.TrimSpace(dirty) != "" {
		return "", fmt.Errorf("%s has uncommitted changes, so the tag at HEAD does not describe it: commit them, or pass --version to publish the directory as it is", dir)
	}
	tags, err := gitOutput(dir, "tag", "--points-at", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git tag in %s: %v", dir, err)
	}
	return goVersionFromTags(strings.Fields(tags), goTagPrefix(strings.TrimSpace(prefix), mod))
}

// goTagPrefix is the tag prefix for a module in subdir of its repository:
// "sub/" for sub. A module in its major-version subdirectory (example.com/m/v2
// in v2/) is tagged like the root, so that last element is dropped, as `go`
// does.
func goTagPrefix(subdir, mod string) string {
	subdir = strings.Trim(subdir, "/")
	if _, major, ok := module.SplitPathVersion(mod); ok && strings.HasPrefix(major, "/") {
		if subdir == major[1:] {
			subdir = ""
		} else {
			subdir = strings.TrimSuffix(subdir, major)
		}
	}
	if subdir == "" {
		return ""
	}
	return subdir + "/"
}

// goVersionFromTags picks the one canonical version tag with prefix.
func goVersionFromTags(tags []string, prefix string) (string, error) {
	var found []string
	for _, t := range tags {
		v, ok := strings.CutPrefix(t, prefix)
		if ok && !strings.Contains(v, "/") && semver.IsValid(v) && semver.Canonical(v) == v {
			found = append(found, v)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", fmt.Errorf("no tag %svX.Y.Z at HEAD: tag the commit, or pass --version", prefix)
	}
	return "", fmt.Errorf("HEAD has several version tags (%s): pass --version to pick one", strings.Join(found, ", "))
}

// checkGoPublishVersion refuses a version the server would refuse: not
// canonical semver, or disagreeing with the path's /vN suffix.
func checkGoPublishVersion(mod, version string) error {
	if !semver.IsValid(version) || semver.Canonical(version) != version {
		return fmt.Errorf("version %q is not canonical semver: use vX.Y.Z (no v1.2, no build suffix, no +incompatible)", version)
	}
	return module.Check(mod, version)
}

// goModuleUploadURL is {repo}/{module}/@v/{version}.zip, case-encoded
// (an uppercase letter is written ! plus the lowercase letter).
func goModuleUploadURL(repoURL, mod, version string) (string, error) {
	escMod, err := module.EscapePath(mod)
	if err != nil {
		return "", err
	}
	escVer, err := module.EscapeVersion(version)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(repoURL, "/") + "/" + escMod + "/@v/" + escVer + ".zip", nil
}

// resolveGoPublishRepo returns the hosted Go repository's URL. A URL is used
// as given; a name (or none) is looked up in the org's repositories.
func resolveGoPublishRepo(cmd *cobra.Command, name string) (string, error) {
	if strings.HasPrefix(name, "https://") || strings.HasPrefix(name, "http://") {
		return strings.TrimRight(name, "/"), nil
	}
	client := newClient()
	if client.baseURL == "" {
		return "", errServerNotConfigured(cmd)
	}
	var resp struct {
		Repositories []struct {
			Name      string `json:"name"`
			Format    string `json:"format"`
			Type      string `json:"type"`
			ProxyPath string `json:"proxy_path"`
		} `json:"repositories"`
	}
	if err := client.Get("/api/proxies", &resp); err != nil {
		return "", err
	}
	var hosted []string
	path := ""
	for _, r := range resp.Repositories {
		isGoHosted := r.Format == "go" && r.Type == "hosted"
		if isGoHosted {
			hosted = append(hosted, r.Name)
		}
		if name != "" && r.Name == name {
			if !isGoHosted {
				return "", &ExitCodeError{Code: ExitUsage, Err: fmt.Errorf("repository %q is a %s %s repository; Go modules are published to a hosted go repository", name, r.Type, r.Format)}
			}
			path = r.ProxyPath
		}
		if name == "" && isGoHosted {
			path = r.ProxyPath
		}
	}
	switch {
	case name != "" && path == "":
		return "", &ExitCodeError{Code: ExitUsage, Err: fmt.Errorf("no repository named %q (hosted go repositories: %s)", name, strings.Join(hosted, ", "))}
	case name == "" && len(hosted) == 0:
		return "", &ExitCodeError{Code: ExitUsage, Err: errors.New("this org has no hosted go repository: create one with 'chainsaw repo create --type hosted --ecosystem go --name <name>'")}
	case name == "" && len(hosted) > 1:
		return "", &ExitCodeError{Code: ExitUsage, Err: fmt.Errorf("several hosted go repositories (%s): pass --repository", strings.Join(hosted, ", "))}
	}
	return client.baseURL + path, nil
}

// goModuleZip is a built module zip in a temporary file; Close removes it.
type goModuleZip struct {
	Path, SHA256, H1 string
	Size             int64
	Files            int
}

func (z *goModuleZip) Close() error { return os.Remove(z.Path) }

// goZipFile is a file on disk for modzip.Create.
type goZipFile struct{ rel, abs string }

func (f goZipFile) Path() string                 { return f.rel }
func (f goZipFile) Lstat() (os.FileInfo, error)  { return os.Lstat(f.abs) }
func (f goZipFile) Open() (io.ReadCloser, error) { return os.Open(f.abs) }

// buildGoModuleZip writes the module zip of dir and checks it with CheckZip.
// tracked limits it to the files git tracks in dir.
func buildGoModuleZip(dir string, m module.Version, tracked bool) (_ *goModuleZip, err error) {
	f, err := os.CreateTemp("", "chainsaw-gomod-*.zip")
	if err != nil {
		return nil, err
	}
	z := &goModuleZip{Path: f.Name()}
	defer func() {
		if err != nil {
			_ = z.Close()
		}
	}()
	if tracked {
		var files []modzip.File
		if files, err = gitTrackedFiles(dir); err == nil {
			err = modzip.Create(f, m, files)
		}
	} else {
		err = modzip.CreateFromDir(f, m, dir)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, fmt.Errorf("build module zip: %w", err)
	}
	cf, err := modzip.CheckZip(m, z.Path)
	if err != nil {
		return nil, fmt.Errorf("module zip fails Go's checks: %w", err)
	}
	z.Files = len(cf.Valid)
	if z.H1, err = dirhash.HashZip(z.Path, dirhash.Hash1); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(z.Path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	z.SHA256, z.Size = hex.EncodeToString(sum[:]), int64(len(data))
	return z, nil
}

// gitTrackedFiles lists the files git tracks under dir that are on disk.
func gitTrackedFiles(dir string) ([]modzip.File, error) {
	out, err := gitOutput(dir, "ls-files", "-z", "--", ".")
	if err != nil {
		return nil, fmt.Errorf("git ls-files in %s: %v", dir, err)
	}
	var files []modzip.File
	hasGoMod := false
	for _, rel := range strings.Split(out, "\x00") {
		abs := filepath.Join(dir, filepath.FromSlash(rel))
		if rel == "" {
			continue
		}
		if _, err := os.Lstat(abs); err != nil {
			continue // deleted in the work tree
		}
		hasGoMod = hasGoMod || rel == "go.mod"
		files = append(files, goZipFile{rel: rel, abs: abs})
	}
	if !hasGoMod {
		return nil, fmt.Errorf("go.mod in %s is not tracked by git: add and commit it", dir)
	}
	return files, nil
}

// putGoModuleZip PUTs the zip with the client credential as Basic auth.
func putGoModuleZip(url, id, secret string, z *goModuleZip) ([]byte, error) {
	f, err := os.Open(z.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	req, err := http.NewRequest(http.MethodPut, url, f)
	if err != nil {
		return nil, err
	}
	req.ContentLength = z.Size
	req.SetBasicAuth(id, secret)
	req.Header.Set("Content-Type", "application/zip")
	req.Header.Set("User-Agent", userAgent)
	resp, err := newAPIClientWithTimeout("", "", goPublishTimeout).http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upload to %s failed: %w", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, parseAPIError(resp.StatusCode, body)
	}
	return body, nil
}

// goPublishError says what a refused upload means for a publisher.
func goPublishError(err error, m module.Version, repoURL string, z *goModuleZip) error {
	var ae *apiError
	if !errors.As(err, &ae) {
		return &ExitCodeError{Code: ExitOpError, Err: err}
	}
	switch {
	case ae.Status == http.StatusConflict && ae.Code == "CHW-4812":
		err = fmt.Errorf("%s@%s is already published to %s, and published versions are immutable: tag a new version (%v)", m.Path, m.Version, repoURL, ae)
	case ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden:
		return &ExitCodeError{Code: ExitConfigAuth, Err: fmt.Errorf(
			"%s refused the client credential in CHAINSAW_CLIENT_CREDENTIALS: check it is current and may publish to this repository (%v)", repoURL, ae)}
	case ae.Status == http.StatusRequestEntityTooLarge:
		err = fmt.Errorf("the module zip (%d bytes) is too large for this server (%v)", z.Size, ae)
	default:
		err = fmt.Errorf("upload refused: %v", ae)
	}
	return &ExitCodeError{Code: ExitOpError, Err: err}
}
