package intelligence

// Asynchronous transitive-dependency Scan enqueuer.
//
// When the scanner finishes a parent package the new Wave-5 dependency
// section is already populated by registrymetadata. This file walks
// that list, resolves each dep to a concrete latest version via the
// upstream registry, and fires a detached `Scan` goroutine for every
// dep we haven't seen yet. Each child Scan re-enters the same enqueuer
// when it completes, so the dep tree fans out automatically — the
// recursion is depth-bounded via a context value to keep runaway fan-
// out off popular packages with hundreds of leaves.
//
// Children scan with `req.Artifact` populated when the upstream tarball
// is small enough, so the same Tier-1 + Tier-2 + risk-evaluation
// pipeline that runs for the user-installed parent runs for every
// transitive too. The whole walk happens in detached goroutines —
// the user's install response is never waiting on this.

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/time/rate"

	"github.com/chain305/chainsaw-core/httpclient"
	"github.com/chain305/chainsaw-core/pgstore"
	"github.com/chain305/chainsaw-core/upstreamhttp"
)

// maxAutoDepDepth bounds the recursion. With depth 0 == the parent,
// 1 = direct deps, 2 = grand-deps. Enough to surface "your tree has a
// vulnerable dep two hops away" without spawning thousands of scans
// for popular libraries.
const maxAutoDepDepth = 2

// autoDepFanoutCap is the per-Scan limit on how many child enqueues
// we'll fire. Protects against degenerate manifests with thousands of
// listed deps. The hot 95th-percentile package has ~30.
const autoDepFanoutCap = 64

// Process-wide bounds on the dependency walk. Per-scan limits alone let
// every parent launch up to 64 resolvers, each a full upstream fetch with
// no limiter, and the same dependency was resolved again under every parent
// that lists it: on 2026-10-22..29 this walk was 46% of all upstream fetches
// (caller=refresh_dep, 395k of 852k) with almost no user traffic.
//
//   - depEnqueueConcurrency: at most this many dependency scans run at once
//     in the process. Taken non-blocking BEFORE a goroutine starts; a full
//     budget skips the dependency (counted) instead of parking a goroutine,
//     the shape that took the pool down on 2026-09-14.
//   - inFlightDeps: one walk per eco|name at a time across all parents.
//   - depResolveLimiter: the "resolve latest" upstream calls, at
//     CHAINSAW_DEP_ENQUEUE_RPS per second (default 2; 0 turns the walk off).
//
// A skipped dependency leaves its parent's transitive coverage incomplete,
// the same state as a cold cache; the coverage sweep and the refresher reach
// it later. Every package a client actually installs is still scanned on
// its own request.
const depEnqueueConcurrency = 4

const depEnqueueRPSEnv = "CHAINSAW_DEP_ENQUEUE_RPS"

var (
	depEnqueueBudget  = make(chan struct{}, depEnqueueConcurrency)
	inFlightDeps      sync.Map
	depEnqueueSkipped atomic.Uint64

	depResolveLimiterOnce sync.Once
	depResolveLimiterVal  *rate.Limiter
)

// depResolveLimiter returns the process-wide resolve limiter, or nil when
// CHAINSAW_DEP_ENQUEUE_RPS=0 disables the dependency walk.
func depResolveLimiter() *rate.Limiter {
	depResolveLimiterOnce.Do(func() {
		rps := 2.0
		if v := strings.TrimSpace(os.Getenv(depEnqueueRPSEnv)); v != "" {
			if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
				rps = f
			}
		}
		if rps > 0 {
			depResolveLimiterVal = rate.NewLimiter(rate.Limit(rps), 1)
		}
	})
	return depResolveLimiterVal
}

// tryStartDep claims the process-wide slot and the per-dependency lock for
// key. finishDep must be called exactly once when it returns true.
func tryStartDep(key string) bool {
	if _, busy := inFlightDeps.LoadOrStore(key, struct{}{}); busy {
		return false
	}
	select {
	case depEnqueueBudget <- struct{}{}:
		return true
	default:
		inFlightDeps.Delete(key)
		depEnqueueSkipped.Add(1)
		return false
	}
}

func finishDep(key string) {
	<-depEnqueueBudget
	inFlightDeps.Delete(key)
}

// DepEnqueueSkippedCount is how many dependency scans the process-wide
// budget dropped since start. A steady rise with no install traffic means
// the walk is still trying to fan out more than the budget allows.
func DepEnqueueSkippedCount() uint64 { return depEnqueueSkipped.Load() }

// autoDepArtifactCap caps how big a transitive tarball we'll spool
// into RAM for the artifact follow-up. Same value as the proxy hot-
// path follow-up so memory pressure is bounded.
const autoDepArtifactCap = 32 * 1024 * 1024

// autoDepResolveTimeout is the upper bound on each "resolve latest"
// upstream call. The scan happens detached, but the resolve step
// blocks the enqueuer's goroutine briefly — keep it tight.
const autoDepResolveTimeout = 6 * time.Second

// autoDepScanDeadline is the per-child Scan deadline, generous enough
// to cover the synchronous Scan call (Tier-1 fan-out) plus the async
// follow-up Scan with the fetched artifact.
const autoDepScanDeadline = 90 * time.Second

type depDepthKey struct{}

func depthFromCtx(ctx context.Context) int {
	if ctx == nil {
		return 0
	}
	v, _ := ctx.Value(depDepthKey{}).(int)
	return v
}

func withDepDepth(ctx context.Context, depth int) context.Context {
	return context.WithValue(ctx, depDepthKey{}, depth)
}

// enqueueDependencyScans walks Report.Dependencies and fires a detached
// Scan for each previously-unseen dep. Bounded by maxAutoDepDepth +
// autoDepFanoutCap. No-op when the report has no deps, the scanner has
// no store, or we're already at max depth.
func (s *DefaultService) enqueueDependencyScans(parentCtx context.Context, parent *Report) {
	if s == nil || parent == nil || s.store == nil {
		return
	}
	depth := depthFromCtx(parentCtx)
	if depth >= maxAutoDepDepth {
		return
	}
	if depResolveLimiter() == nil {
		return
	}

	// Combine Direct + Peer (peer deps are a runtime requirement) but
	// skip Dev (test-only) and Optional (rarely installed) so we don't
	// burn fan-out on rarely-loaded code.
	candidates := make([]DependencyRef, 0,
		len(parent.Dependencies.Direct)+len(parent.Dependencies.Peer))
	candidates = append(candidates, parent.Dependencies.Direct...)
	candidates = append(candidates, parent.Dependencies.Peer...)
	if len(candidates) == 0 {
		return
	}
	if len(candidates) > autoDepFanoutCap {
		candidates = candidates[:autoDepFanoutCap]
	}

	parentEcosystem := parent.Identity.Ecosystem
	caller := depScanEgressCaller(httpclient.EgressCallerFrom(parentCtx))

	// Per-Scan dedup so the same dep appearing under multiple buckets
	// doesn't double-fire.
	seen := make(map[string]struct{}, len(candidates))
	var wg sync.WaitGroup
	for _, dep := range candidates {
		eco := strings.TrimSpace(dep.Ecosystem)
		if eco == "" {
			eco = parentEcosystem
		}
		name := strings.TrimSpace(dep.Name)
		if name == "" {
			continue
		}
		// Latest is a useful sentinel but useless as a cache key —
		// resolve to a concrete version below before scanning. Skip
		// ecosystems we know we can't resolve.
		if !canAutoResolve(eco) {
			continue
		}
		key := strings.ToLower(eco) + "|" + name
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if !tryStartDep(key) {
			continue
		}
		wg.Add(1)
		go func(eco, name, key string) {
			defer wg.Done()
			defer finishDep(key)
			s.scanTransitiveDep(eco, name, depth+1, caller)
		}(eco, name, key)
	}
	// Don't block the parent on the children — fire-and-forget. The
	// wg is here for tests that want to await completion via
	// AwaitTransitiveDeps. Production callers don't wait.
}

// scanTransitiveDep is the per-dep worker fired by enqueueDependencyScans.
// It resolves the latest version, optionally fetches the tarball, and
// invokes Scan against the same DefaultService instance — so the cache,
// singleflight, and recursive enqueue chain all engage automatically.
//
// caller is the egress tag the child's requests are counted under; see
// depScanEgressCaller. It is the one value carried over from the parent's
// context, which the child otherwise detaches from (s.bg), exactly as the
// dependency cache-warm does.
func (s *DefaultService) scanTransitiveDep(eco, name string, depth int, caller string) {
	parent := s.bg
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, autoDepScanDeadline)
	defer cancel()
	ctx = withDepDepth(ctx, depth)
	if caller != "" {
		ctx = httpclient.WithEgressCaller(ctx, caller)
	}
	// Best-effort: its registry requests take a bounded share of each
	// host's rate and cannot starve the scans someone is waiting on.
	ctx = upstreamhttp.WithBackground(ctx)
	ctx = pgstore.WithBackground(ctx)

	version := s.depLatestVersion(ctx, eco, name)
	if version == "" {
		return
	}

	// Bail fast when a fresh cache entry already exists. We let stale
	// cache fall through so they get refreshed via the normal Scan
	// path, which is consistent with how stale-while-revalidate works.
	if s.store != nil {
		if cached, err := s.store.Get(ctx, "", Key{Ecosystem: eco, Package: name, Version: version}); err == nil && !cached.MatcherStale() {
			age := s.now().Sub(cached.Observation.CollectedAt)
			if age < DefaultMaxStaleness {
				// Fresh: nothing to do. This used to walk the cached
				// child's own dependencies again, so a fully cached tree
				// was re-resolved upstream on every parent rescan; the
				// refresher reaches stale grandchildren on its own cadence.
				return
			}
		}
	}

	req := Request{
		Key:   Key{Ecosystem: eco, Package: name, Version: version},
		OrgID: "",
		Options: Options{
			RefreshReason: "transitive_auto",
			AllowStale:    false,
			// No cache-warm from a dependency scan: the warm would start
			// its own walk, on a context without this depth, and the two
			// walkers kept resetting each other's bound.
			WarmDepth: maxWarmDepth,
		},
	}
	if handle := s.tryFetchArtifact(ctx, eco, name, version); handle != nil {
		req.Artifact = handle
	}

	if _, err := s.Scan(ctx, req); err != nil && s.logger != nil {
		s.logger.Debug("transitive dep scan failed",
			"ecosystem", eco, "package", name, "version", version, "depth", depth, "err", err)
	}
}

// depScanEgressCaller is who a dependency scan's requests are attributed to.
// Attribution follows whoever STARTED the work: a refresher rescan's fan-out
// is refresher cost, on its own sticky line (EgressCallerRefreshDep) so the
// dependency share can be read separately; anything else keeps the parent's
// tag, as the cache-warm does, so an install's dependency scans are not
// counted as refresher cost.
func depScanEgressCaller(parent string) string {
	if parent == httpclient.EgressCallerRefresh || strings.HasPrefix(parent, httpclient.EgressCallerRefresh+"_") {
		return httpclient.EgressCallerRefreshDep
	}
	return parent
}

// canAutoResolve gates which ecosystems we'll auto-fetch latest
// versions for. Mirrors the registrymetadata coverage list — packages
// outside this set wouldn't pick up a useful Report from a Scan
// anyway.
// The set is declared once, in latest_resolution.go, because P8-45 gave
// it a second consumer: the public intel path's `latest` dereference and
// the one-shot cleanup of the rows that path already wrote. Two copies of
// "which ecosystems can we resolve latest for" would drift, and the
// cleanup's copy drifting is a DELETE against the wrong population.
//
// Maven / NuGet / Composer require version search APIs that don't have a
// stable "latest" endpoint we can hit cheaply. Skip until we add
// per-ecosystem version-resolver support.
func canAutoResolve(eco string) bool {
	target := normalizeEcosystemKey(eco)
	for _, e := range latestResolvableEcosystems {
		if e == target {
			return true
		}
	}
	return false
}

// depLatestVersion answers "latest" from the shared
// intelligence_latest_probes row when it is current, and only otherwise
// spends a rate-limited registry call, whose answer it writes back. The
// refresher reads and writes the same row, so a package both walks touch
// costs one upstream lookup per freshness window instead of one per parent
// rescan (docs/REPORTS.md#backend-perf-load-test-2026-10-29 I12a). Failures
// are not written: the refresher reads an errored row as answered and would
// stop probing that package until it expired.
func (s *DefaultService) depLatestVersion(ctx context.Context, eco, name string) string {
	if s.store != nil {
		if p, err := s.store.GetLatestVersionProbe(ctx, "", eco, name); err == nil &&
			p.Error == "" && strings.TrimSpace(p.LatestVersion) != "" && p.FreshUntil.After(s.now()) &&
			probeWithinFeedBound(p, s.now(), DefaultMaxStaleness) {
			return p.LatestVersion
		}
	}
	if lim := depResolveLimiter(); lim == nil || lim.Wait(ctx) != nil {
		return ""
	}
	version := s.resolveLatestVersion(ctx, eco, name)
	if version != "" && s.store != nil {
		now := s.now()
		_ = s.store.UpsertLatestVersionProbe(ctx, "", LatestVersionProbe{
			Ecosystem: eco, Package: name, LatestVersion: version,
			ProbedAt: now, FreshUntil: now.Add(DefaultMaxStaleness),
		})
	}
	return version
}

// resolveLatestVersion makes a single registry call to discover the
// latest published version of a package. Returns empty string when
// the registry is unreachable, the package doesn't exist, or the
// ecosystem is unsupported.
//
// Delegates to the exported ResolveLatestVersion (latest_resolution.go)
// so the dependency enqueuer and the public intel path share ONE
// implementation. They diverged before P8-45: this one worked and the
// intel path had no resolver at all.
func (s *DefaultService) resolveLatestVersion(ctx context.Context, eco, name string) string {
	return ResolveLatestVersion(ctx, eco, name)
}

// tryFetchArtifact pulls the upstream tarball into RAM so the child
// Scan's Tier-2 providers run. Returns nil on any failure or when the
// artifact exceeds the cap — a nil handle just means Tier-2 stays
// empty for this dep.
func (s *DefaultService) tryFetchArtifact(ctx context.Context, eco, name, version string) *ArtifactHandle {
	url, mediaType := artifactURLFor(eco, name, version)
	if url == "" {
		return nil
	}
	fetchCtx, cancel := context.WithTimeout(ctx, autoDepResolveTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", UserAgent("deps"))
	resp, err := autoDepHTTPClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, autoDepArtifactCap+1))
	if err != nil {
		return nil
	}
	if int64(len(body)) > autoDepArtifactCap {
		return nil
	}
	// artifactURLFor names only the canonical public registries, never an
	// org's remote.
	return &ArtifactHandle{Bytes: body, MediaType: mediaType, Source: ArtifactSourcePublicRegistry}
}

// autoDepHTTPClient carries WithSSRFGuard.
//
// Not exploitable as configured — every host it reaches is a hardcoded public
// registry — but httpclient.New is documented as NOT SSRF-safe, and the half
// that bites is redirects: an allowed public host can 302 to 169.254.169.254.
// core/provenance and core/upstreamhttp both install the guard after P8-52,
// and this is the one outbound path in the package that did not. It becomes
// load-bearing the moment GOPROXY or an enterprise registry mirror is made
// configurable, which is the obvious next request for this code.
// It goes through the process-wide limiter, so the background mark on a
// dependency scan's context holds it to its share of each host's rate and a
// host's 429 pauses it.
var autoDepHTTPClient = upstreamhttp.New(upstreamhttp.FromEnv(), upstreamhttp.OfflineGated(),
	upstreamhttp.WithBaseClient(httpclient.New(httpclient.OfflineGated(),
		httpclient.WithTimeout(autoDepResolveTimeout),
		httpclient.WithSSRFGuard(),
	)),
	upstreamhttp.WithLimiter(upstreamhttp.SharedLimiter()),
	upstreamhttp.WithMaxRetries(0),
).HTTPClient()

// artifactURLFor returns the canonical tarball URL + Content-Type for
// the given coordinate. Empty url means we don't know how to fetch
// this ecosystem's artifact.
func artifactURLFor(eco, name, version string) (string, string) {
	switch strings.ToLower(eco) {
	case "npm", "yarn", "bun":
		// npm pattern: registry.npmjs.org/{pkg}/-/{basename}-{ver}.tgz
		// Scoped packages (@scope/name) drop the @scope/ prefix from the
		// tarball basename: @babel/core → core-7.0.0.tgz.
		basename := name
		if i := strings.Index(name, "/"); i >= 0 {
			basename = name[i+1:]
		}
		path := fmt.Sprintf("%s/-/%s-%s.tgz", encodeNPMPackage(name), basename, version)
		return "https://registry.npmjs.org/" + path, "application/x-tar"
	case "pypi", "pip":
		// PyPI's flat layout requires hitting /pypi/{pkg}/{ver}/json to
		// find the file URL. Skip in this MVP — Tier-2 will simply not
		// run for transitive PyPI deps until we cache the file URL
		// during resolveLatest.
		return "", ""
	case "cargo":
		// static.crates.io directly: the crates.io download endpoint is a 302
		// to it, and the SSRF-guarded client refuses redirects.
		return fmt.Sprintf("https://static.crates.io/crates/%s/%s-%s.crate", url.PathEscape(name), url.PathEscape(name), url.PathEscape(version)), "application/x-tar"
	case "rubygems":
		return fmt.Sprintf("https://rubygems.org/gems/%s-%s.gem", url.PathEscape(name), url.PathEscape(version)), "application/octet-stream"
	case "go", "gomod":
		// The module proxy is fully deterministic — module path, @v, version,
		// .zip — so unlike PyPI above there is no registry lookup to cache
		// first.
		//
		// NOTE ON REACHABILITY, because the tests here do NOT prove it: this
		// branch is currently DEAD for Go. enqueueDependencyScans gates on
		// canAutoResolve (dep_enqueuer.go:119), whose latestResolvableEcosystems
		// has no go/gomod, and ResolveLatestVersionEx has no Go arm either. The
		// live Go artifact path is internal/server's artifactLogicalPath. This
		// case is kept correct-and-shared so the two cannot drift if Go ever
		// joins the auto-resolve set, but it is not what fixed Go coverage.
		if p := GoProxyArtifactPath(name, version); p != "" {
			return "https://proxy.golang.org/" + p, "application/zip"
		}
		return "", ""
	}
	return "", ""
}

// GoProxyArtifactPath renders the module-proxy path segment for a coordinate:
// `<escaped-module>/@v/<escaped-version>.zip`. Empty when the coordinate cannot
// be expressed as a proxy path.
//
// It delegates to golang.org/x/mod/module, which is a DIRECT dependency of both
// module roots and is the spec implementation. Three reasons that matters more
// than the eight lines it replaces:
//
//   - BOTH the module path and the version are case-encoded (uppercase ->
//     "!" + lowercase). A hand-rolled version that escapes only the path
//     produces a 404 on `v1.0.0-RC1`; one that escapes neither 404s on every
//     capitalised module.
//   - EscapePath/EscapeVersion RETURN AN ERROR for inputs a hand-rolled loop
//     passes through silently: a literal "!" and any non-ASCII rune. Passing
//     "!" through is not injective — `github.com/!masterminds/x` and
//     `github.com/Masterminds/x` would fetch the SAME artifact, so a scan
//     would be attributed to the wrong module. On a coordinate-keyed cache
//     (see L-02) that is a real mis-attribution, not a curiosity.
//   - There were already three copies of this rule in the tree
//     (encodeGoModulePath here, core/provenance/gomod.go via x/mod, and the
//     unescaped inline one in internal/server). Adding a fourth is how they
//     drift; this is the one both remaining callers share.
//
// The version is normalised with goProxyVersion first: the Go depparsers strip
// the leading "v" (core/depparser/parser/golang/{mod,sum}), so stored versions
// are "1.8.1", not "v1.8.1", and the proxy requires the "v".
func GoProxyArtifactPath(modulePath, version string) string {
	esc, err := module.EscapePath(strings.TrimPrefix(modulePath, "/"))
	if err != nil {
		return ""
	}
	// semver.IsValid, not a "starts with v" check. The sentinel "latest" would
	// pass the prefix check as "vlatest" and spend an upstream fetch on a
	// guaranteed 404; a real stored version ("1.8.1") would FAIL it, which is
	// the bug that made the first attempt at this a no-op.
	v := goProxyVersion(version)
	if !semver.IsValid(v) {
		return ""
	}
	ev, err := module.EscapeVersion(v)
	if err != nil {
		return ""
	}
	return esc + "/@v/" + ev + ".zip"
}

// -- per-ecosystem latest-version resolvers ---------------------------

// latestRegistryBases holds the registry roots the four resolvers below
// query. Declared as a package var, and NOT as consts inline, so a test
// can point them at an httptest server: P8-45 makes these resolvers
// load-bearing on the public intel path, and a fix that can only be
// verified against the live internet is a fix nobody re-verifies.
//
// Production never writes to this. The only writer is
// withStubLatestRegistries in latest_resolution_test.go, which restores
// the defaults via t.Cleanup.
var latestRegistryBases = struct {
	npm      string
	pypi     string
	cargo    string
	rubygems string
	maven    string
	goproxy  string
	composer string
}{
	npm:      "https://registry.npmjs.org",
	pypi:     "https://pypi.org",
	cargo:    "https://crates.io",
	rubygems: "https://rubygems.org",
	maven:    "https://repo1.maven.org/maven2",
	goproxy:  "https://proxy.golang.org",
	composer: "https://repo.packagist.org",
}

func resolveNpmLatest(ctx context.Context, name string) (string, error) {
	endpoint := latestRegistryBases.npm + "/" + encodeNPMPackage(name)
	var pack struct {
		DistTags map[string]string `json:"dist-tags"`
	}
	// The abbreviated (install) document carries dist-tags at a fraction of
	// the full packument, which for a large package passes the 8 MiB read
	// cap and fails to decode at all.
	if err := autoDepGetJSONAccept(ctx, endpoint, npmAbbreviatedAccept, &pack); err != nil {
		return "", err
	}
	return strings.TrimSpace(pack.DistTags["latest"]), nil
}

func resolvePyPILatest(ctx context.Context, name string) (string, error) {
	endpoint := latestRegistryBases.pypi + "/pypi/" + url.PathEscape(name) + "/json"
	var pack struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := autoDepGetJSON(ctx, endpoint, &pack); err != nil {
		return "", err
	}
	return strings.TrimSpace(pack.Info.Version), nil
}

func resolveCargoLatest(ctx context.Context, name string) (string, error) {
	endpoint := latestRegistryBases.cargo + "/api/v1/crates/" + url.PathEscape(name)
	var pack struct {
		Crate struct {
			MaxStableVersion string `json:"max_stable_version"`
			MaxVersion       string `json:"max_version"`
			NewestVersion    string `json:"newest_version"`
		} `json:"crate"`
	}
	if err := autoDepGetJSON(ctx, endpoint, &pack); err != nil {
		return "", err
	}
	for _, candidate := range []string{pack.Crate.MaxStableVersion, pack.Crate.NewestVersion, pack.Crate.MaxVersion} {
		if v := strings.TrimSpace(candidate); v != "" {
			return v, nil
		}
	}
	return "", nil
}

func resolveRubyGemsLatest(ctx context.Context, name string) (string, error) {
	endpoint := latestRegistryBases.rubygems + "/api/v1/gems/" + url.PathEscape(name) + ".json"
	var pack struct {
		Version string `json:"version"`
	}
	if err := autoDepGetJSON(ctx, endpoint, &pack); err != nil {
		return "", err
	}
	return strings.TrimSpace(pack.Version), nil
}

// autoDepGetJSON is a tight HTTP+JSON fetcher local to the enqueuer so
// it doesn't share state with the registrymetadata provider's client
// (different timeout regime; we want resolution to fail fast).
func autoDepGetJSON(ctx context.Context, endpoint string, out any) error {
	return autoDepGetJSONAccept(ctx, endpoint, "application/json", out)
}

// npmAbbreviatedAccept asks the npm registry for the abbreviated packument,
// falling back to the full one from a registry that does not serve it.
const npmAbbreviatedAccept = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8"

func autoDepGetJSONAccept(ctx context.Context, endpoint, accept string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", UserAgent("deps"))
	resp, err := autoDepHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		// Sentinel, not a formatted string. A 404 from a registry is the
		// one answer that means "this package does not exist" rather than
		// "we could not find out", and a caller that cannot tell those
		// apart will eventually publish the first while meaning the
		// second. That conflation is what produced the withdrawn F-1 and
		// F-3 in the socket.dev comparison.
		return ErrRegistryNotFound
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, 8<<20)
	return json.NewDecoder(limited).Decode(out)
}

// autoDepGetXML is autoDepGetJSON for an XML body — Maven Central serves
// maven-metadata.xml and nothing else. Same 404 sentinel and the same 8 MiB
// read cap, deliberately: a registry that answers "not found" must stay
// distinguishable from one that could not be reached, and an unbounded read
// off a remote is how a resolver becomes a memory exhaust.
func autoDepGetXML(ctx context.Context, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/xml")
	req.Header.Set("User-Agent", UserAgent("deps"))
	resp, err := autoDepHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return ErrRegistryNotFound
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return xml.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
}
