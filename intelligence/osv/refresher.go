package osv

// refresher.go — runtime auto-updater for the OSV advisory bundle.
//
// Why this exists: the bundle ships baked into the image at build time
// via dockerized/build.sh. Once a pod starts, it stales — advisories
// published between deploys never reach the runtime matcher. The Trivy
// DB has had a runtime OCI updater for this exact reason (see
// internal/trivydb/updater.go); this package mirrors that pattern for
// OSV by re-pulling the upstream all.zip dumps every
// CHAINSAW_OSV_REFRESH_INTERVAL. That interval defaults to
// DefaultRefreshInterval, i.e. the loop is ON unless explicitly
// killed — see the gating table below.
//
// Pipeline per tick:
//   1. For each supported ecosystem, GET
//      https://osv-vulnerabilities.storage.googleapis.com/<eco>/all.zip
//   2. Walk every JSON record in the zip, flatten the same way build.sh
//      does (per-affected-block records, range tuples preserved, CVSS
//      vector parsed via cvss.go).
//   3. Concatenate every ecosystem's flat records into one in-memory
//      slice, marshal to JSON, gzip, write to a sibling temp file,
//      atomic-rename onto the destination path.
//   4. Re-load the file into a new *Index and call the swap callback
//      so the in-memory provider pointer flips atomically.
//
// Fail-closed: any error in steps 1–3 aborts THIS tick without
// touching the on-disk file or the in-memory pointer. The previous
// bundle / index keeps serving. The error is logged at WARN and the
// next tick retries.
//
// ON BY DEFAULT. This comment previously claimed the opposite
// ("off-by-default, opt-in"), and that drift cost a deploy on
// 2026-09-13: prod has no CHAINSAW_OSV_REFRESH_INTERVAL set anywhere,
// which reads as "refresher dormant" against the old comment, so an
// image-baked bundle fix was shipped and looked correct. It was not —
// the refresher runs on DefaultRefreshInterval and overwrote the baked
// bundle 70 seconds after pod start.
//
// The actual gating, from NewRefresher below:
//   - CHAINSAW_OFFLINE truthy            → nil (dormant)
//   - CHAINSAW_OSV_REFRESH_INTERVAL in
//     {0, 0s, off, disabled, false, no}  → nil (explicit kill-switch)
//   - a positive duration / integer      → that cadence
//   - UNSET OR BLANK                     → DefaultRefreshInterval
//
// So anything baked into the image at /system/osv-bundle.json.gz is a
// SEED, not the served artifact. A fix to the bundle contents must land
// in flattenRecord here, not only in dockerized/build.sh.
//
// Start on the nil receiver is a no-op, so the boot path can call it
// unconditionally.

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chain305/chainsaw-core/homebrew"
	"github.com/chain305/chainsaw-core/httpclient"
	"github.com/chain305/chainsaw-core/upstreamhttp"
)

// Env vars consulted by the refresher. Kept as exported constants so
// the bootstrap path and tests can refer to the same strings.
const (
	// RefreshIntervalEnv controls how often the refresher wakes. Parsed
	// via time.ParseDuration. Unset / "" / "0" / negative → refresher
	// stays dormant (opt-in preserves the pre-refresher boot path).
	RefreshIntervalEnv = "CHAINSAW_OSV_REFRESH_INTERVAL"
	// OfflineEnv shares the same flag the rest of the server uses; when
	// truthy the refresher skips network entirely.
	OfflineEnv = "CHAINSAW_OFFLINE"
)

// DefaultEcosystems mirrors the OSV_ECOSYSTEMS list in build.sh. Names
// MUST match the upstream all.zip directory layout exactly — the URL
// is os.Open at https://osv-vulnerabilities.storage.googleapis.com/<name>/all.zip
var DefaultEcosystems = []string{
	"npm", "PyPI", "crates.io", "RubyGems", "NuGet", "Packagist", "Maven", "Go",
	// "Pub" is Dart/Flutter. Added 2026-08-23: the deployment stores
	// pub coordinates (repository format "pub") but the feed was never
	// fetched, so those packages got no advisory matching at all. The
	// bucket name is case-sensitive — "Dart" and "pub" both 404.
	"Pub",
	// "SwiftURL" is GHSA's Swift ecosystem (~64 advisories), keyed by
	// repository URL; canonicalKey folds it onto the `owner.repo`
	// identity Swift coordinates carry. Added 2026-11-04.
	"SwiftURL",
}

// SwapFunc receives a freshly-loaded Index. The provider in
// internal/intelligence wires this to atomic.Pointer[Index].Store so
// the next Run call sees the new advisories without any synchronisation
// in the hot path.
type SwapFunc func(*Index)

// RefresherConfig pins the runtime knobs. All fields are optional; zero
// values pick sensible defaults except Path (must be set) and Swap
// (must be set if the caller wants the index hot-swapped).
type RefresherConfig struct {
	// Path is the destination on disk. Atomic-replace writes here. The
	// provider's boot-time LoadFile path SHOULD be the same string so
	// pod restarts pick up the freshest copy.
	Path string

	// Interval is the tick cadence. Zero / negative → refresher disabled.
	// Read once at construction; restart the pod to change the cadence.
	Interval time.Duration

	// Ecosystems names the upstream all.zip dumps to pull. Empty →
	// DefaultEcosystems.
	Ecosystems []string

	// HTTPClient is the outbound client for the all.zip fetches. Nil →
	// httpclient.New with a long timeout (each ecosystem's zip can be
	// 20–80 MB).
	HTTPClient *http.Client

	// Logger routes refresher diagnostics. Nil → slog.Default.
	Logger *slog.Logger

	// Swap is invoked with the freshly-loaded *Index after a successful
	// refresh. Nil → the file is updated on disk but the in-memory
	// pointer does NOT flip (rare; useful for the "warm next pod start"
	// half of the strategy).
	Swap SwapFunc

	// BaseURL overrides the upstream host. Tests stand up an httptest
	// server here; production leaves it empty so the constant
	// defaultUpstreamBase wins.
	BaseURL string

	// HomebrewAPIBase overrides where the HomebrewFeed entry of Ecosystems
	// is read from. Empty → homebrew.ConfiguredAPIBase().
	HomebrewAPIBase string

	// now is overridable for tests. nil → time.Now.
	now func() time.Time
}

const defaultUpstreamBase = "https://osv-vulnerabilities.storage.googleapis.com"

// Refresher is the background goroutine handle. Construct via
// NewRefresher; call Start to launch the loop. Safe on a nil receiver
// — Start becomes a no-op when NewRefresher returned nil.
type Refresher struct {
	cfg     RefresherConfig
	client  *http.Client
	logger  *slog.Logger
	baseURL string

	// homebrewClient / homebrewBase serve the HomebrewFeed entry, which
	// is not a GCS bucket. Nil / empty fall back to client and
	// homebrew.ConfiguredAPIBase().
	homebrewClient *http.Client
	homebrewBase   string

	mu      sync.Mutex
	running bool

	// lastSwapAt records the most-recent successful refresh as unix
	// nanos. Read via LastSwapAt. Useful for the doctor / health JSON.
	lastSwapAt atomic.Int64
	// totalRefreshes counts successful refreshes across the lifetime of
	// the process (does NOT include the boot-time load).
	totalRefreshes atomic.Int64
	// totalFailures counts ticks that hit a network / parse / write
	// error and aborted without swapping.
	totalFailures atomic.Int64
}

// ecosystemSuccessRecorder is told, per ecosystem, when a refresh that
// fetched it has been written and swapped in. The proxy wires it into
// chainsaw_datasource_last_success_timestamp_seconds{source="osv/<eco>"}.
var ecosystemSuccessRecorder func(ecosystem string, at time.Time)

// SetEcosystemSuccessRecorder installs the recorder. Pass nil to disable.
func SetEcosystemSuccessRecorder(rec func(ecosystem string, at time.Time)) {
	ecosystemSuccessRecorder = rec
}

// DefaultRefreshInterval matches the cadence of the other data-source
// refreshers (Trivy DB OCI updater, EPSS source, ClamAV) so OSV doesn't
// stale relative to its peers between deploys.
const DefaultRefreshInterval = 6 * time.Hour

// NewRefresher decides — at construction time — whether the refresher
// should run. Returns nil when:
//
//   - CHAINSAW_OFFLINE is truthy (no network refreshes in airgap mode),
//   - CHAINSAW_OSV_REFRESH_INTERVAL is explicitly set to "0", "off",
//     "disabled", or "false" (operator kill-switch),
//   - cfg.Path is empty (we need somewhere to atomically write to),
//   - the parent dir of cfg.Path is not writable (we log once and bail
//     so the goroutine doesn't spin on EPERM every tick).
//
// Otherwise the refresher runs every cfg.Interval (default 6h, matching
// the Trivy DB updater). Override via cfg.Interval or
// CHAINSAW_OSV_REFRESH_INTERVAL (Go duration string or bare seconds).
//
// A nil return is the dormant state — Start on a nil receiver is a
// no-op so the caller can wire this unconditionally at boot.
func NewRefresher(cfg RefresherConfig) *Refresher {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	if isTruthy(os.Getenv(OfflineEnv)) {
		logger.Info("osv refresher disabled: CHAINSAW_OFFLINE set")
		return nil
	}

	// Explicit kill-switch values force-disable even when offline mode
	// isn't on. Anything else (unset, blank, a positive duration)
	// proceeds with the default cadence.
	if env := strings.TrimSpace(strings.ToLower(os.Getenv(RefreshIntervalEnv))); env != "" {
		switch env {
		case "0", "0s", "off", "disabled", "false", "no":
			logger.Info("osv refresher disabled: CHAINSAW_OSV_REFRESH_INTERVAL kill-switch", "value", env)
			return nil
		}
	}

	interval := cfg.Interval
	if interval <= 0 {
		if env := strings.TrimSpace(os.Getenv(RefreshIntervalEnv)); env != "" {
			if d, err := time.ParseDuration(env); err == nil && d > 0 {
				interval = d
			} else if n, perr := strconv.Atoi(env); perr == nil && n > 0 {
				interval = time.Duration(n) * time.Second
			}
		}
	}
	if interval <= 0 {
		// Fall through to the package default — matches the cadence of
		// every other data-source refresher in the bootstrap so OSV
		// doesn't drift between deploys when the bundle is stale.
		interval = DefaultRefreshInterval
	}

	if strings.TrimSpace(cfg.Path) == "" {
		logger.Warn("osv refresher disabled: empty bundle path")
		return nil
	}

	// Probe parent-dir writability ONCE at construction. If we can't
	// write here, the loop would EPERM on every tick — silently spin
	// is worse than not running at all.
	parent := filepath.Dir(cfg.Path)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		logger.Warn("osv refresher disabled: cannot create bundle parent dir", "parent", parent, "err", err)
		return nil
	}
	probe, err := os.CreateTemp(parent, ".osv-refresh-probe-*")
	if err != nil {
		logger.Warn("osv refresher disabled: bundle dir not writable", "parent", parent, "err", err)
		return nil
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())

	cfg.Interval = interval
	if len(cfg.Ecosystems) == 0 {
		// Homebrew's feed is read straight from formulae.brew.sh, so it
		// rides beside the GCS buckets rather than in DefaultEcosystems
		// (which mirrors build.sh's GCS download list).
		cfg.Ecosystems = append(DefaultEcosystems[:len(DefaultEcosystems):len(DefaultEcosystems)], HomebrewFeed)
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	baseURL := strings.TrimRight(cfg.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultUpstreamBase
	}
	client := cfg.HTTPClient
	homebrewClient := cfg.HTTPClient
	if client == nil {
		// Each all.zip is 20-80 MB across slow links; bound the per-tick
		// HTTP call generously. The outer context is the real cancellation
		// signal.
		client = httpclient.New(httpclient.OfflineGated(), httpclient.WithTimeout(10*time.Minute), httpclient.WithoutSSRFGuard("pinned public feed host or operator-set mirror; no tenant input"))
		// formulae.brew.sh is a registry host other Chainsaw surfaces
		// also call, so its 75 MB feed is charged to the shared budget.
		homebrewClient = upstreamhttp.New(upstreamhttp.FromEnv(), upstreamhttp.OfflineGated(),
			upstreamhttp.WithBaseClient(httpclient.New(httpclient.OfflineGated(), httpclient.WithTimeout(10*time.Minute), httpclient.WithSSRFGuard())),
			upstreamhttp.WithLimiter(upstreamhttp.SharedLimiter()),
		).HTTPClient()
	}
	homebrewBase := strings.TrimRight(cfg.HomebrewAPIBase, "/")
	if homebrewBase == "" {
		homebrewBase = homebrew.ConfiguredAPIBase()
	}

	return &Refresher{
		cfg:            cfg,
		client:         client,
		logger:         logger,
		baseURL:        baseURL,
		homebrewClient: homebrewClient,
		homebrewBase:   homebrewBase,
	}
}

// Start launches the refresher's ticker goroutine. Safe on a nil
// receiver (dormant state). Idempotent — calling twice is a no-op.
// The goroutine exits when ctx is cancelled.
func (r *Refresher) Start(ctx context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return
	}
	r.running = true
	r.mu.Unlock()

	go r.loop(ctx)
}

// loop is the background ticker. The first tick fires immediately so
// the freshly-booted pod gets the latest advisories without waiting
// for the full interval; subsequent ticks honor cfg.Interval.
func (r *Refresher) loop(ctx context.Context) {
	r.logger.Info("osv refresher started",
		"path", r.cfg.Path,
		"interval", r.cfg.Interval.String(),
		"ecosystems", strings.Join(r.cfg.Ecosystems, ","),
	)
	// Stagger the first tick by a small jitter so a fleet of pods
	// starting together doesn't all hammer storage.googleapis.com in
	// the same second. 0-30s — small enough to keep the boot-fresh
	// guarantee, large enough to break thundering-herd.
	jitter := time.Duration(r.cfg.now().UnixNano()%int64(30*time.Second) + int64(time.Second))
	first := time.NewTimer(jitter)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
	}
	r.runOnce(ctx)

	tick := time.NewTicker(r.cfg.Interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			r.logger.Info("osv refresher stopping", "reason", ctx.Err())
			return
		case <-tick.C:
			r.runOnce(ctx)
		}
	}
}

// runOnce performs a single refresh attempt. Returns nil on success.
// All errors are logged at WARN; the caller (loop) ignores the return
// value because there's nothing it can do beyond wait for the next
// tick.
func (r *Refresher) runOnce(ctx context.Context) error {
	if r == nil {
		return nil
	}
	start := r.cfg.now()
	advisories, fresh, err := r.fetchAll(ctx)
	if err != nil {
		r.totalFailures.Add(1)
		r.logger.Warn("osv refresher: fetch failed; keeping prior bundle",
			"err", err,
			"elapsed", r.cfg.now().Sub(start).String(),
		)
		return err
	}
	if err := r.write(advisories); err != nil {
		r.totalFailures.Add(1)
		r.logger.Warn("osv refresher: atomic write failed; keeping prior bundle",
			"path", r.cfg.Path,
			"err", err,
		)
		return err
	}
	// Re-load from disk so the swapped index reflects exactly what's
	// persisted (catches any marshal/gzip discrepancy that future-us
	// might introduce).
	idx, err := LoadFile(r.cfg.Path)
	if err != nil {
		r.totalFailures.Add(1)
		r.logger.Warn("osv refresher: reload after write failed",
			"path", r.cfg.Path,
			"err", err,
		)
		return err
	}
	if r.cfg.Swap != nil {
		r.cfg.Swap(idx)
	}
	r.totalRefreshes.Add(1)
	swappedAt := r.cfg.now()
	r.lastSwapAt.Store(swappedAt.UnixNano())
	// Per ecosystem, and only the ones fetched THIS tick: a tick succeeds
	// when one ecosystem does, and the failed ones are carried over from
	// the prior bundle, so a tick-level timestamp would call a feed fresh
	// that has not refreshed in days.
	if rec := ecosystemSuccessRecorder; rec != nil {
		for _, eco := range fresh {
			rec(eco, swappedAt)
		}
	}
	r.logger.Info("osv refresher: swapped",
		"path", r.cfg.Path,
		"advisories", idx.Total(),
		"elapsed", r.cfg.now().Sub(start).String(),
	)
	return nil
}

// fetchAll downloads and flattens every configured ecosystem. If at least
// one ecosystem succeeds the tick succeeds, and the ecosystems that failed
// keep the advisories the prior bundle held for them (keepPriorFor). If ALL
// ecosystems fail we return an aggregate error so the caller keeps the
// prior bundle whole. fresh names the ecosystems fetched this tick.
//
// Writing only what came back is NOT safe: the bundle is the whole corpus,
// so a failed ecosystem would vanish from it until the next good tick, and
// every coordinate scanned meanwhile is stored clean. That happened to
// crates.io on 2026-10-05 — rsa@0.9.10 (RUSTSEC-2023-0071) and seven other
// vulnerable crates were stored allow/100 and served that way for ~38h.
func (r *Refresher) fetchAll(ctx context.Context) (advisories []Advisory, fresh []string, err error) {
	var (
		out    []Advisory
		errs   []string
		failed []string
	)
	for _, eco := range r.cfg.Ecosystems {
		eco := strings.TrimSpace(eco)
		if eco == "" {
			continue
		}
		recs, err := r.fetchEcosystem(ctx, eco)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", eco, err))
			failed = append(failed, eco)
			r.logger.Warn("osv refresher: ecosystem fetch failed",
				"ecosystem", eco, "err", err)
			continue
		}
		fresh = append(fresh, eco)
		out = append(out, recs...)
	}
	if len(fresh) == 0 {
		return nil, nil, fmt.Errorf("all ecosystems failed: %s", strings.Join(errs, "; "))
	}
	return append(out, r.keepPriorFor(failed)...), fresh, nil
}

// keepPriorFor returns the prior on-disk bundle's advisories for the given
// (failed) ecosystems. A missing or unreadable prior bundle carries nothing
// over and says so — the ecosystem then stays absent, which the OSV
// provider reports as no-corpus rather than as clean.
func (r *Refresher) keepPriorFor(failed []string) []Advisory {
	if len(failed) == 0 {
		return nil
	}
	want := make(map[string]bool, len(failed))
	for _, eco := range failed {
		want[CanonicalEcosystem(eco)] = true
	}
	f, err := os.Open(r.cfg.Path)
	if err != nil {
		r.logger.Warn("osv refresher: no prior bundle to keep failed ecosystems from",
			"ecosystems", strings.Join(failed, ","), "err", err)
		return nil
	}
	defer f.Close()
	prior, err := readAdvisories(f)
	if err != nil {
		r.logger.Warn("osv refresher: prior bundle unreadable; failed ecosystems dropped",
			"ecosystems", strings.Join(failed, ","), "err", err)
		return nil
	}
	var kept []Advisory
	for _, a := range prior {
		if want[CanonicalEcosystem(a.Ecosystem)] {
			kept = append(kept, a)
		}
	}
	r.logger.Warn("osv refresher: kept prior advisories for failed ecosystems",
		"ecosystems", strings.Join(failed, ","), "kept", len(kept))
	return kept
}

// fetchEcosystem GETs the per-ecosystem all.zip, walks every JSON file
// inside, and flattens to Advisory records using the same per-affected
// expansion build.sh does. The zip is fully buffered in memory — each
// dump tops out around 80 MB which is well below the 256 MB pod memory
// floor we ship with. If that changes, swap the buffer for a temp file
// and `zip.OpenReader`.
func (r *Refresher) fetchEcosystem(ctx context.Context, ecosystem string) ([]Advisory, error) {
	if ecosystem == HomebrewFeed {
		return r.fetchHomebrew(ctx)
	}
	url := fmt.Sprintf("%s/%s/all.zip", r.baseURL, ecosystem)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("upstream %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	buf, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
	if err != nil {
		return nil, fmt.Errorf("zip: %w", err)
	}
	var advisories []Advisory
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rec, err := readZipRecord(f)
		if err != nil {
			// Skip individual bad files — upstream occasionally ships
			// half-written records during their own publish window.
			r.logger.Debug("osv refresher: skipping malformed record",
				"ecosystem", ecosystem, "file", f.Name, "err", err)
			continue
		}
		advisories = append(advisories, flattenRecord(rec)...)
	}
	return advisories, nil
}

// readZipRecord decodes one OSV JSON file from inside the all.zip.
func readZipRecord(f *zip.File) (osvRecord, error) {
	var rec osvRecord
	rc, err := f.Open()
	if err != nil {
		return rec, err
	}
	defer rc.Close()
	if err := json.NewDecoder(rc).Decode(&rec); err != nil {
		return rec, err
	}
	return rec, nil
}

// osvRecord is the subset of upstream OSV schema fields we read. Mirrors
// the shape the Python flattener walks in build.sh; unknown fields are
// dropped on decode.
type osvRecord struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	// Withdrawn is set by upstream when an advisory is retracted (bad
	// data, duplicate, disputed). The record STAYS in all.zip forever —
	// it is not deleted — so a flattener that ignores this field keeps
	// matching a vulnerability that upstream has said does not exist.
	// Found live in prod 2026-09-13: nokogiri@1.19.4 scored warn/40 on
	// three withdrawn GHSAs. build.sh's Python flattener filters these;
	// this path did not, and this path is the one production actually
	// runs (the refresher overwrites the image-baked bundle at boot).
	Withdrawn string          `json:"withdrawn"`
	Severity  []SeverityEntry `json:"severity"`
	Affected  []osvAffected   `json:"affected"`

	// DatabaseSpecific carries the publisher's own severity LABEL. GitHub
	// populates it for advisories it has reviewed, including ones whose only
	// vector is CVSS:4.0 — which SeveritySummary skips. Without this field
	// those advisories flatten with score 0 and no vulnerability signal can
	// fire on them. See SeverityFromLabel.
	DatabaseSpecific osvDatabaseSpecific `json:"database_specific"`
}

type osvDatabaseSpecific struct {
	Severity string `json:"severity"`
}

type osvAffected struct {
	Package  osvPackage   `json:"package"`
	Versions []string     `json:"versions"`
	Ranges   []osvRangeIn `json:"ranges"`
	// DatabaseSpecific carries RustSec's `informational` kind (unmaintained,
	// unsound, notice); null on a real vulnerability. See flattenRecord.
	DatabaseSpecific struct {
		Informational string `json:"informational"`
	} `json:"database_specific"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvRangeIn struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

// flattenRecord turns one OSV record into 0..N flat Advisory rows —
// one per (advisory, affected[].package) pair, mirroring build.sh.
//
// Range walk: OSV records ship `events` as a timeline of {introduced},
// {fixed}, {last_affected} markers. We rebuild [introduced, fixed) and
// [introduced, last_affected] tuples by stepping through in order — a
// new `introduced` without a closing `fixed`/`last_affected` flushes
// the prior open range and starts a new one, matching the Python flow
// exactly so the bundles produced by both paths are interchangeable.
func flattenRecord(rec osvRecord) []Advisory {
	if rec.ID == "" {
		return nil
	}
	// Withdrawn advisories are retracted upstream but never removed from
	// all.zip. Drop them here so they cannot produce a match. Mirrors
	// `if rec.get("withdrawn"): continue` in dockerized/build.sh.
	if strings.TrimSpace(rec.Withdrawn) != "" {
		return nil
	}
	score, label := SeveritySummary(rec.Severity)
	// BAND BY THE PUBLISHER'S LABEL (BandScore, shared with the proxy). With
	// no parsed vector this is the old fallback — the label floor — which
	// recovers CVSS:4.0-only and label-only advisories. With a vector, the
	// label raises a v3 score below its band, and lowers one above it only
	// when the record carries a CVSS 4.0 vector with real impact (GitHub
	// derives the label from it). Mirrored in dockerized/build.sh.
	if banded := BandScore(score, rec.DatabaseSpecific.Severity, hasV4Impact(rec.Severity)); banded != score {
		score, label = banded, cvssLabel(banded)
	}
	var out []Advisory
	for _, aff := range rec.Affected {
		eco := strings.TrimSpace(aff.Package.Ecosystem)
		name := strings.TrimSpace(aff.Package.Name)
		if eco == "" || name == "" {
			continue
		}
		// RustSec informational advisories (unmaintained, unsound, notice)
		// are not vulnerabilities — cargo-audit warns on them and passes —
		// but matched here they set isVulnerable and fired
		// vuln.known_vulnerable: 16 of 26 medium findings on
		// feldera/feldera's Cargo.lock (2026-10-14). Mirrors build.sh.
		if strings.TrimSpace(aff.DatabaseSpecific.Informational) != "" {
			continue
		}
		var (
			fixed      []string
			rangesOut  []VulnerableRange
			introduced string
		)
		for _, r := range aff.Ranges {
			// GIT ranges are commit-graph bounds, not version bounds:
			// their events carry SHAs, and the fix commit is often
			// absent entirely. Flattening one produced a version range
			// with an OPEN upper bound, which the runtime matcher then
			// read as "affects every version forever" — overriding the
			// sibling SEMVER range's correct exclusive-fix verdict.
			// That is how lodash 4.17.21 ended up carrying
			// CVE-2021-23337, an advisory fixed in 4.17.21.
			// An absent/empty type is NOT skipped — OSV requires the
			// field but our own fixtures and older dumps omit it, and
			// those are version ranges.
			if strings.EqualFold(strings.TrimSpace(r.Type), "GIT") {
				continue
			}
			for _, ev := range r.Events {
				if v, ok := ev["introduced"]; ok {
					if introduced != "" {
						rangesOut = append(rangesOut, VulnerableRange{Introduced: introduced})
					}
					if v == "" {
						v = "0"
					}
					introduced = v
				} else if v, ok := ev["fixed"]; ok {
					if v != "" {
						fixed = append(fixed, v)
						intro := introduced
						if intro == "" {
							intro = "0"
						}
						rangesOut = append(rangesOut, VulnerableRange{
							Introduced: intro,
							Fixed:      v,
						})
						introduced = ""
					}
				} else if v, ok := ev["last_affected"]; ok {
					if v != "" {
						intro := introduced
						if intro == "" {
							intro = "0"
						}
						rangesOut = append(rangesOut, VulnerableRange{
							Introduced:   intro,
							LastAffected: v,
						})
						introduced = ""
					}
				}
			}
			// Trailing open `introduced` (no closing event in this
			// range) — emit it as an open upper-bound entry.
			if introduced != "" {
				rangesOut = append(rangesOut, VulnerableRange{Introduced: introduced})
				introduced = ""
			}
		}
		adv := Advisory{
			Ecosystem:          eco,
			Package:            name,
			VulnerableVersions: aff.Versions,
			VulnerableRanges:   rangesOut,
			AdvisoryID:         rec.ID,
			Summary:            rec.Summary,
			CVSSScore:          score,
			Severity:           label,
			FixedVersions:      fixed,
			Aliases:            rec.Aliases,
			Published:          rec.Published,
			Modified:           rec.Modified,
		}
		out = append(out, adv)
	}
	return out
}

// write marshals the flat advisory slice to gzip'd JSON and atomically
// replaces cfg.Path. Writes to a sibling temp file in the same dir so
// the rename is atomic on POSIX. Removes the temp file on failure so
// crashes don't leak.
func (r *Refresher) write(advisories []Advisory) error {
	dir := filepath.Dir(r.cfg.Path)
	base := filepath.Base(r.cfg.Path)
	tmp, err := os.CreateTemp(dir, base+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpPath := tmp.Name()
	// Best-effort cleanup if anything below fails before the rename.
	defer func() {
		// If the rename succeeded the temp file no longer exists at
		// tmpPath; Remove returns ErrNotExist which we ignore.
		if _, statErr := os.Stat(tmpPath); statErr == nil {
			_ = os.Remove(tmpPath)
		}
	}()

	gz := gzip.NewWriter(tmp)
	if err := json.NewEncoder(gz).Encode(advisories); err != nil {
		_ = gz.Close()
		_ = tmp.Close()
		return fmt.Errorf("encode: %w", err)
	}
	if err := gz.Close(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("gzip close: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("temp close: %w", err)
	}
	if err := os.Rename(tmpPath, r.cfg.Path); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

// LastSwapAt returns the wall-clock time of the most recent successful
// swap. Zero value on a refresher that hasn't completed a tick yet.
func (r *Refresher) LastSwapAt() time.Time {
	if r == nil {
		return time.Time{}
	}
	ns := r.lastSwapAt.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// TotalRefreshes returns the count of successful refreshes during this
// process lifetime. Diagnostic-only.
func (r *Refresher) TotalRefreshes() int64 {
	if r == nil {
		return 0
	}
	return r.totalRefreshes.Load()
}

// TotalFailures returns the count of ticks that hit an error and aborted
// without swapping. Diagnostic-only.
func (r *Refresher) TotalFailures() int64 {
	if r == nil {
		return 0
	}
	return r.totalFailures.Load()
}

// isTruthy recognises the same env-flag dialect the rest of the server
// uses for CHAINSAW_OFFLINE / similar toggles.
func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// FlattenJSON decodes one OSV record and flattens it exactly as the refresher
// does for each file in all.zip. Exported for the cross-path severity test in
// internal/server and the benchmark replay, which must score an advisory
// through this path rather than a model of it.
func FlattenJSON(raw []byte) ([]Advisory, error) {
	var rec osvRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return flattenRecord(rec), nil
}
