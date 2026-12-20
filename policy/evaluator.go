package policy

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/chain305/chainsaw-core/depparser/origin"
)

// EvaluationContext captures the request context for policy evaluation.
type EvaluationContext struct {
	Repository       string
	RepositoryFormat string // ecosystem format (npm, pypi, cargo, …) — enables proxy-matrix skip auditing
	// DockerHub: the repository proxies Docker Hub, the only registry on
	// which a bare image `nginx` is `library/nginx`. Left false (unknown),
	// an exception or allow rule does not fold the two (over-blocks); a
	// block rule folds them either way.
	DockerHub         bool
	PackageName       string
	PackageVersion    string
	ClientID          string
	ClientGroups      []string
	RequestingIP      string
	RequestingCountry string

	// Package metadata
	IsInternalPackage bool
	// PackageReleaseDate is when the PACKAGE was first published (creation).
	PackageReleaseDate *time.Time
	// VersionReleaseDate is when THIS VERSION was published — distinct from
	// PackageReleaseDate. Cooldown gates on this: a poisoned new version of an
	// old package (Axios-class account-takeover) has a young VersionReleaseDate
	// but an old PackageReleaseDate, so package-age would miss it.
	VersionReleaseDate *time.Time
	LicenseSPDX        string

	// Vulnerability metadata
	IsVulnerable bool
	CVSSScore    float64
	EPSSScore    float64
	CVEs         []string
	// InKEV: at least one of CVEs is in the CISA Known Exploited
	// Vulnerabilities catalog. KEVUnavailable: no KEV catalog was loaded
	// when the facts were gathered, so InKEV=false means "unknown", not
	// "not exploited" — an inKev rule then fails CLOSED on a vulnerable
	// package (see matchesConditions).
	InKEV          bool
	KEVUnavailable bool
	// AdvisoryAssessed: the distro advisory lane (apt, yum, dnf, apk —
	// it needs the repository's advisory_release) judged this coordinate,
	// so the vulnerability fields above are a real verdict. For those
	// ecosystems it suppresses the no_advisory_source marker; false keeps
	// the marker ("not assessed"). Ignored for every other ecosystem.
	AdvisoryAssessed bool
	// CVEFixAvailable: whether a fixed version exists for this package's
	// vulnerabilities. nil = unknown (no lane populated it) — a matcher
	// must treat nil as unknown, never as false. Read by
	// Conditions.FixAvailable once that condition has a matcher.
	CVEFixAvailable *bool
	// EOL: end-of-life facts for the package's release cycle. nil = no
	// lifecycle data for this package. Read by Conditions.EndOfLife and
	// Conditions.EOLWithinDays once they have matchers.
	EOL *EOLFacts

	// Supply chain integrity metadata
	HasProvenance        bool   // true if provenance attestation was verified
	ProvenanceStatus     string // "verified", "missing", "unavailable", "failed"
	IsSuspectedTyposquat bool   // true if flagged by typosquat detection
	IsKnownMalicious     bool   // true if in OpenSSF malware database
	// TrustScore is the composite trust score (0-100), or nil when no
	// score was computed for this coordinate.
	//
	// The pointer is load-bearing, not stylistic. TrustScoreMin /
	// TrustScoreMax are MATCH conditions (see matchesConditions), so a
	// plain int made "unknown" indistinguishable from "scored, and
	// maximally bad": an unevaluated coordinate arrives as 0, and 0 is
	// <= every trustScoreMax anyone has ever configured. A BLOCK rule
	// with `trustScoreMax: 50` would therefore refuse packages on the
	// strength of a signal that was never computed.
	//
	// Zero is NOT a stand-in for unknown: malware sentinels and
	// checksum mismatches legitimately roll up to 0 (see core/risk),
	// and those packages MUST keep matching trustScoreMax rules.
	// Producers therefore set this pointer only when the score is
	// genuinely known, and both bound checks below skip on nil so an
	// unknown score matches NEITHER bound.
	//
	// Failing CLOSED on a missing score stays an explicit opt-in via
	// SignalsUnavailable below — never a side effect of a laundered 0.
	TrustScore       *int
	PublisherChanged bool // true if the publisher set changed vs the most recent prior version

	// SignalsUnavailable is true when a signal-producing pass that was
	// EXPECTED to run could not complete (scan error / timeout) — distinct
	// from "not applicable" (intelligence disabled, incomplete input),
	// which leaves it false. At the publish surface the Tier-1 pre-run
	// sets this so a repo policy can fail CLOSED on missing signals via
	// `input.signalsUnavailable == true`. Default-off: when no rule keys
	// on it, behaviour is unchanged (fail-open on the sparse context).
	SignalsUnavailable bool

	// Attestation context fields. Populated by intelligence's
	// provenance provider from the verified ProvenanceSection. These
	// describe the SLSA / Sigstore claim that was verified — the
	// matchers against them (RequireSLSALevel, RequireBuilderID,
	// RequireSourceRepo, RequireTransparencyLog, ForbidCacheStale)
	// live on Conditions, NOT on intelligence — intelligence only
	// reports facts; enforcement is policy's job.
	SLSALevel                  int    // 0 when no verified attestation, 1-4 otherwise
	AttestationBuilderID       string // OIDC subject of the build (workflow URL)
	AttestationIssuer          string // OIDC issuer URL
	AttestationSourceRepo      string // canonicalised source repo URL from the cert
	AttestationTransparencyLog string // Rekor entry URL (empty for offline-signed)
	AttestationCacheStale      bool   // verification served from stale Sigstore cache

	// Install-script signals (static scan of the unpacked artifact).
	HasInstallScript           bool // true if a lifecycle script is declared in the package manifest
	InstallScriptFetchesRemote bool // true if the install-script body references curl/wget/fetch/subprocess/etc.
	ImportTimeExecution        bool // true if a PyPI, npm, Composer or RubyGems package runs malicious behavior at import/install/load time (pysource, jssource, scriptsource)
	MaliciousIOC               bool // true if source embeds an exfil sink host / coupled stealer string (iocscan)
	BuildRsExecutes            bool // true if a cargo crate's build.rs performs shell/network execution at build time (cargo-only)

	// Version anomaly signals (PR 3). VersionAnomaly is the coarse bool:
	// true when the metadiff helper reported at least one flag against the
	// incoming version's history. VersionAnomalyFlags is the per-kind
	// breakdown (semver_regression, major_skip, timestamp_regression) that
	// a VersionAnomalyKinds policy condition intersects against.
	VersionAnomaly      bool
	VersionAnomalyFlags []string

	// Hidden Unicode payload metadata (PR 8). HasHiddenUnicode is the
	// bool signal — true when the scanner found at least
	// CHAINSAW_HIDDEN_UNICODE_THRESHOLD (default 1) suspect runes in the
	// artifact's text files. HiddenUnicodeKinds is the sorted union of
	// kinds observed for this version; used for the intersection match
	// against Conditions.HiddenUnicodeKinds.
	HasHiddenUnicode   bool
	HiddenUnicodeKinds []string

	// PublishVelocity24h is the count of distinct versions published in the
	// trailing 24h by any publisher that overlaps with the incoming version's
	// publisher set. Populated by the orchestrator at sync time; the evaluator
	// compares it against the policy-configured threshold (default 20).
	PublishVelocity24h int

	// Socket-gap Wave 1 context fields.
	// LicenseTags is the result of risk.Classify over the declared
	// license expression. Empty slice = not yet classified; signals
	// that depend on these tags stay dormant.
	LicenseTags []string

	DeprecatedByMaintainer bool
	ShrinkwrapPresent      bool
	ManifestConfusion      bool

	// Socket-gap Wave 2 context fields. Computed from the parsed
	// dep-specifier list in internal/formats/depspec/ and populated
	// by the manifest-hygiene intelligence provider. Nil state
	// (false) means the manifest wasn't parsed (non-registry
	// request, binary-only ecosystem, or empty manifest).
	GitDependency           bool
	HTTPTarballDependency   bool
	WildcardDependencyRange bool
	BadDependencySemver     bool

	// Non-registry sources (Conditions.NonRegistrySource and friends). Set
	// by the install guard and pr-scan from the lockfile / command-line
	// origin; zero on every server surface, none of which sees such a
	// package. NonRegistryOrigin is origin.Location of the sanitised origin
	// ("" for a registry package).
	NonRegistrySource         bool
	NonRegistrySourceUnpinned bool
	NonRegistryOrigin         string

	// Socket-gap Wave 3 context fields. Each mirrors the per-scanner
	// bool on ArtifactScanSection, hydrated by the providers in
	// internal/intelligence/provider_codesmell.go.
	UsesEval            bool
	NetworkAccess       bool
	ShellAccess         bool
	FilesystemAccess    bool
	EnvVarAccess        bool
	NativeBinaryPresent bool
	HighEntropyStrings  bool
	URLStrings          bool
	MinifiedCode        bool

	// Socket-gap Wave 4 context fields. TrivialPackage / TooManyFiles
	// ride the Wave-0 artifact map and are populated deterministically
	// from the scanner. The three RTT signals are feature-flagged OFF
	// by default; see internal/intelligence for the env-var gates.
	TrivialPackage    bool
	TooManyFiles      bool
	NonExistentAuthor bool
	// FirstTimeCollaborator is three-state. nil = no prior-uploader
	// history available (sparse-data, ecosystem unsupported, RTT signal
	// disabled). &true = uploader has not published this package
	// before. &false = uploader has prior history. Preserving nil at
	// the policy boundary lets rules express "warn on unknown" without
	// conflating it with confirmed-not-first-time.
	FirstTimeCollaborator *bool
	SuspiciousRepoStars   bool

	// MaintainerAccountAgeDays is the minimum publisher/maintainer
	// account age (in days) observed across the People section of the
	// merged Report. Convention: 0 = no age signal available (the
	// producer default and the merge sentinel — scanner.go keeps the
	// youngest reading that is > 0, so an absent/unreachable signal
	// stays 0). A MaintainerAccountAgeDaysMax condition guards with
	// `ctx.MaintainerAccountAgeDays <= 0` and stays inert (does not
	// fire) on that sentinel, so an unreachable upstream cannot silently
	// block traffic.
	//
	// KNOWN LIMITATION (B10): a genuine day-0 account is therefore
	// indistinguishable from "no signal" and also fails open. Migrating
	// to a real -1 sentinel end-to-end (producer, scanner merge,
	// matcher) would make age 0 actionable; deferred until the
	// (flag-off, wave-4) maintainer-age provider is turned on.
	MaintainerAccountAgeDays int

	// AI artifact context fields. Populated by provider_pickle,
	// provider_modelcard, and provider_agenttool. ArtifactSubtype
	// mirrors the request's subtype tag (model / dataset / space /
	// agent-tool / mcp-server / prompt-template) for policy authors
	// who want to scope rules to specific AI artifact classes.
	ArtifactSubtype              string
	DangerousPickle              bool
	UnsafeSerializationFormat    bool
	ModelCardInjection           bool
	AgentToolDangerousCapability bool
	MCPServerDeclared            bool
	PromptTemplateInjection      bool

	// ChecksumUnavailable is true when chainsaw could not derive a
	// registry-declared hash for this artifact (go modules, legacy
	// packages). Policy conditions that depend on hash-driven
	// signals (isVulnerable, hasProvenance) fire
	// SkipReasonChecksumUnavailable for operator visibility — see
	// internal/checksum/enforcer.go.
	ChecksumUnavailable bool

	// Image is set only by a docker manifest push (image_conditions.go);
	// nil on every other path, where image conditions never match.
	Image *ImageFacts

	// OrgID is used to tag skip-audit events; best-effort, may be empty.
	OrgID string
}

// EOLFacts is a release cycle's end-of-life record (e.g. one
// endoflife.date product/cycle row).
type EOLFacts struct {
	EndOfLife bool      // the cycle is past its end-of-life date
	EOLDate   time.Time // zero = no announced date
	Product   string
	Cycle     string
}

// DefaultPublishVelocityThreshold24h is the threshold applied when a policy
// sets PublishVelocityAnomaly=true but leaves PublishVelocityThreshold24h nil.
// Chosen to match Shai-Hulud style worm bursts (hundreds of publishes per
// day) while tolerating normal active maintainers.
const DefaultPublishVelocityThreshold24h = 20

// SkipAuditEvent records a single silently-inert policy rule that the
// evaluator would otherwise have applied. When a rule's condition is ❌ for
// the context's ecosystem (per the proxy compatibility matrix), we log it and
// emit one of these events so operators can see the silent no-op.
type SkipAuditEvent struct {
	OrgID     string
	PolicyID  string
	Ecosystem string
	Condition string
	// Reason is the enum reason this rule was inert. See the
	// SkipReason* constants; callers should not invent new values
	// without also updating the evaluator_supplychain_test enum
	// check.
	Reason string

	// RuleEvaluated distinguishes the two things this event can now
	// mean, which is the entire point of the dark-advisory-lane work:
	//
	//   false (the ZERO VALUE, and every historical emission) — the
	//   rule did NOT run. The evaluator `continue`d past the whole
	//   policy; no verdict of any kind came out of it.
	//
	//   true — the rule DID run and its verdict stands. The event
	//   records only that one INPUT to it was structurally dark, so a
	//   non-match may mean "could not look" rather than "looked and
	//   found nothing".
	//
	// Sinks must key on this, not on the reason string, when deciding
	// how to word the event: internal/server maps it to a distinct
	// audit action so `policy.rule.skipped` never claims a rule was
	// skipped when it was not. Zero value = the historical meaning, so
	// every existing construction site stays correct untouched.
	RuleEvaluated bool
}

// Skip-audit reason enum. Adding a new reason requires also teaching
// the evaluator_supplychain_test.go enumeration check so downstream
// audit sinks (audit_events rows, UI facet) learn about it.
const (
	// SkipReasonUnsupportedEcosystem fires when a policy condition is
	// ❌ for the request's ecosystem per the proxy compatibility
	// matrix — historically the only reason.
	SkipReasonUnsupportedEcosystem = "unsupported_ecosystem"
	// SkipReasonChecksumUnavailable fires when a policy whose
	// evaluation depends on checksum integrity (isVulnerable or
	// hasProvenance tied to the declared-hash path) cannot be decided
	// because upstream advertised no declared hash. Distinct from
	// checksum_mismatch, which is a real failure; this is "no signal
	// to act on". See internal/checksum/enforcer.go and the PR-12
	// patch in internal/server/checksum_enforce.go.
	SkipReasonChecksumUnavailable = "checksum_unavailable"
	// SkipReasonNoAdvisorySource fires when a policy references a
	// vulnerability-lane condition (CVE / CVSS / EPSS) on an ecosystem
	// no advisory lane covers — see advisory_lane.go. It is the ONE
	// reason in this enum that does NOT mean the rule was skipped: the
	// rule ran, its verdict stands, and RuleEvaluated is true. What is
	// recorded is that an input to it was structurally dark, so a
	// non-match may mean "could not look" rather than "looked and found
	// nothing".
	//
	// It is deliberately distinct from SkipReasonUnsupportedEcosystem.
	// That one says "this cell is ❌ and the rule was discarded"; this
	// one says "this cell claims support, and the signal behind it is
	// dark anyway". Collapsing them would re-create the conflation the
	// operator needs to see through.
	SkipReasonNoAdvisorySource = "no_advisory_source"
	// SkipReasonPublishDateUnavailable fires when a publish-age
	// condition (packageAge, cooldownDays) is configured but the date
	// it keys on is absent from the request context. Like
	// SkipReasonNoAdvisorySource — and unlike the two reasons above it
	// — the rule DID run and its verdict stands: it rides
	// RuleEvaluated=true.
	//
	// This is the F5 observability half, and it is deliberately ONLY
	// the observability half. The evaluator's publish-age branches
	// return "no match" on an absent date on purpose ("so a slow
	// registry never converts into a spurious block"), so a non-match
	// there means "could not tell", not "old enough". Nothing
	// distinguished those two outcomes before this reason existed.
	//
	// Do NOT convert this into a skip (`continue`) or into a match. The
	// condition language is a pure conjunction, so discarding the
	// policy and treating the column as a non-match are the same
	// verdict; and flipping the branch to "match" turns every undated
	// package into a block and silently strengthens every unrelated
	// rule that happens to carry cooldownDays. Fail-closed posture for
	// a missing publish date belongs in the opt-in coverage gate,
	// outside the evaluator.
	SkipReasonPublishDateUnavailable = "publish_date_unavailable"
	// SkipReasonEOLUnknown fires when a policy uses endOfLife or
	// eolWithinDays and the coordinate has no lifecycle data (no
	// endoflife.date product for the package, no cycle for the version,
	// or no dataset loaded). Record-only like the two reasons above: the
	// rule ran (RuleEvaluated=true) and did not match, because unknown is
	// neither end-of-life nor supported.
	SkipReasonEOLUnknown = "eol_unknown"
)

// SkipAuditor receives skip events. Implementations must be safe for
// concurrent use (Evaluator is called from per-request goroutines).
type SkipAuditor interface {
	RecordPolicyRuleSkipped(ctx context.Context, ev SkipAuditEvent)
}

// SkipAuditorFunc adapts a function to the SkipAuditor interface.
type SkipAuditorFunc func(ctx context.Context, ev SkipAuditEvent)

// RecordPolicyRuleSkipped implements SkipAuditor.
func (f SkipAuditorFunc) RecordPolicyRuleSkipped(ctx context.Context, ev SkipAuditEvent) {
	if f == nil {
		return
	}
	f(ctx, ev)
}

// EvaluationResult represents the outcome of policy evaluation.
type EvaluationResult struct {
	Action        Mode    // allow, block, quarantine
	MatchedPolicy *Policy // the policy that matched
	Reason        string
}

// Evaluator evaluates policies against request contexts.
type Evaluator struct {
	store         *Store
	auditor       SkipAuditor
	logger        *slog.Logger
	cache         *evalCache
	bypassChecker BypassQuarantineChecker
	grace         *graceMode

	// metaMu guards the memoised policyMeta. meta caches the two
	// key-shaping booleans (scoped / grace) so the hot path doesn't
	// re-scan the policy list on every request; metaLoaded distinguishes
	// "computed, all-false" from "never computed". Both are reset under
	// the lock by InvalidateCache / InvalidateCacheForOrg so a policy
	// edit that flips a boolean is picked up with the same flush that
	// clears stale verdicts. metaOverride, when set, pins meta for tests
	// that exercise the cache path without a live store.
	metaMu       sync.RWMutex
	meta         policyMeta
	metaLoaded   bool
	metaOverride *policyMeta

	// listOverride, when set, replaces e.store.List() as the policy
	// source. Test-only seam so the store-backed Evaluate/cache path
	// (B1) can be exercised without a live Postgres — production always
	// leaves it nil and reads through the store.
	listOverride func() ([]Policy, error)

	// narrowedWarned remembers which exceptions have already logged
	// exception.version_narrowed (exception_version.go), so the warning
	// fires once per exception per process, not once per request.
	narrowedWarned sync.Map
}

// NewEvaluator creates a new policy evaluator.
func NewEvaluator(store *Store) *Evaluator {
	return &Evaluator{store: store}
}

// ReasonBypassSuspected is the marker string injected into
// EvaluationResult.Reason when a request originates from a client_id
// the operator has confirmed as a bypass-quarantine subject (D.12).
//
// The injection is ADDITIVE — it never flips the engine's verdict from
// allow to block on its own. It rides alongside whatever the engine
// decided so audit, telemetry, and webhook payloads carry the flag.
// Operators escalate from "suspected" to "block" via policy authoring,
// not via this hook. See internal/server/bypass_reports_api.go.
const ReasonBypassSuspected = "BYPASS_SUSPECTED"

// BypassQuarantineChecker reports whether a (org, client) pair is on
// the bypass-quarantine list (i.e. has at least one bypass_reports row
// with status='confirmed'). Implementations must be safe for concurrent
// use; the policy hot path will call this once per evaluation.
//
// The interface lives here, but the only production implementation
// lives in internal/server/bypass_reports_api.go (IsBypassQuarantined),
// so the policy package stays free of the database/sql dependency.
type BypassQuarantineChecker interface {
	IsBypassQuarantined(ctx context.Context, orgID, clientID string) bool
}

// BypassQuarantineCheckerFunc adapts a function to the
// BypassQuarantineChecker interface — mirrors the SkipAuditorFunc
// pattern above so the server can plug a closure directly without
// declaring a new struct.
type BypassQuarantineCheckerFunc func(ctx context.Context, orgID, clientID string) bool

// IsBypassQuarantined implements BypassQuarantineChecker.
func (f BypassQuarantineCheckerFunc) IsBypassQuarantined(ctx context.Context, orgID, clientID string) bool {
	if f == nil {
		return false
	}
	return f(ctx, orgID, clientID)
}

// WithBypassQuarantineChecker wires a quarantine checker that the
// evaluator consults after a verdict is produced. When the checker
// reports the request's (OrgID, ClientID) as quarantined, the
// evaluator stamps ReasonBypassSuspected into the result Reason
// additively — the engine's Action is preserved verbatim.
//
// Passing a nil checker disables the hook (matches the default
// pre-D.12 behaviour).
func (e *Evaluator) WithBypassQuarantineChecker(c BypassQuarantineChecker) *Evaluator {
	if e == nil {
		return nil
	}
	e.bypassChecker = c
	return e
}

// GraceModeFlagChecker reports whether the `policy_grace_mode` feature
// flag is ON for an org. Injected so the policy package stays free of
// the featureflags / PostHog dependency — the server wires a closure
// over its *featureflags.Client (see wirePolicyGraceMode in
// internal/server/policy_support_matrix.go). A nil checker (or a nil
// grace config) is treated as flag-OFF, which is the safe default:
// ModeBlockAfterGrace then evaluates as a plain block.
type GraceModeFlagChecker interface {
	GraceModeEnabled(orgID string) bool
}

// GraceModeFlagCheckerFunc adapts a function to GraceModeFlagChecker.
type GraceModeFlagCheckerFunc func(orgID string) bool

// GraceModeEnabled implements GraceModeFlagChecker.
func (f GraceModeFlagCheckerFunc) GraceModeEnabled(orgID string) bool {
	if f == nil {
		return false
	}
	return f(orgID)
}

// PreexistingChecker reports whether a package coordinate was already
// observed for an org BEFORE the cutoff instant. "Observed before T"
// means there is at least one prior `events` row for (org, repo,
// package) with a timestamp earlier than the policy's created_at — i.e.
// the dependency predates the policy and so qualifies for the grace
// window. The lookup is injected (not hard-coupled to database/sql) so
// the policy package keeps its existing dependency shape; the server
// supplies the events-table query.
//
// Implementations MUST be safe for concurrent use (called from the
// per-request hot path) and SHOULD fail CLOSED — when the lookup cannot
// be answered (DB error, missing wiring) it must return false so an
// unknown package is treated as "not pre-existing" and therefore stays
// BLOCKED. Never weaken a block on a lookup failure.
type PreexistingChecker interface {
	SeenBefore(ctx context.Context, orgID, repository, packageName string, before time.Time) bool
}

// PreexistingCheckerFunc adapts a function to PreexistingChecker.
type PreexistingCheckerFunc func(ctx context.Context, orgID, repository, packageName string, before time.Time) bool

// SeenBefore implements PreexistingChecker.
func (f PreexistingCheckerFunc) SeenBefore(ctx context.Context, orgID, repository, packageName string, before time.Time) bool {
	if f == nil {
		return false
	}
	return f(ctx, orgID, repository, packageName, before)
}

// graceMode bundles the two injected collaborators for Item-3b. Both
// must be non-nil for the downgrade path to ever run; otherwise the
// evaluator treats ModeBlockAfterGrace as a plain block.
type graceMode struct {
	flag        GraceModeFlagChecker
	preexisting PreexistingChecker
}

// WithGraceMode wires the Item-3b (ADR-008) grace-window collaborators:
// a flag checker (`policy_grace_mode`, default OFF) and a "seen before
// T" lookup against the org's events history. Both are required for the
// downgrade to fire — passing a nil for either disables the feature
// (ModeBlockAfterGrace then evaluates as a plain block), matching the
// rollback-safe default. Returns the same Evaluator for chaining.
//
// The downgrade this enables is STRICTLY a block→monitor relaxation for
// a ModeBlockAfterGrace policy whose package is (a) pre-existing and (b)
// inside the grace window. It NEVER touches a ModeBlock policy and is
// suppressed for known-malicious / vulnerable packages, so it cannot
// weaken a malware/vuln block (the keystone invariant).
func (e *Evaluator) WithGraceMode(flag GraceModeFlagChecker, preexisting PreexistingChecker) *Evaluator {
	if e == nil {
		return nil
	}
	if flag == nil || preexisting == nil {
		e.grace = nil
		return e
	}
	e.grace = &graceMode{flag: flag, preexisting: preexisting}
	return e
}

// WithEvalCache enables in-memory memoisation of evaluation results
// keyed on (org, repo, package, version). ttl <= 0 applies
// DefaultEvalCacheTTL. Passing a zero-value / disabled cache is safe:
// nil cache keeps the original every-request walk, matching pre-cache
// behaviour.
func (e *Evaluator) WithEvalCache(ttl time.Duration) *Evaluator {
	if e == nil {
		return nil
	}
	e.cache = newEvalCache(ttl)
	return e
}

// InvalidateCache drops every memoised evaluation. Safe to call when
// caching is disabled. The policy-update publisher in invalidation.go
// should route incoming invalidations here — either directly, or
// through the existing Subscriber callback that already fans out to
// the CachedStore.
func (e *Evaluator) InvalidateCache() {
	if e == nil {
		return
	}
	e.cache.Invalidate()
	e.resetMeta()
}

// InvalidateCacheForOrg drops memoised evaluations belonging to orgID.
// Matches the per-org shape of invalidateSubjectFor in invalidation.go
// so a Subscriber can forward orgIDs verbatim.
func (e *Evaluator) InvalidateCacheForOrg(orgID string) {
	if e == nil {
		return
	}
	e.cache.InvalidateOrg(orgID)
	// policyMeta is not org-partitioned (this evaluator serves a single
	// org's store, or the meta is a whole-set summary), so a per-org
	// invalidation still forces a recompute on next use — cheap and
	// keeps the scoped/grace booleans honest after an edit.
	e.resetMeta()
}

// resetMeta drops the memoised policyMeta so the next Evaluate recomputes
// it from a fresh policy list. Called from the Invalidate path so the
// key-shaping booleans track policy edits. No-op when a test override is
// pinned. Safe on a nil evaluator.
func (e *Evaluator) resetMeta() {
	if e == nil {
		return
	}
	e.metaMu.Lock()
	if e.metaOverride == nil {
		e.metaLoaded = false
		e.meta = policyMeta{}
	}
	e.metaMu.Unlock()
}

// cachedMeta returns the memoised policyMeta and whether it is present.
// A pinned test override always wins.
func (e *Evaluator) cachedMeta() (policyMeta, bool) {
	e.metaMu.RLock()
	defer e.metaMu.RUnlock()
	if e.metaOverride != nil {
		return *e.metaOverride, true
	}
	return e.meta, e.metaLoaded
}

// storeMeta records a freshly computed policyMeta unless a test override
// is pinned.
func (e *Evaluator) storeMeta(m policyMeta) {
	e.metaMu.Lock()
	if e.metaOverride == nil {
		e.meta = m
		e.metaLoaded = true
	}
	e.metaMu.Unlock()
}

// withPolicyMeta pins policyMeta for tests that drive Evaluate through a
// live store but want a deterministic key shape without re-deriving it.
// Test-only seam; production code lets metaFor compute it.
func (e *Evaluator) withPolicyMeta(m policyMeta) *Evaluator {
	if e == nil {
		return nil
	}
	e.metaMu.Lock()
	e.metaOverride = &m
	e.metaMu.Unlock()
	return e
}

// evalMetricsRecorder is a package-level callback the observability
// wiring installs via SetEvalMetricsRecorder. It receives the
// user-visible evaluation result ("allow", "block", "error") and is
// called exactly once per Evaluate/EvaluateWithPolicies invocation.
// nil is a no-op so tests and metrics-disabled builds are unaffected.
var evalMetricsRecorder func(result string)

// conditionFireRecorder is a sibling callback for the per-condition
// fires counter. Called once per evaluation that matched a policy
// driven by exactly one condition — the condition label is the
// ConditionType name (bounded by the proxy-matrix enum, so cardinality
// stays small). Evaluations driven by zero or multiple conditions do
// not emit here; only the aggregate chainsaw_policy_eval_total fires.
var conditionFireRecorder func(condition, result string)

// SetEvalMetricsRecorder installs (or clears) the package-level
// evaluation metrics recorder. Intended to be called once at process
// startup from cmd/chainsaw-proxy/init_server.go after the Prometheus
// Metrics struct is constructed. Pass nil to disable.
func SetEvalMetricsRecorder(rec func(result string)) {
	evalMetricsRecorder = rec
}

// SetConditionFireRecorder installs (or clears) the per-condition
// fires recorder. Intended to be called once at process startup from
// cmd/chainsaw-proxy/init_server.go alongside SetEvalMetricsRecorder.
// Pass nil to disable.
func SetConditionFireRecorder(rec func(condition, result string)) {
	conditionFireRecorder = rec
}

// recordEvalResult routes a user-visible evaluation result to the
// installed recorder. Safe for nil.
func recordEvalResult(result string) {
	rec := evalMetricsRecorder
	if rec == nil {
		return
	}
	rec(result)
}

// recordConditionFire routes a per-condition fire to the installed
// recorder. Only called when the matched policy was driven by exactly
// one condition — callers must enforce that gate. Safe for nil.
func recordConditionFire(condition ConditionType, result string) {
	rec := conditionFireRecorder
	if rec == nil {
		return
	}
	rec(string(condition), result)
}

// publishDateUnavailableRecorder is the third package-level callback
// (F5). It counts publish-age gates that could not be decided because
// the date they key on was absent — the numerator an operator needs
// before "no cooldown blocks fired" can be read as "nothing was too
// young" rather than "we never knew". Labels are (condition,
// ecosystem); both are bounded enums, so cardinality stays small.
//
// It carries no dependency on prometheus (core/policy has none, by
// design) — the observability wiring installs a closure over the
// counter vec at startup, exactly as the two recorders above do.
var publishDateUnavailableRecorder func(condition, ecosystem string)

// SetPublishDateUnavailableRecorder installs (or clears) the
// publish-date-unavailable recorder. Intended to be called once at
// process startup from cmd/chainsaw-proxy/init_server.go alongside
// SetEvalMetricsRecorder. Pass nil to disable.
func SetPublishDateUnavailableRecorder(rec func(condition, ecosystem string)) {
	publishDateUnavailableRecorder = rec
}

// recordPublishDateUnavailable routes one indeterminate publish-age
// gate to the installed recorder. Safe for nil.
func recordPublishDateUnavailable(condition ConditionType, ecosystem string) {
	ReportPublishDateUnavailable(string(condition), ecosystem)
}

// ReportPublishDateUnavailable is the exported entry point for
// publish-age gates that live OUTSIDE the evaluator and therefore
// cannot reach the unexported recorder — specifically the settings
// gate `ReleaseMinAgeDays` in internal/server, which keys on the
// artifact's frozen `Last-Modified` snapshot and is permanently dark
// for any artifact first fetched without that header.
//
// Both gates share one counter on purpose: an operator asking "is my
// publish-age control actually deciding anything" must not have to
// know which of two implementations answered. The `condition` label
// keeps them distinguishable.
func ReportPublishDateUnavailable(condition, ecosystem string) {
	rec := publishDateUnavailableRecorder
	if rec == nil {
		return
	}
	ecosystem = strings.ToLower(strings.TrimSpace(ecosystem))
	if ecosystem == "" {
		// A fixed sentinel, never the empty string: an empty label
		// value is indistinguishable from an unset label in a
		// PromQL selector.
		ecosystem = "unknown"
	}
	rec(condition, ecosystem)
}

// WithSkipAuditor wires an auditor that will receive a `policy.rule.skipped`
// event whenever a rule's condition is ❌ for the request's ecosystem per the
// proxy compatibility matrix. Returns the same Evaluator for chaining.
func (e *Evaluator) WithSkipAuditor(a SkipAuditor) *Evaluator {
	if e == nil {
		return nil
	}
	e.auditor = a
	return e
}

// WithLogger wires a slog.Logger the evaluator will use to emit INFO-level
// log lines when a rule is skipped due to an unsupported ecosystem.
func (e *Evaluator) WithLogger(l *slog.Logger) *Evaluator {
	if e == nil {
		return nil
	}
	e.logger = l
	return e
}

// Evaluate runs policy evaluation against the provided context.
// exceptionAgeDays controls how long exception policies (allow + isVulnerable)
// remain active. Zero disables expiry.
func (e *Evaluator) Evaluate(ctx EvaluationContext, exceptionAgeDays int) (EvaluationResult, error) {
	if e == nil || (e.store == nil && e.listOverride == nil) {
		recordEvalResult("allow")
		return EvaluationResult{Action: ModeAllow, Reason: "no policy store"}, nil
	}

	// Determine the cache-key shape from the policy set (B1). meta is
	// memoised; when cold we must materialise it BEFORE building the key
	// on a cache hit, so we fetch the policy list up-front and reuse it
	// for the miss path below (no extra round trip). When meta is warm
	// we defer the List to the miss path, preserving the cache-hit fast
	// path that skips the store entirely.
	meta, metaReady := e.cachedMeta()
	var (
		policies    []Policy
		policiesSet bool
	)
	if !metaReady {
		fetched, err := e.listPolicies()
		if err != nil {
			recordEvalResult("error")
			return EvaluationResult{Action: ModeAllow, Reason: "policy fetch failed"}, err
		}
		meta = computePolicyMeta(fetched)
		e.storeMeta(meta)
		policies, policiesSet = fetched, true
	}

	key, keyable := evalCacheKeyFor(ctx, meta)
	if e.cache != nil && keyable {
		if cached, ok := e.cache.Get(key); ok {
			recordEvalResult(evalResultLabel(cached.Action))
			recordConditionFireIfSingle(cached)
			// Bypass-quarantine status is keyed on ClientID, which is
			// deliberately absent from the eval cache key — so the
			// cached row never carries a stamped BYPASS_SUSPECTED. Re-
			// apply the hook against the live (org, client) pair on
			// every cache hit so a confirmed bypass takes effect within
			// one request, not one cache TTL.
			cached = e.applyBypassQuarantine(ctx, cached)
			return cached, nil
		}
	}

	if !policiesSet {
		fetched, err := e.listPolicies()
		if err != nil {
			recordEvalResult("error")
			return EvaluationResult{Action: ModeAllow, Reason: "policy fetch failed"}, err
		}
		// Refresh meta from this List so a policy edit that arrived
		// without an Invalidate (e.g. TTL-only wiring) still converges
		// the key shape within one miss.
		e.storeMeta(computePolicyMeta(fetched))
		policies = fetched
	}

	result := e.evaluatePolicies(ctx, policies, exceptionAgeDays)
	if e.cache != nil && keyable {
		// Cache the pre-bypass result so a confirmed bypass on one
		// client_id doesn't leak its BYPASS_SUSPECTED stamp into other
		// clients hitting the same (org, repo, pkg, version) tuple.
		e.cache.Put(key, result)
	}
	result = e.applyBypassQuarantine(ctx, result)
	recordEvalResult(evalResultLabel(result.Action))
	recordConditionFireIfSingle(result)
	return result, nil
}

// listPolicies returns the policy set, honouring a test-only
// listOverride when present and otherwise reading through the store.
func (e *Evaluator) listPolicies() ([]Policy, error) {
	if e.listOverride != nil {
		return e.listOverride()
	}
	return e.store.List()
}

// evalCacheKeyFor builds the cache key for ctx given the policy-set
// meta. Returns keyable=false when caching must be skipped:
//
//   - any load-bearing identifier (package name / version) is empty —
//     caching an "unknown package" decision would give a single stale
//     verdict to every miss-request that happens to lack a version; or
//   - the org has any grace (ModeBlockAfterGrace) policy — grace
//     resolution depends on `now` vs the window and per-request
//     SeenBefore, both of which a frozen cache entry cannot honour, so
//     grace orgs bypass the cache entirely (a hit-rate cost borne only
//     by flag-gated grace users).
//
// For orgs with scope-targeted policies the key is extended with a
// scope fingerprint (client / groups / IP / country) so two requesters
// with different scope identity never share a verdict (B1 leak fix).
// Orgs with only global, non-grace policies get the exact four-field
// key — byte-identical to the pre-B1 behaviour, no hit-rate regression.
func evalCacheKeyFor(ctx EvaluationContext, meta policyMeta) (cacheKey, bool) {
	if ctx.PackageName == "" || ctx.PackageVersion == "" {
		return cacheKey{}, false
	}
	if meta.hasGracePolicies {
		return cacheKey{}, false
	}
	k := cacheKey{
		OrgID:       ctx.OrgID,
		Repo:        ctx.Repository,
		PackageName: ctx.PackageName,
		Version:     ctx.PackageVersion,
	}
	if meta.hasScopedPolicies {
		k.Scope = scopeFingerprint(ctx.ClientID, ctx.ClientGroups, ctx.RequestingIP, ctx.RequestingCountry)
	}
	return k, true
}

// EvaluateWithPolicies runs policy evaluation using a pre-fetched policy list,
// avoiding a database round-trip. The policies must already be sorted by
// precedence ascending (as returned by Store.List or CachedStore.ListPolicies).
func (e *Evaluator) EvaluateWithPolicies(ctx EvaluationContext, policies []Policy, exceptionAgeDays int) EvaluationResult {
	result := e.evaluatePolicies(ctx, policies, exceptionAgeDays)
	result = e.applyBypassQuarantine(ctx, result)
	recordEvalResult(evalResultLabel(result.Action))
	recordConditionFireIfSingle(result)
	return result
}

// applyBypassQuarantine additively stamps ReasonBypassSuspected into
// result.Reason when the (OrgID, ClientID) pair is confirmed on the
// bypass quarantine list. The injection NEVER changes result.Action —
// per the D.12 contract, bypass detection is observation+alerting, not
// enforcement. Operators escalate by authoring policy that targets the
// client_id, not by repurposing this hook.
//
// Safe to call with a nil evaluator or nil checker (no-op). When the
// reason is empty (typical ALLOW path) the stamp becomes the sole
// reason; otherwise it is appended after a separator so the original
// engine-produced reason remains greppable.
func (e *Evaluator) applyBypassQuarantine(ctx EvaluationContext, result EvaluationResult) EvaluationResult {
	if e == nil || e.bypassChecker == nil {
		return result
	}
	if ctx.OrgID == "" || ctx.ClientID == "" {
		return result
	}
	if !e.bypassChecker.IsBypassQuarantined(context.Background(), ctx.OrgID, ctx.ClientID) {
		return result
	}
	if result.Reason == "" {
		result.Reason = ReasonBypassSuspected
	} else if !strings.Contains(result.Reason, ReasonBypassSuspected) {
		// Append, don't overwrite — the engine's reason is the primary
		// signal; BYPASS_SUSPECTED is a secondary flag riding alongside.
		result.Reason = result.Reason + "; " + ReasonBypassSuspected
	}
	return result
}

// recordConditionFireIfSingle emits chainsaw_policy_condition_fires_total
// for matched-policy evaluations whose policy was driven by exactly one
// condition. Zero-condition (identifier/scope-only) and multi-condition
// policies are deliberately skipped — attributing a fire to "the
// condition that caused it" is ambiguous when multiple conditions
// combined, and emitting under every label would explode cardinality.
func recordConditionFireIfSingle(result EvaluationResult) {
	if result.MatchedPolicy == nil {
		return
	}
	used := ConditionsUsedBy(result.MatchedPolicy.Conditions)
	if len(used) != 1 {
		return
	}
	recordConditionFire(used[0], evalResultLabel(result.Action))
}

// evalResultLabel maps an evaluation Mode to the prometheus label value
// for chainsaw_policy_eval_total{result}. ModeBlock and ModeQuarantine
// both represent deny outcomes for the request, so they share the
// "block" label; ModeMonitor is a pass-through that logs but lets the
// request proceed, so it counts as "allow" for this metric. Unknown
// modes also fall back to "allow" so no eval goes unrecorded.
func evalResultLabel(m Mode) string {
	switch m {
	case ModeBlock, ModeQuarantine:
		return "block"
	case ModeAllow, ModeMonitor:
		return "allow"
	default:
		return "allow"
	}
}

// IsExpiredException returns true when the policy is an exception (allow mode
// with isVulnerable condition, OR Kind=KindException) and has exceeded its
// expiry. A non-nil, non-zero ExpiresAt on the policy wins; otherwise the
// createdAt + ageDays computation runs (ageDays==0 disables the legacy
// fallback so a policy whose ExpiresAt is unset never auto-expires).
//
// Zero-time ExpiresAt semantics: a non-nil pointer whose value is time.Time{}
// (Go zero, "0001-01-01T00:00:00Z") is treated as "no expiry configured",
// identically to a nil pointer. This matches the Postgres NULL → pgx round-
// trip convention and prevents the chain305.com smoke regression where a
// freshly-created exception with no expires_at / expires_in_days hint was
// filtered out of the decision path because the zero-time pointer was read
// as "expired in year 1" by callers comparing now.After(*p.ExpiresAt). See
// internal/server/exception_bypass_e2e_test.go::
// TestExceptionWithoutExpiryBypassesBlock for the regression coverage.
func IsExpiredException(p Policy, ageDays int, now time.Time) bool {
	if p.Mode != ModeAllow {
		return false
	}
	// Per-row expiry override (set via the /api/exceptions create body
	// or `chainsaw exception create --expires-at|--days`). When set to
	// a real future/past timestamp, it is authoritative — the org
	// ExceptionAge default is ignored. A nil pointer OR a pointer-to-
	// zero-time falls through to the legacy ageDays-based logic below
	// (which itself returns false when ageDays<=0). Treating zero-time
	// as "never expires" — instead of "expired in year 1" — is what
	// keeps exceptions created without an explicit expiry from being
	// silently dropped by the evaluator.
	if p.ExpiresAt != nil && !p.ExpiresAt.IsZero() {
		return now.After(*p.ExpiresAt)
	}
	// Legacy fallback. Exception discriminator widened in this fix to
	// accept Kind=KindException so the new exception shape (which does
	// NOT carry IsVulnerable=true) still ages out under the org default.
	isException := p.Kind == KindException ||
		(p.Conditions.IsVulnerable != nil && *p.Conditions.IsVulnerable)
	if !isException {
		return false
	}
	if ageDays <= 0 {
		return false
	}
	return now.Sub(p.CreatedAt) > time.Duration(ageDays)*24*time.Hour
}

func (e *Evaluator) evaluatePolicies(ctx EvaluationContext, policies []Policy, exceptionAgeDays int) EvaluationResult {
	now := time.Now()
	var firstMonitor *EvaluationResult
	for _, policy := range policies {
		if policy.Status != StatusEnabled {
			continue
		}

		if IsExpiredException(policy, exceptionAgeDays, now) {
			continue
		}

		// Proxy-matrix guard: if this rule references a condition that the
		// ecosystem proxy doesn't populate, emit a skip audit event and move
		// on. Matching would silently never fire otherwise — operators need
		// a signal to catch misconfiguration.
		if skipped := e.detectUnsupported(ctx, policy); len(skipped) > 0 {
			e.recordSkipped(ctx, policy, skipped, SkipReasonUnsupportedEcosystem)
			continue
		}

		// PR 12: if the upstream couldn't give us a declared hash, a
		// policy whose decision depends on an artifact-bound integrity
		// signal (hasProvenance) would evaluate against bytes we could not
		// tie to the upstream. We emit a distinct skip reason so operators
		// can distinguish "no signal" from "real mismatch" without
		// grepping logs. Vulnerability conditions are NOT skipped here:
		// see detectChecksumUnavailable.
		if ctx.ChecksumUnavailable {
			if skipped := detectChecksumUnavailable(ctx, policy); len(skipped) > 0 {
				e.recordSkipped(ctx, policy, skipped, SkipReasonChecksumUnavailable)
				continue
			}
		}

		// Dark advisory lane (advisory_lane.go). RECORD ONLY — there is
		// deliberately NO `continue` here and there must never be one.
		// The rule below evaluates exactly as it did before this line
		// existed; all that changes is that the operator can now see
		// that one of its inputs had no lane behind it. Adding a
		// `continue` would convert this into the P8-17 fail-open: for a
		// pure-AND condition set, discarding the policy and treating
		// the dark column as a non-match are the same verdict, and both
		// switch off the negative-polarity block rules
		// (`isVulnerable: false`, `cvssMax`, `epssMax`) that fire today
		// precisely because the dark signal reads as absent.
		e.recordDarkAdvisoryLane(ctx, policy)

		// Dark publish date (F5). RECORD ONLY, for the same reason and
		// with the same prohibition on a `continue` as the line above:
		// a packageAge / cooldownDays rule whose keying date is absent
		// evaluates to "no match", which is indistinguishable from
		// "old enough" to anyone reading the audit trail. See
		// SkipReasonPublishDateUnavailable for why the branch itself
		// must not change.
		e.recordDarkPublishDate(ctx, policy)

		// EOL unknown. RECORD ONLY, same prohibition on a `continue`.
		e.recordEOLUnknown(ctx, policy)

		if matches := e.matchesPolicy(ctx, policy); matches {
			action, reason := e.resolveAction(ctx, policy, now)
			res := EvaluationResult{
				Action:        action,
				MatchedPolicy: &policy,
				Reason:        reason,
			}
			// A monitor match observes; it never switches off an enforcing
			// rule ranked after it. First-match-terminal let the seeded
			// "Block brand-new versions" monitor (140, every version under
			// 10 days old) return before the hidden-unicode and typosquat
			// blocks, in 41 of 46 prod orgs (docs/attack-coverage-2026 F1).
			// Keep the first monitor and look on: a later block, quarantine
			// or block_after_grace wins; a later allow (or nothing) leaves
			// the monitor as the result, exactly as before. An allow ranked
			// first — an exception — is still terminal.
			if action == ModeMonitor {
				if firstMonitor == nil {
					firstMonitor = &res
				}
				continue
			}
			if action == ModeAllow && firstMonitor != nil {
				return *firstMonitor
			}
			return res
		}
	}

	if firstMonitor != nil {
		return *firstMonitor
	}
	return EvaluationResult{Action: ModeAllow, Reason: "no matching policy"}
}

// resolveAction maps a matched policy's authored Mode to the action the
// evaluator actually returns. For every mode except ModeBlockAfterGrace
// this is the identity (action == policy.Mode, reason == buildReason).
//
// ModeBlockAfterGrace (Item-3b, ADR-008) is the sole exception and is
// resolved with rollback-safe, keystone-preserving precedence:
//
//  1. Default (flag OFF, no grace wiring, or any precondition unmet):
//     map to a plain ModeBlock. This is the byte-for-byte-identical
//     flag-off behaviour — an un-flagged deploy of a block_after_grace
//     policy enforces exactly like a block.
//  2. Keystone guard: if the package is known-malicious OR vulnerable,
//     stay BLOCKED even with the flag ON and the package in-grace. An
//     in-grace package can therefore NEVER bypass a malware/vuln block.
//  3. Downgrade (flag ON, package pre-existing AND inside the grace
//     window): relax block→monitor so the request proceeds while the
//     operator remediates. Outside the window, or for a brand-new
//     (not pre-existing) package, stay BLOCKED.
//
// The "pre-existing" lookup fails closed (see PreexistingChecker): a
// lookup error yields "not pre-existing" → BLOCK.
func (e *Evaluator) resolveAction(ctx EvaluationContext, policy Policy, now time.Time) (Mode, string) {
	if policy.Mode != ModeBlockAfterGrace {
		return policy.Mode, buildReason(policy)
	}

	// (1) Flag OFF / no wiring → plain block. Default-safe.
	if e == nil || e.grace == nil || e.grace.flag == nil || e.grace.preexisting == nil ||
		!e.grace.flag.GraceModeEnabled(ctx.OrgID) {
		return ModeBlock, blockAfterGraceReason(policy, "block")
	}

	// (2) Keystone guard: malware / vuln always blocks, no downgrade.
	if ctx.IsKnownMalicious || ctx.IsVulnerable {
		return ModeBlock, blockAfterGraceReason(policy, "block")
	}

	// (3) Downgrade only when pre-existing AND inside the grace window.
	graceDays := policy.EffectiveGraceDays()
	windowEnd := policy.CreatedAt.Add(time.Duration(graceDays) * 24 * time.Hour)
	if !now.Before(windowEnd) {
		// Grace window has elapsed → enforce.
		return ModeBlock, blockAfterGraceReason(policy, "block")
	}
	seenBefore := e.grace.preexisting.SeenBefore(
		context.Background(), ctx.OrgID, ctx.Repository, ctx.PackageName, policy.CreatedAt)
	if !seenBefore {
		// New package (first seen at/after the policy) → enforce.
		return ModeBlock, blockAfterGraceReason(policy, "block")
	}
	// Pre-existing + in-window + not malware/vuln → grace downgrade.
	return ModeMonitor, blockAfterGraceReason(policy, "monitor")
}

// detectUnsupported returns the condition columns this policy uses that are
// ❌ for the request's ecosystem. Empty when RepositoryFormat is unset
// (caller hasn't opted in) or when every used column is ✅/⚠️.
func (e *Evaluator) detectUnsupported(ctx EvaluationContext, p Policy) []ConditionType {
	if ctx.RepositoryFormat == "" {
		return nil
	}
	eco := EcosystemForFormat(strings.ToLower(strings.TrimSpace(ctx.RepositoryFormat)))
	if eco == "" {
		return nil
	}
	used := ConditionsUsedBy(p.Conditions)
	if len(used) == 0 {
		return nil
	}
	var unsupported []ConditionType
	for _, cond := range used {
		if IsUnsupported(eco, cond) {
			unsupported = append(unsupported, cond)
		}
	}
	return unsupported
}

// detectChecksumUnavailable returns the conditions whose evaluation
// depends on checksum-derived signals when the context reports no
// declared hash. Only hasProvenance: an attestation binds a digest of
// the artifact bytes. Returns empty when the policy does not use it.
//
// Vulnerability conditions (isVulnerable, inKev, cvss*, epss*, cveIds,
// fixAvailable) must NEVER be listed here. Advisories key on
// name@version, not on artifact bytes, so a missing upstream hash says
// nothing about them — and skipping the whole policy turned every
// isVulnerable block, the seeded CISA KEV rule included, into an allow
// for any npm/pypi/composer version fetched once in the org (their
// declared-hash lookup always came back empty). Guarded by
// TestSecurityGuard_ChecksumUnavailableNeverSkipsVulnConditions.
func detectChecksumUnavailable(_ EvaluationContext, p Policy) []ConditionType {
	var affected []ConditionType
	if p.Conditions.HasProvenance != nil {
		affected = append(affected, ConditionHasProvenance)
	}
	return affected
}

// recordDarkAdvisoryLane emits one record-only event per (policy,
// vulnerability-lane condition) pair when the request's ecosystem has no
// advisory source behind that column. It NEVER changes a verdict: the
// caller does not branch on its result, and it returns nothing.
//
// Two deliberate narrowings, both about signal quality rather than cost:
//
//   - the policy must actually USE a dark column, checked first because
//     it is the cheap test and it is false for almost every policy; and
//   - the policy must actually TARGET this coordinate. A rule scoped to
//     another repo, package or client says nothing about this request,
//     and one audit row per policy per request would bury the rows that
//     mean something. This costs a second matchesIdentifier/matchesScope
//     pass, but only for the rare policy that cleared the first test.
func (e *Evaluator) recordDarkAdvisoryLane(ctx EvaluationContext, p Policy) {
	if e == nil || (e.auditor == nil && e.logger == nil) {
		return
	}
	eco := EcosystemForFormat(strings.ToLower(strings.TrimSpace(ctx.RepositoryFormat)))
	if eco == "" {
		return
	}
	if ctx.AdvisoryAssessed && IsDistroAdvisoryLane(eco) {
		return
	}
	dark := DarkAdvisoryConditions(eco, p.Conditions)
	if len(dark) == 0 {
		return
	}
	if !matchesPolicyIdentifier(ctx, p) || !matchesScope(ctx, p.Scope) {
		return
	}
	e.recordSkipEvents(ctx, p, dark, SkipReasonNoAdvisorySource, true)
}

// darkPublishDateConditions returns the publish-age columns this
// policy uses whose keying date is absent from the request context.
//
// The two columns key on DIFFERENT dates and are reported separately:
// packageAge on PackageReleaseDate (package creation) and cooldownDays
// on VersionReleaseDate (this version's publish). Collapsing them
// would tell the operator a control is dark without saying which one.
//
// The iteration order here is FIXED and deliberately not derived from
// matchesConditions' branch order. matchesConditions short-circuits on
// the first non-match, so an emitter placed inside it would produce a
// count that depended on Conditions' struct field order — a metric
// that moves when someone reorders a struct is worse than no metric.
// Hoisting it out is what makes the emission order-independent; that
// is the reason for the shape, not a convenience.
func darkPublishDateConditions(ctx EvaluationContext, c Conditions) []ConditionType {
	var out []ConditionType
	if c.PackageAge != nil && ctx.PackageReleaseDate == nil {
		out = append(out, ConditionPackageAge)
	}
	if c.CooldownDays != nil && ctx.VersionReleaseDate == nil {
		out = append(out, ConditionCooldown)
	}
	return out
}

// recordDarkPublishDate emits one metric sample — and, when an auditor
// or logger is wired, one record-only audit event — per (policy,
// publish-age condition) pair whose keying date is missing. It NEVER
// changes a verdict: the caller does not branch on it and it returns
// nothing.
//
// It carries the same two narrowings as recordDarkAdvisoryLane: the
// policy must actually USE a dark column (cheap, and false for almost
// every policy), and it must actually TARGET this coordinate — a rule
// scoped to another repo/package/client says nothing about this
// request, and one row per policy per request would bury the rows that
// mean something.
//
// The IsUnsupported guard is the third thing copied from the dark-lane
// emitter, and it is load-bearing rather than defensive tidiness.
// ConditionCooldown and ConditionPackageAge are SupportNone for APT
// (proxy_matrix.go), where detectUnsupported already discards the whole
// policy and emits `policy.rule.skipped`. Without the guard, a future
// reordering that put this emitter ahead of that skip — or any new
// SupportNone cell — would report the same rule as both skipped and
// evaluated-against-a-dark-signal, which is precisely the conflation
// the two audit actions exist to remove.
// eolWithin reports whether the cycle is end-of-life within days of now,
// already-EOL included. A cycle with no announced date is within no
// window unless the dataset already marks it EOL.
func eolWithin(f *EOLFacts, days int, now time.Time) bool {
	if f.EndOfLife {
		return true
	}
	if f.EOLDate.IsZero() {
		return false
	}
	return !f.EOLDate.After(now.AddDate(0, 0, days))
}

// recordEOLUnknown emits one record-only event per policy that uses an
// end-of-life condition on a coordinate with no lifecycle data, so "did
// not match" is not mistaken for "supported". Same narrowings as
// recordDarkPublishDate: the policy must use the column and target this
// coordinate.
func (e *Evaluator) recordEOLUnknown(ctx EvaluationContext, p Policy) {
	if e == nil || ctx.EOL != nil || (p.Conditions.EndOfLife == nil && p.Conditions.EOLWithinDays == nil) {
		return
	}
	if !matchesPolicyIdentifier(ctx, p) || !matchesScope(ctx, p.Scope) {
		return
	}
	if eco := EcosystemForFormat(strings.ToLower(strings.TrimSpace(ctx.RepositoryFormat))); eco != "" && IsUnsupported(eco, ConditionEndOfLife) {
		return // already reported as unsupported_ecosystem, policy skipped
	}
	if e.auditor == nil && e.logger == nil {
		return
	}
	e.recordSkipEvents(ctx, p, []ConditionType{ConditionEndOfLife}, SkipReasonEOLUnknown, true)
}

func (e *Evaluator) recordDarkPublishDate(ctx EvaluationContext, p Policy) {
	if e == nil {
		return
	}
	dark := darkPublishDateConditions(ctx, p.Conditions)
	if len(dark) == 0 {
		return
	}
	if !matchesPolicyIdentifier(ctx, p) || !matchesScope(ctx, p.Scope) {
		return
	}
	format := strings.ToLower(strings.TrimSpace(ctx.RepositoryFormat))
	// An unresolved format does NOT suppress the report: a missing
	// publish date is a fact about the coordinate, not about the
	// ecosystem, and the CLI/simulate surfaces routinely evaluate with
	// the format blank. Only the IsUnsupported guard needs a resolved
	// ecosystem, and it is skipped when there is none.
	eco := EcosystemForFormat(format)
	reportable := make([]ConditionType, 0, len(dark))
	for _, cond := range dark {
		if eco != "" && IsUnsupported(eco, cond) {
			continue
		}
		recordPublishDateUnavailable(cond, format)
		reportable = append(reportable, cond)
	}
	if len(reportable) == 0 || (e.auditor == nil && e.logger == nil) {
		return
	}
	e.recordSkipEvents(ctx, p, reportable, SkipReasonPublishDateUnavailable, true)
}

// recordSkipped fires one audit event per (policy, unsupported condition) pair
// and logs at INFO level. Both auditor and logger are optional.
//
// Every caller of THIS function is a genuine skip: the evaluator
// `continue`d past the whole policy and no verdict came out of it. That
// is why it hard-codes RuleEvaluated=false. A record-only emission goes
// through recordSkipEvents directly.
func (e *Evaluator) recordSkipped(ctx EvaluationContext, p Policy, conditions []ConditionType, reason string) {
	e.recordSkipEvents(ctx, p, conditions, reason, false)
}

// recordSkipEvents is the shared emitter. ruleEvaluated=false is the
// historical "the rule did not run" meaning; true is the record-only
// dark-lane marker, where the rule DID run and its verdict stands.
func (e *Evaluator) recordSkipEvents(ctx EvaluationContext, p Policy, conditions []ConditionType, reason string, ruleEvaluated bool) {
	if strings.TrimSpace(reason) == "" {
		reason = SkipReasonUnsupportedEcosystem
	}
	eco := strings.ToLower(strings.TrimSpace(ctx.RepositoryFormat))
	for _, cond := range conditions {
		ev := SkipAuditEvent{
			OrgID:         ctx.OrgID,
			PolicyID:      p.ID,
			Ecosystem:     eco,
			Condition:     string(cond),
			Reason:        reason,
			RuleEvaluated: ruleEvaluated,
		}
		if e.auditor != nil {
			e.auditor.RecordPolicyRuleSkipped(context.Background(), ev)
		}
		if e.logger == nil {
			continue
		}
		// The log line has to say which of the two things happened, or
		// it re-creates the conflation in the operator's grep.
		msg, event := "policy rule skipped", "policy.rule.skipped"
		if ruleEvaluated {
			msg, event = "policy rule evaluated against a dark signal", "policy.rule.signal_dark"
		}
		e.logger.Info(msg,
			"event", event,
			"policy_id", ev.PolicyID,
			"ecosystem", ev.Ecosystem,
			"condition", ev.Condition,
			"reason", ev.Reason,
			"rule_evaluated", ev.RuleEvaluated,
			"package", ctx.PackageName,
		)
	}
}

func (e *Evaluator) matchesPolicy(ctx EvaluationContext, policy Policy) bool {
	// Check identifier match. An exception's version leg is exact
	// (exception_version.go), a policy's is a constraint.
	if !matchesPolicyIdentifier(ctx, policy) {
		e.warnNarrowedException(ctx, policy)
		return false
	}

	// Check scope match
	if !matchesScope(ctx, policy.Scope) {
		return false
	}

	// KindException short-circuit. Exceptions are scoped allow-rules
	// (Mode=Allow) pinned to a specific (repo, package, version). They
	// MUST bypass any subsequent block-mode policy for that coordinate
	// regardless of condition state — that's the whole point. The old
	// shape required Conditions.IsVulnerable=true to also be set on
	// both sides, which silently caused malware-feed blocks (which fire
	// on IsKnownMalicious, not IsVulnerable) to ignore active
	// exceptions. See the smoke-evidence at qa/smoke-evidence/D51.
	if policy.Kind == KindException {
		// The one condition an exception honours, and only to NARROW it:
		// an exception minted with isKnownMalicious:false (the backlog
		// baseline import does this) accepts a known vulnerability on an
		// installed version, and must never become a malware bypass if
		// that coordinate is later flagged. Fail direction is closed: the
		// only effect is fewer exception matches.
		if ExceptionExcludesMalware(policy) && ctx.IsKnownMalicious {
			return false
		}
		// R2-E3: only an exception pinned to one exact package and version
		// may override a malware verdict. An empty or "*" leg would clear
		// the feed for every coordinate it covers.
		if ctx.IsKnownMalicious && !ExceptionPinned(ctx.RepositoryFormat, policy) {
			return false
		}
		return true
	}

	// Check conditions match
	if !matchesConditions(ctx, policy.Conditions) {
		return false
	}

	return true
}

// ExceptionExcludesMalware reports whether an exception was minted so that
// it can never cover a known-malicious coordinate: Kind=KindException with
// the narrowing condition isKnownMalicious:false. Every other exception
// keeps the identifier-only semantics (a manual operator exception still
// overrides a malware verdict, deliberately — qa/smoke-evidence/D51). The
// server's malware fast path (exceptionBypassesMalwareBlock) reads the same
// predicate, so the two paths cannot disagree.
func ExceptionExcludesMalware(p Policy) bool {
	return p.Kind == KindException && p.Conditions.IsKnownMalicious != nil && !*p.Conditions.IsKnownMalicious
}

// MatchesIdentifier is the exported form of the evaluator's identifier
// matcher — the SINGLE implementation of "does this rule target this
// coordinate". It exists so out-of-tree surfaces (notably `chainsaw
// policy simulate`, which previews what the proxy would do) can answer
// that question with the evaluator's own semantics instead of a
// look-alike.
//
// The look-alike it replaced diverged in two ways that both biased the
// preview toward "you are safe":
//
//   - it special-cased "*" on the VERSION leg but not the NAME leg, so
//     every seeded org policy (all of which target name "*") reported
//     no_match;
//   - it compared versions with string equality, so a `<2.15.0`
//     constraint never matched `2.14.1` — the log4j shape.
//
// Semantics, unchanged from the evaluator: an all-empty identifier
// matches everything; "*" is a wildcard on every leg; the version leg
// uses the ecosystem's registered comparator (version_compare.go) OR the
// legacy Masterminds semver / case-insensitive equality match — this is
// the restrictive reading (see matchesVersion).
//
// Callers that cannot populate a coordinate (a preview with no
// repository in hand) must NOT leave it empty and hope — an empty
// ctx.Repository fails a repo-scoped rule outright. Substitute the
// wildcard and report the dimension as unevaluated.
func MatchesIdentifier(ctx EvaluationContext, id Identifier) bool {
	return matchesIdentifier(ctx, id)
}

func matchesIdentifier(ctx EvaluationContext, id Identifier) bool {
	return matchesIdentifierAs(ctx, id, false)
}

// matchesIdentifierAs is matchesIdentifier with the rule's direction:
// permissive (an exception or an allow rule) matches only the package's
// identity, restrictive also keeps the case-insensitive match every rule
// has always had (see matchesPackageName); on the version leg a
// restrictive rule matches if either ordering does, a permissive one only
// if both do (see matchesVersion).
func matchesIdentifierAs(ctx EvaluationContext, id Identifier, permissive bool) bool {
	// If all identifier fields are empty, it matches everything
	if id.TargetPackageName == "" && id.TargetPackageRepo == "" && id.TargetPackageVersion == "" {
		return true
	}

	// Check repository match
	if id.TargetPackageRepo != "" && !matchesPattern(ctx.Repository, id.TargetPackageRepo) {
		return false
	}

	// Check package name match. Ecosystem-aware: the ecosystem is in
	// scope right here on the context, which is why the "matchesPattern
	// has no ecosystem argument" objection does not survive contact
	// with the call site — there are exactly two callers and both are
	// in this function.
	if id.TargetPackageName != "" && !matchesPackageName(ctx.RepositoryFormat, ctx.PackageName, id.TargetPackageName, permissive, ctx.DockerHub) {
		return false
	}

	// Check version match (supports semver constraints)
	if id.TargetPackageVersion != "" && !matchesVersion(ctx.RepositoryFormat, ctx.PackageVersion, id.TargetPackageVersion, permissive) {
		return false
	}

	return true
}

// isEmpty reports whether a Scope targets nothing — i.e. "applies to
// all requesters". This is the single source of truth for the
// empty-scope convention shared by matchesScope (skip scope gating) and
// computePolicyMeta (an empty-scope policy does NOT make the org
// scope-aware, so it must not perturb the cache-key shape).
func (s Scope) isEmpty() bool {
	return len(s.TargetClient) == 0 && len(s.TargetGroup) == 0 &&
		len(s.TargetRepos) == 0 && len(s.TargetRequestingCountry) == 0 &&
		len(s.TargetRequestingIP) == 0
}

func matchesScope(ctx EvaluationContext, scope Scope) bool {
	// Empty scope means applies to all
	if scope.isEmpty() {
		return true
	}

	// Check client match
	if len(scope.TargetClient) > 0 {
		if !contains(scope.TargetClient, ctx.ClientID) {
			return false
		}
	}

	// Check group match
	if len(scope.TargetGroup) > 0 {
		if !hasAnyIntersection(scope.TargetGroup, ctx.ClientGroups) {
			return false
		}
	}

	// Check repository match
	if len(scope.TargetRepos) > 0 {
		if !contains(scope.TargetRepos, ctx.Repository) {
			return false
		}
	}

	// Check requesting country match
	if len(scope.TargetRequestingCountry) > 0 {
		if !matchesCountryList(ctx.RequestingCountry, scope.TargetRequestingCountry) {
			return false
		}
	}

	// Check requesting IP match (supports CIDR)
	if len(scope.TargetRequestingIP) > 0 {
		if !matchesIPList(ctx.RequestingIP, scope.TargetRequestingIP) {
			return false
		}
	}

	return true
}

// one policy condition (CVSS, EPSS, KEV, license, capability, install-script,
// publish velocity, hidden-Unicode, typosquat, maintainer-takeover, etc.).
// Splitting by condition family would create a dispatch table with the same
// total branches plus indirection; the linear flat list is the easiest place
// for a non-Go reader to verify a single condition. TODO: extract by signal
// tier if/when condition count crosses 60.
//
//nolint:gocyclo // Cyclomatic complexity 133 (limit 76). Each branch matches
func matchesConditions(ctx EvaluationContext, cond Conditions) bool {
	// A condition with no matcher yet (pendingConditionFields) never
	// matches: ignoring it would let the rule fire on its other fields
	// alone — an allow rule widened, a block rule widened. validatePolicy
	// refuses these on live policies; this covers rows saved disabled
	// and later enabled outside the API, and every surface where
	// detectUnsupported cannot run (no RepositoryFormat).
	if len(pendingConditionsSet(cond)) > 0 {
		return false
	}

	// Ecosystem narrowing — short-circuits before any other matcher so
	// rules scoped to (e.g.) Tier-1 SLSA ecosystems never evaluate
	// against a request from a non-matching format. Empty list = any
	// ecosystem; an empty ctx.RepositoryFormat with a non-empty
	// allow-list cannot match (defensive: we never want a rule scoped
	// to "npm" to fire on a request whose format the proxy didn't
	// resolve).
	if len(cond.Ecosystems) > 0 {
		if !matchesEcosystemList(ctx.RepositoryFormat, cond.Ecosystems) {
			return false
		}
	}

	// Check vulnerability condition
	if cond.IsVulnerable != nil {
		if *cond.IsVulnerable != ctx.IsVulnerable {
			return false
		}
	}

	// Check package age condition (days since release)
	if cond.PackageAge != nil {
		if ctx.PackageReleaseDate == nil {
			return false
		}
		age := int(time.Since(*ctx.PackageReleaseDate).Hours() / 24)
		if age > *cond.PackageAge {
			return false
		}
	}

	// Cooldown: match VERSIONS published within the last CooldownDays days
	// (publish-age quarantine). Uses VersionReleaseDate (this version's publish
	// date), NOT PackageReleaseDate — an account-takeover poisons a NEW version
	// of an OLD package (Axios/Chalk/Mastra), so the version is young but the
	// package is old; gating on package age would miss it entirely. Malicious
	// versions are typically unpublished within hours, so a short window defeats
	// the zero-hour class. Missing version date fails the match (fail-open: we
	// don't quarantine when we can't confirm the age, to avoid blocking on
	// absent metadata).
	if cond.CooldownDays != nil {
		if ctx.VersionReleaseDate == nil {
			return false
		}
		versionAge := int(time.Since(*ctx.VersionReleaseDate).Hours() / 24)
		if versionAge > *cond.CooldownDays {
			return false
		}
	}

	// Check CVSS score conditions
	if cond.CVSSMin != nil && ctx.CVSSScore < *cond.CVSSMin {
		return false
	}
	if cond.CVSSMax != nil && ctx.CVSSScore > *cond.CVSSMax {
		return false
	}

	// Check EPSS score conditions
	if cond.EPSSMin != nil && ctx.EPSSScore < *cond.EPSSMin {
		return false
	}
	if cond.EPSSMax != nil && ctx.EPSSScore > *cond.EPSSMax {
		return false
	}

	if len(cond.CVEIDs) > 0 && !matchesCVEIDs(ctx.CVEs, cond.CVEIDs) {
		return false
	}
	if cond.FixAvailable != nil && !matchesFixAvailable(ctx, *cond.FixAvailable) {
		return false
	}

	// End of life (core/eol, ctx.EOL). Unknown lifecycle — no product for
	// the package or no cycle for the version — matches NEITHER polarity:
	// `endOfLife: false` must not read "we have no data" as "supported",
	// and `endOfLife: true` must not refuse a package nobody tracks. The
	// rule records SkipReasonEOLUnknown instead (recordEOLUnknown). This is
	// detection, not a fail-closed control: the dataset covers ~500
	// products, so failing closed on unknown would refuse nearly every
	// package. An operator who wants "known and supported only" pairs an
	// allow on `endOfLife: false` with a default-deny.
	if cond.EndOfLife != nil || cond.EOLWithinDays != nil {
		if ctx.EOL == nil {
			return false
		}
		if cond.EndOfLife != nil && ctx.EOL.EndOfLife != *cond.EndOfLife {
			return false
		}
		if cond.EOLWithinDays != nil && !eolWithin(ctx.EOL, *cond.EOLWithinDays, time.Now()) {
			return false
		}
	}

	// CISA KEV, independent of CVSS: an exploited CVE is refused whatever
	// band its publisher put it in (CVE-2023-44487, HTTP/2 Rapid Reset, is
	// GitHub MODERATE). With no catalog loaded a vulnerable package is
	// treated as KEV-listed: missing data must not read as "not exploited".
	if cond.InKEV != nil {
		inKEV := ctx.InKEV || (ctx.KEVUnavailable && ctx.IsVulnerable)
		if *cond.InKEV != inKEV {
			return false
		}
	}

	// Check license condition
	if len(cond.PackageLicense) > 0 {
		if !matchesLicenseCondition(cond.PackageLicense, ctx.LicenseSPDX) {
			return false
		}
	}

	// Check provenance condition
	if cond.HasProvenance != nil {
		if *cond.HasProvenance != ctx.HasProvenance {
			return false
		}
	}

	// Attestation-first conditions. These compose against the same
	// HasProvenance bool above — a rule that asks for "SLSA L3 from
	// the slsa-github-generator built from github.com/foo/bar" reads
	// as four matchers AND'd together.

	// RequireAttestation is the convenience matcher used by the
	// seeded baseline policy. Equivalent to RequireSLSALevel=1 plus
	// HasProvenance=true.
	if cond.RequireAttestation != nil {
		hasVerifiedAttestation := ctx.HasProvenance && ctx.SLSALevel >= 1
		if *cond.RequireAttestation != hasVerifiedAttestation {
			return false
		}
	}
	if cond.RequireSLSALevel != nil {
		if ctx.SLSALevel < *cond.RequireSLSALevel {
			return false
		}
	}
	// Attestation IDENTITY is only admissible as a policy signal when the
	// verifier actually proved it. BuilderID / Issuer / SourceRepo /
	// TransparencyLogURL are extracted best-effort from bundles this
	// system explicitly DECLINED to verify — noteUnverifiedBundle's own
	// contract says so, sigstoreverify.InspectBundleIdentity does no
	// chain validation, and transparencyLogURL reads TLogEntries[0]
	// straight out of publisher-supplied JSON with no Rekor lookup. A
	// registry `repository.url` reaches the same columns. All of it is
	// attacker-controlled text until a signature check passes, so an
	// unverified coordinate is treated as carrying NO attestation
	// identity at all.
	//
	// ABSENT, not "unsatisfiable" — the direction matters and getting it
	// backwards is a fail-open. matchesConditions answers "does this rule
	// APPLY", and the caller then applies the rule's Mode, so a blanket
	// `return false` on unverified provenance means the rule never fires,
	// which is fail-open for every block-mode rule keyed on the ABSENCE
	// of something. RequireTransparencyLog is exactly that shape: the
	// useful block rule is `requireTransparencyLog: false` = "block
	// anything with no transparency-log entry" (the same negative
	// polarity TestRequireAttestationFalseFiresOnMissing exercises for
	// the baseline). Blanket-false would let a forged bundle escape that
	// block; zeroing the field makes hasTLog false, so the block MATCHES
	// and the package is refused. Fail closed.
	//
	// The three substring matchers are allowlist-shaped — a non-empty
	// Require list can only be satisfied by content — so zeroing them
	// makes containsAnySubstring return false and the rule stop
	// matching. That is the correct closed direction for them: an
	// allow-mode "trusted builders" rule must not be satisfiable by a
	// string an attacker chose, and no positive Require list can express
	// "block unless from acme" in the first place (there is no
	// ForbidBuilderID). Forcing a match instead would make an unverified
	// package match EVERY such rule regardless of content, including
	// allow rules — strictly worse than the bug being fixed.
	//
	// SLSALevel and HasProvenance are already gated upstream:
	// HasProvenance is set from `provenance_status == "verified"` at
	// every producer, and d4f2bda5 stopped unverified bundles writing
	// SLSALevel. Descriptive fields (SubjectDigest, SourceCommit) are
	// untouched here and keep rendering in the UI beside the status
	// badge — nothing gates on them.
	builderID := ctx.AttestationBuilderID
	issuer := ctx.AttestationIssuer
	sourceRepo := ctx.AttestationSourceRepo
	transparencyLog := ctx.AttestationTransparencyLog
	if !provenanceVerified(ctx.ProvenanceStatus) {
		builderID, issuer, sourceRepo, transparencyLog = "", "", "", ""
	}
	if len(cond.RequireBuilderID) > 0 {
		if !containsAnySubstring(builderID, cond.RequireBuilderID) {
			return false
		}
	}
	if len(cond.RequireBuilderIssuer) > 0 {
		if !containsAnySubstring(issuer, cond.RequireBuilderIssuer) {
			return false
		}
	}
	if len(cond.RequireSourceRepo) > 0 {
		if !containsAnySubstring(sourceRepo, cond.RequireSourceRepo) {
			return false
		}
	}
	if cond.RequireTransparencyLog != nil {
		hasTLog := transparencyLog != ""
		if *cond.RequireTransparencyLog != hasTLog {
			return false
		}
	}
	if cond.ForbidCacheStale != nil && *cond.ForbidCacheStale {
		if ctx.AttestationCacheStale {
			return false
		}
	}

	// Check typosquatting condition
	if cond.IsSuspectedTyposquat != nil {
		if *cond.IsSuspectedTyposquat != ctx.IsSuspectedTyposquat {
			return false
		}
	}

	// Check known malicious condition
	if cond.IsKnownMalicious != nil {
		if *cond.IsKnownMalicious != ctx.IsKnownMalicious {
			return false
		}
	}

	// Check trust score conditions.
	//
	// An unknown score (ctx.TrustScore == nil) matches NEITHER bound:
	// a rule that asks about the trust score cannot be satisfied by a
	// coordinate that has no trust score. Orgs that want a missing
	// signal to refuse the request opt into that explicitly through
	// SignalsUnavailable, not through a laundered zero.
	if cond.TrustScoreMin != nil {
		if ctx.TrustScore == nil || *ctx.TrustScore < *cond.TrustScoreMin {
			return false
		}
	}
	if cond.TrustScoreMax != nil {
		if ctx.TrustScore == nil || *ctx.TrustScore > *cond.TrustScoreMax {
			return false
		}
	}

	// Check reserved namespaces (dependency confusion protection)
	if len(cond.ReservedNamespaces) > 0 {
		if !matchesReservedNamespaceIn(ctx.RepositoryFormat, ctx.PackageName, cond.ReservedNamespaces, ctx.DockerHub) {
			return false
		}
	}

	// Check install-script conditions.
	if cond.HasInstallScript != nil {
		if *cond.HasInstallScript != ctx.HasInstallScript {
			return false
		}
	}
	if cond.InstallScriptFetchesRemote != nil {
		if *cond.InstallScriptFetchesRemote != ctx.InstallScriptFetchesRemote {
			return false
		}
	}
	if cond.ImportTimeExecution != nil {
		if *cond.ImportTimeExecution != ctx.ImportTimeExecution {
			return false
		}
	}
	if cond.MaliciousIOC != nil {
		if *cond.MaliciousIOC != ctx.MaliciousIOC {
			return false
		}
	}
	if cond.BuildRsExecutes != nil {
		if *cond.BuildRsExecutes != ctx.BuildRsExecutes {
			return false
		}
	}

	// Check publisher-changed condition.
	if cond.PublisherChanged != nil {
		if *cond.PublisherChanged != ctx.PublisherChanged {
			return false
		}
	}

	// Check version anomaly. Two-part condition:
	//   - VersionAnomaly bool: coarse match against ctx.VersionAnomaly (or
	//     equivalently ctx.VersionAnomalyFlags non-empty).
	//   - VersionAnomalyKinds []string: narrow match requiring at least one
	//     overlap between the listed flags and ctx.VersionAnomalyFlags.
	// Both can be set on the same policy; matching requires BOTH to pass.
	if cond.VersionAnomaly != nil {
		hasAny := ctx.VersionAnomaly || len(ctx.VersionAnomalyFlags) > 0
		if *cond.VersionAnomaly != hasAny {
			return false
		}
	}
	if len(cond.VersionAnomalyKinds) > 0 {
		if !hasAnyIntersection(cond.VersionAnomalyKinds, ctx.VersionAnomalyFlags) {
			return false
		}
	}

	// Check hidden-Unicode condition.
	// HasHiddenUnicode nil → wildcard (any). When set, both the bool must
	// agree AND (if HiddenUnicodeKinds is populated) at least one of the
	// policy's requested kinds must appear in the context's detected-kinds
	// set. Intersection semantics mirror PR 3's versionAnomalyKinds pattern.
	if cond.HasHiddenUnicode != nil {
		if *cond.HasHiddenUnicode != ctx.HasHiddenUnicode {
			return false
		}
	}
	if len(cond.HiddenUnicodeKinds) > 0 {
		if !hasAnyKindIntersection(cond.HiddenUnicodeKinds, ctx.HiddenUnicodeKinds) {
			return false
		}
	}

	// Check publish-velocity anomaly. The orchestrator hydrates
	// ctx.PublishVelocity24h with the live count of trailing-24h publishes
	// from any overlapping publisher; the evaluator applies the policy-chosen
	// threshold (or the default when nil). Pre-threshold counts are not
	// meaningful in isolation — a threshold-only policy stays inert because
	// PublishVelocityAnomaly is the gate.
	if cond.PublishVelocityAnomaly != nil {
		threshold := DefaultPublishVelocityThreshold24h
		if cond.PublishVelocityThreshold24h != nil && *cond.PublishVelocityThreshold24h > 0 {
			threshold = *cond.PublishVelocityThreshold24h
		}
		isAnomalous := ctx.PublishVelocity24h > threshold
		if *cond.PublishVelocityAnomaly != isAnomalous {
			return false
		}
	}

	// Socket-gap Wave 1: license-taxonomy, deprecation, shrinkwrap,
	// manifest-confusion conditions. All are simple bool gates over
	// fields the risk projection (and/or scan providers) populate
	// onto the EvaluationContext.
	if cond.LicenseCopyleft != nil {
		if *cond.LicenseCopyleft != hasLicenseTag(ctx.LicenseTags, "license.copyleft") {
			return false
		}
	}
	if cond.LicenseNonPermissive != nil {
		if *cond.LicenseNonPermissive != hasLicenseTag(ctx.LicenseTags, "license.non_permissive") {
			return false
		}
	}
	if cond.LicenseExceptionPresent != nil {
		if *cond.LicenseExceptionPresent != hasLicenseTag(ctx.LicenseTags, "license.exception_present") {
			return false
		}
	}
	if cond.LicenseAmbiguousClassifier != nil {
		if *cond.LicenseAmbiguousClassifier != hasLicenseTag(ctx.LicenseTags, "license.ambiguous_classifier") {
			return false
		}
	}
	if cond.LicenseUnidentified != nil {
		if *cond.LicenseUnidentified != hasLicenseTag(ctx.LicenseTags, "license.unidentified") {
			return false
		}
	}
	if cond.DeprecatedByMaintainer != nil {
		if *cond.DeprecatedByMaintainer != ctx.DeprecatedByMaintainer {
			return false
		}
	}
	if cond.ShrinkwrapPresent != nil {
		if *cond.ShrinkwrapPresent != ctx.ShrinkwrapPresent {
			return false
		}
	}
	if cond.ManifestConfusion != nil {
		if *cond.ManifestConfusion != ctx.ManifestConfusion {
			return false
		}
	}
	// Wave 2 — manifest hygiene.
	if cond.GitDependency != nil {
		if *cond.GitDependency != ctx.GitDependency {
			return false
		}
	}
	if cond.HTTPTarballDependency != nil {
		if *cond.HTTPTarballDependency != ctx.HTTPTarballDependency {
			return false
		}
	}
	// Non-registry sources.
	if cond.NonRegistrySource != nil {
		if *cond.NonRegistrySource != ctx.NonRegistrySource {
			return false
		}
	}
	if cond.NonRegistrySourceUnpinned != nil {
		if *cond.NonRegistrySourceUnpinned != (ctx.NonRegistrySource && ctx.NonRegistrySourceUnpinned) {
			return false
		}
	}
	if hasMeaningfulValues(cond.NonRegistryOriginNotIn) {
		if !ctx.NonRegistrySource || nonRegistryOriginAllowed(cond.NonRegistryOriginNotIn, ctx.NonRegistryOrigin) {
			return false
		}
	}
	if cond.WildcardDependencyRange != nil {
		if *cond.WildcardDependencyRange != ctx.WildcardDependencyRange {
			return false
		}
	}
	if cond.BadDependencySemver != nil {
		if *cond.BadDependencySemver != ctx.BadDependencySemver {
			return false
		}
	}
	// Wave 3 — source-code scanner conditions. Simple bool gates;
	// providers in internal/intelligence/provider_codesmell.go set
	// them on the ArtifactScanSection and the risk projection
	// (plus adapters.go) carries them here.
	if cond.UsesEval != nil {
		if *cond.UsesEval != ctx.UsesEval {
			return false
		}
	}
	if cond.NetworkAccess != nil {
		if *cond.NetworkAccess != ctx.NetworkAccess {
			return false
		}
	}
	if cond.ShellAccess != nil {
		if *cond.ShellAccess != ctx.ShellAccess {
			return false
		}
	}
	if cond.FilesystemAccess != nil {
		if *cond.FilesystemAccess != ctx.FilesystemAccess {
			return false
		}
	}
	if cond.EnvVarAccess != nil {
		if *cond.EnvVarAccess != ctx.EnvVarAccess {
			return false
		}
	}
	if cond.NativeBinaryPresent != nil {
		if *cond.NativeBinaryPresent != ctx.NativeBinaryPresent {
			return false
		}
	}
	if cond.HighEntropyStrings != nil {
		if *cond.HighEntropyStrings != ctx.HighEntropyStrings {
			return false
		}
	}
	if cond.URLStrings != nil {
		if *cond.URLStrings != ctx.URLStrings {
			return false
		}
	}
	if cond.MinifiedCode != nil {
		if *cond.MinifiedCode != ctx.MinifiedCode {
			return false
		}
	}
	// Wave 4 — two artifact-map signals + three feature-flagged RTT
	// signals. Each compares the context bool against the policy bool;
	// when the provider is gated off the context stays false and the
	// condition stays inert.
	if cond.TrivialPackage != nil {
		if *cond.TrivialPackage != ctx.TrivialPackage {
			return false
		}
	}
	if cond.TooManyFiles != nil {
		if *cond.TooManyFiles != ctx.TooManyFiles {
			return false
		}
	}
	if cond.NonExistentAuthor != nil {
		if *cond.NonExistentAuthor != ctx.NonExistentAuthor {
			return false
		}
	}
	if cond.FirstTimeCollaborator != nil {
		// Pointer-aware tri-state match. ctx is also *bool now: a rule
		// with FirstTimeCollaborator=&true matches only when the
		// context is &true (confirmed first-time uploader); &false
		// matches only confirmed-not-first-time. Unknown context (nil)
		// never matches a literal-bool rule — authors who want to fire
		// on unknown express that as a separate rule (FirstTimeCollaborator
		// pointer left nil + a future explicit "unknown" matcher when
		// the DSL grows one).
		if ctx.FirstTimeCollaborator == nil {
			return false
		}
		if *cond.FirstTimeCollaborator != *ctx.FirstTimeCollaborator {
			return false
		}
	}
	if cond.SuspiciousRepoStars != nil {
		if *cond.SuspiciousRepoStars != ctx.SuspiciousRepoStars {
			return false
		}
	}

	// MaintainerAccountAgeDaysMax: numeric threshold. Fires when the
	// youngest maintainer/publisher account on the version is at most
	// the configured number of days old. Convention: 0 = no age signal
	// available (provider disabled or upstream unreachable); the guard
	// is `<= 0` and fails open so a transport blip cannot silently block
	// traffic. KNOWN LIMITATION (B10): a real day-0 account also reads
	// as 0 and thus fails open — see the MaintainerAccountAgeDays field
	// doc for the deferred -1-sentinel migration.
	if cond.MaintainerAccountAgeDaysMax != nil {
		if ctx.MaintainerAccountAgeDays <= 0 {
			return false
		}
		if ctx.MaintainerAccountAgeDays > *cond.MaintainerAccountAgeDaysMax {
			return false
		}
	}

	// AI artifact conditions. Each mirrors the boolean ctx field that
	// the projection populates from the AI artifact providers'
	// ArtifactScanSection output. nil-on-Conditions means "any".
	if cond.DangerousPickle != nil && *cond.DangerousPickle != ctx.DangerousPickle {
		return false
	}
	if cond.UnsafeSerializationFormat != nil && *cond.UnsafeSerializationFormat != ctx.UnsafeSerializationFormat {
		return false
	}
	if cond.ModelCardInjection != nil && *cond.ModelCardInjection != ctx.ModelCardInjection {
		return false
	}
	if cond.AgentToolDangerousCapability != nil && *cond.AgentToolDangerousCapability != ctx.AgentToolDangerousCapability {
		return false
	}
	if cond.MCPServerDeclared != nil && *cond.MCPServerDeclared != ctx.MCPServerDeclared {
		return false
	}
	if cond.PromptTemplateInjection != nil && *cond.PromptTemplateInjection != ctx.PromptTemplateInjection {
		return false
	}

	return matchesImageConditions(ctx, cond)
}

// hasLicenseTag is a small helper for the Wave-1 License* conditions.
func hasLicenseTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}

// hasAnyKindIntersection reports whether the policy-requested kind slice
// shares any member with the signals slice — case-insensitive match with
// whitespace tolerance. Used for Conditions.HiddenUnicodeKinds (PR 8) and
// mirrors the pattern PR 3 uses for versionAnomalyKinds.
func hasAnyKindIntersection(policyKinds, ctxKinds []string) bool {
	if len(policyKinds) == 0 || len(ctxKinds) == 0 {
		return false
	}
	want := make(map[string]struct{}, len(policyKinds))
	for _, k := range policyKinds {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" {
			continue
		}
		want[k] = struct{}{}
	}
	for _, k := range ctxKinds {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" {
			continue
		}
		if _, ok := want[k]; ok {
			return true
		}
	}
	return false
}

// Helper functions

func matchesPattern(value, pattern string) bool {
	// Simple wildcard matching: * matches everything
	if pattern == "*" {
		return true
	}
	// Exact match (case-insensitive)
	return strings.EqualFold(value, pattern)
}

// matchesPackageName is matchesPattern for the NAME leg of an
// identifier, by the registry's identity rule (PackageNameKey) on BOTH
// sides: PEP 503 on PyPI, case on NuGet/Composer/Swift/CocoaPods, case and
// `-`/`_` on Cargo, `library/` and the host on Docker Hub, `!`
// escaping on Go, the directory form on Maven, `%2f` on npm.
//
// Why it has to exist. The proxy checks a download under its resolver's
// name, so a block authored as `foo_bar` (pip), `my_crate` (cargo),
// `nginx` (docker) or `org/apache/logging/log4j/log4j-core` (maven)
// matched nothing, forever, with no error at save time and no signal at
// evaluation time: a silent no-op block rule, the worst failure this
// product has.
//
// Why it is direction-aware. A restrictive rule (block, quarantine,
// monitor) keeps the case-insensitive match it always had, plus the
// identity folds: matching a case variant of a Go module or npm package is
// an over-block, which fails safe, and narrowing it would turn existing
// blocks into allows. A permissive rule (an exception or an allow,
// permissive=true) must never reach a DIFFERENT package, so on the
// case-sensitive registries (npm, Maven, Go, RubyGems) it matches only the
// identity: an exception for github.com/foo/x does not clear
// github.com/Foo/x, nor one for JSONStream the separate jsonstream.
// RubyGems, npm, Maven and Go never fold `-`/`_`. Likewise Docker's
// `nginx` = `library/nginx` holds only on Docker Hub (dockerHub): on
// ghcr.io or quay.io they are two images, so a permissive rule folds them
// only when the context says the upstream is Docker Hub, while a
// restrictive one always does.
//
// An empty format folds nothing beyond case, i.e. the old behaviour. That
// is the state `chainsaw policy simulate` is in whenever the corpus row
// has no registered repository — see the sigRepositoryFormat coverage
// gap in internal/server/policy_simulate.go.
//
// The repo leg keeps plain matchesPattern: repository names are
// chainsaw's own, not the registry's.
func matchesPackageName(format, value, pattern string, permissive, dockerHub bool) bool {
	if pattern == "*" {
		return true
	}
	hub := dockerHub || !permissive
	v, p := PackageNameKey(format, value, hub), PackageNameKey(format, pattern, hub)
	if v == p {
		return true
	}
	if permissive && caseSensitiveRegistry(format) {
		return false
	}
	return strings.EqualFold(v, p) || strings.EqualFold(value, pattern)
}

func matchesVersion(format, version, constraint string, permissive bool) bool {
	// "*" is the identifier wildcard, NOT a semver constraint. It has to
	// short-circuit here to stay consistent with matchesPattern (which
	// handles repo/name wildcards the same way): a rule targeting
	// {repo:*, name:*, version:*} means "every version", full stop.
	//
	// Without this branch the wildcard fell through to the semver
	// constraint path, where Masterminds/semver deliberately refuses to
	// match a PRE-RELEASE version against a constraint that carries no
	// pre-release of its own. That silently excluded every pre-release
	// coordinate — including the `<pkg>@0.0.1-security` shape npm itself
	// publishes for taken-down malware — from org-wide block rules such
	// as the seeded "Block known malware" demo policy. Enforcement gap,
	// not a matching nicety: see
	// internal/server/exception_bypass_e2e_test.go.
	if strings.TrimSpace(constraint) == "*" {
		return true
	}

	legacy, legacyParsed := legacyVersionMatch(version, constraint)

	// The ecosystem's own ordering first, when the root binary registered
	// one (version_compare.go): PEP 440, Maven, NuGet, deb, rpm and apk
	// versions are mostly not semver, and the legacy path compared them
	// by string equality, so `<2.15.0` never matched maven `2.0-beta9`.
	// A constraint the comparator cannot decide keeps the legacy path, and
	// is counted and logged.
	//
	// The comparator may widen what a rule matches, never narrow it in the
	// direction that fails open. A restrictive rule (block, quarantine,
	// monitor, listing hide) matches when EITHER ordering says so, so no
	// existing rule covers fewer versions than it did under Masterminds. A
	// permissive rule (allow) must match under BOTH whenever Masterminds
	// can parse the pair, so no allow covers a version it did not before;
	// where Masterminds cannot parse the version it fell back to string
	// equality, and the comparator decides.
	if eco, cmp := versionComparatorFor(format); cmp != nil {
		ok, err := matchWithComparator(cmp, version, constraint)
		if err == nil {
			if permissive {
				return ok && (legacy || !legacyParsed)
			}
			return ok || legacy
		}
		if !errors.Is(err, errSemverRangeSyntax) {
			reportVersionUnparseable(eco, version, constraint, err)
		}
	}
	return legacy
}

// legacyVersionMatch is the matcher before per-ecosystem comparators:
// a Masterminds semver constraint check, else case-insensitive equality.
// parsed reports whether Masterminds parsed both sides.
func legacyVersionMatch(version, constraint string) (match, parsed bool) {
	v, err := semver.NewVersion(version)
	if err != nil {
		return strings.EqualFold(version, constraint), false
	}
	c, err := semver.NewConstraint(constraint)
	if err != nil {
		return strings.EqualFold(version, constraint), false
	}
	return c.Check(v), true
}

// matchesEcosystemList returns true when format equals any entry in
// allowed (case-insensitive). Both sides are trimmed and lowercased
// before comparison so YAML/JSON variations ("npm", " NPM ", "NPM")
// converge. Empty allowed slice never matches — callers gate on
// len(allowed)>0 before invoking.
func matchesEcosystemList(format string, allowed []string) bool {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		return false
	}
	for _, eco := range allowed {
		if strings.EqualFold(strings.TrimSpace(eco), format) {
			return true
		}
	}
	return false
}

// containsAnySubstring returns true when haystack contains any of the
// needle substrings. Used by attestation matchers (RequireBuilderID,
// RequireBuilderIssuer, RequireSourceRepo) which match against subjects
// like "https://github.com/foo/bar/.github/workflows/release.yml@…" by
// substring rather than exact equality, so policies survive workflow
// path renames and ref/tag suffixes.
// provenanceVerified reports whether a provenance status string means the
// attestation was cryptographically verified. The wire value is
// core/provenance.StatusVerified ("verified"); this package cannot import
// core/provenance because core/provenance imports core/policy, so the
// literal is duplicated here and pinned by
// TestProvenanceVerifiedMatchesProvenancePackage.
//
// Trimmed and case-folded to agree with internal/server/policy_simulate.go,
// which hydrates the same column with strings.EqualFold — a preview that
// disagreed with enforcement on casing would report a block the proxy does
// not deliver.
func provenanceVerified(status string) bool {
	return strings.EqualFold(strings.TrimSpace(status), "verified")
}

func containsAnySubstring(haystack string, needles []string) bool {
	if haystack == "" {
		return false
	}
	for _, n := range needles {
		if n == "" {
			continue
		}
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func contains(list []string, value string) bool {
	value = strings.TrimSpace(value)
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), value) {
			return true
		}
	}
	return false
}

func matchesLicenseCondition(policyLicenses []string, resolved string) bool {
	resolved = strings.TrimSpace(resolved)
	if resolved == "" {
		return false
	}
	if contains(policyLicenses, resolved) {
		return true
	}
	for _, token := range spdxExpressionTokens(resolved) {
		if contains(policyLicenses, token) {
			return true
		}
	}
	return false
}

func spdxExpressionTokens(expr string) []string {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	replacer := strings.NewReplacer("(", " ", ")", " ")
	fields := strings.Fields(replacer.Replace(expr))
	seen := make(map[string]struct{}, len(fields))
	tokens := make([]string, 0, len(fields))
	skipNext := false
	for _, field := range fields {
		field = strings.TrimSpace(field)
		upper := strings.ToUpper(field)
		switch upper {
		case "", "AND", "OR":
			continue
		case "WITH":
			skipNext = true
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if _, ok := seen[upper]; ok {
			continue
		}
		seen[upper] = struct{}{}
		tokens = append(tokens, field)
	}
	return tokens
}

func hasAnyIntersection(list1, list2 []string) bool {
	for _, item1 := range list1 {
		for _, item2 := range list2 {
			if strings.EqualFold(strings.TrimSpace(item1), strings.TrimSpace(item2)) {
				return true
			}
		}
	}
	return false
}

func matchesCountryList(country string, patterns []string) bool {
	country = strings.TrimSpace(country)
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		if isUnrestrictedScopeValue(pattern) {
			return true
		}
		if strings.EqualFold(pattern, country) {
			return true
		}
	}
	return false
}

func matchesIPList(ip string, patterns []string) bool {
	for _, pattern := range patterns {
		if isUnrestrictedScopeValue(pattern) {
			return true
		}
	}
	parsedIP, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	parsedIP = parsedIP.Unmap()

	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		if isUnrestrictedScopeValue(pattern) {
			return true
		}
		// Check if pattern is CIDR
		if strings.Contains(pattern, "/") {
			prefix, err := netip.ParsePrefix(pattern)
			if err != nil {
				continue
			}
			if prefix.Masked().Contains(parsedIP) {
				return true
			}
		} else {
			// Exact IP match
			patternIP, err := netip.ParseAddr(pattern)
			if err == nil && patternIP.Unmap() == parsedIP {
				return true
			}
		}
	}
	return false
}

func isUnrestrictedScopeValue(value string) bool {
	value = strings.TrimSpace(value)
	return value == "*" || strings.EqualFold(value, "all")
}

// matchesReservedNamespaceIn is matchesReservedNamespace on the name as
// requested, then on both sides in the registry's identity spelling
// (PackageNameKey), so a namespace written `my_corp_*` (cargo),
// `docker.io/acme/*`, `com/acme/*` (maven) or `github.com/!acme/*` (go)
// reserves what it names. The second pass only adds spellings of the same
// requested package, so it can never reach a different one: Docker's
// `library/` fold applies only when dockerHub says the upstream is Hub.
func matchesReservedNamespaceIn(format, packageName string, patterns []string, dockerHub bool) bool {
	if matchesReservedNamespace(packageName, patterns) {
		return true
	}
	keys := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if p = strings.TrimSpace(p); p != "" {
			keys = append(keys, PackageNameKey(format, p, dockerHub))
		}
	}
	return matchesReservedNamespace(PackageNameKey(format, packageName, dockerHub), keys)
}

func matchesReservedNamespace(packageName string, patterns []string) bool {
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		// Wildcard suffix: "@scope/*", "prefix-*", "com.company.*"
		if strings.HasSuffix(pattern, "*") {
			prefix := strings.TrimSuffix(pattern, "*")
			if strings.HasPrefix(strings.ToLower(packageName), strings.ToLower(prefix)) {
				return true
			}
			continue
		}
		// Scope-only: "@scope/"
		if strings.HasSuffix(pattern, "/") && strings.HasPrefix(pattern, "@") {
			if strings.HasPrefix(strings.ToLower(packageName), strings.ToLower(pattern)) {
				return true
			}
			continue
		}
		// Trailing dot for Maven-style groupIds: "com.company."
		if strings.HasSuffix(pattern, ".") {
			if strings.HasPrefix(strings.ToLower(packageName), strings.ToLower(pattern)) {
				return true
			}
			continue
		}
		// Glob pattern.
		if matched, _ := path.Match(strings.ToLower(pattern), strings.ToLower(packageName)); matched {
			return true
		}
		// Exact match fallback.
		if strings.EqualFold(packageName, pattern) {
			return true
		}
	}
	return false
}

func buildReason(policy Policy) string {
	if policy.Mode == ModeBlock {
		return "blocked by policy: " + policy.ID
	}
	if policy.Mode == ModeMonitor {
		return "monitored by policy: " + policy.ID
	}
	if policy.Mode == ModeQuarantine {
		return "quarantined by policy: " + policy.ID
	}
	return "allowed by policy: " + policy.ID
}

// blockAfterGraceReason renders the reason string for a resolved
// ModeBlockAfterGrace policy. resolvedAs is the user-visible bucket the
// evaluator chose ("block" when enforcing, "monitor" when inside the
// grace window). Kept distinct from buildReason so the grace verdict is
// greppable in audit / telemetry without overloading the plain-block
// reason.
func blockAfterGraceReason(policy Policy, resolvedAs string) string {
	switch resolvedAs {
	case "monitor":
		return "within grace window by policy: " + policy.ID
	default:
		return "blocked after grace by policy: " + policy.ID
	}
}

// nonRegistryOriginAllowed: loc matches one of the allow-list patterns.
func nonRegistryOriginAllowed(patterns []string, loc string) bool {
	for _, p := range patterns {
		if origin.MatchLocation(strings.TrimSpace(p), loc) {
			return true
		}
	}
	return false
}
