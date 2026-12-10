# Ecosystems and coverage

Chainsaw has three surfaces with three different reaches. Conflating them is
the easiest way to over- or under-state what it does, so they are listed apart.

## 1. The offline install guard — 5 package managers

`npm`, `pip`, `go`, `cargo`, `gem`. These are the managers the shell shim
intercepts, blocking at the install path with no account and no network. See
[the guard section of the README](../README.md#how-the-guard-works).

The shim also wraps `brew`. That wrapper is not offline: it reads
formulae.brew.sh to refuse disabled formulae and casks and unreviewed
third-party taps, and to warn on deprecated ones and on casks that skip their
checksum or run an installer. With `CHAINSAW_OFFLINE=1` it checks nothing and
says so.

## 2. Local manifest and lockfile parsing — `pr-scan`

Runs locally, no server:

| Ecosystem | Files |
|---|---|
| npm | `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `npm-shrinkwrap.json` |
| pip | `requirements*.txt` (matched by prefix, so `requirements-dev.txt` too), `Pipfile.lock`, `poetry.lock`, `uv.lock` |
| Go | `go.sum` |
| Cargo | `Cargo.lock` |
| RubyGems | `Gemfile.lock` |

The parser packages ([`depparser/`](../depparser), [`formats/`](../formats))
reach further — Maven `pom.xml`, Gradle (`build.gradle`, `build.gradle.kts`,
`gradle.lockfile`), NuGet `packages.lock.json`, Composer `composer.lock`, Swift
`Package.resolved`, CocoaPods `Podfile.lock`, Dart `pubspec.lock`, plus Conda,
Hex, Julia, SBT and C dependency formats. Those feed SBOM generation and
server-side scanning rather than the local `pr-scan` path.

## 3. The registry proxy and risk engine — 19 ecosystems

Coverage is **not uniform**, and pretending otherwise would be the dishonest
way to present this. Of the **58 policy conditions**, each ecosystem
supports a different subset — an upstream that publishes no maintainer metadata
cannot produce a maintainer signal.

| Ecosystem | Full | Partial | Not supported |
|---|---:|---:|---:|
| npm | 46 | 5 | 7 |
| PyPI | 47 | 5 | 6 |
| Maven | 21 | 17 | 20 |
| Cargo | 37 | 4 | 17 |
| Composer | 37 | 5 | 16 |
| RubyGems | 39 | 6 | 13 |
| NuGet | 26 | 13 | 19 |
| Go | 31 | 3 | 24 |
| Hugging Face | 22 | 3 | 33 |
| CocoaPods | 27 | 3 | 28 |
| Swift | 22 | 9 | 27 |
| Pub (Dart) | 20 | 12 | 26 |
| Docker / OCI | 17 | 4 | 37 |
| APT | 9 | 8 | 41 |
| Yum | 10 | 8 | 40 |
| DNF | 10 | 8 | 40 |
| Homebrew | 16 | 6 | 36 |
| apk | 1 | 9 | 48 |
| Helm | 2 | 9 | 47 |

**Partial** means the condition is wired but the underlying signal is
incomplete in practice — Swift licence-to-SPDX mapping, for example, or
OS-package provenance where the hash-chain walk is deferred.

**Homebrew is narrower than its row suggests.** The proxy sees only bottle
downloads from ghcr.io: `HOMEBREW_ARTIFACT_DOMAIN` rewrites no other URL, so
source builds, casks and third-party taps go straight to their upstream hosts.
The Homebrew API is JWS-signed and passed through unchanged. Those other paths
are covered on the device instead, by a `brew.env` deny-list compiled from org
policy, the `brew` guard shim and an installed-inventory upload. Formula
signals come from Homebrew's own OSV advisory feed (CVE, CVSS, EPSS, KEV),
the formula's SPDX licence, deprecated/disabled state, the signed bottle
digest, bottle attestations and install analytics. There is no malware feed,
no per-package publisher (so no maintainer or takeover signal), no typosquat
surface in curated homebrew-core, and no CVE source for casks.

**Helm is narrow by design.** Classic HTTP chart repositories (`index.yaml` +
`.tgz`) have no advisory or malware feed anywhere (OSV defines no Helm
ecosystem), so the vulnerability lanes are absent, never clean. What the proxy
enforces is identity: refused versions (quarantine, known malware, a
version-pinned block) are removed from the served `index.yaml`, every chart is
fetched only from the URL its upstream index declared and refused unless its
bytes match the index `digest`, and a download is judged by the normal policy
pipeline. Charts are never rendered. Helm charts pulled over OCI go through a
`docker` repository and are reported "not assessed", never clean.

This table is compiled into the binary
([`policy/proxy_matrix.go`](../policy/proxy_matrix.go)) rather than kept as
prose, and a drift test asserts it matches the published matrix
(`TestEcosystemsDocMatchesSupportMatrix` in `policy/proxy_matrix_test.go` reads
this file directly and recounts every cell; `TestSupportMatrixMatchesMarkdown`
does the same for the full per-condition matrix, which is kept in the private
monorepo and so skips here). The full matrix is queryable
at `GET /api/policies/support-matrix` (`chainsaw policy preflight` prints it),
the UI warns inline when you build a rule
on an unsupported condition, and at evaluation time a rule skipped for this
reason emits a `policy.rule.skipped` audit event — so an inert rule is visible
rather than silent.

## The 58 policy conditions

```
Scorecard                           HasHiddenUnicode                    EnvVarAccess
MalwareIndex                        PublishVelocityAnomaly              NativeBinaryPresent
EPSS                                LicenseCopyleft                     HighEntropyStrings
CVE                                 LicenseNonPermissive                URLStrings
PackageAge                          LicenseExceptionPresent             MinifiedCode
Cooldown                            LicenseAmbiguousClassifier          TrivialPackage
License                             LicenseUnidentified                 TooManyFiles
HasProvenance                       DeprecatedByMaintainer              NonExistentAuthor
Typosquat                           ShrinkwrapPresent                   FirstTimeCollaborator
CVSS                                ManifestConfusion                   SuspiciousRepoStars
ReservedNamespaces                  GitDependency                       DangerousPickle
HasInstallScript                    HTTPTarballDependency               UnsafeSerializationFormat
InstallScriptFetchesRemote          WildcardDependencyRange             ModelCardInjection
ImportTimeExecution                 BadDependencySemver                 AgentToolDangerousCapability
MaliciousIOC                        UsesEval                            MCPServerDeclared
BuildRsExecutes                     NetworkAccess                       PromptTemplateInjection
PublisherChanged                    ShellAccess                         MaintainerAccountAge
VersionAnomaly                      FilesystemAccess                    NonRegistrySource
CVEIDs                              FixAvailable                        EndOfLife
ImagePublish
```

`CVEIDs` and `FixAvailable` (the `cveIds` and `fixAvailable` conditions)
ride the CVE lane and are supported wherever the CVE column is. `EndOfLife`
(the `endOfLife` and `eolWithinDays` conditions) is declared ahead of its
matcher and is "not supported" on every row: the server refuses it on an
enabled policy, and a stored rule that sets it never matches.

`ImagePublish` (the `imageLabelsRequired` and `baseImageFrom` conditions) is
judged only when an image is pushed to a hosted docker repository, from what
the push stored; a pull never matches it, so docker is "partial" and every other
row "not supported".

`NonRegistrySource` (the `nonRegistrySource`, `nonRegistrySourceUnpinned` and
`nonRegistryOriginNotIn` conditions) is "not supported" on every row on
purpose: it describes where a lockfile or an install command takes a package
from — git, a URL tarball, an undeclared registry — and the proxy only ever
serves registry packages. The install guard and `chainsaw pr-scan` evaluate it.
