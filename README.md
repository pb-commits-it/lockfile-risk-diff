# lockfile-risk-diff

Audits the lockfile half of a pull request. It reads the base and head versions of
`Cargo.lock` (v3 and v4), `uv.lock` (v1), `poetry.lock` (v1 and v2), `pnpm-lock.yaml` (v6 and v9),
`package-lock.json` / `npm-shrinkwrap.json` (v2 and v3), or `go.sum` (+ `go.mod`), diffs them as
dependency graphs, and flags the changes reviewers most often miss: new install and build
hooks, checksums swapped in place, packages redirected to tarball URLs or git forks, plaintext
HTTP downgrades, dependency confusion switches, releases published hours ago, maintainer
takeovers, look-alike or non-ASCII names, and policy denylist violations. Where the lockfile
records the dependency graph (`Cargo.lock`, `uv.lock`, `poetry.lock`, `pnpm-lock.yaml`,
`package-lock.json`), each finding carries the shortest path from a root and bounded transitive
blast-radius impact (`affected_roots`, `dependent_packages`, `reachable_subtree`, `blast_score`),
and `lockfile-risk-diff explain` renders simple-path ASCII witness trees. `go.sum` records
checksums rather than the module graph, so Go findings only show an introduction path where
reachability is actually known.

It is a single offline Rust binary. Registry evidence comes from an air-gapped bundle or from
opt-in HTTPS lookups, and Go hashes can be checked against the signed Go checksum database.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-plate-dark.svg">
  <img alt="Architecture: six lockfile formats parsed into one graph diff, four detector groups covering fourteen rules, seven report formats" src="assets/architecture-plate.svg">
</picture>

## Why

A one-line manifest change can rewrite thousands of lockfile lines, and code hosts collapse
lockfile diffs by default. Advisory scanners (Dependabot, osv-scanner, cargo-audit, pip-audit)
look up *known* vulnerabilities, so a malicious release that is two hours old, a typosquat, or
an integrity hash edited by hand passes them by. Hosted tools that inspect package contents
exist, but they are closed services. lockfile-risk-diff runs locally, deterministically, and
without network access unless you ask for it.

## Measured results

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/results-plate-dark.svg">
  <img alt="Results: 29 of 29 replayed attack patterns blocked, 12 of 12 benign upgrades pass" src="assets/results-plate.svg">
</picture>

| Measurement | Result |
|---|---|
| Replayed attack patterns blocked at the default `--fail-on high` | **29/29** (npm 12, PyPI 9, crates.io 5, Go 3) |
| Benign control upgrades with any High or Critical finding | **0/12** |
| Attack patterns still blocked if reviewed 8 days late (fresh-publish signal expired) | **27/29** |
| Replay audit time, all 41 cases (median of 30 runs) | **13.5 ms** |
| 6,041-line pnpm v9 diff with a transitive URL-tarball injection, p50 / p95 | **37.6 ms** / 78.0 ms |
| 1,500-package Cargo.lock v4 diff + blast radius (11,516 lines), p50 / p95 | **50.3 ms** / 99.1 ms |
| 1,500-package package-lock.json v3 diff + blast radius (8,018 lines), p50 / p95 | **45.3 ms** / 95.6 ms |
| Screening 1,000 new npm names against 242 protected names, p50 | **7.5 ms** |
| Rejecting a 320 MiB gzip bomb (318 KiB compressed), p50 | **19.6 ms** |

Measured with `scripts/measure.sh` (release build, `replay --format json` and
`bench --iterations 30 --json`) on an 8-core x86_64 Linux CPU (`v0.2.0`). Raw output:
[`docs/bench/results.json`](docs/bench/results.json). The workloads are CPU-only and deterministic;
GPU not measured.

**What the replay suite is and is not.** Each case reconstructs a publicly reported attack
pattern (event-stream, ua-parser-js, coa, colors, the 2025 npm worm, crossenv, eslint-scope,
lottie-player, colourama, ctx, ultralytics, rustdecimal, faster_log, boltdb-go, plus v0.2.0
`package-lock.json`, `poetry.lock`, and non-ASCII Unicode cases) as a small base/head lockfile
pair plus registry evidence and in-memory archives with defanged payloads, and replays it at the
moment a reviewer would have seen the PR. The cases were written with knowledge of the detectors,
so 29/29 shows coverage of these patterns, not a blind detection rate. Two cases (colors, ctx)
rest on the fresh-publish signal alone; the late-review row shows what happens when it expires.
Run `lockfile-risk-diff replay` to see every case, its expected rules and what fired.

## Rules

| Rule | Default | Fires when |
|---|---|---|
| LRD-001 | Critical | A locked `(name, version)` keeps its version but its digest changes, or two digests conflict |
| LRD-002 | Critical | A package moves off its official HTTPS registry: tarball URL, git, custom registry, `go.mod` replace, local path (Medium); official-host tarball path/name/version mismatch or query/fragment spoofing (Critical); plaintext `http://` registry/tarball/artifact URL or HTTPS-to-HTTP downgrade (at least High, even for official or `trusted_registries` hosts; untrusted `http://` tarballs and mismatched tarballs stay Critical); dependency-confusion switch or name collision between any non-official/workspace package (`workspace`, `custom_registry`, `git`, `tarball_url`, `path`) in base or head and an official-registry package (High); a git dependency moving to another revision at the same version (High) |
| LRD-003 | High (Critical, Medium or Low in the cases listed) | A package archive adds or changes an install/build hook: npm lifecycle scripts, `binding.gyp`, `build.rs`, proc-macros, `setup.py` cmdclass, custom build backends, wheel `.pth` startup code, cgo, `//go:generate`, `init()` exec. Hooks are compared by content hash, per corresponding artifact (wheels are paired by file name without the version, i.e. build tag and full platform tags, falling back to the same abi/platform; artifacts are never merged, and an artifact without a counterpart has all its hooks treated as new). Payload indicators are download-and-run, encoded `eval`/`exec`, `.pth` imports and `os/exec` in `init()`. New hook: Critical with payload indicators, otherwise High; on a newly added package a clean `build.rs`, proc-macro or `//go:generate` is Low. Changed hook: Critical if it gains an indicator, otherwise High (lifecycle command, build backend, `.pth` line), Medium (`binding.gyp`, `setup.py`, `init()` exec; `build.rs`, proc-macro, cgo, `//go:generate` with existing indicators) or Low (`build.rs`, proc-macro, cgo, `//go:generate` without indicators). pnpm `requiresBuild` or npm `hasInstallScript` turning on is High, an unsafe archive (traversal, bomb, zip header tampering) is High, and an archive that cannot be fully inspected is Medium |
| LRD-004 | Critical | The locked digest disagrees with registry metadata or the signed Go checksum database |
| LRD-005 | High < 24 h, Medium < 7 d | The locked release was published inside the freshness window |
| LRD-006 | High | The maintainer set is completely replaced or undergoes a strict majority takeover, an unknown publisher releases, or the source repository owner shifts (including SCP `git@host:owner/repo` URLs), downgrades transport (`https://` to `http://`/`git://`), or becomes unparseable (High); co-maintainer expansion/50% rotation or removed `repository_url` metadata (Medium); publisher-only change without maintainer data (Low) |
| LRD-007 | High | The release is yanked/deprecated or lost the provenance its predecessor had |
| LRD-008 | High | A new registry package name contains any non-ASCII or control character or violates its registry ASCII name grammar (with `U+XXXX` witnesses), or closely resembles a popular package or existing repository dependency via scope confusion, delimiter collapse, confusable skeleton, token permutation (`env-cross` vs `cross-env`), affix combo-squat, or Damerau-Levenshtein edit distance |
| LRD-009 | Medium | A dependency moves to a lower version |
| LRD-010 | Medium | A patch or minor bump pulls in an unusual burst of new transitive packages |
| LRD-011 | Medium | An untagged Go pseudo-version or an unpinned git reference (including a pinned commit becoming unpinned) |
| LRD-012 | Medium; High for sdist-only | A remote package without a checksum, including a checksum deleted in place (Medium; `inBundle` npm entries inherit their hashed parent's integrity), or a binary-wheel to sdist-only downgrade (High, because it forces a build at install time) |
| LRD-013 | Critical | A locked package or source matches a `[[denylist]]` policy rule (permanently unwaivable and non-downgradable) |
| LRD-014 | High | A policy waiver governance check fails (`fail_on_expired_waiver` or `max_waiver_days`), or typosquat edit-distance screening exhausts its aggregate work budget (permanently non-suppressible and non-downgradable) |

**v0.2.0 behavior change — HTTPS-only registries:** every `http://` registry, tarball, or artifact
URL now carries a minimum severity of High `LRD-002`, even for official registry hosts or hosts
listed in `trusted_registries` (while untrusted `http://` tarball URLs, tarball name/version
mismatches, and in-place same-version switches to `git+http://` or untrusted `http://` custom
registries remain Critical `LRD-002`). Internal mirrors must serve over `https://` — `trusted_registries`
covers HTTPS custom registries as well as HTTPS npm/pnpm mirrors whose tarball URLs match canonical
package name and version paths (`/<pkg>/-/<leaf>-<version>.tgz`, pinned to any non-root path prefix
configured in the `trusted_registries` URL) — or carry an explicit, time-bounded `[[allowlist]]` waiver.

**Budget-exhaustion `LRD-014` handling:** when a pull request adds tens of thousands of brand-new
package names and exhausts the 5,000,000-unit Damerau-Levenshtein screening budget, all linear-time
checks (categorical non-ASCII/grammar rejection, scope confusion, delimiter collapse, confusable
skeletons, token permutations, and affix combo-squats) continue running on every remaining package,
and the audit emits a **High, non-suppressible, non-downgradable `LRD-014`** finding so incomplete
edit-distance screening fails closed under the default `--fail-on high`. Because `LRD-014` has no
waiver path, explicitly lowering `--fail-on` (for example `--fail-on critical` or `--fail-on none`)
is the intentional operator override for bulk initial imports of tens of thousands of new packages.
Note that `--fail-on critical` also stops failing the run on other High findings, so inspect the
full report offline first before overriding `--fail-on`.

Scores: a package scores the sum of its active finding weights (capped at 100); the PR scores
the highest package plus 10 for each other package with a High or Critical finding (capped at
100). With several lockfiles, the HTML and Markdown headers show that PR score computed over
the packages of all lockfiles (a package locked in two lockfiles counts once), and each
lockfile section shows its own lockfile score. Terminal, JSON and SARIF output keep per-lockfile
scores. Exit codes: `0` pass, `1` a finding met `--fail-on` (or `policy-check` failed), `2` usage,
parse, policy-validation, I/O or git error.

## Quick start

```sh
cargo build --release --locked
target/release/lockfile-risk-diff diff old/package-lock.json package-lock.json
target/release/lockfile-risk-diff git-diff --base origin/main --head HEAD --format markdown
target/release/lockfile-risk-diff git-diff --base origin/main --format sarif -o lockfile.sarif
target/release/lockfile-risk-diff git-diff --base origin/main --format cyclonedx -o delta.cdx.json
target/release/lockfile-risk-diff git-diff --base origin/main --format spdx -o delta.spdx.json
target/release/lockfile-risk-diff git-diff --base origin/main --format html -o lockfile-report.html
target/release/lockfile-risk-diff explain old/Cargo.lock Cargo.lock --package left-pad --max-paths 8
target/release/lockfile-risk-diff explain --rule LRD-014
target/release/lockfile-risk-diff policy-check --policy lockfile-risk-diff.toml --strict --as-of 2026-12-30T12:00:00Z
target/release/lockfile-risk-diff replay
```

`git-diff` finds every supported lockfile (`Cargo.lock`, `uv.lock`, `poetry.lock`,
`pnpm-lock.yaml`/`pnpm-lock.yml`, `package-lock.json`/`npm-shrinkwrap.json`, `go.sum`) that
changed between two commits and audits each. `go.sum` is paired with the `go.mod` beside it, and a
changed `go.mod` is audited even when `go.sum` did not change (the `go.sum` is read at both
commits), so a `replace` or `require` edit alone is not missed (switching a requirement between two
versions already in `go.sum` is reported as an update; every `require` change, including a
direct/indirect switch, is listed under "Go requirement changes" in the report). When a module
directory is renamed, the base files are read from the old path and the head files from the new
one.

Formats (7):
- `terminal` — ANSI-aware summary with compact blast-radius metrics (`blast: score/100, roots=R, dependents=D, subtree=S`).
- `json` — full structured `AuditReport` including `blast_radius`, `sbom_delta`, and `archive_coverage`.
- `markdown` — PR comment summary with HTML/table escaping and autolink suppression.
- `sarif` — SARIF 2.1.0 with relative POSIX URIs, 1-based lines, per-hop `codeFlows` carrying lockfile line numbers, deterministic `invocations`, `purl`, and `blastRadius`.
- `html` — self-contained single-file report with light/dark themes and strict hash-based CSP.
- `cyclonedx` — deterministic CycloneDX 1.5 JSON delta SBOM with RFC 4122-format version-5 `serialNumber`, qualified PURLs, collision-checked `bom-ref` IDs, removed packages excluded from active `components[]` (recorded in `annotations[]` and `metadata.properties[]`), and verified referential integrity.
- `spdx` — deterministic SPDX 2.3 JSON delta SBOM (`SPDX-2.3`, `CC0-1.0`, `filesAnalyzed: false`, `downloadLocation`, qualified PURLs, removed packages in `annotations[]`, verified `DESCRIBES`/`DEPENDS_ON` referential integrity).

### Explain witness trees

`lockfile-risk-diff explain [old] [new] [--package NAME] [--rule LRD-XXX] [--max-paths N] [--format terminal|json]`
inspects why findings fired using globally bounded, simple (cycle-free) ASCII witness trees with
dependency kinds, uv environment markers, pnpm peer contexts, blast-radius breakdowns, and rule
remediation. Omitting `<old> <new>` with `--rule <LRD-XXX>` prints the standalone catalog entry
for any of the 14 rules (`LRD-001`..`LRD-014`). Global caps (top 64 targets, 500,000 witness
visits, 65,536 parent-pointer arena entries per target, 64 max paths, 64 max depth, and 2 MiB
rendered byte cap) prevent exponential blowup on dense lattices and emit explicit truncation
notices when reached.

### Evidence modes & RegistryFamily keys

Lockfile formats share four canonical **registry families** (`RegistryFamily`):
- `npm` (`pnpm-lock.yaml`, `package-lock.json`, `npm-shrinkwrap.json`)
- `pypi` (`uv.lock`, `poetry.lock`)
- `cargo` (`Cargo.lock`)
- `go` (`go.sum` + `go.mod`)

Registry families govern policy `ecosystem` scoping, evidence bundle keys, PURL types, and the
built-in typosquat corpus.

- **Offline (default):** structural rules, typosquats, policy rules, and lockfile-only hook hints (`requiresBuild`, `hasInstallScript`). No network.
- **Bundle (`--bundle DIR`):** `DIR/metadata.json` maps canonical `"<registry_family>:<name>@<version>"`
  (`npm:`, `pypi:`, `cargo:`, `go:`; legacy `pnpm:`, `uv:`, and `poetry:` prefixes are normalized
  transparently on load, while conflicting duplicate canonical keys are rejected fail-closed) to
  registry metadata (`checksums`, `published_at`, `publisher`, `maintainers`,
  `repository_url`, `yanked`, `has_provenance`, `go_sumdb_proof`, `artifact_urls`) and
  optionally to archives under `DIR/archives/`. These plain keys describe official-registry
  packages. Packages from other origins only match keys qualified with their origin:
  `"<family>:<name>@<version>#registry:<url>"`, `"...#tarball:<url>"` or
  `"...#git:<url>#<rev>"`; official entries are never applied to them. Bundle files must be
  regular files inside the bundle directory (symlinks are refused; `metadata.json` is capped
  at 64 MiB, archives at 32 MiB). The archive of one artifact (e.g. one wheel) can be keyed
  `"<key>#artifact:<filename>"`; the plain key only serves the default artifact, never a
  different wheel. Inspection is planned per locked artifact and every locked artifact that
  is not inspected is reported by name. Coverage rule: whether the bundle holds an archive
  for a package version is decided from the bundle's inventory (any plain-key or
  `#artifact:` archive key for that version), not from which archives were fetched. If it
  holds at least one, each other locked artifact of that version it lacks is listed in one
  Medium LRD-003 "could not be fully inspected" finding. Locked artifacts beyond the eighth
  inspected archive are always listed in that finding, whatever the bundle holds. The
  plain-key archive counts as coverage of a locked artifact without an artifact-specific
  archive only when its digest matches that artifact's locked hash (or the package version
  locks a single artifact); otherwise it is still inspected, but the artifact is reported
  as not inspected. Metadata-only entries are a deliberate, supported mode: if the bundle
  holds no archive at all for a package version, that is a warning plus the coverage line,
  not a finding. Either way the report states the coverage in
  one line (`archive_coverage` in JSON: locked artifacts inspected and not inspected, and
  package versions without any archive), shown in terminal, Markdown and HTML output.
  Planning considers at most 4,096 locked artifacts per package version (the rest are counted
  as not inspected). Bundle directories are supported on Unix-like systems only; elsewhere
  `--bundle` is refused, because the identity of an opened file cannot be verified there.
  Useful in air-gapped CI and for reproducible audits.
- **Online (`--online`, `--fetch-archives`):** HTTPS lookups to the crates.io sparse index,
  PyPI, the npm registry and the Go checksum database. Only allowlisted registry hosts are
  contacted, archives are only fetched from registry-provided URLs (never from URLs in the
  lockfile), resolved addresses are checked inside the resolver (loopback, private, link-local,
  CGNAT, multicast, documentation, benchmarking, IETF protocol-assignment, 6to4-relay and
  other IANA special-purpose non-global ranges are refused, including NAT64, 6to4 and
  IPv4-mapped forms), redirects are re-validated hop by hop, and proxy environment variables
  are ignored.
  Only packages locked from the official registry are looked up; custom registries, git and
  tarball sources are never contacted or given official evidence. Archive inspection covers
  the artifacts the lockfile locks (PyPI files matched by filename or digest, up to eight per
  release) and Go module zips from the module proxy. Archives over the 32 MiB download limit or
  not served by the registry, locked artifacts beyond the eighth, and locked artifacts that
  are not among the release files are listed in one Medium LRD-003 "could not be fully
  inspected" finding per package.
  PyPI's JSON API carries no account or role data and its `author`/`maintainer` fields are
  free-form upload metadata, so online PyPI ownership is reported as unknown (no publisher,
  no maintainers) and LRD-006 cannot fire on credit changes.

Go checksum database proofs are verified against the pinned `sum.golang.org` key; other logs
must be trusted explicitly with `--sumdb-key` or the policy `sumdb_keys`. The JSON report's
`transparency.go_sumdb` section says, per module, whether the signed tree head and the RFC 6962
inclusion proof were verified. Online mode does not fetch tiles, so it reports
`inclusion_verified: false` and says so in a warning.

### Policy (TOML & JSON)

`lockfile-risk-diff.toml` or `lockfile-risk-diff.json` (passed with `--policy`, audited standalone
with `lockfile-risk-diff policy-check`):

```toml
fail_on = "high"
freshness_days = 7
max_waiver_days = 90
fail_on_expired_waiver = true
expiring_within_days = 14
warn_unused_allowlist = true
trusted_registries = ["npm.internal.example"]

[[denylist]]
package = "banned-pkg"
ecosystem = "npm"            # RegistryFamily: blocks both pnpm-lock.yaml and package-lock.json
reason = "banned by security policy"

[rules."LRD-009"]
severity = "high"

[[allowlist]]
package = "esbuild"
ecosystem = "npm"
rule = "LRD-003"
reason = "postinstall downloads the platform binary; reviewed"
expires = "2027-03-01T00:00:00Z"
```

Policy invariants:
- In CI `git-diff` runs, load `--policy` from the trusted base branch/ref (or a protected CI path
  outside the pull-request checkout) rather than from the PR head tree so an untrusted PR cannot
  weaken its own policy rules or waivers.
- Unknown fields, duplicate JSON keys (including `\uXXXX`-escaped duplicates), and duplicate or
  case-alias rule keys (`"LRD-009"` and `"lrd-009"`) are rejected fail-closed in both TOML and JSON.
- `[[denylist]]` (`LRD-013`) and governance (`LRD-014`) findings are permanently unwaivable,
  non-disableable, and non-downgradable. `trusted_registries` never exempts a package from a
  denylist rule.
- Default-Critical rules (`LRD-001`, `LRD-002`, `LRD-004`) reject both disabling and downgrading
  unless `allow_disable_critical = true` is explicitly set (and reported by `policy-check`). At
  runtime, `enabled = false` or a severity downgrade also refuses to drop or downgrade individual
  runtime `Critical` findings (such as payload-bearing `LRD-003`) unless `allow_disable_critical = true`.
- `ecosystem` scopes by canonical `RegistryFamily` (`npm`, `pypi`, `cargo`, `go`); optional
  `lockfile_format` narrows to one lockfile parser (`pnpm`, `npm`, `uv`, `poetry`, `cargo`, `go`).
- Every waiver needs a reason and an RFC 3339 UTC expiry; `max_waiver_days` is validated in
  `1..=3650` and `expiring_within_days` in `0..=3650` (`0` disables expiring-soon warnings).
  Suppressing a Critical finding requires `allow_critical = true`. Command-line flags win over the
  policy file. Python names use PEP 503 normalisation (`Foo_Bar` = `foo-bar`); Go, npm, and Cargo
  names match exactly including case.

## Safety of the tool itself

- Archives are inspected in memory only: 32 MiB compressed input, a 256 MiB decompressed stream
  cap behind the gzip decoder (concatenated members included), 2 MiB per retained manifest,
  65,536 entries. Path traversal, decompression bombs and zip header/CRC disagreement are High
  findings; archives too large to inspect fully are reported as Medium, not silently passed.
- Lockfile parsers fail closed:
  - pnpm YAML is validated event by event before materialisation (anchors/aliases rejected, single
    document only, max 2,000,000 events, max depth 64).
  - JSON (`package-lock.json` and JSON policies) passes a linear RFC 8259 pre-scanner enforcing
    max nesting depth 64, max 250,000 packages, and rejecting duplicate keys after `\uXXXX`
    decoding.
  - Format auto-detection requires positive markers per ecosystem so ambiguous TOML returns
    `UnsupportedFormat`, and `Cargo.lock` parsing rejects Poetry-shaped inputs.
- Diff memory stays proportional to the graph: version pairing switches to a linear matcher
  above 65,536 old x new candidates, introduction paths are stored as breadth-first-search
  predecessors and rebuilt only for changed packages (shown paths are capped at 64 hops with an
  explicit elision marker, and 256 characters per element), blast-radius traversal uses a
  deduplicated O(V + E) adjacency index with a 2,000,000-visit budget, `explain` enumerates simple
  paths over a compact 65,536-entry parent-pointer arena capped at 2 MiB rendered output, and the
  typosquat edit distance keeps three rolling rows. Per audit, fan-out traversal is capped at
  2,000,000 visits, introduction-path search at 4,000,000 edge examinations, and typosquat DL
  screening at 5,000,000 comparison units (exhausting the DL budget emits non-suppressible High
  `LRD-014` while continuing linear-time checks on all remaining packages).
- URLs are parsed strictly; official registries require `https://` and any URL whose real host
  cannot be determined is treated as non-official.
- Files named on the command line must be regular files and are size-checked before they are
  read: lockfiles and `go.mod` up to 32 MiB, policy and corpus files up to 1 MiB. They and
  bundle files are opened non-blocking where the platform's flag is known (Linux, Android,
  macOS, iOS and the BSDs); elsewhere the open runs on a helper thread and a file that does not
  open within 2 s is refused as not a regular file or not openable. The opened handle itself
  must be a regular file, so a FIFO or device is refused without stalling the run. Bundle
  containment is verified before and after opening, by path and by inode: the file must be a
  non-symlink regular file whose canonical path lies inside the bundle directory, and after
  opening the path is canonicalized again and must still resolve to the same place inside
  the bundle, with the opened handle being that file (same device and inode). Evidence
  bundles are refused on non-Unix targets, where file identity cannot be verified this way.
  Accepted residual risk: a concurrent local attacker with write access to the bundle
  directory (for example one who swaps files or parent directories between the checks and
  the read) is out of scope; keep bundle directories writable only by the user running the
  audit.
- `git-diff` never invokes a shell, validates refs with `--end-of-options`, and disables
  external diff drivers, text conversion, fsmonitor and hooks. It ignores inherited `GIT_*`
  variables, so `GIT_DIR` and similar cannot redirect it. It ignores replace refs, refuses
  every transport and disables lazy fetching, so a partial clone with missing objects fails
  (exit 2) instead of contacting a remote. Each git call has a timeout and bounded output. A
  lockfile that git cannot read is an error; it is never treated as empty.
- Terminal and `explain` output strip ANSI, C0/C1 and bidirectional control characters from
  package data. Markdown output escapes HTML and table syntax, and puts every URL-, `www.`- or
  e-mail-like word in a code span so GitHub cannot autolink it. The HTML report uses a hash-based
  Content-Security-Policy with no inline style attributes, escapes everything, renders URLs as
  text and never links them.
- `#![forbid(unsafe_code)]` in both crates.

## Limitations

- pnpm 9 lockfiles no longer record `requiresBuild`, so install scripts in v9 lockfiles are
  only visible with archive inspection (`--bundle` or `--online --fetch-archives`).
- Maintainer-shift detection needs maintainer data in the evidence; a publisher-only change is
  reported as Low because co-maintainers routinely publish.
- The protected-name lists are curated (753 names: 242 npm, 204 PyPI, 208 crates.io, 99 Go); add your own
  with `--corpus` or the policy `extra_corpus`.
- A brand-new Cargo path dependency cannot be told apart from a new workspace member in
  `Cargo.lock`, so it is not flagged.
- ZIP64 archives are reported as uninspectable (Medium).
- Fresh-publish findings are only as good as the evaluation time: use `--as-of` in CI to pin
  it to the PR's creation time.

## Local verification

CI is local by design:

```sh
scripts/verify.sh       # offline rustfmt; clippy -D warnings, tests and doc tests on Rust 1.85.0 and stable; release replay & bench smoke checks
scripts/security.sh     # gitleaks (history + tree), cargo-audit, cargo-deny (pinned, checksum-verified binaries)
(cd tools/ui && npm ci --include=dev)
node tools/ui/verify.mjs --report report.html --plate assets/results-plate.svg   # axe, overflow, 44 px controls, Lighthouse (served gzip-compressed from loopback)
CHROME_DIR=... NODE_DIR=... scripts/ui_container.sh out --report report.html   # the same inside ubuntu:24.04 with DejaVu as the only system font
scripts/measure.sh      # offline release build; regenerates docs/bench/results.json (fail-closed)
```

Plates are generated by `scripts/gen_plates.py docs/bench/results.json` (uses `fonttools[woff]`
when installed and falls back to a conservative stdlib metric estimator offline); generation fails
if any label keeps less than 8% horizontal headroom. The engineering write-up is in
[`docs/WRITEUP.md`](docs/WRITEUP.md).

## License

MIT. Bundled fonts (Instrument Serif, Inter Tight, and LRD Mono, a renamed Latin subset derived
from IBM Plex Mono) are under the SIL Open Font License 1.1; see
[`assets/fonts/OFL.txt`](assets/fonts/OFL.txt) and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
