# lockfile-risk-diff

Audits the lockfile half of a pull request. It reads the base and head versions of
`Cargo.lock`, `uv.lock`, `pnpm-lock.yaml` (v6 and v9) or `go.sum` (+ `go.mod`), diffs them as
dependency graphs, and flags the changes reviewers most often miss: new install and build
hooks, checksums swapped in place, packages redirected to tarball URLs or git forks, releases
published hours ago, maintainer changes and look-alike names. Where the lockfile records the
dependency graph (`Cargo.lock`, `uv.lock`, `pnpm-lock.yaml`), each finding carries the shortest
path from a root, so you can see which direct dependency pulled it in. `go.sum` records
checksums rather than the module graph, so Go findings only show an introduction path where
reachability is actually known.

It is a single offline Rust binary. Registry evidence comes from an air-gapped bundle or from
opt-in HTTPS lookups, and Go hashes can be checked against the signed Go checksum database.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-plate-dark.svg">
  <img alt="Architecture: four lockfile formats parsed into one graph diff, four detector groups, five report formats" src="assets/architecture-plate.svg">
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
  <img alt="Results: 25 of 25 replayed attack patterns blocked, 10 of 10 benign upgrades pass" src="assets/results-plate.svg">
</picture>

| Measurement | Result |
|---|---|
| Replayed attack patterns blocked at the default `--fail-on high` | **25/25** (npm 10, PyPI 7, crates.io 5, Go 3) |
| Benign control upgrades with any High or Critical finding | **0/10** |
| Attack patterns still blocked if reviewed 8 days late (fresh-publish signal expired) | **23/25** |
| Replay audit time, all 35 cases (median of 30 runs) | **10.8 ms** |
| 6,041-line pnpm v9 diff with a transitive URL-tarball injection, p50 / p95 | **18.3 ms** / 28.5 ms |
| Screening 1,000 new npm names against 242 protected names, p50 | **4.4 ms** |
| Rejecting a 320 MiB gzip bomb (318 KiB compressed), p50 | **18.4 ms** |

Measured with `scripts/measure.sh` (release build, `replay --format json` and
`bench --iterations 30 --json`) on an 8-core x86_64 Linux CPU (`v0.1.0`). Raw output:
[`docs/bench/results.json`](docs/bench/results.json). The workloads are CPU-only and deterministic;
GPU not measured.

**What the replay suite is and is not.** Each case reconstructs a publicly reported attack
pattern (event-stream, ua-parser-js, coa, colors, the 2025 npm worm, crossenv, eslint-scope,
lottie-player, colourama, ctx, ultralytics, rustdecimal, faster_log, boltdb-go and others) as a
small base/head lockfile pair plus registry evidence and in-memory archives with defanged
payloads, and replays it at the moment a reviewer would have seen the PR. The cases were
written with knowledge of the detectors, so 25/25 shows coverage of these patterns, not a
blind detection rate. Two cases (colors, ctx) rest on the fresh-publish signal alone; the
late-review row shows what happens when it expires. Run `lockfile-risk-diff replay` to see
every case, its expected rules and what fired.

## Rules

| Rule | Default | Fires when |
|---|---|---|
| LRD-001 | Critical | A locked `(name, version)` keeps its version but its digest changes, or two digests conflict |
| LRD-002 | Critical | A package moves off its official registry: tarball URL, git, custom registry, `go.mod` replace, local path (Medium); a git dependency moves to another revision at the same version (High) |
| LRD-003 | High (Critical, Medium or Low in the cases listed) | A package archive adds or changes an install/build hook: npm lifecycle scripts, `binding.gyp`, `build.rs`, proc-macros, `setup.py` cmdclass, custom build backends, wheel `.pth` startup code, cgo, `//go:generate`, `init()` exec. Hooks are compared by content hash, per corresponding artifact (wheels are paired by file name without the version, i.e. build tag and full platform tags, falling back to the same abi/platform; artifacts are never merged, and an artifact without a counterpart has all its hooks treated as new). Payload indicators are download-and-run, encoded `eval`/`exec`, `.pth` imports and `os/exec` in `init()`. New hook: Critical with payload indicators, otherwise High; on a newly added package a clean `build.rs`, proc-macro or `//go:generate` is Low. Changed hook: Critical if it gains an indicator, otherwise High (lifecycle command, build backend, `.pth` line), Medium (`binding.gyp`, `setup.py`, `init()` exec; `build.rs`, proc-macro, cgo, `//go:generate` with existing indicators) or Low (`build.rs`, proc-macro, cgo, `//go:generate` without indicators). pnpm `requiresBuild` turning on is High, an unsafe archive (traversal, bomb, zip header tampering) is High, and an archive that cannot be fully inspected is Medium |
| LRD-004 | Critical | The locked digest disagrees with registry metadata or the signed Go checksum database |
| LRD-005 | High < 24 h, Medium < 7 d | The locked release was published inside the freshness window |
| LRD-006 | High | The maintainer set or repository owner was replaced (publisher-only change: Low) |
| LRD-007 | High | The release is yanked/deprecated or lost the provenance its predecessor had |
| LRD-008 | High | A new name is a look-alike of a popular package or of a dependency already in the lockfile |
| LRD-009 | Medium | A dependency moves to a lower version |
| LRD-010 | Medium | A patch or minor bump pulls in an unusual burst of new transitive packages |
| LRD-011 | Medium | An untagged Go pseudo-version or an unpinned git reference (including a pinned commit becoming unpinned) |
| LRD-012 | Medium; High for sdist-only | A remote package without a checksum, including a checksum deleted in place (Medium), or a binary-wheel to sdist-only downgrade (High, because it forces a build at install time) |

Scores: a package scores the sum of its active finding weights (capped at 100); the PR scores
the highest package plus 10 for each other package with a High or Critical finding (capped at
100). With several lockfiles, the HTML and Markdown headers show that PR score computed over
the packages of all lockfiles (a package locked in two lockfiles counts once), and each
lockfile section shows its own lockfile score. Terminal, JSON and SARIF output keep per-lockfile
scores. Exit codes: `0` pass, `1` a finding met `--fail-on`, `2` usage, parse, I/O or git error.

## Quick start

```sh
cargo build --release --locked
target/release/lockfile-risk-diff diff old/pnpm-lock.yaml pnpm-lock.yaml
target/release/lockfile-risk-diff git-diff --base origin/main --head HEAD --format markdown
target/release/lockfile-risk-diff git-diff --base origin/main --format sarif -o lockfile.sarif
target/release/lockfile-risk-diff git-diff --base origin/main --format html -o lockfile-report.html
target/release/lockfile-risk-diff replay
```

`git-diff` finds every supported lockfile that changed between two commits and audits each.
`go.sum` is paired with the `go.mod` beside it, and a changed `go.mod` is audited even when
`go.sum` did not change (the `go.sum` is read at both commits), so a `replace` or `require`
edit alone is not missed (switching a requirement between two versions already in `go.sum`
is reported as an update; every `require` change, including a direct/indirect switch, is
listed under "Go requirement changes" in the report). When a module directory is renamed, the base files are read from
the old path and the head files from the new one. Formats: `terminal`, `json`, `markdown` (for PR comments),
`sarif` (2.1.0, relative URIs, 1-based lines) and `html` (a single self-contained file with
light and dark themes).

### Evidence modes

- **Offline (default):** structural rules, typosquats and lockfile-only hook hints. No network.
- **Bundle (`--bundle DIR`):** `DIR/metadata.json` maps `"<ecosystem>:<name>@<version>"` to
  registry metadata (`checksums`, `published_at`, `publisher`, `maintainers`,
  `repository_url`, `yanked`, `has_provenance`, `go_sumdb_proof`, `artifact_urls`) and
  optionally to archives under `DIR/archives/`. These plain keys describe official-registry
  packages. Packages from other origins only match keys qualified with their origin:
  `"<ecosystem>:<name>@<version>#registry:<url>"`, `"...#tarball:<url>"` or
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

### Policy

`lockfile-risk-diff.toml` (passed with `--policy`):

```toml
fail_on = "high"
freshness_days = 7
trusted_registries = ["npm.internal.example"]

[[allowlist]]
package = "esbuild"
rule = "LRD-003"
reason = "postinstall downloads the platform binary; reviewed"
expires = "2027-03-01T00:00:00Z"
```

Unknown keys are rejected. Every waiver needs a reason and an expiry; expired waivers stop
applying and produce a warning, and suppressing a Critical finding also requires
`allow_critical = true`. Command-line flags win over the policy file. `package` is matched
using each ecosystem's identity rules. Python names use PEP 503 normalisation
(`Foo_Bar` = `foo-bar`). Go module paths, npm names and Cargo crate names must match exactly,
including case, so a waiver for `example.com/Example/tool` does not cover
`example.com/example/tool`.

## Safety of the tool itself

- Archives are inspected in memory only: 32 MiB compressed input, a 256 MiB decompressed stream
  cap behind the gzip decoder (concatenated members included), 2 MiB per retained manifest,
  65,536 entries. Path traversal, decompression bombs and zip header/CRC disagreement are High
  findings; archives too large to inspect fully are reported as Medium, not silently passed.
- pnpm YAML is validated event by event before anything is materialised: anchors and aliases
  are rejected outright (so alias-expansion bombs cannot run), only a single document is
  accepted, and the event count (2,000,000) and nesting depth (64) are capped.
- Diff memory stays proportional to the graph: version pairing switches to a linear matcher
  above 65,536 old x new candidates, introduction paths are stored as breadth-first-search
  predecessors and rebuilt only for changed packages (shown paths are capped at 64 hops with an
  explicit elision marker, and 256 characters per element), and the typosquat edit distance
  keeps three rows, not a matrix. Per audit, fan-out traversal is capped at 2,000,000 node
  visits and edge examinations, the introduction-path search at 4,000,000 edge examinations
  and typosquat screening at 5,000,000 comparison units; reaching a cap stops that
  analysis and adds a warning.
- URLs are parsed strictly; a URL whose real host cannot be determined is treated as
  non-official.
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
- Terminal output strips ANSI, C0/C1 and bidirectional control characters from package data.
  Markdown output escapes HTML and table syntax, and puts every URL-, `www.`- or e-mail-like
  word in a code span so GitHub cannot autolink it. The HTML report uses a hash-based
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
scripts/verify.sh       # rustfmt; clippy -D warnings, tests and doc tests on Rust 1.85.0 and stable; release build
scripts/security.sh     # gitleaks (history + tree), cargo-audit, cargo-deny (pinned, checksum-verified binaries)
(cd tools/ui && npm ci --include=dev)
node tools/ui/verify.mjs --report report.html --plate assets/results-plate.svg   # axe, overflow, 44 px controls, Lighthouse (served gzip-compressed from loopback)
CHROME_DIR=... NODE_DIR=... scripts/ui_container.sh out --report report.html   # the same inside ubuntu:24.04 with DejaVu as the only system font
scripts/measure.sh      # regenerates docs/bench/results.json
```

Plates are generated by `scripts/gen_plates.py docs/bench/results.json` (needs
`fonttools[woff]==4.61.1`); generation fails if any label keeps less than 8% horizontal
headroom. The engineering write-up is in [`docs/WRITEUP.md`](docs/WRITEUP.md).

## License

MIT. Bundled fonts (Instrument Serif, Inter Tight, and LRD Mono, a renamed Latin subset derived
from IBM Plex Mono) are under the SIL Open Font License 1.1; see
[`assets/fonts/OFL.txt`](assets/fonts/OFL.txt) and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
