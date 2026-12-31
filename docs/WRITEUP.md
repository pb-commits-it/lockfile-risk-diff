# lockfile-risk-diff: engineering write-up

## The problem

Supply-chain attacks against package registries cluster into a few shapes, and almost all of
them surface in a pull request as a lockfile change that nobody reads:

1. **Fresh malicious releases.** A maintainer token is stolen and a patch release adds a
   `preinstall` script (ua-parser-js, coa, eslint-scope), or the payload sits in library code
   (ultralytics, colors). Advisory databases have nothing for hours or days.
2. **Transitive injection.** A new dependency appears several hops below a direct dependency
   (event-stream pulling in flatmap-stream).
3. **Lockfile tampering and transport/origin switches.** The lockfile itself is edited: an
   integrity hash swapped for an already-locked version, a resolution redirected to a tarball URL,
   plaintext `http://` host, or git fork, or a private/local dependency silently switching to a
   public registry package (dependency confusion), often with no manifest change at all.
4. **Look-alike and non-ASCII names.** `crossenv`, `env-cross`, `@babe1/core`, `colourama`,
   `rustdecimal`, `github.com/boltdb-go/bolt`, and Unicode bidi/invisible spoofs.

The signals that catch these are cheap if you have the base and head graphs side by side:
"this exact version's digest changed", "this package now comes from somewhere else", "this
archive now runs code at install time", "this was published two hours ago". lockfile-risk-diff
computes exactly those deltas.

## Design

### One graph model, six parsers, four registry families

Every lockfile format is parsed into a `LockfileGraph` of `PackageNode`s keyed by
`NodeKey = (ecosystem, canonical name, version, source key)`. Each lockfile `Ecosystem` maps to a
canonical `RegistryFamily` (`cargo`, `pypi` covering `uv` and `poetry`, `npm` covering `pnpm` and
`npm`, and `go`), which governs policy scoping, evidence bundle keys (with transparent legacy
prefix normalization and conflict rejection), PURL types, and typosquat corpora.

The source key (which includes the resolved git revision and whether it is pinned) keeps
multi-version packages (`syn` 1.x and 2.x, two commits of one git repository) from colliding, and
the canonical name applies PEP 503 normalisation for Python. A node is an *artifact* identity: what
the checksums describe. Resolution instances are kept on the edges: uv dependency references retain
their `version`, `source` and `marker` selectors so they resolve to the right one of several
same-name nodes (a selector that matches no node leaves the edge unresolved, with a parse warning),
and every pnpm edge records the peer-dependency context (`(react@18.2.0)`) of its owner and of its
target, so the path search and the fan-out count follow only the edges of the instance they
actually reached. Each node keeps its artifact digests keyed per artifact (`crate`, `tarball`,
`wheel:<file>`, `sdist:<file>`, `go:zip`, `go:mod`), so adding a platform wheel is not mistaken for
a hash swap.

Format detection is strictly fail-closed: filename matches come first, followed by 4 KiB
char-boundary-safe sniffing checking JSON (`package-lock.json`), YAML (`pnpm-lock.yaml`), Poetry
markers (before Cargo, using markers appearing near the start of the file), uv markers, positive
Cargo markers, and Go `h1:` lines. Ambiguous `[[package]]` TOML returns `UnsupportedFormat`.

Format details that matter for correctness:

- **Cargo.lock v3/v4:** the git and sparse crates.io indexes are the same origin; `git+...#<sha>`
  is pinned, a branch or tag is not. Moving a git dependency to another revision without a
  version change is an in-place source mutation (LRD-002, High); becoming unpinned is LRD-011.
  Poetry-shaped TOML (`[metadata]` with `content-hash`/`lock-version`, table-valued `dependencies`,
  non-table `[[package]]`) is rejected fail-closed.
- **uv.lock v1:** optional, dev and dependency-group tables are parsed as tables; only `virtual`
  sources, editable/directory sources at `.` and workspace members are roots; every official PyPI
  registry and artifact URL requires strict `https://`.
- **poetry.lock v1 and v2:** typed TOML deserialization supporting both v2 `files = [...]` and v1
  `[metadata.files]`, mapping `groups`/`category`/`optional`/`extras` to `DepKind`, rejecting
  unknown `[package.source] type` from defaulting to official PyPI, resolving multi-version marker
  nodes without collision, and attaching a synthetic `poetry-project` workspace root via iterative
  O(V + E) Tarjan's SCC so even pure dependency cycles remain 100% reachable.
- **pnpm-lock.yaml v6 and v9:** v9 splits `packages` (resolutions) from `snapshots` (edges,
  including nested peer suffixes like `a@1(b@2(c@3))`); both are joined without double counting,
  `npm:` and bare `alias: real@x` aliases resolve, official npm hosts require strict `https://`, and
  YAML events give exact line numbers while rejecting anchors, aliases, multi-document streams,
  depth > 64, and > 2,000,000 events before tree materialisation.
- **package-lock.json / npm-shrinkwrap.json v2 and v3:** pre-scanned by a zero-dependency linear
  RFC 8259 JSON guard enforcing nesting depth <= 64, max 250,000 packages, full `\uXXXX`/surrogate
  decoding, duplicate object-key rejection at every depth, and exact 1-based line capture; maps
  `dependencies`/`devDependencies`/`optionalDependencies`/`peerDependencies` (honoring
  `peerDependenciesMeta.*.optional`), `hasInstallScript` -> `requires_build`, npm aliases (`name`
  vs directory key), `inBundle`/`bundled` parent-integrity inheritance, and v2 legacy
  `dependencies` cross-check warnings. Official npm registries require strict `https://`; unknown
  `resolved` schemes never default to `OfficialRegistry`.
- **go.sum (+ go.mod):** keyed by `(module, version, is_go_mod)`; `replace` directives are parsed
  in all three syntaxes and diffed, so a new replace (including local paths) is an LRD-002 finding;
  `git-diff` audits a changed `go.mod` even when `go.sum` beside it is unchanged.

### Diff, blast radius, and witness trees

`diff_graphs` produces added, removed, updated (paired by closest major version), and
mutated-in-place nodes, including reclassifying workspace-to-official switches so dependency
confusion surfaces as `LRD-002`. A breadth-first search from roots stores predecessors and records
both per-hop labels and lockfile line numbers (feeding SARIF `codeFlows`), capping displayed paths
at 64 hops and 256 characters per element. A deduplicated O(V + E) adjacency index computes bounded
deterministic integer `BlastRadius` metrics (`affected_roots`, `dependent_packages`,
`reachable_subtree`, `min_depth`, `blast_score` in `0..=100`, `truncated`) per changed head node
under a 2,000,000-visit budget.

`lockfile-risk-diff explain` enumerates simple (cycle-free) root-to-target witness paths over a
compact parent-pointer arena (`MAX_WITNESS_ARENA_ENTRIES = 65,536` per target) and merges them into
sorted ASCII prefix trees with edge kinds, uv markers, and pnpm peer contexts, bounded globally by
64 targets, 500,000 visits, and 2 MiB rendered output (terminal or JSON).

### Policy engine (TOML & JSON)

`PolicyConfig::parse_auto` loads TOML or JSON policies with `#[serde(deny_unknown_fields)]`,
duplicate JSON key rejection via the RFC 8259 scanner, and a custom `RuleOverridesMap` visitor
rejecting duplicate or case-alias rule IDs in both formats. `[[denylist]]` (`LRD-013`) and waiver
governance (`LRD-014`) are permanently unwaivable and non-downgradable; `trusted_registries` never
exempts a package from a denylist rule; default-Critical rules (`LRD-001`, `LRD-002`, `LRD-004`)
and runtime Critical findings cannot be disabled or downgraded without explicit
`allow_disable_critical = true`; waiver horizons use checked bounded arithmetic (`1..=3650` /
`0..=3650`). `lockfile-risk-diff policy-check` validates policy files standalone and supports
`--strict` and `--as-of`.

### Archive inspection

Archives are never written to disk. Tarballs go through a multi-member gzip decoder wrapped in
a byte budget, so neither skipped tar entries nor a second gzip member escape the limit. Only
manifests are kept in memory; Rust and Go sources are scanned and dropped; everything else is
streamed past. Zip files cross-check every local header against the central directory and verify
CRC-32 and length after inflating. On a version bump both base and head archives are inspected and
only *new or changed* hooks are reported, matched by kind and installed location and compared by
content SHA-256.

### Look-alike and non-ASCII names

Screening splits into an unconditional O(name length) fast pass and a budgeted Damerau-Levenshtein
pass:
1. **Unconditional linear pass (outside the work budget):** categorical rejection of any non-ASCII
   or control character and any registry ASCII name-grammar violation (with exact `U+XXXX`
   witnesses), exact corpus lookup, bidirectional npm scope confusion and length-pruned scope
   similarity (`@babe1/core` -> `@babel/core`), delimiter collapse (`crossenv`), expanded
   confusable skeletons (fullwidth ASCII, Cyrillic, Greek, Latin-Extended, Armenian), delimiter
   token permutations (`env-cross` -> `cross-env`), and affix/combo-squats.
2. **Budgeted DL pass (5,000,000 units):** optimal-string-alignment Damerau-Levenshtein with three
   rolling rows and character-histogram L1 pruning. If the budget is exhausted, linear checks
   continue for all remaining packages and a non-suppressible High `LRD-014` finding is emitted so
   the run fails closed under the default `--fail-on high`.

### Standards export: CycloneDX 1.5, SPDX 2.3 & SARIF 2.1.0

`report/purl.rs` emits RFC-compliant Package URLs with percent-encoded versions (`%2B` for Go
`+incompatible` and PEP 440 local versions), purl-spec PyPI dot preservation
(`pkg:pypi/zope.interface@7.0`), non-registry source qualifiers (`repository_url`, `download_url`,
`vcs_url`), and `pkg:generic` with `local_path` for local path dependencies. CycloneDX 1.5
(`serialNumber` built as an RFC 4122-format version-5 deterministic UUID over SHA-256 bytes) and
SPDX 2.3 exporters sort deltas by the total 6-tuple `(lockfile_path, registry_family, name,
version, source_key, change)`, verify 128-bit IDs collision-free, keep removed packages strictly
out of active inventory (recording them in `annotations[]` / `metadata.properties[]`), and enforce
100% referential integrity across `dependencies[]` / `relationships[]`. SARIF 2.1.0 adds per-hop
`codeFlows` with lockfile line numbers and deterministic `invocations`.

### Registry evidence and the Go checksum database

Evidence providers share one trait: offline (none), bundle (a directory of JSON metadata and
archives keyed by `RegistryFamily`) and live HTTPS. Every official-registry classification requires
`https://`; plaintext `http://` URLs raise High `LRD-002` even for official or `trusted_registries`
hosts. Maintainer-shift checks (`LRD-006`) detect full replacement, strict majority takeover,
unknown publishers, co-maintainer expansion/rotation, SCP `git@host:owner/repo` owner shifts,
repository transport downgrades, unparseable new repository URLs, and dropped repository URLs. Go
proofs verify C2SP Ed25519 signed notes and RFC 6962 inclusion proofs against trusted verifier keys
only.

## The replay suite

`crates/lrd-core/src/replay.rs` holds 29 attack-pattern cases and 12 benign controls across all six
lockfile formats (`12` npm across pnpm + package-lock.json, `9` PyPI across uv + poetry.lock, `5`
crates.io, `3` Go; `12` benign controls). Pass rules: an attack case passes only if *every*
expected rule fires and the worst finding is High or above; a benign control passes if nothing
reaches High. All 12 benign controls produce zero findings. If every attack PR were reviewed 8 days
late, 27 of 29 remain blocked (the two exceptions, colors and ctx, carried only a fresh-publish
signal).

## Measurements

All numbers come from `scripts/measure.sh` (offline release build, fail-closed replay validation)
and are recorded with the release version (`v0.2.0`) and host CPU class (`8-core x86_64 Linux CPU`)
in `docs/bench/results.json`; the results plate is generated from that file, and `docs_parity.rs`
checks that `README.md`, `docs/WRITEUP.md`, `docs/bench/results.json`, and all four SVG plates
agree. The benchmark workloads cover the 41-case replay suite, a 6,041-line pnpm v9 diff (821
packages), 1,500-package layered Cargo.lock v4 (11,516 lines) and package-lock.json v3 (8,018
lines) diffs with blast radius and `explain` rendering, 1,000-name typosquat screening, and 320 MiB
gzip decompression-bomb rejection.

## Testing

- Unit tests cover all 6 parsers, RFC 8259 JSON guard, Tarjan SCC cycle-safe Poetry roots, URL
  parsing, archive limits and tampering, edit distance, categorical Unicode/grammar screening,
  signed-note and Merkle verification, SSRF address classes, TOML/JSON policy validation and guards,
  PURL/CycloneDX/SPDX/SARIF/Markdown/HTML/Terminal renderers, and bounded `explain` witness trees.
- Peak-memory allocation tests (`resource_budgets.rs`) verify bounded heap for version pairing,
  shortest paths, rolling-row edit distance, wide diamond blast radius, large typed npm/Poetry
  parsing, and 64-layer x 2-node diamond-lattice `explain` witness enumeration.
- A deterministic fixed-seed mutation/grammar fuzz suite (`malformed_lockfile_fuzz.rs`) runs 2,400
  mutated lockfiles across all 6 ecosystems plus 200 mutated TOML/JSON policies asserting zero
  panics, bounded rendered output, and strict ANSI/bidi terminal sanitization.
- Integration tests drive the binary across all commands (`diff`, `git-diff`, `explain`,
  `policy-check`, `replay`, `bench`), all 7 output formats, strict-tree hygiene
  (`LRD_STRICT_TREE=1`), and git isolation.
- `tools/ui/verify.mjs` validates HTML reports and SVG plates in headless Chrome: zero axe
  violations, no horizontal overflow at five viewports in both themes, 44 px controls, no console
  errors or network requests, bundled fonts loaded, and Lighthouse performance >= 0.95 with
  accessibility and best practices at 1.00.
