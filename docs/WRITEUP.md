# lockfile-risk-diff: engineering write-up

## The problem

Supply-chain attacks against package registries cluster into a few shapes, and almost all of
them surface in a pull request as a lockfile change that nobody reads:

1. **Fresh malicious releases.** A maintainer token is stolen and a patch release adds a
   `preinstall` script (ua-parser-js, coa, eslint-scope), or the payload sits in library code
   (ultralytics, colors). Advisory databases have nothing for hours or days.
2. **Transitive injection.** A new dependency appears several hops below a direct dependency
   (event-stream pulling in flatmap-stream).
3. **Lockfile tampering.** The lockfile itself is edited: an integrity hash swapped for an
   already-locked version, or a resolution redirected to a tarball URL or git fork, often with
   no manifest change at all.
4. **Look-alike names.** `crossenv`, `colourama`, `rustdecimal`, `github.com/boltdb-go/bolt`.

The signals that catch these are cheap if you have the base and head graphs side by side:
"this exact version's digest changed", "this package now comes from somewhere else", "this
archive now runs code at install time", "this was published two hours ago". lockfile-risk-diff
computes exactly those deltas.

## Design

### One graph model, four parsers

Every format is parsed into a `LockfileGraph` of `PackageNode`s keyed by
`NodeKey = (ecosystem, canonical name, version, source key)`. The source key (which includes
the resolved git revision and whether it is pinned) keeps multi-version packages (syn 1.x and
2.x, two commits of one git repository) from colliding, and the canonical name applies PEP 503
normalisation for Python. A node is an *artifact* identity: what the checksums describe.
Resolution instances are kept on the edges: uv dependency references retain their `version`,
`source` and `marker` selectors so they resolve to the right one of several same-name nodes
(a selector that matches no node leaves the edge unresolved, with a parse warning),
and every pnpm edge records the peer-dependency context (`(react@18.2.0)`) of its owner and of
its target, so the path search and the fan-out count follow only the edges of the instance
they actually reached (an instance with no edges of its own borrows none). Each node keeps its artifact
digests keyed per artifact (`crate`, `tarball`, `wheel:<file>`, `sdist:<file>`, `go:zip`,
`go:mod`), so adding a platform wheel is not mistaken for a hash swap.

Format details that matter for correctness:

- **Cargo.lock v3/v4:** the git and sparse crates.io indexes are the same origin; `git+...#<sha>`
  is pinned, a branch or tag is not. Moving a git dependency to another revision without a
  version change is an in-place source mutation (LRD-002, High); becoming unpinned is LRD-011. A source-less crate depended on by a registry crate can
  only be a local override and is classed as a path dependency.
- **uv.lock:** optional, dev and dependency-group tables are parsed as tables; only `virtual`
  sources, editable/directory sources at `.` and workspace members are roots; every artifact
  URL host is checked.
- **pnpm-lock.yaml v6 and v9:** v9 splits `packages` (resolutions) from `snapshots` (edges,
  including nested peer suffixes like `a@1(b@2(c@3))`); both are joined without double
  counting, `npm:` and bare `alias: real@x` aliases resolve, and YAML events give exact line
  numbers. Events are validated one at a time before they reach the tree builder: anchors,
  aliases, a second document, more than 64 nesting levels or 2,000,000 events reject the file
  before any of it is materialised.
- **go.sum (+ go.mod):** keyed by `(module, version, is_go_mod)`; `replace` directives are
  parsed in all three syntaxes and diffed, so a new replace (including local paths, which add
  no go.sum lines) is an LRD-002 finding; `git-diff` audits a changed `go.mod` even when the
  `go.sum` beside it is unchanged. go.sum is a checksum cache, not a resolved graph: it
  keeps hashes of obsolete and unselected versions and records no edges. Only the version a
  go.mod `require` selects (or the module replacement standing in for it) is treated as
  selected, only selected non-`// indirect` requirements are direct roots, and every other
  module has unknown reachability, reported as an empty introduction path.

### Diff

`diff_graphs` produces added, removed, updated (paired by closest major version, so a double
bump stays two updates) and mutated-in-place nodes. Same-version source variants with no head
counterpart are reported as removed. A mutation also covers a checksum deleted while its
artifact stays locked (evaluated by LRD-012); an artifact that simply leaves the set, such as a
dropped platform wheel, and a newly added wheel are not mutations of integrity. A breadth-first
search from the roots stores predecessors and gives each changed node its shortest
introduction path and depth; a node no root reaches gets an empty path instead of a
fabricated one; each path element is capped at 256 characters. The transitive fan-out of each
update feeds LRD-010; all fan-out traversals of one audit share a 2,000,000-unit budget (node
visits plus edge examinations), the path search has a 4,000,000-edge budget, and
typosquat screening a 5,000,000-unit budget (comparisons plus edit-distance cells). Reaching
any of these budgets stops that analysis with a warning. For Go, go.mod requirement changes are diffed too:
switching a module between two versions already in `go.sum` is an update (LRD-009 for a
downgrade), and newly required or dropped cached modules are additions or removals. Every requirement
change, including a direct/indirect switch, is also listed in the report as a Go requirement
change.

### Archive inspection

Archives are never written to disk. Tarballs go through a multi-member gzip decoder wrapped in
a byte budget, so neither skipped tar entries nor a second gzip member escape the limit. Only
manifests are kept in memory; Rust and Go sources are scanned and dropped; everything else is
streamed past. Zip files are parsed by a small reader that cross-checks every local header
against the central directory and verifies CRC-32 and length after inflating. That removes
the common parser-differential tricks used to hide files from scanners, such as an entry that
exists only in a local header or that disagrees with the central directory. npm and `.crate`
archives have their first path component dropped, which matches how npm and Cargo lay
packages out. This is still a scanner's view of an archive, not a reimplementation of each
installer. Entries over the size limits are skipped and reported as incomplete inspection
rather than assumed safe, ZIP64 is reported as uninspectable, and not every header flag an
installer might interpret is checked. On a version bump both the base and
head archives are inspected and only *new or changed* hooks are reported, so a package that
has always had a `postinstall` (esbuild) does not fire on every bump. Hooks are matched by kind
and installed location, with versioned archive prefixes (crate and sdist `name-version/`, Go
`module@version/`, wheel `dist-version.data/`) removed, and compared by a SHA-256 of their
content (the lifecycle command, the hook file, the `.pth` line, or all proc-macro sources
together). A changed hook without new payload indicators is reported at a kind-dependent
severity: a changed `build.rs` is Low (Medium if it already carried indicators), a changed
`setup.py` Medium, a changed lifecycle command High; the README's LRD-003 row has the full matrix.

### Look-alike names

Each new name is checked, in order, for npm scope confusion, delimiter collapse
(`crossenv`/`cross-env`), a confusable skeleton (`l0dash`, Cyrillic letters), affix and combo
squats (`python-requests`, `flatmap-stream`), and finally an edit-distance scan restricted to
candidates of similar length. The distance is Damerau-Levenshtein in its optimal string
alignment form with a row-minimum early exit, and candidates are pruned first by a
character-histogram bound (a substitution moves the histogram L1 distance by at most 2, an
insertion or deletion by 1, a transposition by 0). Known companion suffixes (`serde_json`,
`-derive`) never match. Targets are a curated list of popular names per ecosystem plus every
package already in the base lockfile.

### Registry evidence and the Go checksum database

Evidence providers share one trait: offline (none), bundle (a directory of JSON metadata and
archives) and live HTTPS. Every request carries the package's origin. Official-registry
metadata and archives are only used for packages locked from the official registry; a custom
registry, git or tarball package with the same name and version only uses evidence supplied
for that origin, so a mirror's different but legitimate artifact is never reported as a
checksum mismatch. When a package moves off the official registry, its new digests are
compared with the official release it replaced. Archive inspection targets the artifacts the
lockfile actually locks (each locked PyPI sdist or wheel, matched by filename or digest, up to
eight per release); live Go modules are fetched as module zips from the module proxy. An
archive over the download or read limit is a Medium "could not be fully inspected" finding. Go proofs are C2SP signed notes: the verifier key hash is
`SHA-256(name || "\n" || 0x01 || pubkey)[:4]`, the Ed25519 signature covers the note body
including its trailing newline, the body is split at the last blank line as in Go's `note`
package, and the lookup record is bound to the signed tree root with an RFC 6962 inclusion
proof (tested against an independently built tree for every size up to 17). A verifier key
inside a proof is never trusted on its own; only the pinned `sum.golang.org` key and keys
configured by the user are.

The live client resolves names itself and refuses non-public addresses inside the resolver,
so DNS rebinding between check and connect does not help; redirects are followed manually and
re-validated; only known registry hosts are contacted.

## The replay suite

`crates/lrd-core/src/replay.rs` holds 25 attack-pattern cases and 10 benign controls. Each case
is a base/head lockfile pair, registry metadata, archives built in memory with defanged
payloads (`*.invalid` hosts), and the replay time. Where a public account did not support a
signal the case does not expect it: for example, the ua-parser-js, eslint-scope and
lottie-player releases came from existing maintainers' credentials, so LRD-006 is not
expected there, and npm provenance did not exist in 2021. Four attack cases (and one benign
control using `git.example/...`) are pattern reconstructions with invented names (`example-*`,
`git.example/...`) so that no real package is implicated.

Pass rules: an attack case passes only if *every* expected rule fires and the worst finding is
High or above (so `--fail-on high` blocks it). A benign case passes if nothing reaches High.
All 10 benign controls produce no findings at all. Their bundles carry an archive for every
locked artifact they inspect, so archive coverage is complete; a bundle that held only some of
a release's locked files would raise a Medium LRD-003 "could not be fully inspected" finding.

Robustness: if every attack PR were reviewed 8 days late, 23 of 25 would still be blocked. The
two that would not (colors, ctx) carried no structural, archive or naming signal; the only
evidence was how new the release was. That is an honest limit of lockfile-level review.

## Measurements

All numbers come from `scripts/measure.sh` and are recorded with the release version and host
CPU class in `docs/bench/results.json`; the results plate is generated from that file, and a test checks that the README table and
the plate agree with it. The benchmark workloads are
synthetic but fixed: a 6,041-line pnpm v9 lockfile with 821 packages in a layered graph, 1,000
candidate names of which a third are adjacent-letter swaps of protected names, and a gzip
tarball declaring a 320 MiB entry of zeros.

## Testing

- Red-green per change: each hardening fix landed with a test that failed first.
- Unit tests cover parsers, URL parsing, archive limits and tampering, edit distance, the
  signed-note and Merkle code, SSRF address classes, policy validation and every renderer's
  escaping.
- Integration tests drive the binary for each format, `git-diff` on real temporary
  repositories (renames, deletions, paths with spaces, `go.mod`-only changes, module
  directory renames, an inherited `GIT_DIR`, a corrupted object store and a partial clone
  that must fail without fetching), oversized and non-regular input files, the replay suite,
  and the report formats with hostile package names. A Markdown test feeds hostile
  summaries and warnings through the renderer and checks that no URL, `www.` or e-mail
  autolink trigger survives outside code spans.
- `tools/ui/verify.mjs` loads HTML reports and plates in headless Chrome: zero axe violations,
  no horizontal overflow at five viewports in both themes, 44 px controls, no console errors
  or network requests, bundled fonts loaded, and Lighthouse performance >= 0.95 with
  accessibility and best practices at 1.00 (mobile and desktop, light and dark).
