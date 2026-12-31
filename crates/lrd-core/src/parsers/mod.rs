pub mod cargo_lock;
pub mod go_sum;
pub mod npm_lock;
pub mod pnpm_lock;
pub mod poetry_lock;
pub mod uv_lock;

use crate::error::LrdError;
use crate::model::{
    normalize_sri_string, parse_sri_tokens, Ecosystem, HashConflict, LockfileGraph, NodeKey,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

/// Maximum accepted npm/pnpm package name length (npm registry hard limit).
pub const MAX_NPM_PACKAGE_NAME_BYTES: usize = 214;
/// Maximum accepted general package/module name length across non-npm ecosystems.
pub const MAX_PACKAGE_NAME_BYTES: usize = 512;
/// Maximum accepted package version string length.
pub const MAX_VERSION_BYTES: usize = 256;
/// Maximum accepted environment-marker or peer-context string length.
pub const MAX_MARKER_BYTES: usize = 1024;
/// Maximum accepted source URL, file name, or lockfile key path length.
pub const MAX_URL_OR_PATH_BYTES: usize = 4096;
/// Maximum total dependency edges materialized for a single lockfile graph.
pub const MAX_GRAPH_EDGES: usize = 250_000;

/// Fail closed if a parsed lockfile field exceeds its byte budget.
pub(crate) fn check_field_len(
    ecosystem: Ecosystem,
    field: &str,
    value: &str,
    max_bytes: usize,
) -> Result<(), LrdError> {
    if value.len() > max_bytes {
        return Err(LrdError::Parse {
            ecosystem,
            message: format!(
                "{field} length ({} bytes) exceeds maximum allowed {max_bytes} bytes",
                value.len()
            ),
        });
    }
    Ok(())
}

/// Fail closed if cumulative materialized dependency edges exceed [`MAX_GRAPH_EDGES`].
pub(crate) fn charge_edge_budget(
    ecosystem: Ecosystem,
    total_edges: &mut usize,
    add: usize,
) -> Result<(), LrdError> {
    let next = total_edges.saturating_add(add);
    if next > MAX_GRAPH_EDGES {
        return Err(LrdError::Parse {
            ecosystem,
            message: format!(
                "lockfile dependency edge count exceeds maximum budget of {MAX_GRAPH_EDGES}"
            ),
        });
    }
    *total_edges = next;
    Ok(())
}

/// Tracks normalized SRI integrity values observed across multiple entries of the same package
/// version, detecting cross-entry conflicts while tolerating compatible multi-algorithm SRI
/// extensions (e.g. `sha512-A` alongside `sha512-A sha1-B`) and emitting ONE shared
/// [`HashConflict`] carrying exact full-set membership.
#[derive(Default)]
pub(crate) struct SriConflictTracker {
    by_alg: HashMap<String, String>,
    common_algs: Option<HashSet<String>>,
    has_conflict: bool,
    distinct_seen: HashSet<String>,
}

impl SriConflictTracker {
    pub(crate) fn record(&mut self, raw: &str) {
        let norm = normalize_sri_string(raw);
        if !self.distinct_seen.insert(norm) {
            return;
        }
        if self.has_conflict {
            return;
        }
        let tokens = parse_sri_tokens(raw);
        let mut entry_algs: HashSet<String> = HashSet::with_capacity(tokens.len());
        for (alg, digest) in tokens {
            entry_algs.insert(alg.clone());
            match self.by_alg.get(&alg) {
                Some(prev) if prev != digest => {
                    self.has_conflict = true;
                    return;
                }
                None => {
                    self.by_alg.insert(alg, digest.to_string());
                }
                _ => {}
            }
        }
        match &mut self.common_algs {
            None => self.common_algs = Some(entry_algs),
            Some(common) => {
                common.retain(|a| entry_algs.contains(a));
                if common.is_empty() {
                    self.has_conflict = true;
                }
            }
        }
    }

    pub(crate) fn into_conflict(self, artifact_key: &str) -> Option<HashConflict> {
        if !self.has_conflict || self.distinct_seen.len() < 2 {
            return None;
        }
        let mut sorted: Vec<String> = self.distinct_seen.into_iter().collect();
        sorted.sort_unstable();
        Some(HashConflict::from_sorted_unique(artifact_key, &sorted))
    }
}

/// Per-parse string interner sharing `Arc<str>` across graph edges without repeated heap clones.
#[derive(Default)]
pub(crate) struct StringInterner {
    strings: HashSet<Arc<str>>,
}

impl StringInterner {
    pub(crate) fn intern(&mut self, s: &str) -> Arc<str> {
        if let Some(existing) = self.strings.get(s) {
            return Arc::clone(existing);
        }
        let arc: Arc<str> = Arc::from(s);
        self.strings.insert(Arc::clone(&arc));
        arc
    }

    pub(crate) fn intern_opt(&mut self, s: Option<&str>) -> Option<Arc<str>> {
        s.map(|v| self.intern(v))
    }
}

/// Locked packages indexed for dependency-selector resolution. The first package (in lockfile
/// order) with a name and an optional version and/or canonical source key is found by hash
/// lookup, so resolving many references to a name shared by many packages stays linear.
#[derive(Default)]
pub(crate) struct SelectorIndex {
    by_name: HashMap<String, Vec<Arc<NodeKey>>>,
    by_version: HashMap<(String, String), Arc<NodeKey>>,
    by_source: HashMap<(String, String), Arc<NodeKey>>,
    by_both: HashMap<(String, String, String), Arc<NodeKey>>,
}

impl SelectorIndex {
    /// Record `key` as a package called `name` (the name dependency references use).
    pub(crate) fn insert(&mut self, name: &str, key: &Arc<NodeKey>) {
        self.by_name
            .entry(name.to_string())
            .or_default()
            .push(Arc::clone(key));
        self.by_version
            .entry((name.to_string(), key.version.clone()))
            .or_insert_with(|| Arc::clone(key));
        self.by_source
            .entry((name.to_string(), key.source_key.clone()))
            .or_insert_with(|| Arc::clone(key));
        self.by_both
            .entry((
                name.to_string(),
                key.version.clone(),
                key.source_key.clone(),
            ))
            .or_insert_with(|| Arc::clone(key));
    }

    /// Every package called `name`, in lockfile order.
    pub(crate) fn candidates(&self, name: &str) -> Option<&[Arc<NodeKey>]> {
        self.by_name.get(name).map(Vec::as_slice)
    }

    /// The first package called `name` matching the given version and source key.
    pub(crate) fn first_match(
        &self,
        name: &str,
        version: Option<&str>,
        source_key: Option<&str>,
    ) -> Option<&Arc<NodeKey>> {
        let n = name.to_string();
        match (version, source_key) {
            (Some(v), Some(s)) => self.by_both.get(&(n, v.to_string(), s.to_string())),
            (Some(v), None) => self.by_version.get(&(n, v.to_string())),
            (None, Some(s)) => self.by_source.get(&(n, s.to_string())),
            (None, None) => self.by_name.get(&n).and_then(|c| c.first()),
        }
    }
}

/// Maximum accepted lockfile size (32 MiB) to guard against memory exhaustion.
pub const MAX_LOCKFILE_BYTES: usize = 32 * 1024 * 1024;

/// Detect lockfile ecosystem from filename and fail-closed content sniffing.
pub fn detect_ecosystem(path: &Path, content: &str) -> Result<Ecosystem, LrdError> {
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower == "cargo.lock" || lower.ends_with("-cargo.lock") || lower.ends_with(".cargo.lock")
        {
            return Ok(Ecosystem::Cargo);
        }
        if lower == "uv.lock" || lower.ends_with("-uv.lock") || lower.ends_with(".uv.lock") {
            return Ok(Ecosystem::Uv);
        }
        if lower == "poetry.lock"
            || lower.ends_with("-poetry.lock")
            || lower.ends_with(".poetry.lock")
        {
            return Ok(Ecosystem::Poetry);
        }
        if lower == "pnpm-lock.yaml"
            || lower == "pnpm-lock.yml"
            || lower.ends_with("pnpm-lock.yaml")
            || lower.ends_with("pnpm-lock.yml")
        {
            return Ok(Ecosystem::Pnpm);
        }
        if lower == "package-lock.json"
            || lower == "npm-shrinkwrap.json"
            || lower.ends_with("-package-lock.json")
            || lower.ends_with(".package-lock.json")
            || lower.ends_with("-npm-shrinkwrap.json")
            || lower.ends_with(".npm-shrinkwrap.json")
        {
            return Ok(Ecosystem::Npm);
        }
        if lower == "go.sum" || lower.ends_with("-go.sum") || lower.ends_with(".go.sum") {
            return Ok(Ecosystem::GoSum);
        }
    }

    // Sniff at most 4 KiB, cut back to a char boundary so a multibyte char is never split.
    let mut end = content.len().min(4096);
    while !content.is_char_boundary(end) {
        end -= 1;
    }
    let head = &content[..end];
    let trimmed = head.trim_start();

    if trimmed.starts_with('{')
        && head.contains("\"lockfileVersion\"")
        && (head.contains("\"packages\"") || head.contains("\"dependencies\""))
    {
        return Ok(Ecosystem::Npm);
    }

    if head.contains("lockfileVersion:") {
        return Ok(Ecosystem::Pnpm);
    }

    // Poetry markers appearing in the first 4 KiB are checked before Cargo.
    if head.contains("@generated by Poetry")
        || head.contains("python-versions =")
        || (head.contains("files = [") && (head.contains("{file =") || head.contains("{ file =")))
        || (head.contains("[metadata]")
            && (head.contains("lock-version =") || head.contains("content-hash =")))
    {
        return Ok(Ecosystem::Poetry);
    }

    if head.contains("[[package]]") {
        if head.contains("wheels =")
            || head.contains("sdist =")
            || head.contains("source = {")
            || head.contains("requires-python")
        {
            return Ok(Ecosystem::Uv);
        }
        // Require positive Cargo evidence before choosing Cargo; ambiguous TOML fails closed.
        let before_pkg = head.split("[[package]]").next().unwrap_or("");
        let has_cargo_version = before_pkg
            .lines()
            .any(|l| matches!(l.trim(), "version = 3" | "version = 4"));
        if head.contains("@generated by Cargo")
            || head.contains("checksum =")
            || head.contains("source = \"registry+")
            || head.contains("source = \"sparse+")
            || head.contains("source = \"git+")
            || has_cargo_version
        {
            return Ok(Ecosystem::Cargo);
        }
        return Err(LrdError::UnsupportedFormat {
            path: path.display().to_string(),
        });
    }

    if head.lines().any(|l| {
        let parts: Vec<&str> = l.split_whitespace().collect();
        parts.len() == 3 && parts[2].starts_with("h1:")
    }) {
        return Ok(Ecosystem::GoSum);
    }

    Err(LrdError::UnsupportedFormat {
        path: path.display().to_string(),
    })
}

/// Parse a lockfile string into a unified `LockfileGraph`.
pub fn parse_lockfile(
    ecosystem: Ecosystem,
    content: &str,
    go_mod_content: Option<&str>,
) -> Result<LockfileGraph, LrdError> {
    if content.len() > MAX_LOCKFILE_BYTES {
        return Err(LrdError::InputTooLarge {
            limit: MAX_LOCKFILE_BYTES,
            actual: content.len(),
        });
    }
    match ecosystem {
        Ecosystem::Cargo => cargo_lock::parse(content),
        Ecosystem::Uv => uv_lock::parse(content),
        Ecosystem::Poetry => poetry_lock::parse(content),
        Ecosystem::Pnpm => pnpm_lock::parse(content),
        Ecosystem::Npm => npm_lock::parse(content),
        Ecosystem::GoSum => {
            let ctx = go_mod_content.map(go_sum::GoModContext::parse);
            go_sum::parse(content, ctx.as_ref())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_prefix_never_splits_a_multibyte_char() {
        for pad in 4090..4100 {
            let mut content = "x".repeat(pad);
            content.push_str("\u{e9}\u{1F600} more text\n");
            // Must return a controlled result, never panic.
            let _ = detect_ecosystem(Path::new("lockfile.txt"), &content);
        }
        let mut pnpm = String::from("lockfileVersion: '9.0'\n#");
        pnpm.push_str(&"x".repeat(4095 - pnpm.len()));
        pnpm.push('\u{e9}');
        assert_eq!(
            detect_ecosystem(Path::new("lock.txt"), &pnpm).unwrap(),
            Ecosystem::Pnpm
        );
    }

    #[test]
    fn large_poetry_and_cargo_noncanonical_detection_and_ambiguous_toml_fail_closed() {
        // >4 KiB poetry.lock with [metadata] far past 4 KiB under a non-canonical filename.
        let mut big_poetry = String::from("# This file is automatically @generated by Poetry 2.0.0 and should not be changed by hand.\n\n");
        for i in 0..60 {
            big_poetry.push_str(&format!(
                "[[package]]\nname = \"pkg-{i:03}\"\nversion = \"1.0.0\"\ndescription = \"demo\"\noptional = false\npython-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = [\n    {{file = \"pkg_{i:03}-1.0.0-py3-none-any.whl\", hash = \"sha256:{i:064x}\"}},\n]\n\n"
            ));
        }
        big_poetry.push_str("[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"abcd\"\n");
        assert!(big_poetry.len() > 8192);
        assert_eq!(
            detect_ecosystem(Path::new("new.lock"), &big_poetry).unwrap(),
            Ecosystem::Poetry
        );
        // Forcing Poetry content through the Cargo parser must fail closed.
        assert!(parse_lockfile(Ecosystem::Cargo, &big_poetry, None).is_err());

        // >4 KiB Cargo.lock under a non-canonical filename.
        let mut big_cargo = String::from("version = 4\n\n");
        for i in 0..60 {
            big_cargo.push_str(&format!(
                "[[package]]\nname = \"crate-{i:03}\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{i:064x}\"\n\n"
            ));
        }
        assert!(big_cargo.len() > 4096);
        assert_eq!(
            detect_ecosystem(Path::new("snapshot.lock"), &big_cargo).unwrap(),
            Ecosystem::Cargo
        );

        // Ambiguous TOML without positive Cargo/Poetry/uv markers must return UnsupportedFormat.
        let ambiguous = "[[package]]\nname = \"mystery\"\nversion = \"1.0.0\"\n";
        assert!(matches!(
            detect_ecosystem(Path::new("unknown.lock"), ambiguous),
            Err(LrdError::UnsupportedFormat { .. })
        ));

        // JSON package-lock.json under non-canonical name.
        let npm = r#"{"name": "app", "lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#;
        assert_eq!(
            detect_ecosystem(Path::new("snapshot.json"), npm).unwrap(),
            Ecosystem::Npm
        );
    }
}
