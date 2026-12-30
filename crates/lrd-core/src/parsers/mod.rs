pub mod cargo_lock;
pub mod go_sum;
pub mod pnpm_lock;
pub mod uv_lock;

use crate::error::LrdError;
use crate::model::{Ecosystem, LockfileGraph, NodeKey};
use std::collections::HashMap;
use std::path::Path;

/// Locked packages indexed for dependency-selector resolution. The first package (in lockfile
/// order) with a name and an optional version and/or canonical source key is found by hash
/// lookup, so resolving many references to a name shared by many packages stays linear.
#[derive(Default)]
pub(crate) struct SelectorIndex {
    by_name: HashMap<String, Vec<NodeKey>>,
    by_version: HashMap<(String, String), NodeKey>,
    by_source: HashMap<(String, String), NodeKey>,
    by_both: HashMap<(String, String, String), NodeKey>,
}

impl SelectorIndex {
    /// Record `key` as a package called `name` (the name dependency references use).
    pub(crate) fn insert(&mut self, name: &str, key: &NodeKey) {
        self.by_name
            .entry(name.to_string())
            .or_default()
            .push(key.clone());
        self.by_version
            .entry((name.to_string(), key.version.clone()))
            .or_insert_with(|| key.clone());
        self.by_source
            .entry((name.to_string(), key.source_key.clone()))
            .or_insert_with(|| key.clone());
        self.by_both
            .entry((
                name.to_string(),
                key.version.clone(),
                key.source_key.clone(),
            ))
            .or_insert_with(|| key.clone());
    }

    /// Every package called `name`, in lockfile order.
    pub(crate) fn candidates(&self, name: &str) -> Option<&[NodeKey]> {
        self.by_name.get(name).map(Vec::as_slice)
    }

    /// The first package called `name` matching the given version and source key.
    pub(crate) fn first_match(
        &self,
        name: &str,
        version: Option<&str>,
        source_key: Option<&str>,
    ) -> Option<&NodeKey> {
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

/// Detect lockfile ecosystem from filename and fallback content sniffing.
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
        if lower == "pnpm-lock.yaml"
            || lower == "pnpm-lock.yml"
            || lower.ends_with("pnpm-lock.yaml")
            || lower.ends_with("pnpm-lock.yml")
        {
            return Ok(Ecosystem::Pnpm);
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
    if head.contains("lockfileVersion:") {
        return Ok(Ecosystem::Pnpm);
    }
    if head.contains("[[package]]") {
        if head.contains("wheels =")
            || head.contains("sdist =")
            || head.contains("source = {")
            || head.contains("requires-python")
        {
            return Ok(Ecosystem::Uv);
        }
        return Ok(Ecosystem::Cargo);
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
        Ecosystem::Pnpm => pnpm_lock::parse(content),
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
}
