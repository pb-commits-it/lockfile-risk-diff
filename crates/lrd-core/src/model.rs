use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

/// Maximum distinct sample hashes retained per conflicting artifact entry so conflict metadata
/// stays O(1) per node even when thousands of duplicate copies disagree.
pub const MAX_CONFLICT_SAMPLE_HASHES: usize = 8;

pub(crate) mod arc_bytes_serde {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(val: &Arc<[u8]>, s: S) -> Result<S::Ok, S::Error> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(val.as_ref());
        s.serialize_str(&b64)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<[u8]>, D::Error> {
        let b64 = String::deserialize(d)?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(serde::de::Error::custom)?;
        Ok(Arc::from(bytes))
    }
}

fn empty_arc_bytes() -> Arc<[u8]> {
    Arc::from(&[][..])
}

fn is_empty_arc_bytes(val: &Arc<[u8]>) -> bool {
    val.is_empty()
}

pub(crate) mod arc_str_slice_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(val: &Arc<[Arc<str>]>, s: S) -> Result<S::Ok, S::Error> {
        let slice: Vec<&str> = val.iter().map(Arc::as_ref).collect();
        slice.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<[Arc<str>]>, D::Error> {
        let v = Vec::<String>::deserialize(d)?;
        Ok(v.into_iter().map(Arc::from).collect())
    }
}

pub(crate) mod arc_str_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(val: &Arc<str>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(val)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<str>, D::Error> {
        let s = String::deserialize(d)?;
        Ok(Arc::from(s))
    }
}

pub(crate) mod opt_arc_str_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(val: &Option<Arc<str>>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => s.serialize_some(v.as_ref()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Arc<str>>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        Ok(opt.map(Arc::from))
    }
}

pub(crate) mod opt_arc_node_key_serde {
    use super::NodeKey;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(val: &Option<Arc<NodeKey>>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => s.serialize_some(v.as_ref()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Arc<NodeKey>>, D::Error> {
        let opt = Option::<NodeKey>::deserialize(d)?;
        Ok(opt.map(Arc::new))
    }
}

/// Canonical package registry family shared across lockfile formats targeting the same registry.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistryFamily {
    Cargo,
    Pypi,
    Npm,
    Go,
}

impl RegistryFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Pypi => "pypi",
            Self::Npm => "npm",
            Self::Go => "go",
        }
    }

    pub const fn purl_type(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Pypi => "pypi",
            Self::Npm => "npm",
            Self::Go => "golang",
        }
    }
}

impl fmt::Display for RegistryFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RegistryFamily {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cargo" | "rust" => Ok(Self::Cargo),
            "pypi" | "python" => Ok(Self::Pypi),
            "npm" => Ok(Self::Npm),
            "go" | "golang" => Ok(Self::Go),
            other => Err(format!(
                "unknown registry family '{other}' (expected cargo, pypi, npm, or go)"
            )),
        }
    }
}

/// Supported package lockfile ecosystems.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Cargo,
    Uv,
    Poetry,
    Pnpm,
    Npm,
    GoSum,
}

impl Ecosystem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Uv => "uv",
            Self::Poetry => "poetry",
            Self::Pnpm => "pnpm",
            Self::Npm => "npm",
            Self::GoSum => "go",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Cargo => "Cargo.lock",
            Self::Uv => "uv.lock",
            Self::Poetry => "poetry.lock",
            Self::Pnpm => "pnpm-lock.yaml",
            Self::Npm => "package-lock.json",
            Self::GoSum => "go.sum",
        }
    }

    /// Canonical registry family shared by all lockfile formats using the same upstream registry.
    pub const fn registry_family(self) -> RegistryFamily {
        match self {
            Self::Cargo => RegistryFamily::Cargo,
            Self::Uv | Self::Poetry => RegistryFamily::Pypi,
            Self::Pnpm | Self::Npm => RegistryFamily::Npm,
            Self::GoSum => RegistryFamily::Go,
        }
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Ecosystem {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cargo" | "rust" | "cargo.lock" => Ok(Self::Cargo),
            "uv" | "pypi" | "python" | "uv.lock" => Ok(Self::Uv),
            "poetry" | "poetry.lock" => Ok(Self::Poetry),
            "pnpm" | "pnpm-lock.yaml" | "pnpm-lock.yml" => Ok(Self::Pnpm),
            "npm" | "package-lock.json" | "npm-shrinkwrap.json" => Ok(Self::Npm),
            "go" | "gosum" | "go.sum" => Ok(Self::GoSum),
            other => Err(format!(
                "unknown ecosystem '{other}' (expected cargo, uv, poetry, pnpm, npm, or go)"
            )),
        }
    }
}

/// Multi-version-safe canonical node key inside a lockfile DAG.
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct NodeKey {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub source_key: String,
}

impl NodeKey {
    pub fn new(
        ecosystem: Ecosystem,
        name: impl Into<String>,
        version: impl Into<String>,
        source_key: impl Into<String>,
    ) -> Self {
        Self {
            ecosystem,
            name: name.into(),
            version: version.into(),
            source_key: source_key.into(),
        }
    }

    pub fn display_id(&self) -> String {
        if self.version.is_empty() {
            self.name.clone()
        } else {
            format!("{}@{}", self.name, self.version)
        }
    }
}

/// Origin classification for a locked package.
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackageSource {
    OfficialRegistry {
        url: String,
    },
    CustomRegistry {
        url: String,
    },
    TarballUrl {
        url: String,
    },
    Git {
        url: String,
        rev: Option<String>,
        pinned: bool,
    },
    Path {
        path: String,
    },
    Workspace,
}

impl PackageSource {
    /// Canonical stability key so equivalent official protocols (e.g. Cargo git vs sparse crates.io)
    /// share the same `source_key` and never cause spurious mutation alerts.
    ///
    /// Git identity includes the resolved revision: two commits of one repository are different
    /// sources (they can coexist in one lockfile, and moving between them changes the code that
    /// is built), and a pinned commit versus a branch/tag reference is visible in the key.
    pub fn canonical_key(&self) -> String {
        match self {
            Self::OfficialRegistry { .. } => "official".to_string(),
            Self::CustomRegistry { url } => format!("custom:{url}"),
            Self::TarballUrl { url } => format!("tarball:{url}"),
            Self::Git { url, rev, pinned } => match rev {
                Some(r) if *pinned => format!("git:{url}#{r}"),
                Some(r) => format!("git:{url}#unpinned:{r}"),
                None => format!("git:{url}#unpinned"),
            },
            Self::Path { path } => format!("path:{path}"),
            Self::Workspace => "workspace".to_string(),
        }
    }

    pub fn is_official_or_workspace(&self) -> bool {
        matches!(self, Self::OfficialRegistry { .. } | Self::Workspace)
    }

    pub fn describe(&self) -> String {
        match self {
            Self::OfficialRegistry { url } => format!("official registry ({url})"),
            Self::CustomRegistry { url } => format!("custom registry ({url})"),
            Self::TarballUrl { url } => format!("direct tarball URL ({url})"),
            Self::Git { url, rev, pinned } => match rev {
                Some(r) if *pinned => format!("git ({url}#{r})"),
                Some(r) => format!("unpinned git ({url}#{r})"),
                None => format!("unpinned git ({url})"),
            },
            Self::Path { path } => format!("local path ({path})"),
            Self::Workspace => "workspace".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumKind {
    Sha256Hex,
    Sha512Sri,
    Sha256Sri,
    Sha1Hex,
    GoH1,
    Opaque,
}

/// Cryptographic digest attached to a specific locked artifact (e.g. crate, tarball, wheel, sdist, go:zip, go:mod).
#[derive(Debug, Clone, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ArtifactChecksum {
    pub artifact_key: String,
    pub kind: ChecksumKind,
    pub value: String,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepKind {
    Normal,
    Dev,
    Build,
    Optional,
    Peer,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct DepEdge {
    #[serde(with = "arc_str_serde")]
    pub target_name: Arc<str>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_arc_str_serde"
    )]
    pub target_version: Option<Arc<str>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_arc_node_key_serde"
    )]
    pub target_key: Option<Arc<NodeKey>>,
    pub kind: DepKind,
    /// Environment marker guarding this edge (uv `marker = "..."`), when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_arc_str_serde"
    )]
    pub marker: Option<Arc<str>>,
    /// Resolution instance of the *owner* this edge belongs to (pnpm peer-dependency context,
    /// e.g. `(react@18.2.0)`). `None` means the edge applies to every instance of the owner.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_arc_str_serde"
    )]
    pub owner_instance: Option<Arc<str>>,
    /// Resolution instance of the target reached through this edge (pnpm peer context).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_arc_str_serde"
    )]
    pub target_instance: Option<Arc<str>>,
}

fn encode_distinct_membership<'a>(
    sorted_distinct: impl ExactSizeIterator<Item = &'a str> + Clone,
) -> Arc<[u8]> {
    let total_bytes: usize = sorted_distinct
        .clone()
        .map(|s| 4usize.saturating_add(s.len()))
        .sum();
    let mut buf = Vec::with_capacity(total_bytes);
    for s in sorted_distinct {
        let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }
    Arc::from(buf)
}

/// Bounded, cheaply cloneable summary of conflicting checksums observed for a single artifact.
///
/// `sample_hashes` retains at most [`MAX_CONFLICT_SAMPLE_HASHES`] sorted entries for compact
/// reporting, while `membership_key` holds ONE shared canonical encoding of the full sorted
/// distinct checksum set so equality compares exact membership independently of the display cap
/// without copying hash lists per node.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct HashConflict {
    #[serde(with = "arc_str_serde")]
    pub artifact_key: Arc<str>,
    #[serde(with = "arc_str_slice_serde")]
    pub sample_hashes: Arc<[Arc<str>]>,
    /// Total distinct digests observed (may exceed `sample_hashes.len()` when capped).
    pub total_distinct: usize,
    #[serde(
        default = "empty_arc_bytes",
        skip_serializing_if = "is_empty_arc_bytes",
        with = "arc_bytes_serde"
    )]
    membership_key: Arc<[u8]>,
}

impl HashConflict {
    /// Construct a bounded conflict summary from an initial pair of distinct hashes.
    pub fn from_pair(artifact_key: impl Into<Arc<str>>, first: &str, second: &str) -> Self {
        Self::from_distinct_strs(artifact_key, [first, second])
    }

    /// Construct a bounded conflict summary from any sequence of hash strings (deduplicated and
    /// sorted canonically for both display samples and full-set equality).
    pub fn from_distinct(artifact_key: impl Into<Arc<str>>, hashes: &[String]) -> Self {
        Self::from_distinct_strs(artifact_key, hashes.iter().map(String::as_str))
    }

    /// Construct a bounded conflict summary from an iterator of hash slices (deduplicated and
    /// sorted canonically).
    pub fn from_distinct_strs<'a>(
        artifact_key: impl Into<Arc<str>>,
        hashes: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let set: BTreeSet<&'a str> = hashes.into_iter().collect();
        let samples: Arc<[Arc<str>]> = set
            .iter()
            .take(MAX_CONFLICT_SAMPLE_HASHES)
            .map(|&h| Arc::from(h))
            .collect();
        let membership_key = encode_distinct_membership(set.iter().copied());
        Self {
            artifact_key: artifact_key.into(),
            sample_hashes: samples,
            total_distinct: set.len(),
            membership_key,
        }
    }

    /// Construct a bounded conflict summary from an already-sorted, strictly deduplicated slice
    /// of distinct hash strings (avoids extra tree allocations on large conflict sets).
    pub fn from_sorted_unique(artifact_key: impl Into<Arc<str>>, sorted_unique: &[String]) -> Self {
        let samples: Arc<[Arc<str>]> = sorted_unique
            .iter()
            .take(MAX_CONFLICT_SAMPLE_HASHES)
            .map(|h| Arc::from(h.as_str()))
            .collect();
        let membership_key = encode_distinct_membership(sorted_unique.iter().map(String::as_str));
        Self {
            artifact_key: artifact_key.into(),
            sample_hashes: samples,
            total_distinct: sorted_unique.len(),
            membership_key,
        }
    }
}

/// Ecosystem-specific structural metadata captured directly from the lockfile.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LockfileFlags {
    pub requires_build: bool,
    pub sdist_only: bool,
    pub has_wheels: bool,
    pub has_bin: bool,
    pub go_mod_only: bool,
    pub is_pseudo_version: bool,
    #[serde(default)]
    pub conflicting_hashes: Vec<HashConflict>,
    pub tarball_name_mismatch: Option<String>,
    pub external_artifact_urls: Vec<String>,
    pub go_replace_target: Option<String>,
    /// Artifact keys listed in the lockfile without any checksum (e.g. a uv wheel entry with
    /// no `hash`). Distinguishes "hash removed" from "artifact dropped" in same-version diffs.
    #[serde(default)]
    pub unhashed_artifacts: Vec<String>,
    /// True when the lockfile attributes this package strictly to development dependencies.
    #[serde(default)]
    pub dev_only: bool,
    /// True when the lockfile attributes this package strictly to optional dependencies.
    #[serde(default)]
    pub optional_only: bool,
    /// True when the package is bundled inside an enclosing parent tarball (`inBundle` / `bundled`).
    #[serde(default)]
    pub in_bundle: bool,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageNode {
    pub key: NodeKey,
    pub raw_name: String,
    pub source: PackageSource,
    pub checksums: BTreeMap<String, ArtifactChecksum>,
    pub dependencies: Vec<DepEdge>,
    pub direct: bool,
    pub flags: LockfileFlags,
    pub line: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockfileGraph {
    pub ecosystem: Ecosystem,
    pub format_version: String,
    pub roots: Vec<NodeKey>,
    pub nodes: BTreeMap<NodeKey, PackageNode>,
    pub parse_warnings: Vec<String>,
    #[serde(default)]
    pub replaces: Vec<GoReplace>,
    /// Go only: every go.mod `require` (module path -> selected version and direct/indirect),
    /// or `None` when no go.mod accompanied the go.sum.
    #[serde(default)]
    pub go_requirements: Option<BTreeMap<String, GoRequirement>>,
}

/// A go.mod `require` entry: the version selected for a module and whether it is direct.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct GoRequirement {
    pub version: String,
    pub direct: bool,
}

/// A go.mod requirement added, removed, re-versioned or switched between direct and indirect.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct GoSelectionChange {
    pub module: String,
    pub old: Option<GoRequirement>,
    pub new: Option<GoRequirement>,
}

/// A go.mod `replace A [vA] => B [vB]` directive (`B` may be a local filesystem path).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct GoReplace {
    pub old_path: String,
    pub old_version: Option<String>,
    pub new_path: String,
    pub new_version: Option<String>,
}

impl GoReplace {
    /// Human-readable `A [vA] => B [vB]` form.
    pub fn describe(&self) -> String {
        let mut out = self.old_path.clone();
        if let Some(v) = &self.old_version {
            out.push(' ');
            out.push_str(v);
        }
        out.push_str(" => ");
        out.push_str(&self.new_path);
        if let Some(v) = &self.new_version {
            out.push(' ');
            out.push_str(v);
        }
        out
    }
}

/// A go.mod replace directive introduced (`old == None`) or retargeted between base and head,
/// or (`activated_for` set) an unchanged directive that became active for a requirement, so
/// the module built for that requirement becomes the replacement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoReplaceChange {
    pub old: Option<GoReplace>,
    pub new: GoReplace,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_for: Option<GoSelectionChange>,
}

impl LockfileGraph {
    pub fn new(ecosystem: Ecosystem, format_version: impl Into<String>) -> Self {
        Self {
            ecosystem,
            format_version: format_version.into(),
            roots: Vec::new(),
            nodes: BTreeMap::new(),
            parse_warnings: Vec::new(),
            replaces: Vec::new(),
            go_requirements: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionDirection {
    Upgrade,
    Downgrade,
    Fork,
    Sidegrade,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecksumMutation {
    pub artifact_key: String,
    pub old_value: String,
    pub new_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddedPackage {
    pub node: PackageNode,
    pub intro_path: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intro_path_lines: Vec<Option<usize>>,
    pub depth: usize,
    pub is_new_name: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemovedPackage {
    pub node: PackageNode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatedPackage {
    pub name: String,
    pub old_nodes: Vec<PackageNode>,
    pub new_nodes: Vec<PackageNode>,
    pub direction: VersionDirection,
    pub intro_path: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intro_path_lines: Vec<Option<usize>>,
    pub depth: usize,
    pub transitive_fanout: usize,
    pub is_patch_or_minor: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutatedPackage {
    pub old_node: PackageNode,
    pub new_node: PackageNode,
    pub checksum_changes: Vec<ChecksumMutation>,
    /// Artifact keys that carried a checksum in base but are still locked without one in head.
    #[serde(default)]
    pub checksums_removed: Vec<String>,
    pub source_changed: bool,
    pub deps_changed: bool,
    pub intro_path: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intro_path_lines: Vec<Option<usize>>,
    pub depth: usize,
}

/// Bounded reverse-dependency and subtree impact of a changed package in the head graph.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadius {
    pub affected_roots: usize,
    pub dependent_packages: usize,
    pub reachable_subtree: usize,
    pub min_depth: usize,
    pub blast_score: u8,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiffSummary {
    pub base_packages: usize,
    pub head_packages: usize,
    pub added_count: usize,
    pub removed_count: usize,
    pub updated_count: usize,
    pub mutated_count: usize,
    pub max_new_depth: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_blast_radius: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphDiff {
    pub ecosystem: Ecosystem,
    pub added: Vec<AddedPackage>,
    pub removed: Vec<RemovedPackage>,
    pub updated: Vec<UpdatedPackage>,
    pub mutated_in_place: Vec<MutatedPackage>,
    pub summary: DiffSummary,
    /// Go only: go.mod replace directives introduced or changed in head versus base.
    #[serde(default)]
    pub replace_changes: Vec<GoReplaceChange>,
    /// Go only: go.mod requirement (selection) changes between base and head.
    #[serde(default)]
    pub go_selection_changes: Vec<GoSelectionChange>,
    /// Bounded blast-radius impact per changed head node.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub blast_radii: BTreeMap<NodeKey, BlastRadius>,
    /// Non-official (`Workspace`, `Path`, `Git`, `CustomRegistry`, `TarballUrl`) package sources
    /// observed in base or head, indexed by canonical package name within the lockfile's registry
    /// family, so dependency confusion is caught even when the private/workspace copy stays locked.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub private_sources_by_name: BTreeMap<String, Vec<String>>,
    /// Analysis limits reached while diffing (results past the limit are incomplete).
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn upper_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" | "med" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" | "crit" => Ok(Self::Critical),
            other => Err(format!("unknown severity '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum RuleId {
    #[serde(rename = "LRD-001")]
    Lrd001,
    #[serde(rename = "LRD-002")]
    Lrd002,
    #[serde(rename = "LRD-003")]
    Lrd003,
    #[serde(rename = "LRD-004")]
    Lrd004,
    #[serde(rename = "LRD-005")]
    Lrd005,
    #[serde(rename = "LRD-006")]
    Lrd006,
    #[serde(rename = "LRD-007")]
    Lrd007,
    #[serde(rename = "LRD-008")]
    Lrd008,
    #[serde(rename = "LRD-009")]
    Lrd009,
    #[serde(rename = "LRD-010")]
    Lrd010,
    #[serde(rename = "LRD-011")]
    Lrd011,
    #[serde(rename = "LRD-012")]
    Lrd012,
    #[serde(rename = "LRD-013")]
    Lrd013,
    #[serde(rename = "LRD-014")]
    Lrd014,
}

impl RuleId {
    pub const ALL: [Self; 14] = [
        Self::Lrd001,
        Self::Lrd002,
        Self::Lrd003,
        Self::Lrd004,
        Self::Lrd005,
        Self::Lrd006,
        Self::Lrd007,
        Self::Lrd008,
        Self::Lrd009,
        Self::Lrd010,
        Self::Lrd011,
        Self::Lrd012,
        Self::Lrd013,
        Self::Lrd014,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::Lrd001 => "LRD-001",
            Self::Lrd002 => "LRD-002",
            Self::Lrd003 => "LRD-003",
            Self::Lrd004 => "LRD-004",
            Self::Lrd005 => "LRD-005",
            Self::Lrd006 => "LRD-006",
            Self::Lrd007 => "LRD-007",
            Self::Lrd008 => "LRD-008",
            Self::Lrd009 => "LRD-009",
            Self::Lrd010 => "LRD-010",
            Self::Lrd011 => "LRD-011",
            Self::Lrd012 => "LRD-012",
            Self::Lrd013 => "LRD-013",
            Self::Lrd014 => "LRD-014",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Lrd001 => "Checksum Mutation / Atomic Lockfile Swap",
            Self::Lrd002 => "Source Origin Override / URL-Tarball Injection",
            Self::Lrd003 => "Newly Introduced Install or Build Hook",
            Self::Lrd004 => "Registry Transparency / Checksum Integrity Mismatch",
            Self::Lrd005 => "Fresh Publish Under Freshness Threshold",
            Self::Lrd006 => "Maintainer Shift / Ownership Takeover",
            Self::Lrd007 => "Yanked Release or Provenance Regression",
            Self::Lrd008 => "Damerau-Levenshtein / Confusable Typosquat",
            Self::Lrd009 => "Dependency Version Downgrade",
            Self::Lrd010 => "Suspicious Transitive Fan-Out Burst",
            Self::Lrd011 => "Go Pseudo-Version or Unpinned Git Reference",
            Self::Lrd012 => "Lockfile Structural or Sdist-Only Downgrade Anomaly",
            Self::Lrd013 => "Policy Denylist Violation",
            Self::Lrd014 => "Policy Governance / Incomplete Analysis",
        }
    }

    pub const fn default_severity(self) -> Severity {
        match self {
            Self::Lrd001 | Self::Lrd002 | Self::Lrd004 | Self::Lrd013 => Severity::Critical,
            Self::Lrd003 | Self::Lrd006 | Self::Lrd007 | Self::Lrd008 | Self::Lrd014 => {
                Severity::High
            }
            Self::Lrd005 | Self::Lrd009 | Self::Lrd010 | Self::Lrd011 | Self::Lrd012 => {
                Severity::Medium
            }
        }
    }

    pub const fn default_weight(self) -> u8 {
        match self {
            Self::Lrd004 => 50,
            Self::Lrd001 | Self::Lrd013 => 45,
            Self::Lrd002 => 40,
            Self::Lrd008 => 35,
            Self::Lrd003 | Self::Lrd006 | Self::Lrd014 => 30,
            Self::Lrd007 => 25,
            Self::Lrd005 | Self::Lrd012 => 20,
            Self::Lrd009 | Self::Lrd011 => 15,
            Self::Lrd010 => 10,
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Lrd001 => "A locked package kept the same name and version while its cryptographic digest changed or conflicted.",
            Self::Lrd002 => "A package was redirected away from an official registry to a direct tarball URL, git source, custom registry, or local override.",
            Self::Lrd003 => "An archive or lockfile diff introduced or modified install-time or compile-time code execution hooks.",
            Self::Lrd004 => "The locked checksum failed verification against authoritative registry metadata or signed transparency logs.",
            Self::Lrd005 => "The locked version was published very recently, inside the zero-day supply-chain risk window.",
            Self::Lrd006 => "The publisher, maintainer set, or repository owner changed compared to the previously locked version.",
            Self::Lrd007 => "The version is yanked/deprecated or dropped cryptographic build provenance present on the previous version.",
            Self::Lrd008 => "A newly added package name closely resembles a high-value ecosystem package or existing repository dependency.",
            Self::Lrd009 => "An existing dependency moved to a strictly lower version.",
            Self::Lrd010 => "A patch or minor update pulled in an unusually large burst of new transitive dependencies.",
            Self::Lrd011 => "A dependency pins an untagged Go pseudo-version or an unpinned git branch/tag.",
            Self::Lrd012 => "A remote package lacks a cryptographic checksum or downgraded from binary wheels to sdist-only execution.",
            Self::Lrd013 => "A locked package matched a mandatory policy denylist rule.",
            Self::Lrd014 => "A policy waiver governance constraint failed or a bounded security screening pass reached its budget cap.",
        }
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl FromStr for RuleId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "LRD-001" => Ok(Self::Lrd001),
            "LRD-002" => Ok(Self::Lrd002),
            "LRD-003" => Ok(Self::Lrd003),
            "LRD-004" => Ok(Self::Lrd004),
            "LRD-005" => Ok(Self::Lrd005),
            "LRD-006" => Ok(Self::Lrd006),
            "LRD-007" => Ok(Self::Lrd007),
            "LRD-008" => Ok(Self::Lrd008),
            "LRD-009" => Ok(Self::Lrd009),
            "LRD-010" => Ok(Self::Lrd010),
            "LRD-011" => Ok(Self::Lrd011),
            "LRD-012" => Ok(Self::Lrd012),
            "LRD-013" => Ok(Self::Lrd013),
            "LRD-014" => Ok(Self::Lrd014),
            other => Err(format!("unknown rule id '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransparencyMode {
    Offline,
    Bundle,
    Online,
}

impl TransparencyMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Bundle => "bundle",
            Self::Online => "online",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: RuleId,
    pub severity: Severity,
    pub weight: u8,
    pub ecosystem: Ecosystem,
    pub package_name: String,
    pub package_version: String,
    pub summary: String,
    pub evidence: Vec<String>,
    pub intro_path: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intro_path_lines: Vec<Option<usize>>,
    pub line: Option<usize>,
    pub lockfile_path: Option<String>,
    pub suppressed: bool,
    pub suppression_reason: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub non_suppressible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageRisk {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub score: u8,
    pub max_severity: Severity,
    pub finding_count: usize,
    pub intro_path: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blast_radius: Option<BlastRadius>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Change category recorded for an SBOM delta package entry.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaChangeKind {
    Added,
    Removed,
    Updated,
    Mutated,
}

impl DeltaChangeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Updated => "updated",
            Self::Mutated => "mutated",
        }
    }
}

/// Deterministic package delta entry exported into CycloneDX 1.5 and SPDX 2.3 SBOM deltas.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageDelta {
    pub lockfile_path: String,
    pub ecosystem: Ecosystem,
    pub registry_family: RegistryFamily,
    pub name: String,
    /// Un-normalized package name from the lockfile (preserves dots in PyPI names such as
    /// `zope.interface` for PURL and SBOM component names).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_name: Option<String>,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_version: Option<String>,
    pub source_key: String,
    pub source: PackageSource,
    pub change: DeltaChangeKind,
    pub direct: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checksums: Vec<ArtifactChecksum>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intro_path: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blast_radius: Option<BlastRadius>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_ids: Vec<RuleId>,
}

impl PackageDelta {
    /// Original package name for SBOM component display and PURL encoding (preserving PyPI dots).
    pub fn sbom_name(&self) -> &str {
        self.raw_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.name)
    }
}

/// Structured SBOM delta payload attached to an `AuditReport`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SbomDelta {
    pub packages: Vec<PackageDelta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub schema_version: String,
    pub ecosystem: Ecosystem,
    pub lockfile_path: String,
    pub transparency_mode: TransparencyMode,
    pub evaluated_at: String,
    pub fail_on: Option<Severity>,
    pub verdict: Verdict,
    pub overall_score: u8,
    pub max_severity: Option<Severity>,
    pub summary: DiffSummary,
    pub package_risks: Vec<PackageRisk>,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    /// Per-package transparency log verification outcomes (bundle/online modes).
    #[serde(default)]
    pub transparency: TransparencyReport,
    /// Go only: go.mod requirement changes between base and head (a module newly required
    /// or dropped, re-versioned, or switched between direct and indirect).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub go_requirement_changes: Vec<GoSelectionChange>,
    /// Coverage of archive inspection over the locked artifacts of the inspected packages.
    #[serde(default)]
    pub archive_coverage: ArchiveCoverage,
    /// Deterministic package-level delta used by CycloneDX 1.5, SPDX 2.3, and SARIF 2.1.0 exporters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_delta: Option<SbomDelta>,
}

/// How many locked artifacts (wheels, sdists, crates, tarballs, module zips) of the added,
/// updated and changed packages had their archive inspected. Only counted when the evidence
/// source supplies archives (a bundle, or `--online --fetch-archives`).
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArchiveCoverage {
    /// Locked artifacts whose archive was fetched and inspected.
    pub inspected: usize,
    /// Locked artifacts whose archive was not inspected (missing, unfetchable, over a limit,
    /// beyond a cap, or unmatched to the registry's files).
    pub not_inspected: usize,
    /// Package versions for which the evidence bundle holds no archive at all
    /// (metadata-only entries).
    #[serde(default)]
    pub packages_without_archives: usize,
}

impl ArchiveCoverage {
    /// Total locked artifacts considered.
    pub fn total(&self) -> usize {
        self.inspected.saturating_add(self.not_inspected)
    }

    /// One-line summary, e.g. `3 of 5 locked artifacts inspected (2 not inspected; 1 package
    /// version without any archive in the evidence bundle)`; `None` when nothing was counted.
    pub fn summary_line(&self) -> Option<String> {
        if self.total() == 0 {
            return None;
        }
        let mut line = format!(
            "{} of {} locked artifacts inspected ({} not inspected",
            self.inspected,
            self.total(),
            self.not_inspected
        );
        if self.packages_without_archives > 0 {
            line.push_str(&format!(
                "; {} package version{} without any archive in the evidence bundle",
                self.packages_without_archives,
                if self.packages_without_archives == 1 {
                    ""
                } else {
                    "s"
                }
            ));
        }
        line.push(')');
        Some(line)
    }
}

/// Transparency-log verification results surfaced in the report.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransparencyReport {
    /// One entry per Go module version checked against the Go checksum database.
    pub go_sumdb: Vec<GoSumdbCheck>,
}

/// Outcome of checking one locked Go module version against the Go checksum database.
#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GoSumdbCheck {
    pub module: String,
    pub version: String,
    /// Name of the trusted verifier key that signed the tree head, when verified.
    pub verifier: Option<String>,
    pub tree_size: Option<u64>,
    /// The signed tree head carried a valid signature from a trusted verifier key and the
    /// signed lookup record matched every locked hash (`go:zip` and/or `go:mod`).
    pub note_signature_verified: bool,
    /// The lookup record was proven to be included in the signed tree (RFC 6962).
    pub inclusion_verified: bool,
    /// Locked artifact keys compared against the signed record (`go:zip`, `go:mod`).
    pub checked_artifacts: Vec<String>,
    /// Reason verification failed or could not be attempted.
    pub error: Option<String>,
}

/// Parse a whitespace-separated Subresource Integrity (SRI) string into `(lowercase_alg, digest)`
/// pairs, preserving exact case of base64 digests (since SRI base64 values are case-sensitive).
/// Unrecognized tokens are recorded under `"opaque"` with the full token text.
pub fn parse_sri_tokens(raw: &str) -> Vec<(String, &str)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut tokens = Vec::new();
    for part in trimmed.split_ascii_whitespace() {
        if let Some((alg, digest)) = part.split_once('-') {
            let alg_lower = alg.to_ascii_lowercase();
            if !digest.is_empty()
                && matches!(alg_lower.as_str(), "sha512" | "sha384" | "sha256" | "sha1")
            {
                tokens.push((alg_lower, digest));
                continue;
            }
        }
        tokens.push(("opaque".to_string(), part));
    }
    tokens
}

/// Canonical whitespace- and order-normalized SRI string (deduplicated, sorted tokens;
/// known SRI algorithm names lowercased while preserving exact base64 digest case).
pub fn normalize_sri_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.contains(|c: char| c.is_ascii_whitespace()) {
        if let Some((alg, digest)) = trimmed.split_once('-') {
            if !digest.is_empty() && matches!(alg, "sha512" | "sha384" | "sha256" | "sha1") {
                return trimmed.to_string();
            }
            let alg_lower = alg.to_ascii_lowercase();
            if !digest.is_empty()
                && matches!(alg_lower.as_str(), "sha512" | "sha384" | "sha256" | "sha1")
            {
                return format!("{alg_lower}-{digest}");
            }
        }
        return trimmed.to_string();
    }
    let mut toks: Vec<String> = trimmed
        .split_ascii_whitespace()
        .map(|part| {
            if let Some((alg, digest)) = part.split_once('-') {
                let alg_lower = alg.to_ascii_lowercase();
                if !digest.is_empty()
                    && matches!(alg_lower.as_str(), "sha512" | "sha384" | "sha256" | "sha1")
                {
                    return format!("{alg_lower}-{digest}");
                }
            }
            part.to_string()
        })
        .collect();
    toks.sort_unstable();
    toks.dedup();
    toks.join(" ")
}

/// Return `true` when two integrity strings are compatible (not a between-file mutation):
/// - Identical strings or identical normalized token sets are always compatible (keeping
///   any within-file multi-hash diagnostics distinct from a change between files);
/// - Otherwise, both share at least one digest algorithm, neither string carries multiple
///   conflicting values for one algorithm, and every shared algorithm carries the exact same
///   digest (case-sensitive for base64 SRI).
///
/// Examples:
/// - `sha512-A sha512-B` vs `sha512-A sha512-B` -> `true` (exact same set; no change)
/// - `sha512-A` vs `sha512-A sha1-B` -> `true` (compatible secondary algorithm)
/// - `sha512-A sha1-B` vs `sha1-B sha512-A` -> `true` (reordered)
/// - `sha512-A` vs `sha512-A sha512-B` -> `false` (added conflicting digest for same alg)
/// - `sha512-A` vs `sha512-B` -> `false` (conflict)
/// - `sha512-AbC` vs `sha512-abc` -> `false` (case-sensitive base64 conflict)
/// - `sha512-A` vs `sha256-C` -> `false` (disjoint algorithms)
pub fn sri_digests_compatible(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let ta = parse_sri_tokens(a);
    let tb = parse_sri_tokens(b);
    if ta.is_empty() || tb.is_empty() {
        return ta == tb;
    }
    let mut map_a: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (alg, digest) in &ta {
        map_a.entry(alg.as_str()).or_default().insert(*digest);
    }
    let mut map_b: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (alg, digest) in &tb {
        map_b.entry(alg.as_str()).or_default().insert(*digest);
    }
    if map_a == map_b {
        return true;
    }
    if map_a.values().any(|s| s.len() > 1) || map_b.values().any(|s| s.len() > 1) {
        return false;
    }
    let mut shared = 0usize;
    for (alg, set_a) in &map_a {
        if let Some(set_b) = map_b.get(alg) {
            if set_a != set_b {
                return false;
            }
            shared += 1;
        }
    }
    shared > 0
}

/// Normalize a package name within its registry family for dependency-confusion comparison.
pub fn dependency_confusion_name_key(family: RegistryFamily, name: &str) -> String {
    match family {
        RegistryFamily::Pypi => normalize_pep503(name),
        RegistryFamily::Cargo => name.trim().to_ascii_lowercase().replace('_', "-"),
        RegistryFamily::Npm => name.trim().to_ascii_lowercase(),
        RegistryFamily::Go => name.trim().to_string(),
    }
}

/// Normalize Python package names per PEP 503 (`lowercase` + collapse runs of `[-_.]+` to `-`).
pub fn normalize_pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_sep = false;
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_sep && !out.is_empty() {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Extract host (lowercase, port stripped) strictly from an `https://` URL, rejecting `http://`
/// and every other scheme while preserving all strict authority checks of [`extract_url_host`].
pub fn extract_https_url_host(url: &str) -> Option<String> {
    let (scheme, _) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    extract_url_host(url)
}

/// Extract host (lowercase, port stripped) from an `http://` or `https://` URL.
///
/// Deliberately strict: returns `None` (so callers treat the URL as non-official) for anything
/// a WHATWG/`url`-crate parser could interpret differently, e.g. backslashes (treated as `/`
/// by browsers, pip and uv), whitespace or control characters, percent-encoding or non-ASCII
/// in the authority, malformed IPv6 literals, or a non-numeric port. Userinfo is only stripped
/// up to the last `@` *inside* the authority, which ends at the first `/`, `?`, `#` or `\`.
pub fn extract_url_host(url: &str) -> Option<String> {
    if url
        .chars()
        .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")) {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || !authority.is_ascii() || authority.contains('%') {
        return None;
    }
    let host_port = match authority.rsplit_once('@') {
        Some((_userinfo, hp)) => hp,
        None => authority,
    };

    let (host, port) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (inner, tail) = after_bracket.split_once(']')?;
        if inner.is_empty()
            || !inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return None;
        }
        let port = if tail.is_empty() {
            ""
        } else {
            tail.strip_prefix(':')?
        };
        (inner, port)
    } else {
        let (h, p) = host_port.split_once(':').unwrap_or((host_port, ""));
        if h.is_empty()
            || !h
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return None;
        }
        (h, p)
    };
    if !port.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_host_extraction_rejects_ambiguous_authorities() {
        assert_eq!(
            extract_url_host("https://files.pythonhosted.org/x.whl").as_deref(),
            Some("files.pythonhosted.org")
        );
        assert_eq!(
            extract_url_host("https://user:pw@Registry.NPMjs.org:443/x").as_deref(),
            Some("registry.npmjs.org")
        );
        assert_eq!(
            extract_url_host("https://[::1]:8080/x").as_deref(),
            Some("::1")
        );
        // Backslash is treated as a path separator by WHATWG parsers: real host is evil.example.
        assert_eq!(
            extract_url_host("https://evil.example\\@files.pythonhosted.org/x.whl"),
            None
        );
        // `@` after the authority (in path / query / fragment) must not be treated as userinfo.
        assert_eq!(
            extract_url_host("https://evil.example/@files.pythonhosted.org/x").as_deref(),
            Some("evil.example")
        );
        assert_eq!(
            extract_url_host("https://evil.example?@files.pythonhosted.org").as_deref(),
            Some("evil.example")
        );
        assert_eq!(
            extract_url_host("https://evil.example#@files.pythonhosted.org").as_deref(),
            Some("evil.example")
        );
        // Last `@` inside the authority wins.
        assert_eq!(
            extract_url_host("https://a@b@files.pythonhosted.org/x").as_deref(),
            Some("files.pythonhosted.org")
        );
        for bad in [
            "https://evil.example%2f@files.pythonhosted.org/x",
            "https://files.pythonhosted.org%00.evil.example/x",
            "https://evil.example @files.pythonhosted.org/x",
            "https://evil.example\t@files.pythonhosted.org/x",
            "https://files.python\u{7f}hosted.org/x",
            " https://files.pythonhosted.org/x",
            "HTTPS:/files.pythonhosted.org/x",
            "https:///files.pythonhosted.org/x",
            "ftp://files.pythonhosted.org/x",
            "https://[::1/x",
            "https://files.pythonhosted.org:notaport/x",
            "https://files.pythonhosted.org\u{3002}/x",
        ] {
            assert_eq!(extract_url_host(bad), None, "must reject {bad:?}");
        }
        // Scheme is case-insensitive.
        assert_eq!(
            extract_url_host("HTTPS://pypi.org/simple").as_deref(),
            Some("pypi.org")
        );
        // HTTPS-only host extraction rejects plaintext http:// while accepting https://.
        assert_eq!(
            extract_https_url_host("https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz")
                .as_deref(),
            Some("registry.npmjs.org")
        );
        assert_eq!(
            extract_https_url_host("HTTPS://files.pythonhosted.org/x.whl").as_deref(),
            Some("files.pythonhosted.org")
        );
        assert_eq!(
            extract_https_url_host("http://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"),
            None
        );
        assert_eq!(extract_https_url_host("HTTP://pypi.org/simple"), None);
    }
}
