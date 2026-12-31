use crate::error::LrdError;
use crate::json_guard::{scan_and_collect_package_lines, MAX_JSON_DEPTH};
use crate::model::{
    extract_https_url_host, extract_url_host, normalize_sri_string, parse_sri_tokens,
    ArtifactChecksum, ChecksumKind, DepEdge, DepKind, Ecosystem, HashConflict, LockfileFlags,
    LockfileGraph, NodeKey, PackageNode, PackageSource, MAX_CONFLICT_SAMPLE_HASHES,
};
use crate::parsers::cargo_lock::is_full_git_sha;
use crate::parsers::pnpm_lock::{check_tarball_name_mismatch, OFFICIAL_NPM_HOSTS};
use crate::parsers::{
    charge_edge_budget, check_field_len, StringInterner, MAX_NPM_PACKAGE_NAME_BYTES,
    MAX_PACKAGE_NAME_BYTES, MAX_URL_OR_PATH_BYTES, MAX_VERSION_BYTES,
};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

type NpmEdgeSig = (Arc<str>, Option<Arc<NodeKey>>, DepKind);

/// Maximum number of `"packages"` entries accepted in a single `package-lock.json`.
pub const MAX_NPM_PACKAGES: usize = 250_000;
/// Maximum byte length of a single `"packages"` key path in `package-lock.json`.
pub const MAX_NPM_PATH_BYTES: usize = 4096;
/// Maximum `/` path segment count in a `"packages"` key path (guards against quadratic climbing).
pub const MAX_NPM_PATH_SEGMENTS: usize = 64;

/// Individually reported unresolved required dependencies or v2 legacy mismatches per lockfile.
const MAX_PARSE_WARNINGS: usize = 20;

#[derive(Deserialize)]
struct RawNpmLock {
    #[serde(rename = "lockfileVersion")]
    lockfile_version: Option<u64>,
    name: Option<String>,
    version: Option<String>,
    packages: Option<BTreeMap<String, RawNpmPackage>>,
    dependencies: Option<BTreeMap<String, RawLegacyDep>>,
}

#[derive(Default, Deserialize)]
struct RawPeerMeta {
    #[serde(default)]
    optional: bool,
}

#[derive(Deserialize)]
struct RawNpmPackage {
    name: Option<String>,
    version: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
    #[serde(default)]
    link: bool,
    #[serde(default)]
    dev: bool,
    #[serde(default)]
    optional: bool,
    #[serde(default, rename = "devOptional")]
    dev_optional: bool,
    #[serde(default, rename = "inBundle")]
    in_bundle: bool,
    #[serde(default)]
    bundled: bool,
    #[serde(default, rename = "hasInstallScript")]
    has_install_script: bool,
    #[serde(default, deserialize_with = "deserialize_has_bin")]
    bin: bool,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "devDependencies")]
    dev_dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "peerDependenciesMeta")]
    peer_dependencies_meta: BTreeMap<String, RawPeerMeta>,
}

#[derive(Deserialize)]
struct RawLegacyDep {
    version: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
    #[serde(default)]
    dependencies: BTreeMap<String, RawLegacyDep>,
}

/// Deserialize npm's `"bin"` field (either a string path or a command->path map) into a bool
/// without retaining heap allocations for the command names or paths.
fn deserialize_has_bin<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    struct HasBinVisitor;

    impl<'de> Visitor<'de> for HasBinVisitor {
        type Value = bool;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string, map, or null for 'bin'")
        }

        fn visit_unit<E>(self) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_none<E>(self) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_str<E>(self, v: &str) -> Result<bool, E> {
            Ok(!v.trim().is_empty())
        }

        fn visit_map<A>(self, mut map: A) -> Result<bool, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut non_empty = false;
            while map
                .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                .is_some()
            {
                non_empty = true;
            }
            Ok(non_empty)
        }
    }

    deserializer.deserialize_any(HasBinVisitor)
}

/// Parse a `package-lock.json` or `npm-shrinkwrap.json` (lockfileVersion 2 or 3) document
/// into a `LockfileGraph`.
pub fn parse(content: &str) -> Result<LockfileGraph, LrdError> {
    if content.trim().is_empty() {
        return Ok(LockfileGraph::new(Ecosystem::Npm, "v3"));
    }

    let line_map = scan_and_collect_package_lines(content, MAX_JSON_DEPTH, Some(MAX_NPM_PACKAGES))
        .map_err(|message| LrdError::Parse {
            ecosystem: Ecosystem::Npm,
            message,
        })?;

    let raw: RawNpmLock = serde_json::from_str(content).map_err(|e| LrdError::Parse {
        ecosystem: Ecosystem::Npm,
        message: e.to_string(),
    })?;

    if raw.lockfile_version.is_some_and(|v| v < 2) {
        return Err(LrdError::Parse {
            ecosystem: Ecosystem::Npm,
            message: format!(
                "unsupported package-lock.json lockfileVersion {} (lockfileVersion 2 or 3 with 'packages' is required)",
                raw.lockfile_version.unwrap_or(0)
            ),
        });
    }

    let Some(packages) = raw.packages else {
        return Err(LrdError::Parse {
            ecosystem: Ecosystem::Npm,
            message: "package-lock.json is missing required 'packages' object (lockfileVersion 1 is not supported)".to_string(),
        });
    };

    if packages.len() > MAX_NPM_PACKAGES {
        return Err(LrdError::Parse {
            ecosystem: Ecosystem::Npm,
            message: format!(
                "package-lock.json has {} entries in 'packages', exceeding maximum of {MAX_NPM_PACKAGES}",
                packages.len()
            ),
        });
    }

    let format_version = raw
        .lockfile_version
        .map(|v| format!("v{v}"))
        .unwrap_or_else(|| "v3".to_string());
    let mut graph = LockfileGraph::new(Ecosystem::Npm, format_version);

    // Validate `"packages"` key paths up front (length & `/` segment cap) and index workspace
    // symlinks so workspace member directories that omit `"name"` inherit their linked package name.
    let mut workspace_link_names: HashMap<&str, &str> = HashMap::new();
    for (pkg_path, pkg) in &packages {
        check_npm_path_bounds(pkg_path)?;
        if pkg.link {
            if let Some(ref target) = pkg.resolved {
                check_field_len(
                    Ecosystem::Npm,
                    "resolved URL/path",
                    target,
                    MAX_URL_OR_PATH_BYTES,
                )?;
                if packages.contains_key(target.as_str()) {
                    if let Some(linked_name) = extract_node_modules_name(pkg_path) {
                        workspace_link_names
                            .entry(target.as_str())
                            .or_insert(linked_name);
                    }
                }
            }
        }
    }

    // Map each `"packages"` directory path to its canonical `Arc<NodeKey>`, and symlink paths to
    // their target directory path inside `"packages"`.
    let mut path_to_key: HashMap<String, Arc<NodeKey>> = HashMap::with_capacity(packages.len());
    let mut link_targets: HashMap<String, String> = HashMap::new();
    let mut regular_entries: Vec<ParsedNpmEntry<'_>> = Vec::with_capacity(packages.len());
    let mut hashes_by_name_ver: HashMap<(String, String), SriConflictTracker> = HashMap::new();

    for (pkg_path, pkg) in &packages {
        let line = line_map.get(pkg_path).copied();
        let is_root = pkg_path.is_empty();
        let in_node_modules =
            pkg_path.starts_with("node_modules/") || pkg_path.contains("/node_modules/");

        if let Some(ref r) = pkg.resolved {
            check_field_len(
                Ecosystem::Npm,
                "resolved URL/path",
                r,
                MAX_URL_OR_PATH_BYTES,
            )?;
        }
        if let Some(ref integ) = pkg.integrity {
            check_field_len(Ecosystem::Npm, "integrity", integ, MAX_URL_OR_PATH_BYTES)?;
        }

        // Symlink to an in-lockfile workspace member: follow during dependency resolution
        // without creating a duplicate package node.
        if pkg.link {
            if let Some(ref target) = pkg.resolved {
                if packages.contains_key(target) {
                    link_targets.insert(pkg_path.clone(), target.clone());
                    continue;
                }
            }
        }

        // Workspace member directory (not under node_modules, no remote resolved/integrity).
        let is_workspace_member = !is_root
            && !in_node_modules
            && !pkg.link
            && pkg.resolved.is_none()
            && pkg.integrity.is_none();

        if is_root || is_workspace_member {
            let ws_name = pkg
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| {
                    if is_root {
                        raw.name
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                    } else {
                        workspace_link_names
                            .get(pkg_path.as_str())
                            .copied()
                            .map(ToString::to_string)
                    }
                })
                .unwrap_or_else(|| {
                    if is_root {
                        "npm-root".to_string()
                    } else {
                        pkg_path
                            .rsplit('/')
                            .next()
                            .filter(|s| !s.is_empty())
                            .unwrap_or(pkg_path.as_str())
                            .to_string()
                    }
                });
            let ws_ver = pkg
                .version
                .clone()
                .or_else(|| if is_root { raw.version.clone() } else { None })
                .unwrap_or_default();
            check_field_len(
                Ecosystem::Npm,
                "workspace package name",
                &ws_name,
                MAX_PACKAGE_NAME_BYTES,
            )?;
            check_field_len(
                Ecosystem::Npm,
                "workspace package version",
                &ws_ver,
                MAX_VERSION_BYTES,
            )?;
            let key = Arc::new(NodeKey::new(Ecosystem::Npm, &ws_name, &ws_ver, "workspace"));
            if !graph.roots.contains(key.as_ref()) {
                graph.roots.push((*key).clone());
            }
            path_to_key.insert(pkg_path.clone(), Arc::clone(&key));
            graph
                .nodes
                .entry((*key).clone())
                .or_insert_with(|| PackageNode {
                    key: (*key).clone(),
                    raw_name: ws_name,
                    source: PackageSource::Workspace,
                    checksums: BTreeMap::new(),
                    dependencies: Vec::new(),
                    direct: true,
                    flags: LockfileFlags::default(),
                    line,
                });
            continue;
        }

        // External link (`link: true` pointing outside the lockfile's workspace members):
        // record as a local `Path` dependency so it surfaces as LRD-002.
        if pkg.link {
            let dir_name = extract_node_modules_name(pkg_path).unwrap_or(pkg_path.as_str());
            let canonical_name = pkg
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(dir_name)
                .to_string();
            let version = pkg.version.clone().unwrap_or_default();
            check_field_len(
                Ecosystem::Npm,
                "package name",
                &canonical_name,
                MAX_NPM_PACKAGE_NAME_BYTES,
            )?;
            check_field_len(
                Ecosystem::Npm,
                "package version",
                &version,
                MAX_VERSION_BYTES,
            )?;
            let target_path = pkg.resolved.clone().unwrap_or_else(|| pkg_path.clone());
            let source = PackageSource::Path { path: target_path };
            let key = Arc::new(NodeKey::new(
                Ecosystem::Npm,
                &canonical_name,
                &version,
                source.canonical_key(),
            ));
            path_to_key.insert(pkg_path.clone(), Arc::clone(&key));
            let flags = LockfileFlags {
                requires_build: pkg.has_install_script,
                has_bin: pkg.bin,
                dev_only: pkg.dev || pkg.dev_optional,
                optional_only: pkg.optional || pkg.dev_optional,
                in_bundle: pkg.in_bundle || pkg.bundled,
                ..LockfileFlags::default()
            };
            graph
                .nodes
                .entry((*key).clone())
                .or_insert_with(|| PackageNode {
                    key: (*key).clone(),
                    raw_name: canonical_name,
                    source,
                    checksums: BTreeMap::new(),
                    dependencies: Vec::new(),
                    direct: false,
                    flags,
                    line,
                });
            continue;
        }

        // Regular non-root, non-link package entry MUST carry a non-empty `version`.
        let version = pkg
            .version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| LrdError::Parse {
                ecosystem: Ecosystem::Npm,
                message: format!("package entry '{pkg_path}' is missing required 'version'"),
            })?
            .to_string();

        let dir_name = extract_node_modules_name(pkg_path).unwrap_or(pkg_path.as_str());
        let canonical_name = pkg
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(dir_name)
            .to_string();

        check_field_len(
            Ecosystem::Npm,
            "package name",
            &canonical_name,
            MAX_NPM_PACKAGE_NAME_BYTES,
        )?;
        check_field_len(
            Ecosystem::Npm,
            "package version",
            &version,
            MAX_VERSION_BYTES,
        )?;

        let is_bundled = pkg.in_bundle || pkg.bundled;
        let mut flags = LockfileFlags {
            requires_build: pkg.has_install_script,
            has_bin: pkg.bin,
            dev_only: pkg.dev || pkg.dev_optional,
            optional_only: pkg.optional || pkg.dev_optional,
            in_bundle: is_bundled,
            ..LockfileFlags::default()
        };

        let (source, checksums) = classify_npm_package(
            &canonical_name,
            &version,
            pkg.resolved.as_deref(),
            pkg.integrity.as_deref(),
            &mut flags,
        );

        // A bundled dependency without standalone integrity is only covered if an enclosing
        // non-root parent package carries an integrity hash of its own.
        if is_bundled
            && checksums.is_empty()
            && !enclosing_parent_has_integrity(pkg_path, &packages)
        {
            flags.unhashed_artifacts.push("tarball".to_string());
            graph.parse_warnings.push(format!(
                "{canonical_name}@{version} ({pkg_path}): marked inBundle/bundled without standalone integrity and no enclosing parent carries integrity"
            ));
        }

        if let Some(ck) = checksums.get("tarball") {
            hashes_by_name_ver
                .entry((canonical_name.clone(), version.clone()))
                .or_default()
                .record(&ck.value);
        }

        regular_entries.push(ParsedNpmEntry {
            pkg_path: pkg_path.as_str(),
            line,
            canonical_name,
            version,
            source,
            checksums,
            flags,
            is_bundled,
        });
    }
    drop(line_map);

    // Build ONE shared, bounded `HashConflict` per conflicting `(name, version)` and drop the
    // full distinct-hash sets immediately so node materialization stays O(1) memory per node.
    let mut conflicts_by_name_ver: HashMap<String, HashMap<String, HashConflict>> = HashMap::new();
    for ((name, ver), tracker) in hashes_by_name_ver {
        if let Some(conflict) = tracker.into_conflict("tarball") {
            conflicts_by_name_ver
                .entry(name)
                .or_default()
                .insert(ver, conflict);
        }
    }

    // Sort entries so non-bundled, hashed, non-mismatched, shallower (top-level) installs always
    // claim the plain `source_key` ahead of bundled, unhashed, or deeply nested copies.
    regular_entries.sort_by(|a, b| {
        a.is_bundled
            .cmp(&b.is_bundled)
            .then_with(|| a.checksums.is_empty().cmp(&b.checksums.is_empty()))
            .then_with(|| {
                a.flags
                    .tarball_name_mismatch
                    .is_some()
                    .cmp(&b.flags.tarball_name_mismatch.is_some())
            })
            .then_with(|| {
                a.pkg_path
                    .matches("node_modules/")
                    .count()
                    .cmp(&b.pkg_path.matches("node_modules/").count())
            })
            .then_with(|| a.pkg_path.cmp(b.pkg_path))
    });

    // Materialize regular entries: NEVER merge two install paths whose `resolved` URL,
    // `integrity`, `tarball_name_mismatch`, or bundled-unhashed status differ, and never let a
    // bundled or checksum-less copy steal the plain `source_key` from a hashed registry install.
    let mut base_key_arcs: HashMap<NodeKey, Arc<NodeKey>> = HashMap::new();
    for mut entry in regular_entries {
        if let Some(conflict) = conflicts_by_name_ver
            .get(entry.canonical_name.as_str())
            .and_then(|by_ver| by_ver.get(entry.version.as_str()))
        {
            entry.flags.conflicting_hashes.push(conflict.clone());
        }

        let base_source_key = entry.source.canonical_key();
        let initial_source_key = if entry.flags.tarball_name_mismatch.is_some() {
            format!("{base_source_key}#mismatch@{}", entry.pkg_path)
        } else if entry.is_bundled {
            format!("{base_source_key}#bundle@{}", entry.pkg_path)
        } else if entry.checksums.is_empty() {
            format!("{base_source_key}#unhashed@{}", entry.pkg_path)
        } else {
            base_source_key.clone()
        };

        let candidate_key = NodeKey::new(
            Ecosystem::Npm,
            &entry.canonical_name,
            &entry.version,
            &initial_source_key,
        );

        let can_merge = graph.nodes.get(&candidate_key).is_some_and(|existing| {
            existing.source == entry.source
                && existing.checksums == entry.checksums
                && existing.flags.tarball_name_mismatch == entry.flags.tarball_name_mismatch
                && existing.flags.in_bundle == entry.flags.in_bundle
                && existing.flags.unhashed_artifacts == entry.flags.unhashed_artifacts
        });

        if can_merge {
            if let Some(existing) = graph.nodes.get_mut(&candidate_key) {
                existing.flags.requires_build |= entry.flags.requires_build;
                existing.flags.has_bin |= entry.flags.has_bin;
                existing.flags.dev_only &= entry.flags.dev_only;
                existing.flags.optional_only &= entry.flags.optional_only;
            }
            let arc = base_key_arcs
                .entry(candidate_key.clone())
                .or_insert_with(|| Arc::new(candidate_key))
                .clone();
            path_to_key.insert(entry.pkg_path.to_string(), arc);
        } else {
            let took_candidate = !graph.nodes.contains_key(&candidate_key);
            let final_key = if took_candidate {
                candidate_key
            } else {
                NodeKey::new(
                    Ecosystem::Npm,
                    &entry.canonical_name,
                    &entry.version,
                    format!("{base_source_key}#path:{}", entry.pkg_path),
                )
            };
            let key_arc = Arc::new(final_key.clone());
            if took_candidate {
                base_key_arcs.insert(final_key.clone(), Arc::clone(&key_arc));
            }
            path_to_key.insert(entry.pkg_path.to_string(), key_arc);
            graph.nodes.insert(
                final_key.clone(),
                PackageNode {
                    key: final_key,
                    raw_name: entry.canonical_name,
                    source: entry.source,
                    checksums: entry.checksums,
                    dependencies: Vec::new(),
                    direct: false,
                    flags: entry.flags,
                    line: entry.line,
                },
            );
        }
    }
    drop(base_key_arcs);
    drop(conflicts_by_name_ver);

    // Resolve dependency edges using bounded Node.js `node_modules` directory-climbing resolution.
    let roots_set: HashSet<NodeKey> = graph.roots.iter().cloned().collect();
    let mut direct_targets: Vec<Arc<NodeKey>> = Vec::new();
    let mut seen_edges: HashMap<Arc<NodeKey>, HashSet<NpmEdgeSig>> = HashMap::new();
    let mut interner = StringInterner::default();
    let mut climb_buf = String::with_capacity(256);
    let mut total_edges = 0usize;
    let mut unresolved_required = 0usize;

    for (owner_path, pkg) in &packages {
        let Some(owner_key) = resolve_path_key(owner_path, &path_to_key, &link_targets) else {
            continue;
        };
        let owner_is_root = roots_set.contains(owner_key.as_ref());

        let dep_groups: [(&BTreeMap<String, String>, DepKind, bool); 4] = [
            (&pkg.dependencies, DepKind::Normal, true),
            (&pkg.dev_dependencies, DepKind::Dev, true),
            (&pkg.optional_dependencies, DepKind::Optional, false),
            (&pkg.peer_dependencies, DepKind::Peer, true),
        ];

        let mut resolved_edges = Vec::new();
        for (deps, kind, default_required) in dep_groups {
            for (dep_name, dep_spec) in deps {
                check_field_len(
                    Ecosystem::Npm,
                    "dependency name",
                    dep_name,
                    MAX_NPM_PACKAGE_NAME_BYTES,
                )?;
                let is_optional_peer = kind == DepKind::Peer
                    && pkg
                        .peer_dependencies_meta
                        .get(dep_name)
                        .is_some_and(|m| m.optional);
                let required = default_required && !is_optional_peer;

                let target_key = resolve_npm_dependency(
                    owner_path,
                    dep_name,
                    &path_to_key,
                    &link_targets,
                    &mut climb_buf,
                );
                if target_key.is_none() {
                    if !required {
                        continue;
                    }
                    unresolved_required += 1;
                    if unresolved_required <= MAX_PARSE_WARNINGS {
                        graph.parse_warnings.push(format!(
                            "{}: required {:?} dependency '{}' ({}) could not be resolved in 'packages'",
                            owner_key.display_id(),
                            kind,
                            dep_name,
                            dep_spec
                        ));
                    }
                }
                if owner_is_root {
                    if let Some(ref tk) = target_key {
                        direct_targets.push(Arc::clone(tk));
                    }
                }
                let target_version = target_key
                    .as_ref()
                    .filter(|tk| !tk.version.is_empty())
                    .map(|tk| interner.intern(&tk.version));
                let target_name = match target_key.as_ref() {
                    Some(tk) => interner.intern(&tk.name),
                    None => interner.intern(dep_name),
                };
                resolved_edges.push(DepEdge {
                    target_name,
                    target_version,
                    target_key,
                    kind,
                    marker: None,
                    owner_instance: None,
                    target_instance: None,
                });
            }
        }

        if let Some(node) = graph.nodes.get_mut(owner_key.as_ref()) {
            let seen = seen_edges.entry(Arc::clone(&owner_key)).or_default();
            for edge in resolved_edges {
                let sig = (
                    Arc::clone(&edge.target_name),
                    edge.target_key.as_ref().map(Arc::clone),
                    edge.kind,
                );
                if seen.insert(sig) {
                    charge_edge_budget(Ecosystem::Npm, &mut total_edges, 1)?;
                    node.dependencies.push(edge);
                }
            }
        }
    }

    if unresolved_required > MAX_PARSE_WARNINGS {
        graph.parse_warnings.push(format!(
            "{} further required dependencies could not be resolved in 'packages'",
            unresolved_required - MAX_PARSE_WARNINGS
        ));
    }

    for tk in direct_targets {
        if let Some(node) = graph.nodes.get_mut(tk.as_ref()) {
            node.direct = true;
        }
    }

    // LockfileVersion 2 legacy top-level `"dependencies"` cross-check against `"packages"`.
    if raw.lockfile_version == Some(2) {
        if let Some(ref legacy) = raw.dependencies {
            let mut mismatch_count = 0usize;
            crosscheck_v2_legacy_deps(
                "",
                legacy,
                &packages,
                0,
                &mut mismatch_count,
                &mut graph.parse_warnings,
                &mut climb_buf,
            )?;
            if mismatch_count > MAX_PARSE_WARNINGS {
                graph.parse_warnings.push(format!(
                    "{} further lockfileVersion 2 legacy 'dependencies' discrepancies omitted",
                    mismatch_count - MAX_PARSE_WARNINGS
                ));
            }
        }
    }

    Ok(graph)
}

#[derive(Default)]
struct SriConflictTracker {
    by_alg: HashMap<String, String>,
    common_algs: Option<HashSet<String>>,
    has_conflict: bool,
    distinct_seen: HashSet<String>,
    samples: BTreeSet<String>,
}

impl SriConflictTracker {
    fn record(&mut self, raw: &str) {
        let norm = normalize_sri_string(raw);
        if !self.distinct_seen.insert(norm.clone()) {
            return;
        }
        if self.samples.len() < MAX_CONFLICT_SAMPLE_HASHES {
            self.samples.insert(norm);
        } else if self.samples.last().is_some_and(|last| norm < *last) {
            self.samples.pop_last();
            self.samples.insert(norm);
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

    fn into_conflict(self, artifact_key: &str) -> Option<HashConflict> {
        if !self.has_conflict {
            return None;
        }
        let samples: Arc<[Arc<str>]> = self.samples.into_iter().map(Arc::from).collect();
        Some(HashConflict {
            artifact_key: Arc::from(artifact_key),
            sample_hashes: samples,
            total_distinct: self.distinct_seen.len(),
        })
    }
}

struct ParsedNpmEntry<'a> {
    pkg_path: &'a str,
    line: Option<usize>,
    canonical_name: String,
    version: String,
    source: PackageSource,
    checksums: BTreeMap<String, ArtifactChecksum>,
    flags: LockfileFlags,
    is_bundled: bool,
}

fn check_npm_path_bounds(pkg_path: &str) -> Result<(), LrdError> {
    check_field_len(
        Ecosystem::Npm,
        "packages key path",
        pkg_path,
        MAX_NPM_PATH_BYTES,
    )?;
    let segments = pkg_path.bytes().filter(|&b| b == b'/').count();
    if segments > MAX_NPM_PATH_SEGMENTS {
        return Err(LrdError::Parse {
            ecosystem: Ecosystem::Npm,
            message: format!(
                "packages key path has {segments} '/' segments, exceeding maximum of {MAX_NPM_PATH_SEGMENTS}"
            ),
        });
    }
    Ok(())
}

fn classify_npm_package(
    canonical_name: &str,
    version: &str,
    resolved: Option<&str>,
    integrity: Option<&str>,
    flags: &mut LockfileFlags,
) -> (PackageSource, BTreeMap<String, ArtifactChecksum>) {
    let mut checksums = BTreeMap::new();
    if let Some(integ) = integrity.map(str::trim).filter(|s| !s.is_empty()) {
        let kind = if integ
            .split_ascii_whitespace()
            .any(|t| t.starts_with("sha512-"))
        {
            ChecksumKind::Sha512Sri
        } else if integ
            .split_ascii_whitespace()
            .any(|t| t.starts_with("sha256-"))
        {
            ChecksumKind::Sha256Sri
        } else {
            ChecksumKind::Opaque
        };
        checksums.insert(
            "tarball".to_string(),
            ArtifactChecksum {
                artifact_key: "tarball".to_string(),
                kind,
                value: integ.to_string(),
                url: resolved.map(ToString::to_string),
            },
        );
    }

    let Some(url) = resolved.map(str::trim).filter(|s| !s.is_empty()) else {
        return (
            PackageSource::OfficialRegistry {
                url: "https://registry.npmjs.org".to_string(),
            },
            checksums,
        );
    };

    if let Some(path) = url.strip_prefix("file:") {
        return (
            PackageSource::Path {
                path: path.to_string(),
            },
            checksums,
        );
    }

    if url.starts_with("git+")
        || url.starts_with("git://")
        || url.starts_with("ssh://")
        || url.starts_with("git@")
    {
        let stripped = url.strip_prefix("git+").unwrap_or(url);
        let (url_part, frag) = match stripped.split_once('#') {
            Some((u, f)) => (u, Some(f)),
            None => (stripped, None),
        };
        let pinned = frag.is_some_and(is_full_git_sha);
        return (
            PackageSource::Git {
                url: url_part.to_string(),
                rev: frag.map(ToString::to_string),
                pinned,
            },
            checksums,
        );
    }

    let is_https = url
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"));
    let is_http = url
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("http"));

    if is_https || is_http {
        let official_host = extract_url_host(url)
            .as_deref()
            .is_some_and(|h| OFFICIAL_NPM_HOSTS.contains(&h));
        if let Some(mismatch) =
            check_tarball_name_mismatch(canonical_name, version, url, official_host)
        {
            flags.tarball_name_mismatch = Some(mismatch);
        }
    }

    if extract_https_url_host(url)
        .as_deref()
        .is_some_and(|h| OFFICIAL_NPM_HOSTS.contains(&h))
    {
        return (
            PackageSource::OfficialRegistry {
                url: url.to_string(),
            },
            checksums,
        );
    }

    // Non-official hosts, insecure `http://` URLs, and unknown URL schemes never default to
    // `OfficialRegistry`.
    (
        PackageSource::TarballUrl {
            url: url.to_string(),
        },
        checksums,
    )
}

/// Extract the package name segment after the final `node_modules/` component.
fn extract_node_modules_name(pkg_path: &str) -> Option<&str> {
    if let Some((_, tail)) = pkg_path.rsplit_once("node_modules/") {
        if !tail.is_empty() {
            return Some(tail);
        }
    }
    None
}

/// True if an enclosing non-root package in `"packages"` carries an `integrity` hash.
fn enclosing_parent_has_integrity(
    pkg_path: &str,
    packages: &BTreeMap<String, RawNpmPackage>,
) -> bool {
    let mut cur = pkg_path;
    while let Some((prefix, _)) = cur.rsplit_once("/node_modules/") {
        if prefix.is_empty() {
            break;
        }
        if let Some(parent) = packages.get(prefix) {
            if parent
                .integrity
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                return true;
            }
        }
        cur = prefix;
    }
    false
}

fn resolve_path_key(
    path: &str,
    path_to_key: &HashMap<String, Arc<NodeKey>>,
    link_targets: &HashMap<String, String>,
) -> Option<Arc<NodeKey>> {
    if let Some(k) = path_to_key.get(path) {
        return Some(Arc::clone(k));
    }
    let target = link_targets.get(path)?;
    path_to_key.get(target).map(Arc::clone)
}

/// Climb directory prefixes from `owner_path` to root `""` to locate `node_modules/<dep_name>`,
/// reusing one scratch buffer and capping steps at `MAX_NPM_PATH_SEGMENTS + 1`.
fn resolve_npm_dependency(
    owner_path: &str,
    dep_name: &str,
    path_to_key: &HashMap<String, Arc<NodeKey>>,
    link_targets: &HashMap<String, String>,
    buf: &mut String,
) -> Option<Arc<NodeKey>> {
    let mut cur: &str = owner_path;
    for _ in 0..=MAX_NPM_PATH_SEGMENTS {
        buf.clear();
        if cur.is_empty() {
            buf.push_str("node_modules/");
            buf.push_str(dep_name);
        } else {
            buf.push_str(cur);
            buf.push_str("/node_modules/");
            buf.push_str(dep_name);
        }
        if let Some(k) = resolve_path_key(buf.as_str(), path_to_key, link_targets) {
            return Some(k);
        }
        if cur.is_empty() {
            return None;
        }
        cur = match cur.rsplit_once('/') {
            Some((parent, _)) => parent,
            None => "",
        };
    }
    None
}

fn crosscheck_v2_legacy_deps(
    parent_path: &str,
    legacy: &BTreeMap<String, RawLegacyDep>,
    packages: &BTreeMap<String, RawNpmPackage>,
    depth: usize,
    mismatch_count: &mut usize,
    warnings: &mut Vec<String>,
    buf: &mut String,
) -> Result<(), LrdError> {
    if depth >= MAX_JSON_DEPTH {
        return Ok(());
    }
    for (dep_name, dep) in legacy {
        check_field_len(
            Ecosystem::Npm,
            "legacy dependency name",
            dep_name,
            MAX_NPM_PACKAGE_NAME_BYTES,
        )?;
        let exact_path = if parent_path.is_empty() {
            format!("node_modules/{dep_name}")
        } else {
            format!("{parent_path}/node_modules/{dep_name}")
        };
        let found = find_package_entry(&exact_path, dep_name, parent_path, packages, buf);
        match found {
            None => {
                *mismatch_count += 1;
                if *mismatch_count <= MAX_PARSE_WARNINGS {
                    warnings.push(format!(
                        "lockfileVersion 2 legacy 'dependencies' entry '{exact_path}' is absent from 'packages'"
                    ));
                }
            }
            Some((matched_path, pkg)) => {
                if let (Some(lv), Some(pv)) = (dep.version.as_deref(), pkg.version.as_deref()) {
                    if lv != pv {
                        *mismatch_count += 1;
                        if *mismatch_count <= MAX_PARSE_WARNINGS {
                            warnings.push(format!(
                                "lockfileVersion 2 discrepancy for '{matched_path}': legacy version '{lv}' != packages version '{pv}'"
                            ));
                        }
                    }
                }
                if let (Some(lr), Some(pr)) = (dep.resolved.as_deref(), pkg.resolved.as_deref()) {
                    if lr != pr {
                        *mismatch_count += 1;
                        if *mismatch_count <= MAX_PARSE_WARNINGS {
                            warnings.push(format!(
                                "lockfileVersion 2 discrepancy for '{matched_path}': legacy resolved '{lr}' != packages resolved '{pr}'"
                            ));
                        }
                    }
                }
                if let (Some(li), Some(pi)) = (dep.integrity.as_deref(), pkg.integrity.as_deref()) {
                    if li != pi {
                        *mismatch_count += 1;
                        if *mismatch_count <= MAX_PARSE_WARNINGS {
                            warnings.push(format!(
                                "lockfileVersion 2 discrepancy for '{matched_path}': legacy integrity '{li}' != packages integrity '{pi}'"
                            ));
                        }
                    }
                }
                if !dep.dependencies.is_empty() {
                    crosscheck_v2_legacy_deps(
                        matched_path,
                        &dep.dependencies,
                        packages,
                        depth + 1,
                        mismatch_count,
                        warnings,
                        buf,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn find_package_entry<'a>(
    exact_path: &str,
    dep_name: &str,
    parent_path: &str,
    packages: &'a BTreeMap<String, RawNpmPackage>,
    buf: &mut String,
) -> Option<(&'a str, &'a RawNpmPackage)> {
    if let Some((k, v)) = packages.get_key_value(exact_path) {
        return Some((k.as_str(), v));
    }
    let mut cur = parent_path;
    for _ in 0..=MAX_NPM_PATH_SEGMENTS {
        buf.clear();
        if cur.is_empty() {
            buf.push_str("node_modules/");
            buf.push_str(dep_name);
        } else {
            buf.push_str(cur);
            buf.push_str("/node_modules/");
            buf.push_str(dep_name);
        }
        if let Some((k, v)) = packages.get_key_value(buf.as_str()) {
            return Some((k.as_str(), v));
        }
        if cur.is_empty() {
            return None;
        }
        cur = match cur.rsplit_once('/') {
            Some((p, _)) => p,
            None => "",
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::diff_graphs;
    use crate::model::RuleId;
    use crate::rules::{evaluate_structural_rules, AuditOptions};

    #[test]
    fn parses_v3_dep_kinds_peer_meta_and_install_script() {
        let lock = r#"{
  "name": "demo-web",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "demo-web",
      "version": "1.0.0",
      "dependencies": {
        "express": "^4.19.2"
      },
      "devDependencies": {
        "vitest": "^2.0.0"
      },
      "optionalDependencies": {
        "fsevents": "^2.3.3"
      },
      "peerDependencies": {
        "react": "^18.0.0",
        "optional-peer": "^1.0.0"
      },
      "peerDependenciesMeta": {
        "optional-peer": { "optional": true }
      }
    },
    "node_modules/express": {
      "version": "4.19.2",
      "resolved": "https://registry.npmjs.org/express/-/express-4.19.2.tgz",
      "integrity": "sha512-expr",
      "hasInstallScript": true
    },
    "node_modules/vitest": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/vitest/-/vitest-2.0.0.tgz",
      "integrity": "sha512-vit",
      "dev": true
    },
    "node_modules/react": {
      "version": "18.3.1",
      "resolved": "https://registry.npmjs.org/react/-/react-18.3.1.tgz",
      "integrity": "sha512-rea",
      "peer": true
    }
  }
}"#;
        let g = parse(lock).unwrap();
        assert_eq!(g.format_version, "v3");
        assert!(g.parse_warnings.is_empty(), "{:?}", g.parse_warnings);
        let root = g.nodes.get(&g.roots[0]).unwrap();
        let kinds: HashMap<&str, DepKind> = root
            .dependencies
            .iter()
            .map(|e| (e.target_name.as_ref(), e.kind))
            .collect();
        assert_eq!(kinds.get("express"), Some(&DepKind::Normal));
        assert_eq!(kinds.get("vitest"), Some(&DepKind::Dev));
        assert_eq!(kinds.get("react"), Some(&DepKind::Peer));
        assert!(!kinds.contains_key("fsevents"));
        assert!(!kinds.contains_key("optional-peer"));

        let expr = g.nodes.values().find(|n| n.key.name == "express").unwrap();
        assert!(expr.flags.requires_build);
        assert!(expr.direct);
        let vit = g.nodes.values().find(|n| n.key.name == "vitest").unwrap();
        assert!(vit.flags.dev_only);
    }

    #[test]
    fn rejects_duplicate_keys_v1_non_object_and_missing_version() {
        let dup = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/foo": {"version": "1.0.0"},
    "node_modules/\u0066oo": {"version": "2.0.0"}
  }
}"#;
        assert!(parse(dup).is_err());

        let v1 = r#"{"lockfileVersion": 1, "dependencies": {"lodash": {"version": "4.17.21"}}}"#;
        assert!(parse(v1).is_err());

        let non_obj = r#"{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": "1.0.0"}}"#;
        assert!(parse(non_obj).is_err());

        let missing_ver = r#"{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}}"#;
        assert!(parse(missing_ver).is_err());
    }

    #[test]
    fn handles_npm_aliases_without_false_tarball_mismatch_and_catches_real_mismatch() {
        let valid_alias = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "app", "dependencies": { "my-alias": "npm:bar@^1.0.0" } },
    "node_modules/my-alias": {
      "name": "bar",
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/bar/-/bar-1.0.0.tgz",
      "integrity": "sha512-bar"
    }
  }
}"#;
        let g = parse(valid_alias).unwrap();
        let bar = g.nodes.values().find(|n| n.key.name == "bar").unwrap();
        assert!(bar.flags.tarball_name_mismatch.is_none());
        assert!(bar.direct);

        let bad_alias = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "app", "dependencies": { "my-alias": "npm:bar@^1.0.0" } },
    "node_modules/my-alias": {
      "name": "bar",
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
      "integrity": "sha512-evil"
    }
  }
}"#;
        let g_bad = parse(bad_alias).unwrap();
        let bar_bad = g_bad.nodes.values().find(|n| n.key.name == "bar").unwrap();
        assert!(bar_bad.flags.tarball_name_mismatch.is_some());
    }

    #[test]
    fn unknown_resolved_scheme_fires_lrd002_and_in_bundle_respects_parent_integrity() {
        let base = parse(r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#).unwrap();
        let head = parse(
            r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "app", "dependencies": { "weird": "1.0.0", "parent": "1.0.0" } },
    "node_modules/weird": {
      "version": "1.0.0",
      "resolved": "ftp://mirror.example/weird-1.0.0.tgz",
      "integrity": "sha512-w"
    },
    "node_modules/parent": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/parent/-/parent-1.0.0.tgz",
      "integrity": "sha512-parent",
      "dependencies": { "bundled-child": "1.0.0" }
    },
    "node_modules/parent/node_modules/bundled-child": {
      "version": "1.0.0",
      "inBundle": true
    }
  }
}"#,
        )
        .unwrap();
        let child = head
            .nodes
            .values()
            .find(|n| n.key.name == "bundled-child")
            .unwrap();
        assert!(child.flags.in_bundle);

        let diff = diff_graphs(&base, &head);
        let findings = evaluate_structural_rules(
            &diff,
            &AuditOptions::new("package-lock.json", 1_798_000_000),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.package_name == "weird" && f.rule_id == RuleId::Lrd002),
            "unknown scheme must raise LRD-002: {findings:#?}"
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.package_name == "bundled-child" && f.rule_id == RuleId::Lrd012),
            "bundled child under hashed parent must not raise false LRD-012: {findings:#?}"
        );
    }

    #[test]
    fn v2_legacy_dependencies_mismatch_emits_parse_warning() {
        let lock = r#"{
  "lockfileVersion": 2,
  "packages": {
    "": { "name": "app", "dependencies": { "left-pad": "1.3.0" } },
    "node_modules/left-pad": {
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
      "integrity": "sha512-real"
    }
  },
  "dependencies": {
    "left-pad": {
      "version": "1.2.0",
      "resolved": "https://evil.example/left-pad-1.2.0.tgz",
      "integrity": "sha512-fake"
    }
  }
}"#;
        let g = parse(lock).unwrap();
        assert!(
            g.parse_warnings
                .iter()
                .any(|w| w.contains("lockfileVersion 2 discrepancy")),
            "{:?}",
            g.parse_warnings
        );
    }
}
