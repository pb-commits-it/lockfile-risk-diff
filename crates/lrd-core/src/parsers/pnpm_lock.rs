use crate::error::LrdError;
use crate::model::{
    extract_https_url_host, extract_url_host, normalize_sri_string, sri_digests_compatible,
    ArtifactChecksum, ChecksumKind, DepEdge, DepKind, Ecosystem, HashConflict, LockfileFlags,
    LockfileGraph, NodeKey, PackageNode, PackageSource,
};
use crate::parsers::cargo_lock::is_full_git_sha;
use crate::parsers::{
    charge_edge_budget, check_field_len, StringInterner, MAX_MARKER_BYTES,
    MAX_NPM_PACKAGE_NAME_BYTES, MAX_PACKAGE_NAME_BYTES, MAX_URL_OR_PATH_BYTES, MAX_VERSION_BYTES,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::Marker;
use yaml_rust2::{Yaml, YamlLoader};

pub(crate) const OFFICIAL_NPM_HOSTS: &[&str] = &["registry.npmjs.org", "registry.yarnpkg.com"];
const MAX_YAML_EVENTS: usize = 2_000_000;
/// pnpm lockfiles nest at most ~6 levels; anything far deeper is hostile input.
const MAX_YAML_DEPTH: usize = 64;

type RawDepSpec = (String, String, DepKind);
/// Deferred edge batch `(owner_key, owner_peer_instance, raw_dep_specs)`.
type DeferredEdgeBatch = (Arc<NodeKey>, Option<Arc<str>>, Vec<RawDepSpec>);
/// (target name, target version, owner instance, target instance) used to deduplicate edges.
type EdgeId = (
    Arc<str>,
    Option<Arc<str>>,
    Option<Arc<str>>,
    Option<Arc<str>>,
);

/// Parse a `pnpm-lock.yaml` (v6 or v9) document into a `LockfileGraph`.
pub fn parse(content: &str) -> Result<LockfileGraph, LrdError> {
    let (loader, line_map) = load_validated_document(content)?;
    let Some(doc) = loader.documents().first() else {
        return Ok(LockfileGraph::new(Ecosystem::Pnpm, "unknown"));
    };
    let Some(root_hash) = doc.as_hash() else {
        return Err(LrdError::Parse {
            ecosystem: Ecosystem::Pnpm,
            message: "top-level YAML document is not a mapping".to_string(),
        });
    };

    let format_version = yaml_get_str(root_hash, "lockfileVersion")
        .map(ToString::to_string)
        .or_else(|| {
            yaml_get(root_hash, "lockfileVersion")
                .and_then(|y| y.as_f64())
                .map(|f| format!("{f:.1}"))
        })
        .unwrap_or_else(|| "9.0".to_string());

    let mut graph = LockfileGraph::new(Ecosystem::Pnpm, format_version.clone());
    let mut name_ver_index: HashMap<(String, String), Arc<NodeKey>> = HashMap::new();
    let mut name_only_index: HashMap<String, Vec<Arc<NodeKey>>> = HashMap::new();
    let mut interner = StringInterner::default();
    let mut total_edges = 0usize;
    // (owner artifact node, owner resolution instance, raw dependency specs). A package node is
    // the artifact identity (name, version, source: what checksums describe); pnpm may resolve
    // it several times in different peer-dependency contexts, each with its own edges, so every
    // edge remembers the owner instance it belongs to and the target instance it leads to.
    let mut deferred_edges: Vec<DeferredEdgeBatch> = Vec::new();
    // Conflicting integrity values already recorded, per (package, artifact key): many peer
    // variants of one package cost O(1) each instead of a rescan of the recorded values.
    let mut recorded_conflicts: HashSet<(NodeKey, String, String)> = HashSet::new();
    let mut saw_requires_build_key = false;

    // 1. Parse `packages:` section (present in both v6 and v9).
    if let Some(pkgs) = yaml_get(root_hash, "packages").and_then(|y| y.as_hash()) {
        for (raw_key_yaml, entry_yaml) in pkgs {
            let Some(raw_key) = raw_key_yaml.as_str() else {
                continue;
            };
            let Some(entry) = entry_yaml.as_hash() else {
                continue;
            };

            let (name, version, inline_url) = parse_pnpm_package_key(raw_key);
            if name.is_empty() {
                continue;
            }
            let max_name = if inline_url.is_some() {
                MAX_PACKAGE_NAME_BYTES
            } else {
                MAX_NPM_PACKAGE_NAME_BYTES
            };
            check_field_len(Ecosystem::Pnpm, "package name", &name, max_name)?;
            let max_ver = if version.contains("://") {
                MAX_URL_OR_PATH_BYTES
            } else {
                MAX_VERSION_BYTES
            };
            check_field_len(Ecosystem::Pnpm, "package version", &version, max_ver)?;
            let peer = peer_suffix(raw_key);
            if let Some(ref p) = peer {
                check_field_len(Ecosystem::Pnpm, "peer context", p, MAX_MARKER_BYTES)?;
            }
            let peer_arc = interner.intern_opt(peer.as_deref());

            let res_hash = yaml_get(entry, "resolution").and_then(|y| y.as_hash());
            if let Some(tb) = res_hash
                .and_then(|h| yaml_get_str(h, "tarball"))
                .or(inline_url.as_deref())
            {
                check_field_len(Ecosystem::Pnpm, "tarball URL", tb, MAX_URL_OR_PATH_BYTES)?;
            }
            let mut flags = LockfileFlags::default();
            let (source, mut checksums) = classify_pnpm_resolution(
                &name,
                &version,
                inline_url.as_deref(),
                res_hash,
                &mut flags,
            );

            let requires_build = yaml_get(entry, "requiresBuild");
            saw_requires_build_key |= requires_build.is_some();
            flags.requires_build = requires_build.and_then(|y| y.as_bool()).unwrap_or(false);
            flags.has_bin = yaml_get(entry, "hasBin")
                .and_then(|y| y.as_bool())
                .unwrap_or(false);

            let key = Arc::new(NodeKey::new(
                Ecosystem::Pnpm,
                &name,
                &version,
                source.canonical_key(),
            ));

            let mut edges_spec = Vec::new();
            collect_pnpm_dep_map(
                yaml_get(entry, "dependencies"),
                DepKind::Normal,
                &mut edges_spec,
            );
            collect_pnpm_dep_map(
                yaml_get(entry, "optionalDependencies"),
                DepKind::Optional,
                &mut edges_spec,
            );

            // Merge if multiple peer-suffixed v6 keys resolve to the same (name, version, source).
            if let Some(existing) = graph.nodes.get_mut(key.as_ref()) {
                existing.flags.requires_build |= flags.requires_build;
                existing.flags.has_bin |= flags.has_bin;
                if existing.flags.tarball_name_mismatch.is_none() {
                    existing.flags.tarball_name_mismatch = flags.tarball_name_mismatch;
                }
                for (ak, ck) in checksums.drain_iter_compat() {
                    match existing.checksums.get(&ak) {
                        None => {
                            existing.checksums.insert(ak, ck);
                        }
                        Some(prev) if !sri_digests_compatible(&prev.value, &ck.value) => {
                            // Peer-variant keys of the same (name, version, source) must share one
                            // tarball; differing integrity values are a swap signal (LRD-001).
                            let prev_norm = normalize_sri_string(&prev.value);
                            let new_norm = normalize_sri_string(&ck.value);
                            let conflicts = &mut existing.flags.conflicting_hashes;
                            if let Some(conflict) =
                                conflicts.iter_mut().find(|c| c.artifact_key.as_ref() == ak)
                            {
                                if recorded_conflicts.insert((
                                    (*key).clone(),
                                    ak.clone(),
                                    new_norm.clone(),
                                )) {
                                    conflict.add_distinct_sample(&new_norm);
                                }
                            } else {
                                recorded_conflicts.insert((
                                    (*key).clone(),
                                    ak.clone(),
                                    prev_norm.clone(),
                                ));
                                recorded_conflicts.insert((
                                    (*key).clone(),
                                    ak.clone(),
                                    new_norm.clone(),
                                ));
                                conflicts.push(HashConflict::from_pair(ak, &prev_norm, &new_norm));
                            }
                        }
                        Some(_) => {}
                    }
                }
                deferred_edges.push((Arc::clone(&key), peer_arc, edges_spec));
            } else {
                let line = line_map.get(raw_key).copied();
                let node = PackageNode {
                    key: (*key).clone(),
                    raw_name: name.clone(),
                    source,
                    checksums,
                    dependencies: Vec::new(),
                    direct: false,
                    flags,
                    line,
                };
                name_ver_index.insert((name.clone(), version.clone()), Arc::clone(&key));
                name_only_index
                    .entry(name)
                    .or_default()
                    .push(Arc::clone(&key));
                deferred_edges.push((Arc::clone(&key), peer_arc, edges_spec));
                graph.nodes.insert((*key).clone(), node);
            }
        }
    }

    // pnpm 9+ (lockfile v9) no longer writes `requiresBuild`, so the lockfile-only LRD-003
    // check cannot see install hooks there. Say so instead of implying coverage.
    let major = format_version
        .split('.')
        .next()
        .and_then(|m| m.trim().parse::<u32>().ok())
        .unwrap_or(9);
    if major >= 9 && !graph.nodes.is_empty() && !saw_requires_build_key {
        graph.parse_warnings.push(format!(
            "pnpm lockfile v{format_version} does not record `requiresBuild`; offline LRD-003 cannot detect install scripts from the lockfile alone (use archive inspection via --bundle or --online --fetch-archives)"
        ));
    }

    // 2. Parse `snapshots:` section (pnpm v9 dependency graph edges).
    if let Some(snaps) = yaml_get(root_hash, "snapshots").and_then(|y| y.as_hash()) {
        for (snap_key_yaml, snap_val) in snaps {
            let Some(snap_key) = snap_key_yaml.as_str() else {
                continue;
            };
            let Some(snap_hash) = snap_val.as_hash() else {
                continue;
            };
            let (name, version, _url) = parse_pnpm_package_key(snap_key);
            if let Some(owner_key) = name_ver_index.get(&(name, version)).cloned() {
                let peer = peer_suffix(snap_key);
                if let Some(ref p) = peer {
                    check_field_len(
                        Ecosystem::Pnpm,
                        "snapshot peer context",
                        p,
                        MAX_MARKER_BYTES,
                    )?;
                }
                let mut edges_spec = Vec::new();
                collect_pnpm_dep_map(
                    yaml_get(snap_hash, "dependencies"),
                    DepKind::Normal,
                    &mut edges_spec,
                );
                collect_pnpm_dep_map(
                    yaml_get(snap_hash, "optionalDependencies"),
                    DepKind::Optional,
                    &mut edges_spec,
                );
                if !edges_spec.is_empty() {
                    let peer_arc = interner.intern_opt(peer.as_deref());
                    deferred_edges.push((owner_key, peer_arc, edges_spec));
                }
            }
        }
    }

    // 3. Parse root importers (both workspace `importers:` and single-package v6 top-level deps).
    let mut importers_list: Vec<(String, Vec<RawDepSpec>)> = Vec::new();
    if let Some(importers) = yaml_get(root_hash, "importers").and_then(|y| y.as_hash()) {
        for (imp_key, imp_val) in importers {
            let Some(imp_name) = imp_key.as_str() else {
                continue;
            };
            check_field_len(
                Ecosystem::Pnpm,
                "importer path",
                imp_name,
                MAX_URL_OR_PATH_BYTES,
            )?;
            let Some(imp_hash) = imp_val.as_hash() else {
                continue;
            };
            let mut imp_deps = Vec::new();
            collect_importer_deps(imp_hash, &mut imp_deps);
            importers_list.push((format!("importer:{imp_name}"), imp_deps));
        }
    } else {
        let mut root_deps = Vec::new();
        collect_importer_deps(root_hash, &mut root_deps);
        if !root_deps.is_empty() {
            importers_list.push(("importer:.".to_string(), root_deps));
        }
    }

    for (imp_name, imp_deps) in importers_list {
        let root_key = Arc::new(NodeKey::new(Ecosystem::Pnpm, &imp_name, "", "workspace"));
        graph.roots.push((*root_key).clone());
        let root_node = PackageNode {
            key: (*root_key).clone(),
            raw_name: imp_name,
            source: PackageSource::Workspace,
            checksums: BTreeMap::new(),
            dependencies: Vec::new(),
            direct: true,
            flags: LockfileFlags::default(),
            line: Some(1),
        };
        graph.nodes.insert((*root_key).clone(), root_node);
        deferred_edges.push((root_key, None, imp_deps));
    }

    // 4. Resolve deferred edges into concrete NodeKeys (deduplicated, with interned strings).
    let mut direct_targets = Vec::new();
    let mut seen_edges: HashMap<Arc<NodeKey>, HashSet<EdgeId>> = HashMap::new();
    let roots: HashSet<NodeKey> = graph.roots.iter().cloned().collect();
    for (owner_key, owner_instance, specs) in deferred_edges {
        let owner_is_root = roots.contains(owner_key.as_ref());
        let mut resolved = Vec::new();
        for (dep_name, dep_ver_spec, kind) in specs {
            let (resolved_name, resolved_ver) = parse_pnpm_dep_version(&dep_name, &dep_ver_spec);
            check_field_len(
                Ecosystem::Pnpm,
                "dependency name",
                &resolved_name,
                MAX_PACKAGE_NAME_BYTES,
            )?;
            let target_instance_raw = peer_suffix(&dep_ver_spec);
            if let Some(ref ti) = target_instance_raw {
                check_field_len(Ecosystem::Pnpm, "target peer context", ti, MAX_MARKER_BYTES)?;
            }
            let target_instance = interner.intern_opt(target_instance_raw.as_deref());
            let target_key = name_ver_index
                .get(&(resolved_name.clone(), resolved_ver.clone()))
                .cloned()
                .or_else(|| {
                    name_only_index
                        .get(&resolved_name)
                        .and_then(|c| c.first())
                        .cloned()
                });
            if owner_is_root {
                if let Some(ref tk) = target_key {
                    direct_targets.push(Arc::clone(tk));
                }
            }
            let target_name_arc = interner.intern(&resolved_name);
            let target_version_arc = if resolved_ver.is_empty() {
                None
            } else {
                Some(interner.intern(&resolved_ver))
            };
            resolved.push(DepEdge {
                target_name: target_name_arc,
                target_version: target_version_arc,
                target_key,
                kind,
                marker: None,
                owner_instance: owner_instance.as_ref().map(Arc::clone),
                target_instance,
            });
        }
        if let Some(node) = graph.nodes.get_mut(owner_key.as_ref()) {
            let seen = seen_edges.entry(Arc::clone(&owner_key)).or_default();
            for edge in resolved {
                let id = (
                    Arc::clone(&edge.target_name),
                    edge.target_version.as_ref().map(Arc::clone),
                    edge.owner_instance.as_ref().map(Arc::clone),
                    edge.target_instance.as_ref().map(Arc::clone),
                );
                if seen.insert(id) {
                    charge_edge_budget(Ecosystem::Pnpm, &mut total_edges, 1)?;
                    node.dependencies.push(edge);
                }
            }
        }
    }

    for tk in direct_targets {
        if let Some(node) = graph.nodes.get_mut(tk.as_ref()) {
            node.direct = true;
        }
    }

    Ok(graph)
}

trait DrainCompat<K, V> {
    fn drain_iter_compat(&mut self) -> Vec<(K, V)>;
}

impl<K: Ord, V> DrainCompat<K, V> for BTreeMap<K, V> {
    fn drain_iter_compat(&mut self) -> Vec<(K, V)> {
        std::mem::take(self).into_iter().collect()
    }
}

/// Streaming, validate-then-materialize YAML load.
///
/// Events are pulled from the parser one at a time and each is validated *before* it is handed
/// to the tree builder, so nothing that fails validation is ever materialized:
/// 1. Any YAML anchor or alias is rejected outright. pnpm never emits them, and `YamlLoader`
///    deep-clones every alias, so even a handful of nested anchors expands exponentially
///    ("billion laughs").
/// 2. Only a single document is accepted; a second document start is rejected immediately
///    (pnpm writes exactly one document, and later documents would otherwise be parsed without
///    being used).
/// 3. Total events and nesting depth are capped.
///
/// Also records exact 1-based line numbers for every mapping key under `packages:`.
fn load_validated_document(
    content: &str,
) -> Result<(YamlLoader, HashMap<String, usize>), LrdError> {
    struct Validator {
        events: usize,
        documents: usize,
        depth: usize,
        in_packages: bool,
        packages_depth: usize,
        expect_key_at_depth: Vec<bool>,
        line_map: HashMap<String, usize>,
    }

    impl Validator {
        /// Validate one event and update the line-map bookkeeping; `Err` stops the load.
        fn check(&mut self, ev: &Event, mark: Marker) -> Result<(), LrdError> {
            self.events += 1;
            if self.events > MAX_YAML_EVENTS {
                return Err(LrdError::YamlBomb(format!(
                    "exceeded {MAX_YAML_EVENTS} YAML events"
                )));
            }
            let anchor_id = match ev {
                Event::Scalar(_, _, id, _)
                | Event::SequenceStart(id, _)
                | Event::MappingStart(id, _) => *id,
                _ => 0,
            };
            if anchor_id != 0 {
                return Err(LrdError::YamlBomb(format!(
                    "YAML anchor at line {} is not allowed (pnpm lockfiles never contain anchors or aliases)",
                    mark.line()
                )));
            }
            match ev {
                Event::Alias(_) => {
                    return Err(LrdError::YamlBomb(format!(
                        "YAML alias at line {} is not allowed (pnpm lockfiles never contain anchors or aliases)",
                        mark.line()
                    )));
                }
                Event::DocumentStart => {
                    self.documents += 1;
                    if self.documents > 1 {
                        return Err(LrdError::Parse {
                            ecosystem: Ecosystem::Pnpm,
                            message: format!(
                                "a second YAML document starts at line {}; pnpm lockfiles contain exactly one document",
                                mark.line()
                            ),
                        });
                    }
                }
                Event::MappingStart(_, _) | Event::SequenceStart(_, _) => {
                    self.depth += 1;
                    if self.depth > MAX_YAML_DEPTH {
                        return Err(LrdError::Parse {
                            ecosystem: Ecosystem::Pnpm,
                            message: format!(
                                "YAML nesting depth exceeds {MAX_YAML_DEPTH} at line {}",
                                mark.line()
                            ),
                        });
                    }
                    self.expect_key_at_depth
                        .push(matches!(ev, Event::MappingStart(_, _)));
                }
                Event::MappingEnd | Event::SequenceEnd => {
                    if matches!(ev, Event::MappingEnd)
                        && self.in_packages
                        && self.depth == self.packages_depth
                    {
                        self.in_packages = false;
                    }
                    self.depth = self.depth.saturating_sub(1);
                    self.expect_key_at_depth.pop();
                    if let Some(last) = self.expect_key_at_depth.last_mut() {
                        *last = !*last;
                    }
                }
                Event::Scalar(val, _, _, _) => {
                    let is_key = self.expect_key_at_depth.last().copied().unwrap_or(false);
                    if is_key {
                        if self.depth == 1 {
                            self.in_packages = val == "packages";
                            if self.in_packages {
                                self.packages_depth = 2;
                            }
                        } else if self.in_packages && self.depth == self.packages_depth {
                            self.line_map.entry(val.clone()).or_insert(mark.line());
                        }
                    }
                    if let Some(last) = self.expect_key_at_depth.last_mut() {
                        *last = !*last;
                    }
                }
                _ => {}
            }
            Ok(())
        }
    }

    let mut validator = Validator {
        events: 0,
        documents: 0,
        depth: 0,
        in_packages: false,
        packages_depth: 0,
        expect_key_at_depth: Vec::new(),
        line_map: HashMap::new(),
    };
    let mut loader = YamlLoader::default();
    let mut parser = Parser::new_from_str(content);
    loop {
        let (ev, mark) = parser.next_token().map_err(|e| LrdError::Parse {
            ecosystem: Ecosystem::Pnpm,
            message: e.to_string(),
        })?;
        validator.check(&ev, mark)?;
        let done = ev == Event::StreamEnd;
        loader.on_event(ev, mark);
        if done {
            break;
        }
    }
    Ok((loader, validator.line_map))
}

fn classify_pnpm_resolution(
    pkg_name: &str,
    pkg_ver: &str,
    inline_url: Option<&str>,
    res_hash: Option<&yaml_rust2::yaml::Hash>,
    flags: &mut LockfileFlags,
) -> (PackageSource, BTreeMap<String, ArtifactChecksum>) {
    let mut checksums = BTreeMap::new();
    let res_type = res_hash.and_then(|h| yaml_get_str(h, "type"));
    let tarball = res_hash
        .and_then(|h| yaml_get_str(h, "tarball"))
        .or(inline_url);
    let integrity = res_hash.and_then(|h| yaml_get_str(h, "integrity"));

    if let Some(integ) = integrity {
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
                url: tarball.map(ToString::to_string),
            },
        );
    }

    if let Some(t) = res_type {
        match t {
            "git" => {
                let repo = res_hash
                    .and_then(|h| yaml_get_str(h, "repo"))
                    .unwrap_or("unknown")
                    .to_string();
                let commit = res_hash
                    .and_then(|h| yaml_get_str(h, "commit"))
                    .map(ToString::to_string);
                let pinned = commit.as_deref().is_some_and(is_full_git_sha);
                return (
                    PackageSource::Git {
                        url: repo,
                        rev: commit,
                        pinned,
                    },
                    checksums,
                );
            }
            "directory" => {
                let dir = res_hash
                    .and_then(|h| yaml_get_str(h, "directory"))
                    .unwrap_or(".")
                    .to_string();
                return (PackageSource::Path { path: dir }, checksums);
            }
            _ => {}
        }
    }

    if let Some(tb) = tarball {
        let official_host = extract_url_host(tb)
            .as_deref()
            .is_some_and(|h| OFFICIAL_NPM_HOSTS.contains(&h));
        if let Some(mismatch) = check_tarball_name_mismatch(pkg_name, pkg_ver, tb, official_host) {
            flags.tarball_name_mismatch = Some(mismatch);
        }
        let official = extract_https_url_host(tb)
            .as_deref()
            .is_some_and(|h| OFFICIAL_NPM_HOSTS.contains(&h));
        if official {
            return (
                PackageSource::OfficialRegistry {
                    url: tb.to_string(),
                },
                checksums,
            );
        }
        return (
            PackageSource::TarballUrl {
                url: tb.to_string(),
            },
            checksums,
        );
    }

    (
        PackageSource::OfficialRegistry {
            url: "https://registry.npmjs.org".to_string(),
        },
        checksums,
    )
}

fn valid_registry_prefix_segments(segs: &[&str]) -> bool {
    segs.iter().all(|seg| {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return false;
        }
        let lower = seg.to_ascii_lowercase();
        !lower.contains("%2e") && !lower.contains("%2f") && !lower.contains("%5c")
    })
}

/// Strictly validate that an npm/pnpm tarball URL matches canonical registry path layout:
/// - Unscoped: `/<name>/-/<name>-<version>.tgz`
/// - Scoped: `/@<scope>/<name>/-/<name>-<version>.tgz` (or canonical `/@<scope>%2f<name>/-/<name>-<version>.tgz`)
///
/// Rejects queries (`?`), fragments (`#`), path traversal, extra segments (unless
/// `allow_prefix_path` is true for corporate registry mirrors such as Artifactory/Nexus), scope
/// smuggling (`/@attacker/lodash` for unscoped `lodash`), prefix spoofing (`lodash-es` for
/// `lodash`), and version mismatches.
pub(crate) fn matches_npm_registry_tarball_layout(
    pkg_name: &str,
    pkg_ver: &str,
    tarball_url: &str,
    allow_prefix_path: bool,
) -> Result<(), String> {
    if extract_url_host(tarball_url).is_none() {
        return Err(format!(
            "tarball URL '{tarball_url}' has malformed or ambiguous authority"
        ));
    }
    if tarball_url.contains('?') || tarball_url.contains('#') {
        return Err(format!(
            "registry tarball URL '{tarball_url}' must not contain query or fragment components"
        ));
    }
    let Some((_, rest)) = tarball_url.split_once("://") else {
        return Err(format!("tarball URL '{tarball_url}' is missing scheme"));
    };
    let Some(slash_idx) = rest.find('/') else {
        return Err(format!("tarball URL '{tarball_url}' is missing path"));
    };
    let path = &rest[slash_idx..];
    if path.contains("//") || path.contains('\\') {
        return Err(format!(
            "registry tarball path '{path}' contains empty or invalid path segments"
        ));
    }
    if pkg_ver.is_empty()
        || pkg_ver.contains('/')
        || pkg_ver.contains('?')
        || pkg_ver.contains('#')
        || pkg_ver.contains('\\')
        || pkg_ver.contains('%')
        || pkg_ver.contains("://")
        || pkg_ver == "."
        || pkg_ver == ".."
    {
        return Err(format!(
            "registry tarball path '{path}' cannot match package '{pkg_name}@{pkg_ver}'"
        ));
    }
    let Some((before_dash, filename)) = path.split_once("/-/") else {
        return Err(format!(
            "registry tarball path '{path}' does not follow canonical '/<pkg>/-/<file>.tgz' layout for '{pkg_name}@{pkg_ver}'"
        ));
    };
    if filename.contains('/') || filename.contains('%') || filename.contains('\\') {
        return Err(format!(
            "registry tarball path '{path}' has unexpected extra segments after '/-/'"
        ));
    }

    if pkg_name.starts_with('@') {
        let Some((scope, leaf)) = pkg_name.split_once('/') else {
            return Err(format!(
                "scoped package name '{pkg_name}' is malformed for tarball '{path}'"
            ));
        };
        if scope.len() <= 1
            || leaf.is_empty()
            || leaf.contains('/')
            || scope.contains('%')
            || leaf.contains('%')
            || scope == "@."
            || scope == "@.."
            || leaf == "."
            || leaf == ".."
        {
            return Err(format!(
                "scoped package name '{pkg_name}' cannot match tarball '{path}'"
            ));
        }
        let expected_file = format!("{leaf}-{pkg_ver}.tgz");
        if filename != expected_file {
            return Err(format!(
                "tarball filename '{filename}' does not match '{pkg_name}@{pkg_ver}' (expected '{expected_file}')"
            ));
        }
        let enc_lower = format!("{scope}%2f{leaf}");
        let enc_upper = format!("{scope}%2F{leaf}");
        if !allow_prefix_path {
            if before_dash == format!("/{scope}/{leaf}")
                || before_dash == format!("/{enc_lower}")
                || before_dash == format!("/{enc_upper}")
            {
                return Ok(());
            }
            return Err(format!(
                "official registry tarball path '{path}' does not match scoped package '{pkg_name}@{pkg_ver}'"
            ));
        }
        let Some(trimmed) = before_dash.strip_prefix('/') else {
            return Err(format!("registry tarball path '{path}' is malformed"));
        };
        let segs: Vec<&str> = trimmed.split('/').collect();
        let unencoded_ok = segs.len() >= 2
            && segs[segs.len() - 2] == scope
            && segs[segs.len() - 1] == leaf
            && valid_registry_prefix_segments(&segs[..segs.len() - 2]);
        let encoded_ok = !segs.is_empty()
            && (segs[segs.len() - 1] == enc_lower || segs[segs.len() - 1] == enc_upper)
            && valid_registry_prefix_segments(&segs[..segs.len() - 1]);
        if unencoded_ok || encoded_ok {
            Ok(())
        } else {
            Err(format!(
                "registry tarball path '{path}' does not match scoped package '{pkg_name}@{pkg_ver}'"
            ))
        }
    } else {
        if pkg_name.is_empty()
            || pkg_name.contains('/')
            || pkg_name.contains('%')
            || pkg_name == "."
            || pkg_name == ".."
        {
            return Err(format!(
                "package name '{pkg_name}' cannot match tarball '{path}'"
            ));
        }
        let expected_file = format!("{pkg_name}-{pkg_ver}.tgz");
        if filename != expected_file {
            return Err(format!(
                "tarball filename '{filename}' does not match '{pkg_name}@{pkg_ver}' (expected '{expected_file}')"
            ));
        }
        if !allow_prefix_path {
            if before_dash == format!("/{pkg_name}") {
                return Ok(());
            }
            return Err(format!(
                "official registry tarball path '{path}' does not match unscoped package '{pkg_name}@{pkg_ver}'"
            ));
        }
        let Some(trimmed) = before_dash.strip_prefix('/') else {
            return Err(format!("registry tarball path '{path}' is malformed"));
        };
        let segs: Vec<&str> = trimmed.split('/').collect();
        if segs.is_empty() || segs[segs.len() - 1] != pkg_name {
            return Err(format!(
                "registry tarball path '{path}' does not match unscoped package '{pkg_name}@{pkg_ver}'"
            ));
        }
        let prefix = &segs[..segs.len() - 1];
        if !valid_registry_prefix_segments(prefix) {
            return Err(format!(
                "registry tarball path '{path}' contains invalid prefix segments"
            ));
        }
        if let Some(prev) = prefix.last() {
            let prev_lower = prev.to_ascii_lowercase();
            if prev.starts_with('@') || prev_lower.starts_with("%40") {
                return Err(format!(
                    "registry tarball path '{path}' carries scope '{prev}' for unscoped package '{pkg_name}@{pkg_ver}'"
                ));
            }
        }
        Ok(())
    }
}

/// Detect pnpm/npm lockfile tarball spoofing where a package's resolved tarball URL does not
/// match the locked `(pkg_name, pkg_ver)`. Official registry hosts enforce exact canonical paths
/// (`/<name>/-/<name>-<version>.tgz` or `/@<scope>/<name>/-/<name>-<version>.tgz`) with no query
/// or fragment; non-official hosts reject fragment spoofing and filename/version mismatches.
pub(crate) fn check_tarball_name_mismatch(
    pkg_name: &str,
    pkg_ver: &str,
    tarball_url: &str,
    is_official_host: bool,
) -> Option<String> {
    if is_official_host {
        return matches_npm_registry_tarball_layout(pkg_name, pkg_ver, tarball_url, false).err();
    }
    if tarball_url.contains('#') {
        return Some(format!(
            "tarball URL '{tarball_url}' contains an unexpected fragment component"
        ));
    }
    let base_pkg = pkg_name.rsplit('/').next().unwrap_or(pkg_name);
    let clean = tarball_url.split(['?', '#']).next().unwrap_or(tarball_url);
    let file = clean.rsplit('/').next()?;
    let stem = file
        .strip_suffix(".tgz")
        .or_else(|| file.strip_suffix(".tar.gz"))?;
    if !pkg_ver.is_empty() && !pkg_ver.contains("://") {
        let expected = format!("{base_pkg}-{pkg_ver}");
        if stem != expected {
            return Some(format!(
                "tarball filename '{file}' does not match '{pkg_name}@{pkg_ver}'"
            ));
        }
        if !pkg_name.starts_with('@') && clean.contains(&format!("/@{base_pkg}/")) {
            return Some(format!(
                "tarball URL '{tarball_url}' uses scoped path for unscoped package '{pkg_name}'"
            ));
        }
        return None;
    }
    let expected_prefix = format!("{base_pkg}-");
    let Some(rest) = stem.strip_prefix(&expected_prefix) else {
        return Some(format!(
            "tarball filename '{file}' does not match package '{pkg_name}'"
        ));
    };
    let looks_like_version = rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
        || rest
            .strip_prefix('v')
            .and_then(|r| r.as_bytes().first())
            .is_some_and(u8::is_ascii_digit);
    if !looks_like_version {
        Some(format!(
            "tarball filename '{file}' does not match package '{pkg_name}'"
        ))
    } else {
        None
    }
}

/// Parse pnpm package/snapshot key across v6 and v9 formats:
/// - `/lodash@4.17.21` -> `("lodash", "4.17.21", None)`
/// - `/@babel/core@7.24.0(react@18.3.1(scheduler@0.23.0))` -> `("@babel/core", "7.24.0", None)`
/// - `pkg@https://cdn.example/pkg-1.0.0.tgz` -> `("pkg", "https://cdn.example/pkg-1.0.0.tgz", Some(...))`
/// - `foo@npm:bar@1.2.3` -> `("bar", "1.2.3", None)`
pub(crate) fn parse_pnpm_package_key(raw: &str) -> (String, String, Option<String>) {
    let s = raw.trim().strip_prefix('/').unwrap_or(raw.trim());
    // Direct URL key without name prefix
    if s.starts_with("https://") || s.starts_with("http://") {
        let name = s
            .split('?')
            .next()
            .and_then(|u| u.rsplit('/').next())
            .unwrap_or(s)
            .to_string();
        return (name, s.to_string(), Some(s.to_string()));
    }

    // Strip balanced trailing peer-dependency parens `(...)`.
    let stripped = strip_peer_parens(s);

    // Split name and version at `@` (skipping leading `@` of scoped packages).
    let search_start = usize::from(stripped.starts_with('@'));
    let Some(rel_at) = stripped[search_start..].find('@') else {
        return (stripped.to_string(), String::new(), None);
    };
    let at_idx = search_start + rel_at;
    let name = &stripped[..at_idx];
    let ver = &stripped[at_idx + 1..];

    // Handle `npm:` alias inside version (e.g. `alias@npm:real@1.2.3`).
    if let Some(aliased) = ver.strip_prefix("npm:") {
        return parse_pnpm_package_key(aliased);
    }

    if ver.starts_with("https://") || ver.starts_with("http://") {
        return (name.to_string(), ver.to_string(), Some(ver.to_string()));
    }

    (name.to_string(), ver.to_string(), None)
}

fn parse_pnpm_dep_version(dep_name: &str, ver_spec: &str) -> (String, String) {
    let s = ver_spec.trim();
    if let Some(aliased) = s.strip_prefix("npm:") {
        let (n, v, _) = parse_pnpm_package_key(aliased);
        return (n, v);
    }
    if s.starts_with('/') {
        let (n, v, _) = parse_pnpm_package_key(s);
        return (n, v);
    }
    let clean_ver = strip_peer_parens(s);
    // pnpm v9 writes aliased dependencies as `alias: real@1.2.3` (no `npm:` prefix).
    // A plain version never contains `@` outside its peer suffix, so an `@` after
    // position 0 means the value is a full package key.
    let is_protocol = [
        "link:",
        "file:",
        "workspace:",
        "http://",
        "https://",
        "git+",
        "git:",
    ]
    .iter()
    .any(|p| clean_ver.starts_with(p));
    if !is_protocol && clean_ver.get(1..).is_some_and(|rest| rest.contains('@')) {
        let (n, v, _) = parse_pnpm_package_key(s);
        if !n.is_empty() && !v.is_empty() {
            return (n, v);
        }
    }
    (dep_name.to_string(), clean_ver.to_string())
}

/// The peer-dependency context suffix of a pnpm key or version (`1.0.0(react@18.2.0)` ->
/// `(react@18.2.0)`), identifying one resolution instance of a package.
fn peer_suffix(s: &str) -> Option<String> {
    let s = s.trim();
    s.find('(').map(|idx| s[idx..].to_string())
}

fn strip_peer_parens(s: &str) -> &str {
    // Find first `(` that starts a trailing peer suffix (preserving everything before it).
    if let Some(idx) = s.find('(') {
        &s[..idx]
    } else {
        s
    }
}

fn collect_importer_deps(hash: &yaml_rust2::yaml::Hash, out: &mut Vec<(String, String, DepKind)>) {
    for (section, kind) in [
        ("dependencies", DepKind::Normal),
        ("devDependencies", DepKind::Dev),
        ("optionalDependencies", DepKind::Optional),
    ] {
        if let Some(map) = yaml_get(hash, section).and_then(|y| y.as_hash()) {
            for (k, v) in map {
                let Some(name) = k.as_str() else {
                    continue;
                };
                let ver = if let Some(s) = v.as_str() {
                    s.to_string()
                } else if let Some(h) = v.as_hash() {
                    yaml_get_str(h, "version").unwrap_or("").to_string()
                } else {
                    String::new()
                };
                if !ver.is_empty() {
                    out.push((name.to_string(), ver, kind));
                }
            }
        }
    }
}

fn collect_pnpm_dep_map(
    val: Option<&Yaml>,
    kind: DepKind,
    out: &mut Vec<(String, String, DepKind)>,
) {
    let Some(map) = val.and_then(|y| y.as_hash()) else {
        return;
    };
    for (k, v) in map {
        let (Some(name), Some(ver)) = (k.as_str(), v.as_str()) else {
            continue;
        };
        out.push((name.to_string(), ver.to_string(), kind));
    }
}

fn yaml_get<'a>(hash: &'a yaml_rust2::yaml::Hash, key: &str) -> Option<&'a Yaml> {
    hash.get(&Yaml::String(key.to_string()))
}

fn yaml_get_str<'a>(hash: &'a yaml_rust2::yaml::Hash, key: &str) -> Option<&'a str> {
    yaml_get(hash, key).and_then(|y| y.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_peer_parens_and_scoped_keys() {
        assert_eq!(
            parse_pnpm_package_key("/@babel/core@7.24.0(react@18.3.1(scheduler@0.23.0))"),
            ("@babel/core".to_string(), "7.24.0".to_string(), None)
        );
        assert_eq!(
            parse_pnpm_package_key("my-alias@npm:@scope/real@2.1.0(peer@1.0.0)"),
            ("@scope/real".to_string(), "2.1.0".to_string(), None)
        );
        let (n, _v, url) = parse_pnpm_package_key("lodash@https://evil.example/evil-1.0.0.tgz");
        assert_eq!(n, "lodash");
        assert_eq!(url.as_deref(), Some("https://evil.example/evil-1.0.0.tgz"));
    }

    #[test]
    fn rejects_yaml_alias_bomb() {
        let mut bomb = String::from("lockfileVersion: '9.0'\na: &a x\nb:\n");
        for _ in 0..10_050 {
            bomb.push_str("  - *a\n");
        }
        let err = parse(&bomb).expect_err("alias bomb should be rejected");
        assert!(matches!(err, LrdError::YamlBomb(_)));
    }

    #[test]
    fn rejects_nested_alias_expansion_bomb_quickly() {
        // Nested anchors: each level references the previous one ten times (~10^5 nodes at a5).
        let mut doc = String::from("lockfileVersion: '9.0'\na0: &a0 [x]\n");
        for n in 1..=5 {
            let prev = n - 1;
            let refs = vec![format!("*a{prev}"); 10].join(", ");
            doc.push_str(&format!("a{n}: &a{n} [{refs}]\n"));
        }
        let start = std::time::Instant::now();
        let err = parse(&doc).expect_err("nested alias document must be rejected");
        assert!(matches!(err, LrdError::YamlBomb(_)), "got {err:?}");
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn rejects_any_single_anchor_or_alias() {
        let doc = "lockfileVersion: '9.0'\nsettings: &s {autoInstallPeers: true}\nother: *s\n";
        let err = parse(doc).expect_err("alias must be rejected");
        assert!(matches!(err, LrdError::YamlBomb(_)), "got {err:?}");
        assert!(err.to_string().contains("alias") || err.to_string().contains("anchor"));

        let anchor_only = "lockfileVersion: '9.0'\nsettings: &s {autoInstallPeers: true}\n";
        let err2 = parse(anchor_only).expect_err("anchor must be rejected");
        assert!(matches!(err2, LrdError::YamlBomb(_)), "got {err2:?}");
    }

    #[test]
    fn rejects_multi_document_streams() {
        let two = "lockfileVersion: '9.0'\n---\npackages: {}\n";
        assert!(parse(two).is_err(), "two-document stream must be rejected");
        // The anchor/alias only appears in the second document.
        let hidden = "lockfileVersion: '9.0'\n---\na: &x [1, 2]\nb: *x\n";
        assert!(
            parse(hidden).is_err(),
            "anchor in a later document must be rejected"
        );
    }

    #[test]
    fn rejects_excessive_nesting_depth() {
        let mut doc = String::from("lockfileVersion: '9.0'\n");
        for depth in 0..200 {
            doc.push_str(&"  ".repeat(depth));
            doc.push_str("k:\n");
        }
        doc.push_str(&"  ".repeat(200));
        doc.push_str("v: 1\n");
        let err = parse(&doc).expect_err("deeply nested document must be rejected");
        assert!(err.to_string().contains("depth"), "{err}");
    }

    #[test]
    fn v9_alias_edges_without_npm_prefix_resolve() {
        let doc = r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      string-width-cjs:
        specifier: npm:string-width@^4.2.0
        version: string-width@4.2.3
      '@scoped/alias':
        specifier: npm:@real/pkg@^1.0.0
        version: '@real/pkg@1.0.0'
packages:
  string-width@4.2.3:
    resolution: {integrity: sha512-sw}
  wrap-ansi@7.0.0:
    resolution: {integrity: sha512-wa}
  '@real/pkg@1.0.0':
    resolution: {integrity: sha512-rp}
snapshots:
  string-width@4.2.3:
    dependencies:
      wrap-ansi-cjs: wrap-ansi@7.0.0
  wrap-ansi@7.0.0: {}
  '@real/pkg@1.0.0': {}
"#;
        let g = parse(doc).unwrap();
        let root = g
            .nodes
            .values()
            .find(|n| n.raw_name == "importer:.")
            .expect("root importer");
        let sw = root
            .dependencies
            .iter()
            .find(|e| e.target_name.as_ref() == "string-width")
            .expect("alias edge resolved to real package name");
        assert_eq!(sw.target_version.as_deref(), Some("4.2.3"));
        assert!(sw.target_key.is_some());
        let scoped = root
            .dependencies
            .iter()
            .find(|e| e.target_name.as_ref() == "@real/pkg")
            .expect("scoped alias edge");
        assert!(scoped.target_key.is_some());
        let sw_node = g
            .nodes
            .values()
            .find(|n| n.key.name == "string-width")
            .unwrap();
        assert!(sw_node.direct);
        let wa = sw_node
            .dependencies
            .iter()
            .find(|e| e.target_name.as_ref() == "wrap-ansi")
            .expect("snapshot alias edge");
        assert_eq!(
            wa.target_key.as_ref().map(|k| k.version.as_str()),
            Some("7.0.0")
        );
    }

    #[test]
    fn v6_peer_variant_integrity_conflict_is_recorded() {
        let doc = r#"lockfileVersion: '6.0'
packages:
  /foo@1.0.0(react@18.2.0):
    resolution: {integrity: sha512-AAAA}
  /foo@1.0.0(react@17.0.2):
    resolution: {integrity: sha512-BBBB}
  /bar@1.0.0(react@18.2.0):
    resolution: {integrity: sha512-SAME}
  /bar@1.0.0(react@17.0.2):
    resolution: {integrity: sha512-SAME}
"#;
        let g = parse(doc).unwrap();
        let foo = g.nodes.values().find(|n| n.key.name == "foo").unwrap();
        assert_eq!(foo.flags.conflicting_hashes.len(), 1);
        assert_eq!(foo.flags.conflicting_hashes[0].sample_hashes.len(), 2);
        assert_eq!(foo.flags.conflicting_hashes[0].total_distinct, 2);
        let bar = g.nodes.values().find(|n| n.key.name == "bar").unwrap();
        assert!(bar.flags.conflicting_hashes.is_empty());
    }

    #[test]
    fn v9_lockfile_warns_that_requires_build_is_not_recorded() {
        let v9 = "lockfileVersion: '9.0'\npackages:\n  esbuild@0.24.0:\n    resolution: {integrity: sha512-e}\n    hasBin: true\nsnapshots:\n  esbuild@0.24.0: {}\n";
        let g = parse(v9).unwrap();
        assert!(
            g.parse_warnings
                .iter()
                .any(|w| w.contains("requiresBuild") && w.contains("LRD-003")),
            "{:?}",
            g.parse_warnings
        );

        let v6 = "lockfileVersion: '6.0'\npackages:\n  /esbuild@0.24.0:\n    resolution: {integrity: sha512-e}\n    requiresBuild: true\n";
        let g6 = parse(v6).unwrap();
        assert!(g6.parse_warnings.is_empty(), "{:?}", g6.parse_warnings);
    }
}
