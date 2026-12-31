use crate::error::LrdError;
use crate::model::{
    extract_https_url_host, normalize_pep503, ArtifactChecksum, ChecksumKind, DepEdge, DepKind,
    Ecosystem, HashConflict, LockfileFlags, LockfileGraph, NodeKey, PackageNode, PackageSource,
};
use crate::parsers::cargo_lock::is_full_git_sha;
use crate::parsers::{
    charge_edge_budget, check_field_len, SelectorIndex, StringInterner, MAX_MARKER_BYTES,
    MAX_PACKAGE_NAME_BYTES, MAX_URL_OR_PATH_BYTES, MAX_VERSION_BYTES,
};
use crate::version::compare_versions;
use serde::Deserialize;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

const OFFICIAL_PYPI_HOSTS: &[&str] = &["pypi.org", "files.pythonhosted.org", "pypi.python.org"];

type PoetryEdgeSig = (Option<Arc<NodeKey>>, Arc<str>, DepKind, Option<Arc<str>>);

/// Maximum number of `[[package]]` blocks accepted in a single `poetry.lock`.
pub const MAX_POETRY_PACKAGES: usize = 100_000;
/// Maximum multi-version candidate fan-out per single dependency specification in `poetry.lock`.
pub const MAX_POETRY_CANDIDATES_PER_DEP: usize = 64;
/// Maximum multi-version candidates linearly scanned for a non-exact constraint on one dependency.
pub const MAX_POETRY_CANDIDATE_SCANS_PER_DEP: usize = 256;
/// Aggregate candidate-scan budget across all range constraints in one `poetry.lock`.
pub const MAX_POETRY_TOTAL_CANDIDATE_SCANS: usize = 250_000;

/// Individually reported unresolved required dependencies per lockfile.
const MAX_UNMATCHED_WARNINGS: usize = 20;

#[derive(Deserialize)]
struct RawPoetryLock {
    #[serde(default)]
    package: Vec<RawPoetryPackage>,
    metadata: Option<RawPoetryMetadata>,
}

#[derive(Deserialize)]
struct RawPoetryMetadata {
    #[serde(rename = "lock-version")]
    lock_version: Option<String>,
    #[serde(default)]
    files: BTreeMap<String, Vec<RawPoetryFile>>,
}

#[derive(Clone, Deserialize)]
struct RawPoetryFile {
    file: String,
    hash: Option<String>,
}

#[derive(Deserialize)]
struct RawPoetryPackage {
    name: String,
    version: String,
    #[serde(default)]
    optional: bool,
    category: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    files: Vec<RawPoetryFile>,
    source: Option<RawPoetrySource>,
    #[serde(default)]
    dependencies: BTreeMap<String, RawPoetryDepSpec>,
    #[serde(default)]
    extras: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct RawPoetrySource {
    #[serde(rename = "type")]
    kind: String,
    url: Option<String>,
    reference: Option<String>,
    resolved_reference: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawPoetryDepSpec {
    Version(String),
    Table(RawPoetryDepTable),
    List(Vec<RawPoetryDepTable>),
}

#[derive(Deserialize)]
struct RawPoetryDepTable {
    version: Option<String>,
    #[serde(default)]
    optional: bool,
    markers: Option<String>,
}

struct PoetryDep {
    name: String,
    version_spec: Option<String>,
    marker: Option<String>,
    kind: DepKind,
}

/// Parse a `poetry.lock` (v1 or v2) TOML document into a `LockfileGraph`.
pub fn parse(content: &str) -> Result<LockfileGraph, LrdError> {
    if content.trim().is_empty() {
        return Ok(LockfileGraph::new(Ecosystem::Poetry, "v2.0"));
    }

    let raw: RawPoetryLock = toml::from_str(content).map_err(|e| LrdError::Parse {
        ecosystem: Ecosystem::Poetry,
        message: e.to_string(),
    })?;

    if raw.package.len() > MAX_POETRY_PACKAGES {
        return Err(LrdError::Parse {
            ecosystem: Ecosystem::Poetry,
            message: format!(
                "poetry.lock has {} [[package]] entries, exceeding maximum of {MAX_POETRY_PACKAGES}",
                raw.package.len()
            ),
        });
    }

    let format_version = raw
        .metadata
        .as_ref()
        .and_then(|m| m.lock_version.as_deref())
        .map(|v| format!("v{v}"))
        .unwrap_or_else(|| "v2.0".to_string());

    let mut graph = LockfileGraph::new(Ecosystem::Poetry, format_version);
    let block_lines = collect_package_header_lines(content);

    // Index v1 `[metadata.files]` by PEP 503 canonical package name for fallback lookup.
    let v1_files: HashMap<String, Vec<RawPoetryFile>> = raw
        .metadata
        .as_ref()
        .map(|m| {
            let mut map: HashMap<String, Vec<RawPoetryFile>> = HashMap::new();
            for (pkg_name, files) in &m.files {
                map.entry(normalize_pep503(pkg_name))
                    .or_default()
                    .extend(files.iter().cloned());
            }
            map
        })
        .unwrap_or_default();

    let mut name_index = SelectorIndex::default();
    let mut interner = StringInterner::default();
    let mut raw_deps: Vec<(Arc<NodeKey>, Vec<PoetryDep>)> = Vec::with_capacity(raw.package.len());
    // Deduplicated distinct hash sets per `(NodeKey, artifact_key)` populated only when two
    // differing hashes are observed for the same artifact (within or across `[[package]]` blocks).
    let mut conflict_sets: BTreeMap<(NodeKey, String), BTreeSet<String>> = BTreeMap::new();

    for (idx, pkg) in raw.package.into_iter().enumerate() {
        let raw_name = pkg.name.trim().to_string();
        let version = pkg.version.trim().to_string();
        if raw_name.is_empty() {
            return Err(LrdError::Parse {
                ecosystem: Ecosystem::Poetry,
                message: format!("package entry #{idx} has empty 'name'"),
            });
        }
        if version.is_empty() {
            return Err(LrdError::Parse {
                ecosystem: Ecosystem::Poetry,
                message: format!("package '{raw_name}' has empty 'version'"),
            });
        }
        check_field_len(
            Ecosystem::Poetry,
            "package name",
            &raw_name,
            MAX_PACKAGE_NAME_BYTES,
        )?;
        check_field_len(
            Ecosystem::Poetry,
            "package version",
            &version,
            MAX_VERSION_BYTES,
        )?;
        if let Some(ref src) = pkg.source {
            if let Some(ref u) = src.url {
                check_field_len(Ecosystem::Poetry, "source url", u, MAX_URL_OR_PATH_BYTES)?;
            }
        }
        let canonical = normalize_pep503(&raw_name);
        let source = parse_poetry_source(
            &canonical,
            &version,
            pkg.source.as_ref(),
            &mut graph.parse_warnings,
        );
        let key = Arc::new(NodeKey::new(
            Ecosystem::Poetry,
            &canonical,
            &version,
            source.canonical_key(),
        ));

        let is_dev = (!pkg.groups.is_empty()
            && !pkg.groups.iter().any(|g| g.eq_ignore_ascii_case("main")))
            || pkg
                .category
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case("dev"));

        let mut flags = LockfileFlags {
            dev_only: is_dev,
            optional_only: pkg.optional,
            ..LockfileFlags::default()
        };

        let files: &[RawPoetryFile] = if !pkg.files.is_empty() {
            &pkg.files
        } else {
            v1_files.get(&canonical).map(Vec::as_slice).unwrap_or(&[])
        };

        let mut checksums: BTreeMap<String, ArtifactChecksum> = BTreeMap::new();
        let mut wheel_count = 0usize;
        let mut sdist_count = 0usize;

        for f in files {
            check_field_len(
                Ecosystem::Poetry,
                "artifact file name",
                &f.file,
                MAX_URL_OR_PATH_BYTES,
            )?;
            let is_wheel = f.file.ends_with(".whl");
            let prefix = if is_wheel {
                wheel_count += 1;
                "wheel"
            } else {
                sdist_count += 1;
                "sdist"
            };
            let artifact_key = format!("{prefix}:{}", f.file);
            let Some(hash_raw) = f.hash.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                flags.unhashed_artifacts.push(artifact_key);
                continue;
            };
            check_field_len(
                Ecosystem::Poetry,
                "artifact hash",
                hash_raw,
                MAX_URL_OR_PATH_BYTES,
            )?;
            let (kind, value) = if let Some(hex) = hash_raw.strip_prefix("sha256:") {
                (ChecksumKind::Sha256Hex, hex.to_ascii_lowercase())
            } else {
                (ChecksumKind::Opaque, hash_raw.to_string())
            };
            if let Some(prev) = checksums.get(&artifact_key) {
                if prev.value != value {
                    let set = conflict_sets
                        .entry(((*key).clone(), artifact_key.clone()))
                        .or_default();
                    set.insert(prev.value.clone());
                    set.insert(value);
                }
                continue;
            }
            checksums.insert(
                artifact_key.clone(),
                ArtifactChecksum {
                    artifact_key,
                    kind,
                    value,
                    url: None,
                },
            );
        }

        flags.has_wheels = wheel_count > 0;
        flags.sdist_only = sdist_count > 0 && wheel_count == 0;

        let default_kind = if is_dev {
            DepKind::Dev
        } else {
            DepKind::Normal
        };
        let mut deps = Vec::new();
        let mut seen_non_extra: HashSet<String> = HashSet::new();

        for (dep_name, spec) in pkg.dependencies {
            check_field_len(
                Ecosystem::Poetry,
                "dependency name",
                &dep_name,
                MAX_PACKAGE_NAME_BYTES,
            )?;
            let dep_canon = normalize_pep503(&dep_name);
            seen_non_extra.insert(dep_canon.clone());
            match spec {
                RawPoetryDepSpec::Version(ver) => {
                    check_field_len(
                        Ecosystem::Poetry,
                        "dependency version spec",
                        &ver,
                        MAX_VERSION_BYTES,
                    )?;
                    deps.push(PoetryDep {
                        name: dep_canon,
                        version_spec: Some(ver),
                        marker: None,
                        kind: default_kind,
                    });
                }
                RawPoetryDepSpec::Table(tbl) => {
                    if let Some(ref v) = tbl.version {
                        check_field_len(
                            Ecosystem::Poetry,
                            "dependency version spec",
                            v,
                            MAX_VERSION_BYTES,
                        )?;
                    }
                    if let Some(ref m) = tbl.markers {
                        check_field_len(
                            Ecosystem::Poetry,
                            "dependency marker",
                            m,
                            MAX_MARKER_BYTES,
                        )?;
                    }
                    deps.push(PoetryDep {
                        name: dep_canon,
                        version_spec: tbl.version,
                        marker: tbl.markers,
                        kind: if tbl.optional {
                            DepKind::Optional
                        } else {
                            default_kind
                        },
                    });
                }
                RawPoetryDepSpec::List(list) => {
                    for tbl in list {
                        if let Some(ref v) = tbl.version {
                            check_field_len(
                                Ecosystem::Poetry,
                                "dependency version spec",
                                v,
                                MAX_VERSION_BYTES,
                            )?;
                        }
                        if let Some(ref m) = tbl.markers {
                            check_field_len(
                                Ecosystem::Poetry,
                                "dependency marker",
                                m,
                                MAX_MARKER_BYTES,
                            )?;
                        }
                        deps.push(PoetryDep {
                            name: dep_canon.clone(),
                            version_spec: tbl.version,
                            marker: tbl.markers,
                            kind: if tbl.optional {
                                DepKind::Optional
                            } else {
                                default_kind
                            },
                        });
                    }
                }
            }
        }

        for extra_reqs in pkg.extras.values() {
            for req in extra_reqs {
                check_field_len(
                    Ecosystem::Poetry,
                    "extra requirement",
                    req,
                    MAX_MARKER_BYTES,
                )?;
                if let Some(extra_name) = parse_extra_requirement_name(req) {
                    let extra_canon = normalize_pep503(extra_name);
                    if !extra_canon.is_empty() && !seen_non_extra.contains(&extra_canon) {
                        deps.push(PoetryDep {
                            name: extra_canon,
                            version_spec: None,
                            marker: None,
                            kind: DepKind::Optional,
                        });
                    }
                }
            }
        }

        name_index.insert(&canonical, &key);
        raw_deps.push((Arc::clone(&key), deps));

        if let Some(existing) = graph.nodes.get_mut(key.as_ref()) {
            existing.flags.dev_only &= flags.dev_only;
            existing.flags.optional_only &= flags.optional_only;
            existing.flags.has_wheels |= flags.has_wheels;
            existing.flags.sdist_only = existing.flags.sdist_only && !existing.flags.has_wheels;
            for (ak, ck) in checksums {
                if let Some(prev) = existing.checksums.get(&ak) {
                    if prev.value != ck.value {
                        let set = conflict_sets.entry(((*key).clone(), ak)).or_default();
                        set.insert(prev.value.clone());
                        set.insert(ck.value);
                    }
                } else {
                    existing.checksums.insert(ak, ck);
                }
            }
        } else {
            graph.nodes.insert(
                (*key).clone(),
                PackageNode {
                    key: (*key).clone(),
                    raw_name,
                    source,
                    checksums,
                    dependencies: Vec::new(),
                    direct: false,
                    flags,
                    line: block_lines.get(idx).copied(),
                },
            );
        }
    }

    for ((key, artifact_key), set) in conflict_sets {
        if set.len() > 1 {
            if let Some(node) = graph.nodes.get_mut(&key) {
                node.flags
                    .conflicting_hashes
                    .push(HashConflict::from_distinct_strs(
                        artifact_key,
                        set.iter().map(String::as_str),
                    ));
            }
        }
    }

    // Resolve dependency edges across multi-version candidates with strict fan-out, candidate-scan,
    // and total-edge caps.
    let mut unmatched_required = 0usize;
    let mut total_edges = 0usize;
    let mut total_candidate_scans = 0usize;
    for (owner_key, deps) in raw_deps {
        let mut edges = Vec::new();
        let mut seen: HashSet<PoetryEdgeSig> = HashSet::new();
        for dep in deps {
            let dep_name_arc = interner.intern(&dep.name);
            let marker_arc = interner.intern_opt(dep.marker.as_deref());
            let resolved = resolve_poetry_dep(&name_index, &dep, &mut total_candidate_scans)?;
            if resolved.is_empty() {
                if matches!(dep.kind, DepKind::Normal | DepKind::Dev | DepKind::Build) {
                    unmatched_required += 1;
                    if unmatched_required <= MAX_UNMATCHED_WARNINGS {
                        graph.parse_warnings.push(format!(
                            "{}: required dependency '{}' ({}) could not be resolved to any locked package",
                            owner_key.display_id(),
                            dep.name,
                            dep.version_spec.as_deref().unwrap_or("*")
                        ));
                    }
                }
                let sig = (
                    None,
                    Arc::clone(&dep_name_arc),
                    dep.kind,
                    marker_arc.as_ref().map(Arc::clone),
                );
                if seen.insert(sig) {
                    charge_edge_budget(Ecosystem::Poetry, &mut total_edges, 1)?;
                    let ver_arc = interner.intern_opt(dep.version_spec.as_deref());
                    edges.push(DepEdge {
                        target_name: dep_name_arc,
                        target_version: ver_arc,
                        target_key: None,
                        kind: dep.kind,
                        marker: marker_arc,
                        owner_instance: None,
                        target_instance: None,
                    });
                }
                continue;
            }
            for tk in resolved {
                let sig = (
                    Some(Arc::clone(&tk)),
                    Arc::clone(&dep_name_arc),
                    dep.kind,
                    marker_arc.as_ref().map(Arc::clone),
                );
                if seen.insert(sig) {
                    charge_edge_budget(Ecosystem::Poetry, &mut total_edges, 1)?;
                    let ver_arc = interner.intern(&tk.version);
                    edges.push(DepEdge {
                        target_name: Arc::clone(&dep_name_arc),
                        target_version: Some(ver_arc),
                        target_key: Some(tk),
                        kind: dep.kind,
                        marker: marker_arc.as_ref().map(Arc::clone),
                        owner_instance: None,
                        target_instance: None,
                    });
                }
            }
        }
        if let Some(node) = graph.nodes.get_mut(owner_key.as_ref()) {
            node.dependencies.extend(edges);
        }
    }

    if unmatched_required > MAX_UNMATCHED_WARNINGS {
        graph.parse_warnings.push(format!(
            "{} further required dependencies could not be resolved to any locked package",
            unmatched_required - MAX_UNMATCHED_WARNINGS
        ));
    }

    // Attach synthetic workspace root to every source SCC (covering all in-degree-0 nodes AND
    // any pure dependency cycles) via iterative Tarjan's SCC.
    attach_synthetic_poetry_root(&mut graph, &mut interner, &mut total_edges)?;

    Ok(graph)
}

fn parse_poetry_source(
    canonical_name: &str,
    version: &str,
    source: Option<&RawPoetrySource>,
    warnings: &mut Vec<String>,
) -> PackageSource {
    let Some(src) = source else {
        return PackageSource::OfficialRegistry {
            url: "https://pypi.org/simple".to_string(),
        };
    };

    match src.kind.trim().to_ascii_lowercase().as_str() {
        "legacy" => {
            let url = src.url.clone().unwrap_or_default();
            if extract_https_url_host(&url)
                .as_deref()
                .is_some_and(|h| OFFICIAL_PYPI_HOSTS.contains(&h))
            {
                PackageSource::OfficialRegistry { url }
            } else {
                PackageSource::CustomRegistry { url }
            }
        }
        "url" => {
            let url = match src.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) => u.to_string(),
                None => {
                    warnings.push(format!(
                        "{canonical_name}@{version}: poetry 'url' source is missing 'url' field"
                    ));
                    "(missing poetry url)".to_string()
                }
            };
            PackageSource::TarballUrl { url }
        }
        "file" | "directory" => PackageSource::Path {
            path: src
                .url
                .clone()
                .unwrap_or_else(|| "(missing poetry path)".to_string()),
        },
        "git" => {
            let rev = src
                .resolved_reference
                .clone()
                .or_else(|| src.reference.clone());
            let pinned = rev.as_deref().is_some_and(is_full_git_sha);
            PackageSource::Git {
                url: src.url.clone().unwrap_or_default(),
                rev,
                pinned,
            }
        }
        other => {
            warnings.push(format!(
                "{canonical_name}@{version}: unrecognized poetry source type '{other}'"
            ));
            PackageSource::CustomRegistry {
                url: format!("unknown-poetry-source:{other}"),
            }
        }
    }
}

fn parse_extra_requirement_name(req: &str) -> Option<&str> {
    let trimmed = req.trim();
    let end = trimmed
        .find(|c: char| {
            c.is_whitespace() || matches!(c, '(' | '[' | ';' | '<' | '>' | '=' | '!' | '~' | ',')
        })
        .unwrap_or(trimmed.len());
    let name = &trimmed[..end];
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn resolve_poetry_dep(
    name_index: &SelectorIndex,
    dep: &PoetryDep,
    total_scans: &mut usize,
) -> Result<Vec<Arc<NodeKey>>, LrdError> {
    let Some(candidates) = name_index.candidates(&dep.name) else {
        return Ok(Vec::new());
    };
    if candidates.len() == 1 {
        return Ok(vec![Arc::clone(&candidates[0])]);
    }
    if let Some(ref spec) = dep.version_spec {
        let trimmed = spec.trim();
        // O(1) exact-version fast path for bare versions (`0.0.1`), `==0.0.1`, and `===0.0.1`.
        if !trimmed.contains(',') {
            let exact_ver = trimmed
                .strip_prefix("===")
                .or_else(|| trimmed.strip_prefix("=="))
                .map(str::trim)
                .unwrap_or(trimmed);
            if !exact_ver.is_empty() && !exact_ver.ends_with(".*") {
                if let Some(exact) = name_index.first_match(&dep.name, Some(exact_ver), None) {
                    return Ok(vec![Arc::clone(exact)]);
                }
            }
        }
        if candidates.len() > MAX_POETRY_CANDIDATE_SCANS_PER_DEP {
            return Err(LrdError::Parse {
                ecosystem: Ecosystem::Poetry,
                message: format!(
                    "dependency '{}' ({trimmed}) would scan {} locked versions, exceeding per-dependency scan limit of {MAX_POETRY_CANDIDATE_SCANS_PER_DEP}",
                    dep.name,
                    candidates.len()
                ),
            });
        }
        let next_scans = total_scans.saturating_add(candidates.len());
        if next_scans > MAX_POETRY_TOTAL_CANDIDATE_SCANS {
            return Err(LrdError::Parse {
                ecosystem: Ecosystem::Poetry,
                message: format!(
                    "poetry.lock version-constraint candidate scans exceed maximum budget of {MAX_POETRY_TOTAL_CANDIDATE_SCANS}"
                ),
            });
        }
        *total_scans = next_scans;

        let mut matched: Vec<Arc<NodeKey>> = Vec::new();
        for k in candidates {
            if poetry_version_matches(&k.version, trimmed).unwrap_or(false) {
                if matched.len() >= MAX_POETRY_CANDIDATES_PER_DEP {
                    return Err(LrdError::Parse {
                        ecosystem: Ecosystem::Poetry,
                        message: format!(
                            "dependency '{}' ({trimmed}) matches more than {MAX_POETRY_CANDIDATES_PER_DEP} locked versions",
                            dep.name
                        ),
                    });
                }
                matched.push(Arc::clone(k));
            }
        }
        if !matched.is_empty() {
            return Ok(matched);
        }
    }
    // Multiple candidates exist and constraint did not narrow to a strict subset:
    // fail closed if unconstrained fan-out exceeds the per-dependency cap.
    if candidates.len() > MAX_POETRY_CANDIDATES_PER_DEP {
        return Err(LrdError::Parse {
            ecosystem: Ecosystem::Poetry,
            message: format!(
                "dependency '{}' fans out across {} locked versions, exceeding maximum of {MAX_POETRY_CANDIDATES_PER_DEP}",
                dep.name,
                candidates.len()
            ),
        });
    }
    Ok(candidates.iter().map(Arc::clone).collect())
}

/// Evaluate basic Poetry / PEP 440 version constraint clauses (`*`, `==`, `!=`, `>=`, `<=`,
/// `>`, `<`, `^`, `~`, comma-separated).
fn poetry_version_matches(version: &str, spec: &str) -> Option<bool> {
    let spec = spec.trim();
    if spec.is_empty() || spec == "*" {
        return Some(true);
    }
    for raw_clause in spec.split(',') {
        let clause = raw_clause.trim();
        if clause.is_empty() || clause == "*" {
            continue;
        }
        let ok = if let Some(target) = clause.strip_prefix("==") {
            let t = target.trim();
            if let Some(prefix) = t.strip_suffix(".*") {
                version == prefix || version.starts_with(&format!("{prefix}."))
            } else {
                compare_versions(Ecosystem::Poetry, version, t)? == Ordering::Equal
            }
        } else if let Some(target) = clause.strip_prefix("!=") {
            compare_versions(Ecosystem::Poetry, version, target.trim())? != Ordering::Equal
        } else if let Some(target) = clause.strip_prefix(">=") {
            compare_versions(Ecosystem::Poetry, version, target.trim())? != Ordering::Less
        } else if let Some(target) = clause.strip_prefix("<=") {
            compare_versions(Ecosystem::Poetry, version, target.trim())? != Ordering::Greater
        } else if let Some(target) = clause.strip_prefix('>') {
            compare_versions(Ecosystem::Poetry, version, target.trim())? == Ordering::Greater
        } else if let Some(target) = clause.strip_prefix('<') {
            compare_versions(Ecosystem::Poetry, version, target.trim())? == Ordering::Less
        } else if let Some(target) = clause.strip_prefix('^') {
            let t = target.trim();
            if compare_versions(Ecosystem::Poetry, version, t)? == Ordering::Less {
                false
            } else if let Some(upper) = caret_upper_bound(t) {
                compare_versions(Ecosystem::Poetry, version, &upper)? == Ordering::Less
            } else {
                true
            }
        } else if let Some(target) = clause.strip_prefix('~') {
            let t = target.trim().strip_prefix('=').unwrap_or(target.trim());
            if compare_versions(Ecosystem::Poetry, version, t)? == Ordering::Less {
                false
            } else if let Some(upper) = tilde_upper_bound(t) {
                compare_versions(Ecosystem::Poetry, version, &upper)? == Ordering::Less
            } else {
                true
            }
        } else {
            compare_versions(Ecosystem::Poetry, version, clause)? == Ordering::Equal
        };
        if !ok {
            return Some(false);
        }
    }
    Some(true)
}

fn caret_upper_bound(v: &str) -> Option<String> {
    let parts: Vec<u64> = v
        .split('.')
        .take(3)
        .map(|p| {
            let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u64>().ok()
        })
        .collect::<Option<Vec<_>>>()?;
    match parts.as_slice() {
        [0, 0, p] => Some(format!("0.0.{}", p.checked_add(1)?)),
        [0, m, ..] => Some(format!("0.{}.0", m.checked_add(1)?)),
        [maj, ..] => Some(format!("{}.0.0", maj.checked_add(1)?)),
        [] => None,
    }
}

fn tilde_upper_bound(v: &str) -> Option<String> {
    let parts: Vec<u64> = v
        .split('.')
        .take(3)
        .map(|p| {
            let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u64>().ok()
        })
        .collect::<Option<Vec<_>>>()?;
    match parts.as_slice() {
        [maj] => Some(format!("{}.0.0", maj.checked_add(1)?)),
        [maj, min, ..] => Some(format!("{}.{}.0", maj, min.checked_add(1)?)),
        [] => None,
    }
}

/// Attach a synthetic `poetry-project` workspace root to the lexicographically smallest `NodeKey`
/// in every source strongly connected component (zero incoming cross-SCC edges), using an
/// iterative O(V + E) Tarjan's SCC pass so pure dependency cycles are always 100% reachable.
fn attach_synthetic_poetry_root(
    graph: &mut LockfileGraph,
    interner: &mut StringInterner,
    total_edges: &mut usize,
) -> Result<(), LrdError> {
    if graph.nodes.is_empty() {
        return Ok(());
    }
    // `graph.nodes` is a BTreeMap, so `keys` is already sorted in ascending lexicographical order.
    let keys: Vec<NodeKey> = graph.nodes.keys().cloned().collect();
    let n = keys.len();
    let key_to_idx: HashMap<&NodeKey, usize> =
        keys.iter().enumerate().map(|(i, k)| (k, i)).collect();

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, k) in keys.iter().enumerate() {
        if let Some(node) = graph.nodes.get(k) {
            let mut targets = BTreeSet::new();
            for e in &node.dependencies {
                if let Some(ref tk) = e.target_key {
                    if let Some(&ti) = key_to_idx.get(tk.as_ref()) {
                        targets.insert(ti);
                    }
                }
            }
            adj[i] = targets.into_iter().collect();
        }
    }

    // Iterative Tarjan's SCC algorithm (zero recursion).
    let mut next_index = 0usize;
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::with_capacity(n);
    let mut comp_id: Vec<usize> = vec![usize::MAX; n];
    let mut sccs: Vec<Vec<usize>> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if indices[start].is_some() {
            continue;
        }
        indices[start] = Some(next_index);
        lowlink[start] = next_index;
        next_index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, ei)) = call_stack.last_mut() {
            let v = *v;
            if *ei < adj[v].len() {
                let w = adj[v][*ei];
                *ei += 1;
                if indices[w].is_none() {
                    indices[w] = Some(next_index);
                    lowlink[w] = next_index;
                    next_index += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    if let Some(wi) = indices[w] {
                        lowlink[v] = lowlink[v].min(wi);
                    }
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v]);
                }
                if Some(lowlink[v]) == indices[v] {
                    let cid = sccs.len();
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp_id[w] = cid;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    sccs.push(comp);
                }
            }
        }
    }

    let mut scc_has_incoming = vec![false; sccs.len()];
    for (u, neighbors) in adj.iter().enumerate() {
        let cu = comp_id[u];
        for &w in neighbors {
            let cw = comp_id[w];
            if cu != cw {
                scc_has_incoming[cw] = true;
            }
        }
    }

    // For every source SCC (zero incoming edges from outside the SCC), select its smallest
    // node index (which is also its lexicographically smallest NodeKey).
    let mut root_targets: BTreeSet<usize> = BTreeSet::new();
    for (cid, comp) in sccs.iter().enumerate() {
        if !scc_has_incoming[cid] {
            if let Some(&min_idx) = comp.iter().min() {
                root_targets.insert(min_idx);
            }
        }
    }

    let root_key = NodeKey::new(Ecosystem::Poetry, "poetry-project", "", "workspace");
    let mut root_edges = Vec::with_capacity(root_targets.len());
    for ti in root_targets {
        let tk = &keys[ti];
        let kind = if let Some(node) = graph.nodes.get_mut(tk) {
            node.direct = true;
            if node.flags.optional_only {
                DepKind::Optional
            } else if node.flags.dev_only {
                DepKind::Dev
            } else {
                DepKind::Normal
            }
        } else {
            DepKind::Normal
        };
        charge_edge_budget(Ecosystem::Poetry, total_edges, 1)?;
        root_edges.push(DepEdge {
            target_name: interner.intern(&tk.name),
            target_version: Some(interner.intern(&tk.version)),
            target_key: Some(Arc::new(tk.clone())),
            kind,
            marker: None,
            owner_instance: None,
            target_instance: None,
        });
    }

    graph.roots.push(root_key.clone());
    graph.nodes.insert(
        root_key.clone(),
        PackageNode {
            key: root_key,
            raw_name: "poetry-project".to_string(),
            source: PackageSource::Workspace,
            checksums: BTreeMap::new(),
            dependencies: root_edges,
            direct: true,
            flags: LockfileFlags::default(),
            line: Some(1),
        },
    );
    Ok(())
}

fn collect_package_header_lines(content: &str) -> Vec<usize> {
    content
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            if line.trim() == "[[package]]" {
                Some(i + 1)
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::diff_graphs;
    use crate::model::RuleId;
    use crate::rules::{evaluate_structural_rules, AuditOptions};

    #[test]
    fn parses_v1_metadata_files_and_v2_groups_and_extras() {
        let v1 = r#"# This file is automatically @generated by Poetry 1.8.0
[[package]]
name = "requests"
version = "2.32.3"
category = "main"
optional = false
python-versions = ">=3.8"

[package.dependencies]
urllib3 = ">=1.21.1,<3"
pysocks = {version = ">=1.5.6", optional = true}

[package.extras]
socks = ["PySocks (>=1.5.6,!=1.5.7)"]

[[package]]
name = "urllib3"
version = "2.2.3"
category = "main"
optional = false
python-versions = ">=3.8"

[[package]]
name = "pytest"
version = "8.3.3"
category = "dev"
optional = false
python-versions = ">=3.8"

[metadata]
lock-version = "1.1"
content-hash = "1234"

[metadata.files]
requests = [
    {file = "requests-2.32.3-py3-none-any.whl", hash = "sha256:aaaa"},
    {file = "requests-2.32.3.tar.gz", hash = "sha256:bbbb"},
]
urllib3 = [
    {file = "urllib3-2.2.3-py3-none-any.whl", hash = "sha256:cccc"},
]
pytest = [
    {file = "pytest-8.3.3-py3-none-any.whl", hash = "sha256:dddd"},
]
"#;
        let g = parse(v1).unwrap();
        assert_eq!(g.format_version, "v1.1");
        assert_eq!(g.roots.len(), 1);
        let req = g.nodes.values().find(|n| n.key.name == "requests").unwrap();
        assert!(req.flags.has_wheels);
        assert!(!req.flags.sdist_only);
        assert_eq!(req.checksums.len(), 2);
        assert!(req.direct);
        assert!(req
            .dependencies
            .iter()
            .any(|e| e.target_name.as_ref() == "urllib3" && e.kind == DepKind::Normal));
        assert!(req
            .dependencies
            .iter()
            .any(|e| e.target_name.as_ref() == "pysocks" && e.kind == DepKind::Optional));
        let pytest = g.nodes.values().find(|n| n.key.name == "pytest").unwrap();
        assert!(pytest.flags.dev_only);
        let root = g.nodes.get(&g.roots[0]).unwrap();
        assert!(root
            .dependencies
            .iter()
            .any(|e| e.target_name.as_ref() == "pytest" && e.kind == DepKind::Dev));
    }

    #[test]
    fn pure_dependency_cycle_gets_deterministic_tarjan_scc_root() {
        let cyclic = r#"# This file is automatically @generated by Poetry 2.0.0
[[package]]
name = "beta"
version = "1.0.0"
groups = ["main"]
files = [{file = "beta-1.0.0-py3-none-any.whl", hash = "sha256:1111"}]

[package.dependencies]
alpha = ">=1.0.0"

[[package]]
name = "alpha"
version = "1.0.0"
groups = ["main"]
files = [{file = "alpha-1.0.0-py3-none-any.whl", hash = "sha256:2222"}]

[package.dependencies]
beta = ">=1.0.0"

[metadata]
lock-version = "2.0"
content-hash = "abcd"
"#;
        let g = parse(cyclic).unwrap();
        let root = g.nodes.get(&g.roots[0]).unwrap();
        assert_eq!(root.dependencies.len(), 1);
        // Lexicographically smallest key in the cycle `{alpha, beta}` is `alpha`.
        assert_eq!(root.dependencies[0].target_name.as_ref(), "alpha");

        // Diff from empty confirms both nodes in the cycle have non-empty intro paths.
        let empty = parse("").unwrap();
        let diff = diff_graphs(&empty, &g);
        assert_eq!(diff.added.len(), 2);
        for a in &diff.added {
            assert!(
                !a.intro_path.is_empty(),
                "cyclic package {} must be reachable from synthetic root",
                a.node.key.name
            );
        }
    }

    #[test]
    fn unknown_source_type_and_wheel_to_sdist_downgrade_are_flagged() {
        let base = parse(
            r#"[[package]]
name = "demo"
version = "1.0.0"
groups = ["main"]
files = [
    {file = "demo-1.0.0-py3-none-any.whl", hash = "sha256:1111"},
    {file = "demo-1.0.0.tar.gz", hash = "sha256:2222"},
]
"#,
        )
        .unwrap();
        let head = parse(
            r#"[[package]]
name = "demo"
version = "1.0.1"
groups = ["main"]
files = [
    {file = "demo-1.0.1.tar.gz", hash = "sha256:3333"},
]

[[package]]
name = "mystery"
version = "1.0.0"
groups = ["main"]
files = [{file = "mystery-1.0.0.tar.gz", hash = "sha256:4444"}]

[package.source]
type = "exotic-vcs"
url = "https://mirror.example/mystery"
"#,
        )
        .unwrap();
        assert!(head
            .parse_warnings
            .iter()
            .any(|w| w.contains("unrecognized poetry source type 'exotic-vcs'")));

        let diff = diff_graphs(&base, &head);
        let findings =
            evaluate_structural_rules(&diff, &AuditOptions::new("poetry.lock", 1_798_000_000));
        assert!(
            findings
                .iter()
                .any(|f| f.package_name == "demo" && f.rule_id == RuleId::Lrd012),
            "expected LRD-012 on wheel-to-sdist downgrade: {findings:#?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.package_name == "mystery" && f.rule_id == RuleId::Lrd002),
            "expected LRD-002 on unknown poetry source type: {findings:#?}"
        );
    }

    #[test]
    fn resolves_multiversion_marker_nodes_without_collision() {
        let doc = r#"[[package]]
name = "app"
version = "1.0.0"
groups = ["main"]
files = [{file = "app-1.0.0-py3-none-any.whl", hash = "sha256:0001"}]

[package.dependencies]
compat = [
    {version = ">=1.0,<2.0", markers = "python_version < '3.10'"},
    {version = ">=2.0", markers = "python_version >= '3.10'"},
]

[[package]]
name = "compat"
version = "1.5.0"
groups = ["main"]
files = [{file = "compat-1.5.0-py3-none-any.whl", hash = "sha256:0002"}]

[[package]]
name = "compat"
version = "2.1.0"
groups = ["main"]
files = [{file = "compat-2.1.0-py3-none-any.whl", hash = "sha256:0003"}]
"#;
        let g = parse(doc).unwrap();
        let app = g.nodes.values().find(|n| n.key.name == "app").unwrap();
        let versions: BTreeSet<&str> = app
            .dependencies
            .iter()
            .filter_map(|e| e.target_key.as_ref().map(|k| k.version.as_str()))
            .collect();
        assert_eq!(versions, BTreeSet::from(["1.5.0", "2.1.0"]));
    }

    #[test]
    fn deduplicates_repeated_conflicting_file_hashes_across_and_beyond_sample_cap() {
        let build = |hashes: &[u8]| -> String {
            let mut s = String::from(
                "[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\nfiles = [\n",
            );
            for &h in hashes {
                s.push_str(&format!(
                    "    {{file = \"demo-1.0.0-py3-none-any.whl\", hash = \"sha256:{h:064x}\"}},\n"
                ));
            }
            s.push_str("]\n");
            s
        };
        let g_pair = parse(&build(&[1, 2])).unwrap();
        let g_dup = parse(&build(&[1, 2, 2])).unwrap();
        let c_pair = &g_pair
            .nodes
            .values()
            .find(|n| n.key.name == "demo")
            .unwrap()
            .flags
            .conflicting_hashes;
        let c_dup = &g_dup
            .nodes
            .values()
            .find(|n| n.key.name == "demo")
            .unwrap()
            .flags
            .conflicting_hashes;
        assert_eq!(c_pair.len(), 1);
        assert_eq!(c_pair[0].total_distinct, 2);
        assert_eq!(c_dup.len(), 1);
        assert_eq!(c_dup[0].total_distinct, 2);
        assert_eq!(c_pair, c_dup);

        let g9 = parse(&build(&[1, 2, 3, 4, 5, 6, 7, 8, 9])).unwrap();
        let g9_dup = parse(&build(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 9])).unwrap();
        let g9_chg = parse(&build(&[1, 2, 3, 4, 5, 6, 7, 8, 10])).unwrap();
        let c9 = &g9
            .nodes
            .values()
            .find(|n| n.key.name == "demo")
            .unwrap()
            .flags
            .conflicting_hashes;
        let c9_dup = &g9_dup
            .nodes
            .values()
            .find(|n| n.key.name == "demo")
            .unwrap()
            .flags
            .conflicting_hashes;
        let c9_chg = &g9_chg
            .nodes
            .values()
            .find(|n| n.key.name == "demo")
            .unwrap()
            .flags
            .conflicting_hashes;
        assert_eq!(c9[0].total_distinct, 9);
        assert_eq!(c9_dup[0].total_distinct, 9);
        assert_eq!(c9, c9_dup);
        assert_ne!(c9, c9_chg);
    }
}
