use crate::error::LrdError;
use crate::model::{
    ArtifactChecksum, ChecksumKind, DepEdge, DepKind, Ecosystem, LockfileFlags, LockfileGraph,
    NodeKey, PackageNode, PackageSource,
};
use crate::parsers::{
    charge_edge_budget, check_field_len, SelectorIndex, StringInterner, MAX_PACKAGE_NAME_BYTES,
    MAX_URL_OR_PATH_BYTES, MAX_VERSION_BYTES,
};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

const OFFICIAL_CARGO_GIT_INDEX: &str = "https://github.com/rust-lang/crates.io-index";
const OFFICIAL_CARGO_SPARSE_INDEX: &str = "https://index.crates.io/";

/// Parse a `Cargo.lock` (v3 or v4) document into a `LockfileGraph`.
pub fn parse(content: &str) -> Result<LockfileGraph, LrdError> {
    let value: toml::Value = toml::from_str(content).map_err(|e| LrdError::Parse {
        ecosystem: Ecosystem::Cargo,
        message: e.to_string(),
    })?;

    if let Some(meta) = value.get("metadata").and_then(|v| v.as_table()) {
        if meta.contains_key("content-hash") || meta.contains_key("lock-version") {
            return Err(LrdError::Parse {
                ecosystem: Ecosystem::Cargo,
                message: "TOML [metadata] contains poetry.lock fields ('content-hash' / 'lock-version'); refusing to parse as Cargo.lock".to_string(),
            });
        }
    }

    let format_version = value
        .get("version")
        .and_then(|v| v.as_integer())
        .map(|v| format!("v{v}"))
        .unwrap_or_else(|| "v3".to_string());

    let mut graph = LockfileGraph::new(Ecosystem::Cargo, format_version);
    let block_lines = collect_package_header_lines(content);

    let Some(packages_val) = value.get("package") else {
        return Ok(graph);
    };
    let Some(packages) = packages_val.as_array() else {
        return Err(LrdError::Parse {
            ecosystem: Ecosystem::Cargo,
            message: "top-level 'package' entry is not an array of tables".to_string(),
        });
    };

    let mut raw_deps: Vec<(Arc<NodeKey>, Vec<String>)> = Vec::with_capacity(packages.len());
    let mut name_index = SelectorIndex::default();
    let mut interner = StringInterner::default();
    let path_dep_names = sourceless_deps_of_sourced_packages(packages);

    for (idx, pkg_val) in packages.iter().enumerate() {
        let Some(tbl) = pkg_val.as_table() else {
            return Err(LrdError::Parse {
                ecosystem: Ecosystem::Cargo,
                message: format!("package entry #{idx} is not a table"),
            });
        };
        let name = tbl
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| LrdError::Parse {
                ecosystem: Ecosystem::Cargo,
                message: format!("package entry #{idx} missing 'name'"),
            })?
            .to_string();
        let version = tbl
            .get("version")
            .and_then(|v| v.as_str())
            .ok_or_else(|| LrdError::Parse {
                ecosystem: Ecosystem::Cargo,
                message: format!("package '{name}' missing 'version'"),
            })?
            .to_string();
        check_field_len(
            Ecosystem::Cargo,
            "package name",
            &name,
            MAX_PACKAGE_NAME_BYTES,
        )?;
        check_field_len(
            Ecosystem::Cargo,
            "package version",
            &version,
            MAX_VERSION_BYTES,
        )?;

        if let Some(src_val) = tbl.get("source") {
            if !src_val.is_str() {
                return Err(LrdError::Parse {
                    ecosystem: Ecosystem::Cargo,
                    message: format!(
                        "package '{name}' has non-string 'source' (expected Cargo source string)"
                    ),
                });
            }
        }
        let source_str = tbl.get("source").and_then(|v| v.as_str());
        if let Some(s) = source_str {
            check_field_len(Ecosystem::Cargo, "package source", s, MAX_URL_OR_PATH_BYTES)?;
        }
        let checksum_str = tbl.get("checksum").and_then(|v| v.as_str());

        let mut source = classify_cargo_source(source_str);
        if source_str.is_none() && path_dep_names.contains(name.as_str()) {
            source = PackageSource::Path {
                path: UNRECORDED_PATH.to_string(),
            };
        }
        let key = Arc::new(NodeKey::new(
            Ecosystem::Cargo,
            &name,
            &version,
            source.canonical_key(),
        ));

        let mut checksums = BTreeMap::new();
        if let Some(ck) = checksum_str {
            checksums.insert(
                "crate".to_string(),
                ArtifactChecksum {
                    artifact_key: "crate".to_string(),
                    kind: ChecksumKind::Sha256Hex,
                    value: ck.to_ascii_lowercase(),
                    url: None,
                },
            );
        }

        let dep_strs: Vec<String> = match tbl.get("dependencies") {
            None => Vec::new(),
            Some(deps_val) => {
                let Some(arr) = deps_val.as_array() else {
                    return Err(LrdError::Parse {
                        ecosystem: Ecosystem::Cargo,
                        message: format!(
                            "package '{name}' has non-array 'dependencies' (expected Cargo string array)"
                        ),
                    });
                };
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err(LrdError::Parse {
                            ecosystem: Ecosystem::Cargo,
                            message: format!(
                                "package '{name}' has non-string dependency entry in 'dependencies'"
                            ),
                        });
                    };
                    check_field_len(
                        Ecosystem::Cargo,
                        "dependency spec",
                        s,
                        MAX_URL_OR_PATH_BYTES,
                    )?;
                    out.push(s.to_string());
                }
                out
            }
        };

        let is_root = matches!(source, PackageSource::Workspace);
        if is_root {
            graph.roots.push((*key).clone());
        }

        let node = PackageNode {
            key: (*key).clone(),
            raw_name: name.clone(),
            source,
            checksums,
            dependencies: Vec::new(),
            direct: is_root,
            flags: LockfileFlags::default(),
            line: block_lines.get(idx).copied(),
        };

        name_index.insert(&name, &key);
        raw_deps.push((Arc::clone(&key), dep_strs));
        graph.nodes.insert((*key).clone(), node);
    }

    // Resolve dependency edges against parsed nodes.
    let mut direct_targets: Vec<Arc<NodeKey>> = Vec::new();
    let mut total_edges = 0usize;
    let roots: HashSet<NodeKey> = graph.roots.iter().cloned().collect();
    for (owner_key, deps) in raw_deps {
        let owner_is_root = roots.contains(owner_key.as_ref());
        let mut edges = Vec::with_capacity(deps.len());
        for spec in deps {
            let (target_name, target_ver, target_src) = parse_cargo_dep_spec(&spec);
            let target_key = resolve_cargo_dep(
                &name_index,
                &target_name,
                target_ver.as_deref(),
                target_src.as_deref(),
            );
            if owner_is_root {
                if let Some(ref tk) = target_key {
                    direct_targets.push(Arc::clone(tk));
                }
            }
            charge_edge_budget(Ecosystem::Cargo, &mut total_edges, 1)?;
            edges.push(DepEdge {
                target_name: interner.intern(&target_name),
                target_version: interner.intern_opt(target_ver.as_deref()),
                target_key,
                kind: DepKind::Normal,
                marker: None,
                owner_instance: None,
                target_instance: None,
            });
        }
        if let Some(node) = graph.nodes.get_mut(owner_key.as_ref()) {
            node.dependencies = edges;
        }
    }

    for tk in direct_targets {
        if let Some(node) = graph.nodes.get_mut(tk.as_ref()) {
            node.direct = true;
        }
    }

    Ok(graph)
}

/// Cargo.lock does not record local paths; this placeholder marks a source-less non-root crate.
const UNRECORDED_PATH: &str = "(path not recorded in Cargo.lock)";

/// Source-less packages are either workspace members or `path` dependencies, and Cargo.lock
/// does not distinguish them. Heuristic used here (see also the base/head name-switch check in
/// `diff_graphs`): a source-less crate that is a dependency of a crate *with* a source can only
/// be a local override (e.g. `[patch.crates-io] foo = { path = "..." }`), because registry and
/// git crates never depend on workspace members. It is classified as `Path`. Every other
/// source-less crate (members, and members depending on each other) stays `Workspace`.
fn sourceless_deps_of_sourced_packages(packages: &[toml::Value]) -> HashSet<String> {
    let mut sourceless: HashSet<&str> = HashSet::new();
    let mut referenced_by_sourced: HashSet<String> = HashSet::new();
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if pkg.get("source").and_then(|v| v.as_str()).is_none() {
            sourceless.insert(name);
            continue;
        }
        if let Some(deps) = pkg.get("dependencies").and_then(|v| v.as_array()) {
            for dep in deps.iter().filter_map(|d| d.as_str()) {
                let (dep_name, _, dep_src) = parse_cargo_dep_spec(dep);
                if dep_src.is_none() {
                    referenced_by_sourced.insert(dep_name);
                }
            }
        }
    }
    referenced_by_sourced
        .into_iter()
        .filter(|n| sourceless.contains(n.as_str()))
        .collect()
}

fn classify_cargo_source(source: Option<&str>) -> PackageSource {
    let Some(raw) = source else {
        return PackageSource::Workspace;
    };
    if let Some(reg) = raw.strip_prefix("registry+") {
        if normalize_index_url(reg) == normalize_index_url(OFFICIAL_CARGO_GIT_INDEX) {
            return PackageSource::OfficialRegistry {
                url: reg.to_string(),
            };
        }
        return PackageSource::CustomRegistry {
            url: reg.to_string(),
        };
    }
    if let Some(reg) = raw.strip_prefix("sparse+") {
        if normalize_index_url(reg) == normalize_index_url(OFFICIAL_CARGO_SPARSE_INDEX) {
            return PackageSource::OfficialRegistry {
                url: reg.to_string(),
            };
        }
        return PackageSource::CustomRegistry {
            url: reg.to_string(),
        };
    }
    if let Some(git) = raw.strip_prefix("git+") {
        let (url_part, frag) = match git.split_once('#') {
            Some((u, f)) => (u, Some(f)),
            None => (git, None),
        };
        let pinned = frag.is_some_and(is_full_git_sha);
        return PackageSource::Git {
            url: url_part.to_string(),
            rev: frag.map(ToString::to_string),
            pinned,
        };
    }
    PackageSource::CustomRegistry {
        url: raw.to_string(),
    }
}

fn normalize_index_url(u: &str) -> String {
    u.trim_end_matches('/').to_ascii_lowercase()
}

pub(crate) fn is_full_git_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse `"name"`, `"name 1.2.3"`, or `"name 1.2.3 (registry+...)"`.
fn parse_cargo_dep_spec(spec: &str) -> (String, Option<String>, Option<String>) {
    let trimmed = spec.trim();
    let (head, src) = if let Some((h, rest)) = trimmed.split_once(" (") {
        let s = rest.strip_suffix(')').unwrap_or(rest).to_string();
        (h.trim(), Some(s))
    } else {
        (trimmed, None)
    };
    let mut parts = head.split_whitespace();
    let name = parts.next().unwrap_or("").to_string();
    let ver = parts.next().map(ToString::to_string);
    (name, ver, src)
}

fn resolve_cargo_dep(
    name_index: &SelectorIndex,
    name: &str,
    ver: Option<&str>,
    src: Option<&str>,
) -> Option<Arc<NodeKey>> {
    let candidates = name_index.candidates(name)?;
    if candidates.len() == 1 {
        return Some(Arc::clone(&candidates[0]));
    }
    let expected_source_key = src.map(|s| classify_cargo_source(Some(s)).canonical_key());
    name_index
        .first_match(name, ver, expected_source_key.as_deref())
        .or_else(|| ver.and_then(|v| name_index.first_match(name, Some(v), None)))
        .or_else(|| candidates.first())
        .map(Arc::clone)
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
