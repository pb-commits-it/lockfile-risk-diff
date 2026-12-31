use crate::error::LrdError;
use crate::model::{
    extract_https_url_host, normalize_pep503, ArtifactChecksum, ChecksumKind, DepEdge, DepKind,
    Ecosystem, LockfileFlags, LockfileGraph, NodeKey, PackageNode, PackageSource,
};
use crate::parsers::cargo_lock::is_full_git_sha;
use crate::parsers::{
    charge_edge_budget, check_field_len, SelectorIndex, StringInterner, MAX_MARKER_BYTES,
    MAX_PACKAGE_NAME_BYTES, MAX_URL_OR_PATH_BYTES, MAX_VERSION_BYTES,
};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

const OFFICIAL_PYPI_HOSTS: &[&str] = &["pypi.org", "files.pythonhosted.org", "pypi.python.org"];

/// Parse a `uv.lock` (v1) TOML document into a `LockfileGraph`.
pub fn parse(content: &str) -> Result<LockfileGraph, LrdError> {
    let value: toml::Value = toml::from_str(content).map_err(|e| LrdError::Parse {
        ecosystem: Ecosystem::Uv,
        message: e.to_string(),
    })?;

    let format_version = value
        .get("version")
        .and_then(|v| v.as_integer())
        .map(|v| format!("v{v}"))
        .unwrap_or_else(|| "v1".to_string());

    let mut graph = LockfileGraph::new(Ecosystem::Uv, format_version);
    let block_lines = collect_package_header_lines(content);

    let Some(packages) = value.get("package").and_then(|v| v.as_array()) else {
        return Ok(graph);
    };

    // Workspace members (uv writes `[manifest] members = [...]` for multi-member workspaces).
    let members: HashSet<String> = value
        .get("manifest")
        .and_then(|m| m.get("members"))
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(normalize_pep503)
                .collect()
        })
        .unwrap_or_default();

    let mut raw_deps: Vec<(Arc<NodeKey>, Vec<UvDep>)> = Vec::with_capacity(packages.len());
    let mut name_index = SelectorIndex::default();
    let mut interner = StringInterner::default();

    for (idx, pkg_val) in packages.iter().enumerate() {
        let Some(tbl) = pkg_val.as_table() else {
            continue;
        };
        let raw_name = tbl
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| LrdError::Parse {
                ecosystem: Ecosystem::Uv,
                message: format!("package entry #{idx} missing 'name'"),
            })?
            .to_string();
        check_field_len(
            Ecosystem::Uv,
            "package name",
            &raw_name,
            MAX_PACKAGE_NAME_BYTES,
        )?;
        let canonical = normalize_pep503(&raw_name);
        let source = parse_uv_source(tbl.get("source"), members.contains(&canonical));
        let source_key = source.canonical_key();
        check_field_len(Ecosystem::Uv, "source", &source_key, MAX_URL_OR_PATH_BYTES)?;
        // Virtual / editable / path workspace roots may legitimately omit `version`.
        let version = tbl
            .get("version")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .unwrap_or_default();
        check_field_len(
            Ecosystem::Uv,
            "package version",
            &version,
            MAX_VERSION_BYTES,
        )?;

        let key = Arc::new(NodeKey::new(
            Ecosystem::Uv,
            &canonical,
            &version,
            source_key,
        ));

        let mut checksums = BTreeMap::new();
        let mut flags = LockfileFlags::default();

        let mut has_sdist = false;
        if let Some(sdist_tbl) = tbl.get("sdist").and_then(|v| v.as_table()) {
            has_sdist = true;
            if let Some(ck) = parse_uv_artifact("sdist", sdist_tbl, &mut flags) {
                checksums.insert(ck.artifact_key.clone(), ck);
            }
        }

        let mut wheel_count = 0usize;
        if let Some(wheels) = tbl.get("wheels").and_then(|v| v.as_array()) {
            for w in wheels {
                if let Some(wtbl) = w.as_table() {
                    wheel_count += 1;
                    if let Some(ck) = parse_uv_artifact("wheel", wtbl, &mut flags) {
                        checksums.insert(ck.artifact_key.clone(), ck);
                    }
                }
            }
        }

        dedup_in_order(&mut flags.external_artifact_urls);
        flags.has_wheels = wheel_count > 0;
        flags.sdist_only = has_sdist && wheel_count == 0;

        let mut deps = Vec::new();
        collect_uv_dep_array(tbl.get("dependencies"), DepKind::Normal, &mut deps)?;
        // uv.lock models optional-dependencies, dev-dependencies, and dependency-groups as tables
        // mapping extra/group name -> array of dependency tables.
        collect_uv_dep_table_or_array(
            tbl.get("optional-dependencies"),
            DepKind::Optional,
            &mut deps,
        )?;
        collect_uv_dep_table_or_array(tbl.get("dev-dependencies"), DepKind::Dev, &mut deps)?;
        collect_uv_dep_table_or_array(tbl.get("dependency-groups"), DepKind::Dev, &mut deps)?;

        let is_root = matches!(source, PackageSource::Workspace);
        if is_root {
            graph.roots.push((*key).clone());
        }

        let node = PackageNode {
            key: (*key).clone(),
            raw_name,
            source,
            checksums,
            dependencies: Vec::new(),
            direct: is_root,
            flags,
            line: block_lines.get(idx).copied(),
        };

        name_index.insert(&canonical, &key);
        raw_deps.push((Arc::clone(&key), deps));
        graph.nodes.insert((*key).clone(), node);
    }

    let mut direct_targets: Vec<Arc<NodeKey>> = Vec::new();
    let mut total_edges = 0usize;
    let mut unmatched = 0usize;
    let mut continue_unreported = false;
    let roots: HashSet<NodeKey> = graph.roots.iter().cloned().collect();
    for (owner_key, deps) in raw_deps {
        let owner_is_root = roots.contains(owner_key.as_ref());
        let mut edges = Vec::with_capacity(deps.len());
        for dep in deps {
            let target_key = match resolve_uv_dep(&name_index, &dep, &members) {
                UvResolution::Resolved(k) => Some(k),
                UvResolution::Missing => None,
                UvResolution::Unmatched => {
                    unmatched += 1;
                    if unmatched > MAX_UNMATCHED_WARNINGS {
                        continue_unreported = true;
                        None
                    } else {
                        graph.parse_warnings.push(format!(
                        "{}: dependency {} ({}) left unresolved: no locked package matches its selector",
                        owner_key.display_id(),
                        dep.name,
                        describe_selector(&dep)
                    ));
                        None
                    }
                }
            };
            if owner_is_root {
                if let Some(ref tk) = target_key {
                    direct_targets.push(Arc::clone(tk));
                }
            }
            charge_edge_budget(Ecosystem::Uv, &mut total_edges, 1)?;
            edges.push(DepEdge {
                target_name: interner.intern(&dep.name),
                target_version: interner.intern_opt(dep.version.as_deref()),
                target_key,
                kind: dep.kind,
                marker: interner.intern_opt(dep.marker.as_deref()),
                owner_instance: None,
                target_instance: None,
            });
        }
        if let Some(node) = graph.nodes.get_mut(owner_key.as_ref()) {
            node.dependencies = edges;
        }
    }

    if continue_unreported {
        graph.parse_warnings.push(format!(
            "{} further dependencies left unresolved: no locked package matches their selector",
            unmatched - MAX_UNMATCHED_WARNINGS
        ));
    }

    for tk in direct_targets {
        if let Some(node) = graph.nodes.get_mut(tk.as_ref()) {
            node.direct = true;
        }
    }

    Ok(graph)
}

/// Individually reported unmatched dependency selectors per lockfile; the rest are counted.
const MAX_UNMATCHED_WARNINGS: usize = 20;

/// Classify a uv `source` table.
///
/// Only workspace roots are `Workspace`: `virtual` sources, `editable`/`directory` sources
/// pointing at the project itself (`"."`), and packages listed in `[manifest] members`. Any other
/// `editable` / `directory` / `path` source is a local `Path` dependency so that it is diffed
/// (a registry -> local directory switch must surface as LRD-002).
fn parse_uv_source(source_val: Option<&toml::Value>, is_member: bool) -> PackageSource {
    let Some(tbl) = source_val.and_then(|v| v.as_table()) else {
        return PackageSource::Workspace;
    };
    if tbl.contains_key("virtual") {
        return PackageSource::Workspace;
    }
    for local_kind in ["editable", "directory"] {
        if let Some(dir) = tbl.get(local_kind).and_then(|v| v.as_str()) {
            let is_self = matches!(dir.trim_end_matches('/'), "." | "");
            if is_self || is_member {
                return PackageSource::Workspace;
            }
            return PackageSource::Path {
                path: dir.to_string(),
            };
        }
    }
    if let Some(path) = tbl.get("path").and_then(|v| v.as_str()) {
        return PackageSource::Path {
            path: path.to_string(),
        };
    }
    if let Some(reg) = tbl.get("registry").and_then(|v| v.as_str()) {
        if is_official_pypi_url(reg) {
            return PackageSource::OfficialRegistry {
                url: reg.to_string(),
            };
        }
        return PackageSource::CustomRegistry {
            url: reg.to_string(),
        };
    }
    if let Some(url) = tbl.get("url").and_then(|v| v.as_str()) {
        return PackageSource::TarballUrl {
            url: url.to_string(),
        };
    }
    if let Some(git) = tbl.get("git").and_then(|v| v.as_str()) {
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
    // Unknown source kinds are never silently treated as workspace roots.
    let kinds: Vec<&str> = tbl.keys().map(String::as_str).collect();
    PackageSource::Path {
        path: format!("unrecognised uv source ({})", kinds.join(", ")),
    }
}

/// Drop repeated entries, keeping the first occurrence of each in order (one pass).
fn dedup_in_order(items: &mut Vec<String>) {
    let mut seen: HashSet<String> = HashSet::with_capacity(items.len());
    items.retain(|i| seen.insert(i.clone()));
}

fn parse_uv_artifact(
    prefix: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    flags: &mut LockfileFlags,
) -> Option<ArtifactChecksum> {
    let url = tbl
        .get("url")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    if let Some(ref u) = url {
        // Duplicates are removed once per package (`dedup_in_order`), not per artifact.
        if !is_official_pypi_url(u) {
            flags.external_artifact_urls.push(u.clone());
        }
    }
    let filename = tbl
        .get("filename")
        .and_then(|v| v.as_str())
        .or_else(|| {
            url.as_deref()
                .and_then(|u| u.split('?').next())
                .and_then(|u| u.rsplit('/').next())
        })
        .unwrap_or("artifact");
    let artifact_key = format!("{prefix}:{filename}");
    let Some(hash_raw) = tbl.get("hash").and_then(|v| v.as_str()) else {
        flags.unhashed_artifacts.push(artifact_key);
        return None;
    };
    let (kind, value) = if let Some(hex) = hash_raw.strip_prefix("sha256:") {
        (ChecksumKind::Sha256Hex, hex.to_ascii_lowercase())
    } else {
        (ChecksumKind::Opaque, hash_raw.to_string())
    };
    Some(ArtifactChecksum {
        artifact_key,
        kind,
        value,
        url,
    })
}

pub(crate) fn is_official_pypi_url(url: &str) -> bool {
    extract_https_url_host(url)
        .as_deref()
        .is_some_and(|h| OFFICIAL_PYPI_HOSTS.contains(&h))
}

/// One uv dependency reference with the selectors uv records to disambiguate multi-version
/// packages: `version` and `source` (written when several locked packages share the name) and
/// the environment `marker` guarding the edge.
struct UvDep {
    name: String,
    version: Option<String>,
    source: Option<toml::Value>,
    marker: Option<String>,
    kind: DepKind,
}

/// Resolve a dependency reference to the locked node its selectors identify.
fn resolve_uv_dep(
    name_index: &SelectorIndex,
    dep: &UvDep,
    members: &HashSet<String>,
) -> UvResolution {
    let Some(candidates) = name_index.candidates(&dep.name) else {
        return UvResolution::Missing;
    };
    if dep.version.is_none() && dep.source.is_none() {
        // uv writes selectors whenever several locked packages share a name; without any,
        // the (normally single) candidate is the target.
        return candidates
            .first()
            .cloned()
            .map_or(UvResolution::Missing, UvResolution::Resolved);
    }
    // An explicit selector must match: binding to another version or source of the same
    // name would invent an edge the lockfile does not record.
    let want_source = dep
        .source
        .as_ref()
        .map(|v| parse_uv_source(Some(v), members.contains(&dep.name)).canonical_key());
    name_index
        .first_match(&dep.name, dep.version.as_deref(), want_source.as_deref())
        .cloned()
        .map_or(UvResolution::Unmatched, UvResolution::Resolved)
}

fn describe_selector(dep: &UvDep) -> String {
    let mut parts = Vec::new();
    if let Some(v) = &dep.version {
        parts.push(format!("version {v}"));
    }
    if let Some(src) = &dep.source {
        parts.push(format!("source {src}"));
    }
    parts.join(", ")
}

/// Outcome of resolving one uv dependency reference.
enum UvResolution {
    Resolved(Arc<NodeKey>),
    /// No locked package has the name.
    Missing,
    /// Packages with the name exist, but none matches the explicit version/source selector.
    Unmatched,
}

fn collect_uv_dep_array(
    val: Option<&toml::Value>,
    kind: DepKind,
    out: &mut Vec<UvDep>,
) -> Result<(), LrdError> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Ok(());
    };
    for item in arr {
        if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
            check_field_len(
                Ecosystem::Uv,
                "dependency name",
                name,
                MAX_PACKAGE_NAME_BYTES,
            )?;
            let version = item
                .get("version")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            if let Some(ref v) = version {
                check_field_len(Ecosystem::Uv, "dependency version", v, MAX_VERSION_BYTES)?;
            }
            let marker = item
                .get("marker")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            if let Some(ref m) = marker {
                check_field_len(Ecosystem::Uv, "dependency marker", m, MAX_MARKER_BYTES)?;
            }
            out.push(UvDep {
                name: normalize_pep503(name),
                version,
                source: item.get("source").cloned(),
                marker,
                kind,
            });
        } else if let Some(name) = item.as_str() {
            check_field_len(
                Ecosystem::Uv,
                "dependency name",
                name,
                MAX_PACKAGE_NAME_BYTES,
            )?;
            out.push(UvDep {
                name: normalize_pep503(name),
                version: None,
                source: None,
                marker: None,
                kind,
            });
        }
    }
    Ok(())
}

fn collect_uv_dep_table_or_array(
    val: Option<&toml::Value>,
    kind: DepKind,
    out: &mut Vec<UvDep>,
) -> Result<(), LrdError> {
    let Some(v) = val else {
        return Ok(());
    };
    if let Some(tbl) = v.as_table() {
        for (_group, group_val) in tbl {
            collect_uv_dep_array(Some(group_val), kind, out)?;
        }
    } else if v.is_array() {
        collect_uv_dep_array(Some(v), kind, out)?;
    }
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

    #[test]
    fn dependency_selectors_resolve_the_right_multi_version_node() {
        let doc = r#"version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "a" }, { name = "b" }]

[[package]]
name = "foo"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "foo"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "a"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "foo", version = "1.0.0", source = { registry = "https://pypi.org/simple" }, marker = "python_full_version < '3.10'" }]

[[package]]
name = "b"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "foo", version = "2.0.0", source = { registry = "https://pypi.org/simple" } }]
"#;
        let g = parse(doc).unwrap();
        let edge_of = |owner: &str| {
            g.nodes
                .values()
                .find(|n| n.key.name == owner)
                .unwrap()
                .dependencies[0]
                .clone()
        };
        let a = edge_of("a");
        let b = edge_of("b");
        assert_eq!(
            a.target_key.as_ref().map(|k| k.version.as_str()),
            Some("1.0.0")
        );
        assert_eq!(
            b.target_key.as_ref().map(|k| k.version.as_str()),
            Some("2.0.0")
        );
        assert_eq!(a.target_version.as_deref(), Some("1.0.0"));
        assert_eq!(b.target_version.as_deref(), Some("2.0.0"));
        assert_eq!(a.marker.as_deref(), Some("python_full_version < '3.10'"));
        assert_eq!(b.marker, None);
    }

    // An explicit selector that matches no locked node leaves the edge unresolved and is
    // reported, rather than binding to an arbitrary version of the same name.
    #[test]
    fn unmatched_dependency_selector_is_unresolved_with_a_warning() {
        let doc = r#"version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "foo", version = "3.0.0" }, { name = "bar", source = { git = "https://example.com/example/bar?rev=1111111111111111111111111111111111111111#1111111111111111111111111111111111111111" } }]

[[package]]
name = "foo"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "foo"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "bar"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
"#;
        let g = parse(doc).unwrap();
        let app = g.nodes.values().find(|n| n.key.name == "app").unwrap();
        for edge in &app.dependencies {
            assert_eq!(edge.target_key, None, "{edge:?}");
        }
        assert_eq!(
            g.parse_warnings
                .iter()
                .filter(|w| w.contains("no locked package matches"))
                .count(),
            2,
            "{:?}",
            g.parse_warnings
        );
    }
}
