use crate::error::LrdError;
use crate::model::{
    ArtifactChecksum, ChecksumKind, DepEdge, DepKind, Ecosystem, GoReplace, GoRequirement,
    LockfileFlags, LockfileGraph, NodeKey, PackageNode, PackageSource,
};
use crate::parsers::{check_field_len, StringInterner, MAX_PACKAGE_NAME_BYTES, MAX_VERSION_BYTES};
use crate::version::is_go_pseudo_version;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

/// Companion `go.mod` metadata enriching `go.sum` with root module, direct edges, and `replace` overrides.
#[derive(Debug, Clone, Default)]
pub struct GoModContext {
    pub module_path: Option<String>,
    /// Modules required without an `// indirect` comment.
    pub direct_requires: HashSet<String>,
    /// Every `require` (direct and indirect) with the version go.mod selects for it.
    pub required_versions: HashMap<String, String>,
    /// Every `replace A [vA] => B [vB]` directive (single-line and block form), in file order.
    pub replace_directives: Vec<GoReplace>,
}

impl GoModContext {
    pub fn parse(content: &str) -> Self {
        let mut ctx = Self::default();
        let mut in_require_block = false;
        let mut in_replace_block = false;

        for raw_line in content.lines() {
            let is_indirect = raw_line.contains("// indirect");
            let code = raw_line.split("//").next().unwrap_or("").trim();
            if code.is_empty() {
                continue;
            }
            if code == ")" {
                in_require_block = false;
                in_replace_block = false;
                continue;
            }

            if let Some(rest) = strip_keyword(code, "module") {
                ctx.module_path = Some(unquote(rest.trim()).to_string());
                continue;
            }

            if let Some(rest) = strip_keyword(code, "require") {
                match open_block(rest) {
                    Block::Open(first) => {
                        in_require_block = true;
                        if let Some(line) = first {
                            add_require(line, is_indirect, &mut ctx);
                        }
                    }
                    Block::OneLine(inner) => add_require(inner, is_indirect, &mut ctx),
                    Block::Single => add_require(rest, is_indirect, &mut ctx),
                }
                continue;
            }
            if let Some(rest) = strip_keyword(code, "replace") {
                match open_block(rest) {
                    Block::Open(first) => {
                        in_replace_block = true;
                        if let Some(line) = first {
                            ctx.push_replace(line);
                        }
                    }
                    Block::OneLine(inner) => ctx.push_replace(inner),
                    Block::Single => ctx.push_replace(rest),
                }
                continue;
            }
            if strip_keyword(code, "exclude").is_some() || strip_keyword(code, "retract").is_some()
            {
                continue;
            }

            if in_require_block {
                add_require(code, is_indirect, &mut ctx);
            } else if in_replace_block {
                ctx.push_replace(code);
            }
        }
        ctx.dedup_replaces();
        ctx
    }

    fn push_replace(&mut self, spec: &str) {
        if let Some(r) = parse_replace_spec(spec) {
            self.replace_directives.push(r);
        }
    }

    /// A later directive for the same `A [vA]` overrides an earlier one: keep only the last
    /// of each, in the order of those last occurrences (one pass, no rescans).
    fn dedup_replaces(&mut self) {
        let mut seen: HashSet<(&str, Option<&str>)> = HashSet::new();
        let mut keep = vec![false; self.replace_directives.len()];
        for (i, r) in self.replace_directives.iter().enumerate().rev() {
            keep[i] = seen.insert((r.old_path.as_str(), r.old_version.as_deref()));
        }
        let mut i = 0;
        self.replace_directives.retain(|_| {
            let k = keep[i];
            i += 1;
            k
        });
    }
}

enum Block<'a> {
    /// `keyword (` possibly followed by a first entry on the same line.
    Open(Option<&'a str>),
    /// `keyword ( entry )` on one line.
    OneLine(&'a str),
    /// `keyword entry` without parentheses.
    Single,
}

fn open_block(rest: &str) -> Block<'_> {
    let Some(inner) = rest.trim().strip_prefix('(') else {
        return Block::Single;
    };
    let inner = inner.trim();
    if let Some(body) = inner.strip_suffix(')') {
        return Block::OneLine(body.trim());
    }
    if inner.is_empty() {
        Block::Open(None)
    } else {
        Block::Open(Some(inner))
    }
}

/// Strip a go.mod directive keyword followed by whitespace or `(`.
fn strip_keyword<'a>(code: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = code.strip_prefix(keyword)?;
    if rest.starts_with(|c: char| c.is_whitespace() || c == '(') {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn unquote(tok: &str) -> &str {
    let t = tok.trim();
    t.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .or_else(|| t.strip_prefix('`').and_then(|x| x.strip_suffix('`')))
        .unwrap_or(t)
}

fn add_require(line: &str, is_indirect: bool, ctx: &mut GoModContext) {
    let mut parts = line.split_whitespace();
    let Some(mod_path) = parts.next() else {
        return;
    };
    let mod_path = unquote(mod_path).to_string();
    if let Some(version) = parts.next() {
        ctx.required_versions
            .insert(mod_path.clone(), unquote(version).to_string());
    }
    if !is_indirect {
        ctx.direct_requires.insert(mod_path);
    }
}

/// Parse `A [vA] => B [vB]`.
fn parse_replace_spec(line: &str) -> Option<GoReplace> {
    let (lhs, rhs) = line.split_once("=>")?;
    let lhs: Vec<&str> = lhs.split_whitespace().map(unquote).collect();
    let rhs: Vec<&str> = rhs.split_whitespace().map(unquote).collect();
    if lhs.is_empty() || lhs.len() > 2 || rhs.is_empty() || rhs.len() > 2 {
        return None;
    }
    Some(GoReplace {
        old_path: lhs[0].to_string(),
        old_version: lhs.get(1).map(|v| (*v).to_string()),
        new_path: rhs[0].to_string(),
        new_version: rhs.get(1).map(|v| (*v).to_string()),
    })
}

/// Whether a replacement target is a local filesystem path (Go: starts with `./`, `../` or `/`,
/// or is a Windows absolute path) rather than a module path.
pub fn is_local_replace_path(target: &str) -> bool {
    target.starts_with("./")
        || target.starts_with("../")
        || target.starts_with('/')
        || target == "."
        || target == ".."
        || target.starts_with(".\\")
        || target.starts_with("..\\")
        || target.as_bytes().get(1..3) == Some(b":\\")
        || target.as_bytes().get(1..3) == Some(b":/")
}

/// Parse a `go.sum` file into a `LockfileGraph`, keying hashes by `(module, version, is_go_mod)`.
pub fn parse(content: &str, go_mod: Option<&GoModContext>) -> Result<LockfileGraph, LrdError> {
    let mut graph = LockfileGraph::new(Ecosystem::GoSum, "go.sum");

    // Track per-(module, version) zip & go.mod hashes separately so they never collide,
    // while conflicting hashes for the exact same triple are surfaced as LRD-001.
    struct Accum {
        line: usize,
        zip_hashes: Vec<String>,
        mod_hashes: Vec<String>,
        /// `(is_go_mod, hash)` pairs already recorded, so duplicates cost O(1) to skip.
        seen: HashSet<(bool, String)>,
    }

    let mut entries: BTreeMap<(String, String), Accum> = BTreeMap::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(LrdError::Parse {
                ecosystem: Ecosystem::GoSum,
                message: format!("line {line_no}: expected 3 whitespace-separated fields"),
            });
        }
        let module = parts[0].to_string();
        let raw_ver = parts[1];
        let hash = parts[2].to_string();
        if !hash.starts_with("h1:") {
            graph.parse_warnings.push(format!(
                "line {line_no}: non-h1 hash format for {module} {raw_ver}"
            ));
        }

        let (version, is_go_mod) = match raw_ver.strip_suffix("/go.mod") {
            Some(v) => (v.to_string(), true),
            None => (raw_ver.to_string(), false),
        };

        let acc = entries.entry((module, version)).or_insert_with(|| Accum {
            line: line_no,
            zip_hashes: Vec::new(),
            mod_hashes: Vec::new(),
            seen: HashSet::new(),
        });
        if acc.seen.insert((is_go_mod, hash.clone())) {
            if is_go_mod {
                acc.mod_hashes.push(hash);
            } else {
                acc.zip_hashes.push(hash);
            }
        }
    }

    // Replace directives indexed once: by module replacement target (`B vB`; the last
    // directive naming a target wins) and by replaced module (`A` or `A vA`).
    let mut by_target: HashMap<(&str, &str), &GoReplace> = HashMap::new();
    let mut replaced_any: HashSet<&str> = HashSet::new();
    let mut replaced_at: HashSet<(&str, &str)> = HashSet::new();
    for r in go_mod.map_or(&[][..], |ctx| ctx.replace_directives.as_slice()) {
        if let Some(v) = r.new_version.as_deref() {
            if !is_local_replace_path(&r.new_path) {
                by_target.insert((r.new_path.as_str(), v), r);
            }
        }
        match r.old_version.as_deref() {
            Some(v) => replaced_at.insert((r.old_path.as_str(), v)),
            None => replaced_any.insert(r.old_path.as_str()),
        };
    }

    let mut root_edges = Vec::new();
    let mut interner = StringInterner::default();
    for ((module, version), acc) in entries {
        check_field_len(
            Ecosystem::GoSum,
            "module path",
            &module,
            MAX_PACKAGE_NAME_BYTES,
        )?;
        check_field_len(
            Ecosystem::GoSum,
            "module version",
            &version,
            MAX_VERSION_BYTES,
        )?;
        // In a tidy go.sum a module replace records hashes under the *replacement* path
        // (`B vB`), so the replaced marker belongs on those nodes. Local path replaces add no
        // go.sum lines; they are surfaced from the go.mod replace diff instead.
        let replaced_by = by_target.get(&(module.as_str(), version.as_str())).copied();
        let replace_target = replaced_by.map(GoReplace::describe);
        // A same-module replace (`A => A vX`) only re-pins the version; the module is still
        // fetched from the module proxy, so its source stays official.
        let source = match replaced_by.filter(|r| r.new_path != r.old_path) {
            Some(r) => PackageSource::CustomRegistry {
                url: format!("go.mod replace {}", r.describe()),
            },
            None => PackageSource::OfficialRegistry {
                url: "https://proxy.golang.org".to_string(),
            },
        };

        let mut checksums = BTreeMap::new();
        let mut flags = LockfileFlags {
            is_pseudo_version: is_go_pseudo_version(&version),
            go_mod_only: acc.zip_hashes.is_empty() && !acc.mod_hashes.is_empty(),
            go_replace_target: replace_target,
            ..LockfileFlags::default()
        };

        if let Some(first_zip) = acc.zip_hashes.first() {
            checksums.insert(
                "go:zip".to_string(),
                ArtifactChecksum {
                    artifact_key: "go:zip".to_string(),
                    kind: ChecksumKind::GoH1,
                    value: first_zip.clone(),
                    url: None,
                },
            );
            if acc.zip_hashes.len() > 1 {
                flags
                    .conflicting_hashes
                    .push(("go:zip".to_string(), acc.zip_hashes));
            }
        }
        if let Some(first_mod) = acc.mod_hashes.first() {
            checksums.insert(
                "go:mod".to_string(),
                ArtifactChecksum {
                    artifact_key: "go:mod".to_string(),
                    kind: ChecksumKind::GoH1,
                    value: first_mod.clone(),
                    url: None,
                },
            );
            if acc.mod_hashes.len() > 1 {
                flags
                    .conflicting_hashes
                    .push(("go:mod".to_string(), acc.mod_hashes));
            }
        }

        // go.sum is a checksum cache, not a resolved graph: it keeps hashes for obsolete and
        // unselected versions, and records no edges. Only the version go.mod requires (or the
        // module replacement standing in for it) is selected; only selected, non-indirect
        // requirements are direct. Everything else has unknown reachability (no root edge).
        let selected = go_mod.is_some_and(|ctx| match replaced_by {
            Some(r) => ctx
                .required_versions
                .get(&r.old_path)
                .is_some_and(|rv| r.old_version.as_deref().is_none_or(|ov| ov == rv)),
            None => {
                ctx.required_versions.get(&module) == Some(&version)
                    && !replaced_any.contains(module.as_str())
                    && !replaced_at.contains(&(module.as_str(), version.as_str()))
            }
        });
        let is_direct = selected
            && go_mod.is_some_and(|ctx| {
                ctx.direct_requires.contains(&module)
                    || replaced_by.is_some_and(|r| ctx.direct_requires.contains(&r.old_path))
            });
        let key = Arc::new(NodeKey::new(
            Ecosystem::GoSum,
            &module,
            &version,
            source.canonical_key(),
        ));

        if is_direct {
            root_edges.push(DepEdge {
                target_name: interner.intern(&module),
                target_version: Some(interner.intern(&version)),
                target_key: Some(Arc::clone(&key)),
                kind: DepKind::Normal,
                marker: None,
                owner_instance: None,
                target_instance: None,
            });
        }

        graph.nodes.insert(
            (*key).clone(),
            PackageNode {
                key: (*key).clone(),
                raw_name: module,
                source,
                checksums,
                dependencies: Vec::new(),
                direct: is_direct,
                flags,
                line: Some(acc.line),
            },
        );
    }

    if let Some(ctx) = go_mod {
        graph.replaces = ctx.replace_directives.clone();
        graph.go_requirements = Some(
            ctx.required_versions
                .iter()
                .map(|(module, version)| {
                    (
                        module.clone(),
                        GoRequirement {
                            version: version.clone(),
                            direct: ctx.direct_requires.contains(module),
                        },
                    )
                })
                .collect(),
        );
        let mod_name = ctx
            .module_path
            .clone()
            .unwrap_or_else(|| "go.mod".to_string());
        let root_key = NodeKey::new(Ecosystem::GoSum, &mod_name, "", "workspace");
        graph.roots.push(root_key.clone());
        graph.nodes.insert(
            root_key.clone(),
            PackageNode {
                key: root_key,
                raw_name: mod_name,
                source: PackageSource::Workspace,
                checksums: BTreeMap::new(),
                dependencies: root_edges,
                direct: true,
                flags: LockfileFlags::default(),
                line: Some(1),
            },
        );
    }

    Ok(graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_conflicting_duplicate_hashes_but_allows_gomod_pair() {
        let clean = "\
github.com/gorilla/mux v1.8.1 h1:AAA=
github.com/gorilla/mux v1.8.1/go.mod h1:BBB=
";
        let g = parse(clean, None).unwrap();
        assert_eq!(g.nodes.len(), 1);
        let node = g.nodes.values().next().unwrap();
        assert!(node.flags.conflicting_hashes.is_empty());
        assert_eq!(node.checksums.len(), 2);

        let poisoned = "\
github.com/gorilla/mux v1.8.1 h1:AAA=
github.com/gorilla/mux v1.8.1 h1:ZZZ=
";
        let gp = parse(poisoned, None).unwrap();
        let pnode = gp.nodes.values().next().unwrap();
        assert_eq!(pnode.flags.conflicting_hashes.len(), 1);
    }

    #[test]
    fn retained_old_sums_are_not_selected_roots() {
        let ctx = GoModContext::parse(
            "module example.com/app\n\nrequire (\n\texample.com/a/lib v1.2.0\n\texample.com/b/dep v0.3.0 // indirect\n)\n",
        );
        let sum = "\
example.com/a/lib v1.1.0/go.mod h1:OLD=
example.com/a/lib v1.2.0 h1:NEW=
example.com/a/lib v1.2.0/go.mod h1:NEWMOD=
example.com/b/dep v0.3.0 h1:DEP=
example.com/b/dep v0.3.0/go.mod h1:DEPMOD=
";
        let g = parse(sum, Some(&ctx)).unwrap();
        let node = |name: &str, ver: &str| {
            g.nodes
                .values()
                .find(|n| n.key.name == name && n.key.version == ver)
                .unwrap()
        };
        assert!(node("example.com/a/lib", "v1.2.0").direct);
        assert!(
            !node("example.com/a/lib", "v1.1.0").direct,
            "obsolete sum must not be direct"
        );
        assert!(
            !node("example.com/b/dep", "v0.3.0").direct,
            "indirect require is not direct"
        );
        let root = g.nodes.get(&g.roots[0]).unwrap();
        let targets: Vec<_> = root
            .dependencies
            .iter()
            .map(|e| e.target_version.as_deref().unwrap_or_default().to_string())
            .collect();
        assert_eq!(targets, vec!["v1.2.0".to_string()]);
    }

    #[test]
    fn go_mod_replace_parsing_single_line_and_block() {
        let ctx = GoModContext::parse(
            "module example.com/demo\r\n\
             replace golang.org/x/net v0.20.0 => example.com/attacker/net v0.20.0 // pinned\r\n\
             replace (\r\n\
             \tgolang.org/x/text => ../text\r\n\
             \t\"golang.org/x/sys\" v0.1.0 => \"example.com/fork/sys\" v0.1.1\r\n\
             )\r\n\
             replace (golang.org/x/crypto => example.com/fork/crypto v0.3.0)\n",
        );
        let find = |old: &str| {
            ctx.replace_directives
                .iter()
                .find(|r| r.old_path == old)
                .cloned()
                .unwrap_or_else(|| {
                    panic!("missing replace for {old}: {:?}", ctx.replace_directives)
                })
        };
        let net = find("golang.org/x/net");
        assert_eq!(net.old_version.as_deref(), Some("v0.20.0"));
        assert_eq!(net.new_path, "example.com/attacker/net");
        assert_eq!(net.new_version.as_deref(), Some("v0.20.0"));
        let text = find("golang.org/x/text");
        assert_eq!(text.old_version, None);
        assert_eq!(text.new_path, "../text");
        assert_eq!(text.new_version, None);
        let sys = find("golang.org/x/sys");
        assert_eq!(sys.new_path, "example.com/fork/sys");
        assert_eq!(sys.new_version.as_deref(), Some("v0.1.1"));
        let crypto = find("golang.org/x/crypto");
        assert_eq!(crypto.new_path, "example.com/fork/crypto");
    }

    #[test]
    fn replacement_module_nodes_are_tagged_not_original() {
        let ctx = GoModContext::parse(
            "module example.com/demo\nrequire golang.org/x/net v0.20.0\nreplace golang.org/x/net => example.com/attacker/net v0.20.0\n",
        );
        let sum = "\
example.com/attacker/net v0.20.0 h1:CCC=
example.com/attacker/net v0.20.0/go.mod h1:DDD=
example.com/other/lib v1.0.0 h1:EEE=
";
        let g = parse(sum, Some(&ctx)).unwrap();
        let attacker = g
            .nodes
            .values()
            .find(|n| n.key.name == "example.com/attacker/net")
            .unwrap();
        assert!(
            !attacker.source.is_official_or_workspace(),
            "replacement target must not be official: {:?}",
            attacker.source
        );
        assert!(attacker.flags.go_replace_target.is_some());
        assert!(attacker.direct, "replacement of a direct require is direct");
        let other = g
            .nodes
            .values()
            .find(|n| n.key.name == "example.com/other/lib")
            .unwrap();
        assert!(other.source.is_official_or_workspace());
        assert_eq!(g.replaces.len(), 1);
    }

    // A later directive for the same replaced module (and version) overrides an earlier
    // one, keeping the order of the surviving directives; duplicate hashes are kept once.
    #[test]
    fn later_replace_overrides_earlier_and_duplicates_are_dropped() {
        let ctx = GoModContext::parse(
            "module example.com/demo\n\
             require golang.org/x/net v0.20.0\n\
             replace golang.org/x/net => example.com/a/net v0.20.0\n\
             replace golang.org/x/sys v0.1.0 => example.com/a/sys v0.1.0\n\
             replace golang.org/x/net => example.com/b/net v0.20.0\n\
             replace golang.org/x/sys v0.2.0 => example.com/b/sys v0.2.0\n",
        );
        let described: Vec<String> = ctx
            .replace_directives
            .iter()
            .map(GoReplace::describe)
            .collect();
        assert_eq!(
            described,
            vec![
                "golang.org/x/sys v0.1.0 => example.com/a/sys v0.1.0",
                "golang.org/x/net => example.com/b/net v0.20.0",
                "golang.org/x/sys v0.2.0 => example.com/b/sys v0.2.0",
            ]
        );
        let sum = "example.com/b/net v0.20.0 h1:X=\nexample.com/b/net v0.20.0 h1:X=\nexample.com/b/net v0.20.0 h1:Y=\ngolang.org/x/net v0.20.0 h1:Z=\n";
        let g = parse(sum, Some(&ctx)).unwrap();
        let b = g
            .nodes
            .values()
            .find(|n| n.key.name == "example.com/b/net")
            .unwrap();
        assert!(b.direct && b.flags.go_replace_target.is_some());
        assert_eq!(
            b.flags.conflicting_hashes,
            vec![(
                "go:zip".to_string(),
                vec!["h1:X=".to_string(), "h1:Y=".to_string()]
            )]
        );
        let orig = g
            .nodes
            .values()
            .find(|n| n.key.name == "golang.org/x/net")
            .unwrap();
        assert!(!orig.direct, "a replaced module version is not selected");
    }
}
