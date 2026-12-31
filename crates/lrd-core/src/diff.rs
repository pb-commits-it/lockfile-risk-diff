use crate::model::{
    dependency_confusion_name_key, normalize_sri_string, sri_digests_compatible, AddedPackage,
    ArtifactChecksum, BlastRadius, ChecksumKind, ChecksumMutation, DepEdge, DiffSummary, GoReplace,
    GoReplaceChange, GoSelectionChange, GraphDiff, LockfileGraph, MutatedPackage, NodeKey,
    PackageNode, PackageSource, RegistryFamily, RemovedPackage, UpdatedPackage, VersionDirection,
};
use crate::parsers::go_sum::is_local_replace_path;
use crate::version::{compare_versions, is_patch_or_minor_bump};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

/// Diff two parsed `LockfileGraph`s (base vs head) with multi-version safety,
/// per-artifact checksum mutation detection, BFS shortest root introduction paths,
/// and transitive fan-out accounting.
pub fn diff_graphs(base: &LockfileGraph, head: &LockfileGraph) -> GraphDiff {
    diff_graphs_with_limits(base, head, DiffLimits::default())
}

/// Aggregate work limits for one diff.
#[derive(Debug, Clone, Copy)]
pub struct DiffLimits {
    /// Total node visits and edge examinations across every LRD-010 fan-out traversal of
    /// the diff.
    pub fanout_visit_budget: usize,
    /// Edge examinations of the shortest introduction-path search over the head graph.
    pub path_edge_budget: usize,
    /// Total node visits and edge examinations across all blast-radius traversals of the diff.
    pub blast_visit_budget: usize,
}

/// Default aggregate fan-out traversal budget (node visits and edge examinations per audit).
pub const DEFAULT_FANOUT_VISIT_BUDGET: usize = 2_000_000;
/// Default introduction-path search budget (edge examinations per audit).
pub const DEFAULT_PATH_EDGE_BUDGET: usize = 4_000_000;
/// Default aggregate blast-radius traversal budget (node visits and edge examinations per audit).
pub const DEFAULT_BLAST_VISIT_BUDGET: usize = 2_000_000;

impl Default for DiffLimits {
    fn default() -> Self {
        Self {
            fanout_visit_budget: DEFAULT_FANOUT_VISIT_BUDGET,
            path_edge_budget: DEFAULT_PATH_EDGE_BUDGET,
            blast_visit_budget: DEFAULT_BLAST_VISIT_BUDGET,
        }
    }
}

/// [`diff_graphs`] with explicit aggregate work limits.
pub fn diff_graphs_with_limits(
    base: &LockfileGraph,
    head: &LockfileGraph,
    limits: DiffLimits,
) -> GraphDiff {
    let private_sources_by_name = collect_private_sources_by_name(base, head);
    let reclassified_head = reclassify_sourceless_switches(base, head);
    let head = reclassified_head.as_ref().unwrap_or(head);
    let reclassified_base = reclassify_workspace_to_official(base, head);
    let base = reclassified_base.as_ref().unwrap_or(base);
    let mut path_budget = WorkBudget::new(limits.path_edge_budget);
    let intro_paths = compute_shortest_paths(head, &mut path_budget);

    // Exclude workspace root nodes from package churn lists (they anchor BFS paths).
    let base_by_name = group_non_workspace_by_name(base);
    let head_by_name = group_non_workspace_by_name(head);

    let mut all_names: Vec<&String> = base_by_name
        .keys()
        .chain(head_by_name.keys())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    all_names.sort();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut updated = Vec::new();
    let mut mutated_in_place = Vec::new();
    let mut fanout_budget = WorkBudget::new(limits.fanout_visit_budget);

    // First pass: identify brand-new nodes so we can compute transitive fan-out on updated packages.
    let mut new_node_keys: HashSet<NodeKey> = HashSet::new();
    for (k, node) in &head.nodes {
        if !matches!(node.source, PackageSource::Workspace) && !base.nodes.contains_key(k) {
            new_node_keys.insert(k.clone());
        }
    }

    for name in all_names {
        let old_list = base_by_name.get(name).map(Vec::as_slice).unwrap_or(&[]);
        let new_list = head_by_name.get(name).map(Vec::as_slice).unwrap_or(&[]);

        if old_list.is_empty() {
            for node in new_list {
                let (path, path_lines, depth) = path_for(&intro_paths, node);
                added.push(AddedPackage {
                    node: node.clone(),
                    intro_path: path,
                    intro_path_lines: path_lines,
                    depth,
                    is_new_name: true,
                });
            }
            continue;
        }

        if new_list.is_empty() {
            for node in old_list {
                removed.push(RemovedPackage { node: node.clone() });
            }
            continue;
        }

        // Group by version within the same package name so we catch in-place mutations
        // (same (name, version) whose checksum OR source changed, e.g. crates.io -> git override).
        let mut old_by_ver: BTreeMap<&str, Vec<&PackageNode>> = BTreeMap::new();
        for n in old_list {
            old_by_ver
                .entry(n.key.version.as_str())
                .or_default()
                .push(n);
        }
        let mut new_by_ver: BTreeMap<&str, Vec<&PackageNode>> = BTreeMap::new();
        for n in new_list {
            new_by_ver
                .entry(n.key.version.as_str())
                .or_default()
                .push(n);
        }

        let mut unmatched_old: Vec<PackageNode> = Vec::new();
        let mut unmatched_new: Vec<PackageNode> = Vec::new();

        let all_vers: Vec<&str> = old_by_ver
            .keys()
            .chain(new_by_ver.keys())
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut sorted_vers = all_vers;
        sorted_vers.sort_unstable();

        for ver in sorted_vers {
            let olds = old_by_ver.get(ver).map(Vec::as_slice).unwrap_or(&[]);
            let news = new_by_ver.get(ver).map(Vec::as_slice).unwrap_or(&[]);
            if !olds.is_empty() && !news.is_empty() {
                // Compare matching (name, version) entries in O(K) linear time:
                // 1. Pair exact unchanged copies first (matching source_key, exact source, checksums,
                //    and tarball-mismatch state) so adding a conflicting sibling never causes
                //    spurious churn on an unchanged copy.
                // 2. Pair remaining by canonical source_key.
                // 3. Pair remaining same-version entries as in-place source mutations.
                let mut used_old = vec![false; olds.len()];
                let mut used_new = vec![false; news.len()];

                type ExactPairKey<'a> = (
                    &'a str,
                    &'a PackageSource,
                    &'a BTreeMap<String, ArtifactChecksum>,
                    Option<&'a str>,
                );
                let mut exact_old: HashMap<ExactPairKey<'_>, Vec<usize>> =
                    HashMap::with_capacity(olds.len());
                for (oi, on) in olds.iter().enumerate().rev() {
                    exact_old
                        .entry((
                            on.key.source_key.as_str(),
                            &on.source,
                            &on.checksums,
                            on.flags.tarball_name_mismatch.as_deref(),
                        ))
                        .or_default()
                        .push(oi);
                }

                for (ni, nn) in news.iter().enumerate() {
                    if let Some(oi) = exact_old
                        .get_mut(&(
                            nn.key.source_key.as_str(),
                            &nn.source,
                            &nn.checksums,
                            nn.flags.tarball_name_mismatch.as_deref(),
                        ))
                        .and_then(Vec::pop)
                    {
                        used_old[oi] = true;
                        used_new[ni] = true;
                        if let Some(m) = check_in_place_mutation(olds[oi], nn, &intro_paths) {
                            mutated_in_place.push(m);
                        }
                    }
                }

                let mut old_by_source: HashMap<&str, Vec<usize>> = HashMap::new();
                for (oi, on) in olds.iter().enumerate().rev() {
                    if !used_old[oi] {
                        old_by_source
                            .entry(on.key.source_key.as_str())
                            .or_default()
                            .push(oi);
                    }
                }

                for (ni, nn) in news.iter().enumerate() {
                    if used_new[ni] {
                        continue;
                    }
                    let Some(oi) = old_by_source
                        .get_mut(nn.key.source_key.as_str())
                        .and_then(Vec::pop)
                    else {
                        continue;
                    };
                    used_old[oi] = true;
                    used_new[ni] = true;
                    if let Some(m) = check_in_place_mutation(olds[oi], nn, &intro_paths) {
                        mutated_in_place.push(m);
                    }
                }
                // Any remaining same-(name, version) pair means source_key changed in place!
                let rem_old: Vec<&PackageNode> = olds
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| !used_old[*i])
                    .map(|(_, n)| *n)
                    .collect();
                let rem_new: Vec<&PackageNode> = news
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| !used_new[*i])
                    .map(|(_, n)| *n)
                    .collect();
                let pair_count = rem_old.len().min(rem_new.len());
                for idx in 0..pair_count {
                    if let Some(m) =
                        check_in_place_mutation(rem_old[idx], rem_new[idx], &intro_paths)
                    {
                        mutated_in_place.push(m);
                    }
                }
                for n in &rem_new[pair_count..] {
                    let (path, path_lines, depth) = path_for(&intro_paths, n);
                    added.push(AddedPackage {
                        node: (*n).clone(),
                        intro_path: path,
                        intro_path_lines: path_lines,
                        depth,
                        is_new_name: false,
                    });
                }
                // Coexisting source variants of this version that have no head counterpart left.
                for o in &rem_old[pair_count..] {
                    removed.push(RemovedPackage { node: (*o).clone() });
                }
            } else if !olds.is_empty() {
                for on in olds {
                    unmatched_old.push((*on).clone());
                }
            } else {
                for nn in news {
                    unmatched_new.push((*nn).clone());
                }
            }
        }

        if !unmatched_old.is_empty() && !unmatched_new.is_empty() {
            // Pair each removed version with the closest added version (by major) so that
            // bumping several co-installed versions at once still yields 1:1 updates.
            let (pairs, left_old, left_new) =
                pair_versions(head.ecosystem, unmatched_old, unmatched_new);
            for (on, nn) in pairs {
                let direction = classify_version_direction(
                    head.ecosystem,
                    std::slice::from_ref(&on),
                    std::slice::from_ref(&nn),
                );
                let is_patch_minor =
                    is_patch_or_minor_bump(head.ecosystem, &on.key.version, &nn.key.version);
                let (path, path_lines, depth) = path_for(&intro_paths, &nn);
                let fanout = count_reachable_new_nodes(
                    &intro_paths,
                    std::slice::from_ref(&nn),
                    &new_node_keys,
                    &mut fanout_budget,
                );
                updated.push(UpdatedPackage {
                    name: name.clone(),
                    old_nodes: vec![on],
                    new_nodes: vec![nn],
                    direction,
                    intro_path: path,
                    intro_path_lines: path_lines,
                    depth,
                    transitive_fanout: fanout,
                    is_patch_or_minor: is_patch_minor,
                });
            }
            for nn in left_new {
                let (path, path_lines, depth) = path_for(&intro_paths, &nn);
                added.push(AddedPackage {
                    node: nn,
                    intro_path: path,
                    intro_path_lines: path_lines,
                    depth,
                    is_new_name: false,
                });
            }
            for on in left_old {
                removed.push(RemovedPackage { node: on });
            }
        } else if !unmatched_new.is_empty() {
            // Existing version stayed intact while an additional version of the same crate/package
            // was added (e.g. multi-version `syn 1.x` added alongside `syn 2.x`).
            for nn in unmatched_new {
                let (path, path_lines, depth) = path_for(&intro_paths, &nn);
                added.push(AddedPackage {
                    node: nn,
                    intro_path: path,
                    intro_path_lines: path_lines,
                    depth,
                    is_new_name: false,
                });
            }
        } else if !unmatched_old.is_empty() {
            for on in unmatched_old {
                removed.push(RemovedPackage { node: on });
            }
        }
    }

    let go_selection_changes = go_selection_changes(base, head);
    let mut replace_changes = diff_replaces(base, head);
    let reported: HashSet<(&str, Option<&str>)> = replace_changes
        .iter()
        .map(|c| (c.new.old_path.as_str(), c.new.old_version.as_deref()))
        .collect();
    let effective = effective_selection_changes(base, head, &reported);
    apply_go_selection_changes(
        base,
        head,
        &effective,
        &intro_paths,
        &new_node_keys,
        GoDelta {
            added: &mut added,
            removed: &mut removed,
            updated: &mut updated,
            fanout_budget: &mut fanout_budget,
        },
    );
    replace_changes.extend(effective.activations);
    let mut blast_budget = WorkBudget::new(limits.blast_visit_budget);
    let mut changed_keys: BTreeSet<&NodeKey> = BTreeSet::new();
    for a in &added {
        changed_keys.insert(&a.node.key);
    }
    for u in &updated {
        for n in &u.new_nodes {
            changed_keys.insert(&n.key);
        }
    }
    for m in &mutated_in_place {
        changed_keys.insert(&m.new_node.key);
    }
    let blast_radii = compute_blast_radii(head, &changed_keys, &intro_paths, &mut blast_budget);

    let mut warnings = Vec::new();
    if path_budget.skipped > 0 {
        warnings.push(format!(
            "introduction-path search stopped after its budget of {} edge examinations; packages it did not reach are shown without an introduction path",
            limits.path_edge_budget
        ));
    }
    if fanout_budget.skipped > 0 {
        warnings.push(format!(
            "LRD-010 fan-out analysis stopped after its budget of {} node visits; transitive fan-out of {} updated package(s) is incomplete or not computed",
            limits.fanout_visit_budget, fanout_budget.skipped
        ));
    }
    if blast_budget.skipped > 0 {
        warnings.push(format!(
            "blast-radius analysis stopped after its budget of {} visits; blast radius for {} changed package(s) is capped",
            limits.blast_visit_budget, blast_budget.skipped
        ));
    }

    let max_new_depth = added
        .iter()
        .map(|a| a.depth)
        .chain(updated.iter().map(|u| u.depth))
        .chain(mutated_in_place.iter().map(|m| m.depth))
        .max()
        .unwrap_or(0);
    let max_blast_radius = blast_radii.values().map(|b| b.blast_score).max();

    let summary = DiffSummary {
        base_packages: base
            .nodes
            .values()
            .filter(|n| !matches!(n.source, PackageSource::Workspace))
            .count(),
        head_packages: head
            .nodes
            .values()
            .filter(|n| !matches!(n.source, PackageSource::Workspace))
            .count(),
        added_count: added.len(),
        removed_count: removed.len(),
        updated_count: updated.len(),
        mutated_count: mutated_in_place.len(),
        max_new_depth,
        max_blast_radius,
    };

    GraphDiff {
        ecosystem: head.ecosystem,
        added,
        removed,
        updated,
        mutated_in_place,
        summary,
        replace_changes,
        go_selection_changes,
        blast_radii,
        private_sources_by_name,
        warnings,
    }
}

/// Collect all non-official package sources (`Workspace`, `Path`, `Git`, `CustomRegistry`,
/// `TarballUrl`) present in `base` or `head`, keyed by canonical name within the lockfile's
/// registry family, excluding synthetic placeholder root names.
fn collect_private_sources_by_name(
    base: &LockfileGraph,
    head: &LockfileGraph,
) -> BTreeMap<String, Vec<String>> {
    let family = head.ecosystem.registry_family();
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (side, graph) in [("base", base), ("head", head)] {
        for node in graph.nodes.values() {
            if matches!(node.source, PackageSource::OfficialRegistry { .. }) {
                continue;
            }
            if matches!(node.source, PackageSource::Workspace)
                && is_synthetic_workspace_root_name(&node.key.name)
            {
                continue;
            }
            let norm = dependency_confusion_name_key(family, &node.key.name);
            if norm.is_empty() {
                continue;
            }
            let desc = format!("{side}: {}", node.source.describe());
            let list = map.entry(norm).or_default();
            if list.len() < 4 && !list.contains(&desc) {
                list.push(desc);
            }
        }
    }
    map
}

fn is_synthetic_workspace_root_name(name: &str) -> bool {
    matches!(name, "poetry-project" | "npm-root" | "go.mod") || name.starts_with("importer:")
}

/// Lockfiles such as Cargo.lock record neither a source nor a path for local `path`
/// dependencies, so they parse as `Workspace` like real workspace members and would drop out of
/// the diff. A head `Workspace` node whose name was a non-workspace (registry, git, ...) package
/// in base, and which has no non-workspace counterpart left in head, switched to a local source:
/// it is re-keyed as `Path` so the switch is diffed and reported. Genuine workspace members never
/// share a name with a base registry package, so normal workspaces are unaffected.
fn reclassify_sourceless_switches(
    base: &LockfileGraph,
    head: &LockfileGraph,
) -> Option<LockfileGraph> {
    let base_external: HashSet<&str> = base
        .nodes
        .values()
        .filter(|n| !matches!(n.source, PackageSource::Workspace))
        .map(|n| n.key.name.as_str())
        .collect();
    let head_external: HashSet<&str> = head
        .nodes
        .values()
        .filter(|n| !matches!(n.source, PackageSource::Workspace))
        .map(|n| n.key.name.as_str())
        .collect();

    let mut remap: HashMap<NodeKey, NodeKey> = HashMap::new();
    for node in head.nodes.values() {
        let name = node.key.name.as_str();
        if matches!(node.source, PackageSource::Workspace)
            && base_external.contains(name)
            && !head_external.contains(name)
        {
            let source = PackageSource::Path {
                path: "(source-less in lockfile)".to_string(),
            };
            let new_key = NodeKey::new(
                node.key.ecosystem,
                node.key.name.clone(),
                node.key.version.clone(),
                source.canonical_key(),
            );
            remap.insert(node.key.clone(), new_key);
        }
    }
    if remap.is_empty() {
        return None;
    }

    let mut out = head.clone();
    out.nodes = head
        .nodes
        .values()
        .map(|n| {
            let mut node = n.clone();
            if let Some(new_key) = remap.get(&node.key) {
                node.key = new_key.clone();
                node.source = PackageSource::Path {
                    path: "(source-less in lockfile)".to_string(),
                };
            }
            for edge in &mut node.dependencies {
                if let Some(tk) = edge.target_key.as_deref().and_then(|k| remap.get(k)) {
                    edge.target_key = Some(Arc::new(tk.clone()));
                }
            }
            (node.key.clone(), node)
        })
        .collect();
    for root in &mut out.roots {
        if let Some(new_key) = remap.get(root) {
            *root = new_key.clone();
        }
    }
    Some(out)
}

/// Converse of [`reclassify_sourceless_switches`]: if a `base` `Workspace` member (with no
/// non-workspace counterpart in `base`) is replaced in `head` by an `OfficialRegistry` package
/// of the same name (and no longer exists as a workspace member in `head`), re-key the `base`
/// node as `Path` so the diff surfaces the workspace -> public-registry dependency-confusion
/// switch as `LRD-002`.
fn reclassify_workspace_to_official(
    base: &LockfileGraph,
    head: &LockfileGraph,
) -> Option<LockfileGraph> {
    let base_external: HashSet<&str> = base
        .nodes
        .values()
        .filter(|n| !matches!(n.source, PackageSource::Workspace))
        .map(|n| n.key.name.as_str())
        .collect();
    let head_workspace: HashSet<&str> = head
        .nodes
        .values()
        .filter(|n| matches!(n.source, PackageSource::Workspace))
        .map(|n| n.key.name.as_str())
        .collect();
    let head_official: HashSet<&str> = head
        .nodes
        .values()
        .filter(|n| matches!(n.source, PackageSource::OfficialRegistry { .. }))
        .map(|n| n.key.name.as_str())
        .collect();

    let mut remap: HashMap<NodeKey, NodeKey> = HashMap::new();
    for node in base.nodes.values() {
        let name = node.key.name.as_str();
        if matches!(node.source, PackageSource::Workspace)
            && !base_external.contains(name)
            && !head_workspace.contains(name)
            && head_official.contains(name)
        {
            let source = PackageSource::Path {
                path: "(former workspace member)".to_string(),
            };
            let new_key = NodeKey::new(
                node.key.ecosystem,
                node.key.name.clone(),
                node.key.version.clone(),
                source.canonical_key(),
            );
            remap.insert(node.key.clone(), new_key);
        }
    }
    if remap.is_empty() {
        return None;
    }

    let mut out = base.clone();
    out.nodes = base
        .nodes
        .values()
        .map(|n| {
            let mut node = n.clone();
            if let Some(new_key) = remap.get(&node.key) {
                node.key = new_key.clone();
                node.source = PackageSource::Path {
                    path: "(former workspace member)".to_string(),
                };
            }
            for edge in &mut node.dependencies {
                if let Some(tk) = edge.target_key.as_deref().and_then(|k| remap.get(k)) {
                    edge.target_key = Some(Arc::new(tk.clone()));
                }
            }
            (node.key.clone(), node)
        })
        .collect();
    for root in &mut out.roots {
        if let Some(new_key) = remap.get(root) {
            *root = new_key.clone();
        }
    }
    Some(out)
}

/// go.mod requirements that differ between base and head (added, dropped, re-versioned or
/// switched between direct and indirect). Empty unless both sides carry a go.mod.
fn go_selection_changes(base: &LockfileGraph, head: &LockfileGraph) -> Vec<GoSelectionChange> {
    let (Some(old), Some(new)) = (&base.go_requirements, &head.go_requirements) else {
        return Vec::new();
    };
    let modules: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    modules
        .into_iter()
        .filter_map(|module| {
            let (o, n) = (old.get(module), new.get(module));
            (o != n).then(|| GoSelectionChange {
                module: module.clone(),
                old: o.cloned(),
                new: n.cloned(),
            })
        })
        .collect()
}

struct GoDelta<'a> {
    added: &'a mut Vec<AddedPackage>,
    removed: &'a mut Vec<RemovedPackage>,
    updated: &'a mut Vec<UpdatedPackage>,
    fanout_budget: &'a mut WorkBudget,
}

/// The replace directives of one go.mod, indexed by replaced module path.
#[derive(Default)]
struct ReplaceIndex<'g> {
    /// Modules replaced at every version (`replace A => B`).
    wildcard: HashMap<&'g str, &'g GoReplace>,
    /// Module versions replaced individually (`replace A vA => B`).
    versioned: HashMap<(&'g str, &'g str), &'g GoReplace>,
}

impl<'g> ReplaceIndex<'g> {
    fn new(replaces: &'g [GoReplace]) -> Self {
        let mut index = Self::default();
        for r in replaces {
            match r.old_version.as_deref() {
                Some(v) => {
                    index.versioned.insert((r.old_path.as_str(), v), r);
                }
                None => {
                    index.wildcard.insert(r.old_path.as_str(), r);
                }
            }
        }
        index
    }

    /// The directive that replaces `module` at `version`, if any; as in the go command, a
    /// version-specific directive takes precedence over a wildcard one.
    fn active(&self, module: &str, version: &str) -> Option<&'g GoReplace> {
        self.versioned
            .get(&(module, version))
            .or_else(|| self.wildcard.get(module))
            .copied()
    }
}

/// What the build actually uses for one go.mod requirement.
#[derive(Clone, Copy)]
enum Effective<'g> {
    /// The required version of the module itself.
    Canonical(&'g str),
    /// The target of the replace directive active for the required version.
    Replaced(&'g GoReplace),
}

impl<'g> Effective<'g> {
    fn same_build(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Canonical(a), Self::Canonical(b)) => a == b,
            (Self::Replaced(a), Self::Replaced(b)) => {
                a.new_path == b.new_path && a.new_version == b.new_version
            }
            _ => false,
        }
    }

    /// Version of `module` itself that is built: the required version, or the target version
    /// of a same-module replace (`replace A => A vX`), which only re-pins the version and keeps
    /// the source. `None` when a different module (or a local path) is built instead.
    fn built_version_of(&self, module: &str) -> Option<&'g str> {
        match *self {
            Self::Canonical(v) => Some(v),
            Self::Replaced(r) if r.new_path == module => r.new_version.as_deref(),
            Self::Replaced(_) => None,
        }
    }

    fn is_same_module_repin(&self, module: &str) -> bool {
        matches!(self, Self::Replaced(r) if r.new_path == module && r.new_version.is_some())
    }
}

/// Effective selection of every requirement of one side: module -> what is built.
fn effective_selections(g: &LockfileGraph) -> Option<HashMap<&str, Effective<'_>>> {
    let reqs = g.go_requirements.as_ref()?;
    let index = ReplaceIndex::new(&g.replaces);
    Some(
        reqs.iter()
            .map(|(m, r)| {
                let e = match index.active(m, &r.version) {
                    Some(rep) => Effective::Replaced(rep),
                    None => Effective::Canonical(r.version.as_str()),
                };
                (m.as_str(), e)
            })
            .collect(),
    )
}

/// A change of the canonical module version built for one requirement (`None`: the module
/// itself is not built on that side, because it is not required or is replaced).
struct SelectionMove<'g> {
    module: &'g str,
    old: Option<&'g str>,
    new: Option<&'g str>,
}

/// Effective-selection differences between base and head.
#[derive(Default)]
struct EffectiveChanges<'g> {
    /// Changes of the canonical module built, reconciled into the package delta.
    moves: Vec<SelectionMove<'g>>,
    /// Unchanged replace directives that became active for a requirement.
    activations: Vec<GoReplaceChange>,
    /// Module replacement targets (`B vB`) built in base but no longer in head.
    left_targets: Vec<(&'g str, &'g str)>,
}

/// Compare the module@version actually built for every requirement (after the replace
/// directives of its own side) between base and head. A head selection that becomes a
/// replacement is a replace finding: new or retargeted directives are already in `reported`
/// (by `A [vA]`), unchanged ones are recorded as activations. Every other change moves the
/// canonical module (update, addition or removal) and may drop a replacement target.
/// Linear in the requirements of both sides.
fn effective_selection_changes<'g>(
    base: &'g LockfileGraph,
    head: &'g LockfileGraph,
    reported: &HashSet<(&str, Option<&str>)>,
) -> EffectiveChanges<'g> {
    let mut out = EffectiveChanges::default();
    let (Some(old), Some(new)) = (effective_selections(base), effective_selections(head)) else {
        return out;
    };
    let (Some(old_reqs), Some(new_reqs)) = (&base.go_requirements, &head.go_requirements) else {
        return out;
    };
    let head_targets: HashSet<(&str, Option<&str>)> = new
        .values()
        .filter_map(|e| match e {
            Effective::Replaced(r) => Some((r.new_path.as_str(), r.new_version.as_deref())),
            Effective::Canonical(_) => None,
        })
        .collect();
    let modules = old_reqs
        .keys()
        .chain(new_reqs.keys().filter(|m| !old_reqs.contains_key(*m)));
    for module in modules {
        let module = module.as_str();
        let (o, n) = (old.get(module), new.get(module));
        if let (Some(o), Some(n)) = (o, n) {
            if o.same_build(n) {
                continue;
            }
        }
        if o.is_none() && n.is_none() {
            continue;
        }
        if let Some(Effective::Replaced(r)) = n.filter(|e| !e.is_same_module_repin(module)) {
            if !reported.contains(&(r.old_path.as_str(), r.old_version.as_deref())) {
                out.activations.push(GoReplaceChange {
                    old: None,
                    new: (*r).clone(),
                    activated_for: Some(GoSelectionChange {
                        module: module.to_string(),
                        old: old_reqs.get(module).cloned(),
                        new: new_reqs.get(module).cloned(),
                    }),
                });
            }
            continue;
        }
        if let Some(Effective::Replaced(r)) = o.filter(|e| !e.is_same_module_repin(module)) {
            if let Some(v) = r.new_version.as_deref() {
                if !is_local_replace_path(&r.new_path)
                    && !head_targets.contains(&(r.new_path.as_str(), Some(v)))
                {
                    out.left_targets.push((r.new_path.as_str(), v));
                }
            }
        }
        let (ov, nv) = (
            o.and_then(|e| e.built_version_of(module)),
            n.and_then(|e| e.built_version_of(module)),
        );
        if ov.is_some() || nv.is_some() {
            out.moves.push(SelectionMove {
                module,
                old: ov,
                new: nv,
            });
        }
    }
    out
}

/// Positions of one module's entries in the package delta, so a selection change only
/// examines the entries of its own module.
#[derive(Default)]
struct ModuleSlots {
    updated: Vec<usize>,
    added: Vec<usize>,
    removed: Vec<usize>,
}

/// Deletion marks for one delta vector; marked entries are dropped in one pass at the end.
struct Tombstones(Vec<bool>);

impl Tombstones {
    fn new(len: usize) -> Self {
        Self(vec![false; len])
    }

    fn alive(&self, i: usize) -> bool {
        !self.0[i]
    }

    fn kill(&mut self, i: usize) {
        self.0[i] = true;
    }

    fn push(&mut self) -> usize {
        self.0.push(false);
        self.0.len() - 1
    }

    fn sweep<T>(&self, v: &mut Vec<T>) {
        if !self.0.contains(&true) {
            return;
        }
        let mut i = 0;
        v.retain(|_| {
            let keep = !self.0[i];
            i += 1;
            keep
        });
    }
}

/// go.sum is a checksum cache: go.mod can switch the selected version of a module between
/// versions whose sums are both already present, start requiring a cached module, or make a
/// replace directive start or stop applying, without any go.sum line changing. Reflect such
/// changes of the effective selection (the canonical module version actually built) in the
/// package delta: a version switch is an update (so downgrades raise LRD-009), a module that
/// starts being built is an addition and one that stops a removal; a replacement target that
/// is no longer built is a removal too. Selections that become replacements are replace
/// findings (see [`effective_selection_changes`]).
///
/// Work is linear in the changes plus the delta: the delta is indexed by module once, each
/// change examines only its own module's entries, and removals are swept in one pass.
fn apply_go_selection_changes(
    base: &LockfileGraph,
    head: &LockfileGraph,
    changes: &EffectiveChanges<'_>,
    intro_paths: &PathIndex<'_>,
    new_node_keys: &HashSet<NodeKey>,
    delta: GoDelta<'_>,
) {
    remove_left_targets(head, &changes.left_targets, delta.removed);
    let relevant = &changes.moves;
    if relevant.is_empty() {
        return;
    }

    let modules: HashSet<&str> = relevant.iter().map(|c| c.module).collect();
    let (base_nodes, head_nodes) = (
        registry_nodes_of(base, &modules),
        registry_nodes_of(head, &modules),
    );
    let mut slots: HashMap<&str, ModuleSlots> = modules
        .iter()
        .map(|m| (*m, ModuleSlots::default()))
        .collect();

    for (i, u) in delta.updated.iter().enumerate() {
        #[cfg(test)]
        work::go_step();
        if let Some(s) = slots.get_mut(u.name.as_str()) {
            s.updated.push(i);
        }
    }
    for (i, a) in delta.added.iter().enumerate() {
        #[cfg(test)]
        work::go_step();
        if let Some(s) = slots.get_mut(a.node.key.name.as_str()) {
            s.added.push(i);
        }
    }
    for (i, r) in delta.removed.iter().enumerate() {
        #[cfg(test)]
        work::go_step();
        if let Some(s) = slots.get_mut(r.node.key.name.as_str()) {
            s.removed.push(i);
        }
    }
    let mut dead_updated = Tombstones::new(delta.updated.len());
    let mut dead_added = Tombstones::new(delta.added.len());
    let mut dead_removed = Tombstones::new(delta.removed.len());

    for change in relevant {
        let module = change.module;
        let Some(s) = slots.get_mut(module) else {
            continue;
        };
        match (change.old, change.new) {
            (Some(o), Some(n)) => {
                let (Some(&on), Some(&nn)) =
                    (base_nodes.get(&(module, o)), head_nodes.get(&(module, n)))
                else {
                    continue;
                };
                let already = s.updated.iter().any(|&i| {
                    #[cfg(test)]
                    work::go_step();
                    let u = &delta.updated[i];
                    dead_updated.alive(i)
                        && u.old_nodes.iter().any(|x| x.key == on.key)
                        && u.new_nodes.iter().any(|x| x.key == nn.key)
                });
                if already {
                    continue;
                }
                // Undo any pairing the go.sum-only diff made for either side of this switch.
                for &i in &s.updated {
                    #[cfg(test)]
                    work::go_step();
                    let u = &delta.updated[i];
                    let touches = u.old_nodes.iter().any(|x| x.key == on.key)
                        || u.new_nodes.iter().any(|x| x.key == nn.key);
                    if !dead_updated.alive(i) || !touches {
                        continue;
                    }
                    dead_updated.kill(i);
                    for x in u.new_nodes.iter().filter(|x| x.key != nn.key) {
                        let (path, path_lines, depth) = path_for(intro_paths, x);
                        delta.added.push(AddedPackage {
                            node: x.clone(),
                            intro_path: path,
                            intro_path_lines: path_lines,
                            depth,
                            is_new_name: false,
                        });
                        s.added.push(dead_added.push());
                    }
                    for x in u.old_nodes.iter().filter(|x| x.key != on.key) {
                        delta.removed.push(RemovedPackage { node: x.clone() });
                        s.removed.push(dead_removed.push());
                    }
                }
                for &i in &s.added {
                    #[cfg(test)]
                    work::go_step();
                    if delta.added[i].node.key == nn.key {
                        dead_added.kill(i);
                    }
                }
                for &i in &s.removed {
                    #[cfg(test)]
                    work::go_step();
                    if delta.removed[i].node.key == on.key {
                        dead_removed.kill(i);
                    }
                }

                let direction = classify_version_direction(
                    head.ecosystem,
                    std::slice::from_ref(on),
                    std::slice::from_ref(nn),
                );
                let is_patch_or_minor =
                    is_patch_or_minor_bump(head.ecosystem, &on.key.version, &nn.key.version);
                let (path, path_lines, depth) = path_for(intro_paths, nn);
                let transitive_fanout = count_reachable_new_nodes(
                    intro_paths,
                    std::slice::from_ref(nn),
                    new_node_keys,
                    delta.fanout_budget,
                );
                delta.updated.push(UpdatedPackage {
                    name: module.to_string(),
                    old_nodes: vec![on.clone()],
                    new_nodes: vec![nn.clone()],
                    direction,
                    intro_path: path,
                    intro_path_lines: path_lines,
                    depth,
                    transitive_fanout,
                    is_patch_or_minor,
                });
                s.updated.push(dead_updated.push());
            }
            (None, Some(n)) => {
                let Some(&nn) = head_nodes.get(&(module, n)) else {
                    continue;
                };
                // Only a module whose sum was already cached in base is missing from the delta.
                if !base.nodes.contains_key(&nn.key) {
                    continue;
                }
                let reported = s.added.iter().any(|&i| {
                    #[cfg(test)]
                    work::go_step();
                    dead_added.alive(i) && delta.added[i].node.key == nn.key
                }) || s.updated.iter().any(|&i| {
                    #[cfg(test)]
                    work::go_step();
                    dead_updated.alive(i)
                        && delta.updated[i].new_nodes.iter().any(|x| x.key == nn.key)
                });
                if !reported {
                    let (path, path_lines, depth) = path_for(intro_paths, nn);
                    delta.added.push(AddedPackage {
                        node: nn.clone(),
                        intro_path: path,
                        intro_path_lines: path_lines,
                        depth,
                        is_new_name: false,
                    });
                    s.added.push(dead_added.push());
                }
            }
            (Some(o), None) => {
                let Some(&on) = base_nodes.get(&(module, o)) else {
                    continue;
                };
                if !head.nodes.contains_key(&on.key) {
                    continue;
                }
                let reported = s.removed.iter().any(|&i| {
                    #[cfg(test)]
                    work::go_step();
                    dead_removed.alive(i) && delta.removed[i].node.key == on.key
                }) || s.updated.iter().any(|&i| {
                    #[cfg(test)]
                    work::go_step();
                    dead_updated.alive(i)
                        && delta.updated[i].old_nodes.iter().any(|x| x.key == on.key)
                });
                if !reported {
                    delta.removed.push(RemovedPackage { node: on.clone() });
                    s.removed.push(dead_removed.push());
                }
            }
            (None, None) => {}
        }
    }

    dead_updated.sweep(delta.updated);
    dead_added.sweep(delta.added);
    dead_removed.sweep(delta.removed);
}

/// Record replacement targets that base built and head no longer builds as removals, unless
/// head's go.sum dropped them (the go.sum diff already reported that) or they already are.
fn remove_left_targets(
    head: &LockfileGraph,
    left: &[(&str, &str)],
    removed: &mut Vec<RemovedPackage>,
) {
    if left.is_empty() {
        return;
    }
    let left: HashSet<(&str, &str)> = left.iter().copied().collect();
    let mut already: HashSet<(&str, &str)> = removed
        .iter()
        .map(|r| (r.node.key.name.as_str(), r.node.key.version.as_str()))
        .filter(|k| left.contains(k))
        .collect();
    let mut found: Vec<PackageNode> = Vec::new();
    for n in head.nodes.values() {
        let k = (n.key.name.as_str(), n.key.version.as_str());
        if left.contains(&k) && already.insert(k) {
            found.push(n.clone());
        }
    }
    removed.extend(found.into_iter().map(|node| RemovedPackage { node }));
}

/// Official-registry nodes of `modules`, by `(module, version)`.
fn registry_nodes_of<'g>(
    g: &'g LockfileGraph,
    modules: &HashSet<&str>,
) -> HashMap<(&'g str, &'g str), &'g PackageNode> {
    g.nodes
        .values()
        .filter(|n| {
            matches!(n.source, PackageSource::OfficialRegistry { .. })
                && modules.contains(n.key.name.as_str())
        })
        .map(|n| ((n.key.name.as_str(), n.key.version.as_str()), n))
        .collect()
}

/// go.mod replace directives present in head that are new or point elsewhere than in base.
/// Removed replaces fall back to the canonical module and are not reported.
fn diff_replaces(base: &LockfileGraph, head: &LockfileGraph) -> Vec<GoReplaceChange> {
    let mut base_by_target: HashMap<(&str, Option<&str>), &GoReplace> = HashMap::new();
    for b in &base.replaces {
        base_by_target
            .entry((b.old_path.as_str(), b.old_version.as_deref()))
            .or_insert(b);
    }
    head.replaces
        .iter()
        .filter_map(|new| {
            let old = base_by_target
                .get(&(new.old_path.as_str(), new.old_version.as_deref()))
                .copied();
            match old {
                Some(o) if o.new_path == new.new_path && o.new_version == new.new_version => None,
                _ => Some(GoReplaceChange {
                    old: old.cloned(),
                    new: new.clone(),
                    activated_for: None,
                }),
            }
        })
        .collect()
}

fn group_non_workspace_by_name(graph: &LockfileGraph) -> BTreeMap<String, Vec<PackageNode>> {
    let mut map: BTreeMap<String, Vec<PackageNode>> = BTreeMap::new();
    for node in graph.nodes.values() {
        if matches!(node.source, PackageSource::Workspace) {
            continue;
        }
        map.entry(node.key.name.clone())
            .or_default()
            .push(node.clone());
    }
    map
}

fn check_in_place_mutation(
    old_node: &PackageNode,
    new_node: &PackageNode,
    intro_paths: &PathIndex<'_>,
) -> Option<MutatedPackage> {
    // Compare per-artifact checksums: only an EXISTING artifact_key whose hash changed between
    // base and head counts as a checksum mutation. Check exact equality (and normalized SRI set
    // equality) first so identical multi-token SRI values never report a self-mutation, while
    // adding a compatible secondary SRI algorithm (`sha512-A` -> `sha512-A sha1-B`) stays benign.
    let mut checksum_changes = Vec::new();
    for (ak, old_ck) in &old_node.checksums {
        if let Some(new_ck) = new_node.checksums.get(ak) {
            let changed = if old_ck.value == new_ck.value {
                false
            } else {
                match (old_ck.kind, new_ck.kind) {
                    (
                        ChecksumKind::Sha512Sri | ChecksumKind::Sha256Sri,
                        ChecksumKind::Sha512Sri | ChecksumKind::Sha256Sri,
                    ) => {
                        normalize_sri_string(&old_ck.value) != normalize_sri_string(&new_ck.value)
                            && !sri_digests_compatible(&old_ck.value, &new_ck.value)
                    }
                    _ => true,
                }
            };
            if changed {
                checksum_changes.push(ChecksumMutation {
                    artifact_key: ak.clone(),
                    old_value: old_ck.value.clone(),
                    new_value: new_ck.value.clone(),
                });
            }
        }
    }

    // A checksum that disappeared while its artifact is still locked (the artifact is listed
    // without a hash, or the entry lost every checksum). An artifact dropped from the set
    // entirely, e.g. a platform wheel no longer offered, is not a removal of integrity.
    let unhashed: HashSet<&str> = new_node
        .flags
        .unhashed_artifacts
        .iter()
        .map(String::as_str)
        .collect();
    let checksums_removed: Vec<String> = old_node
        .checksums
        .keys()
        .filter(|ak| {
            !new_node.checksums.contains_key(*ak)
                && (new_node.checksums.is_empty() || unhashed.contains(ak.as_str()))
        })
        .cloned()
        .collect();

    // Canonical source change (git+ vs crates.io, tarball URL vs registry, git revision, etc.),
    // plus npm/pnpm official-host URL changes or newly introduced tarball package-name/version
    // mismatches (Cargo git-index vs sparse-index both map to "official" -> NOT changed).
    let tarball_mismatch_changed = new_node.flags.tarball_name_mismatch.is_some()
        && old_node.flags.tarball_name_mismatch != new_node.flags.tarball_name_mismatch;
    let npm_source_url_changed = old_node.key.ecosystem.registry_family() == RegistryFamily::Npm
        && old_node.source != new_node.source;
    let source_changed = old_node.source.canonical_key() != new_node.source.canonical_key()
        || tarball_mismatch_changed
        || npm_source_url_changed;
    let artifact_urls_changed =
        old_node.flags.external_artifact_urls != new_node.flags.external_artifact_urls;
    let sdist_downgrade = old_node.flags.has_wheels && new_node.flags.sdist_only;
    let req_build_added = !old_node.flags.requires_build && new_node.flags.requires_build;
    // Only treat conflicting hashes as a mutation when the conflict is newly introduced or
    // changed in head (avoid re-reporting pre-existing unchanged base conflicts on unrelated PRs).
    let conflicting = !new_node.flags.conflicting_hashes.is_empty()
        && new_node.flags.conflicting_hashes != old_node.flags.conflicting_hashes;

    let old_dep_set: HashSet<(&str, Option<&str>)> = old_node
        .dependencies
        .iter()
        .map(|d| (d.target_name.as_ref(), d.target_version.as_deref()))
        .collect();
    let new_dep_set: HashSet<(&str, Option<&str>)> = new_node
        .dependencies
        .iter()
        .map(|d| (d.target_name.as_ref(), d.target_version.as_deref()))
        .collect();
    let deps_changed = old_dep_set != new_dep_set;

    if checksum_changes.is_empty()
        && checksums_removed.is_empty()
        && !source_changed
        && !tarball_mismatch_changed
        && !artifact_urls_changed
        && !sdist_downgrade
        && !req_build_added
        && !conflicting
        && !deps_changed
    {
        return None;
    }

    let (path, path_lines, depth) = path_for(intro_paths, new_node);
    Some(MutatedPackage {
        old_node: old_node.clone(),
        new_node: new_node.clone(),
        checksum_changes,
        checksums_removed,
        source_changed,
        deps_changed,
        intro_path: path,
        intro_path_lines: path_lines,
        depth,
    })
}

/// Leading major version number (`v` prefix and PEP 440 epoch tolerated).
fn major_of(version: &str) -> Option<u64> {
    let v = version.strip_prefix('v').unwrap_or(version);
    let v = v.rsplit('!').next().unwrap_or(v);
    let digits: String = v.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

type VersionPairing = (
    Vec<(PackageNode, PackageNode)>,
    Vec<PackageNode>,
    Vec<PackageNode>,
);

/// Greedily pair removed and added versions of one package: closest major first, then closest
/// rank in version order. Returns `(pairs, unpaired_old, unpaired_new)`.
fn pair_versions(
    ecosystem: crate::model::Ecosystem,
    mut olds: Vec<PackageNode>,
    mut news: Vec<PackageNode>,
) -> VersionPairing {
    let by_version = |a: &PackageNode, b: &PackageNode| {
        compare_versions(ecosystem, &a.key.version, &b.key.version)
            .unwrap_or_else(|| a.key.version.cmp(&b.key.version))
    };
    olds.sort_by(by_version);
    news.sort_by(by_version);

    let index_pairs = if olds.len().saturating_mul(news.len()) <= MAX_PAIRING_CANDIDATES {
        pair_indices_exhaustive(&olds, &news)
    } else {
        pair_indices_linear(&olds, &news)
    };

    let mut old_slots: Vec<Option<PackageNode>> = olds.into_iter().map(Some).collect();
    let mut new_slots: Vec<Option<PackageNode>> = news.into_iter().map(Some).collect();
    let mut pairs = Vec::with_capacity(index_pairs.len());
    for (oi, ni) in index_pairs {
        if let (Some(o), Some(n)) = (old_slots[oi].take(), new_slots[ni].take()) {
            pairs.push((o, n));
        }
    }
    (
        pairs,
        old_slots.into_iter().flatten().collect(),
        new_slots.into_iter().flatten().collect(),
    )
}

/// Above this many old x new candidate pairs, version pairing switches from the exhaustive
/// greedy matcher to a linear one, so a lockfile listing thousands of versions of one package
/// cannot force a quadratic allocation.
const MAX_PAIRING_CANDIDATES: usize = 1 << 16;

fn major_distance(o: &PackageNode, n: &PackageNode) -> u64 {
    match (major_of(&o.key.version), major_of(&n.key.version)) {
        (Some(a), Some(b)) => a.abs_diff(b),
        _ => u64::MAX,
    }
}

/// Exhaustive greedy pairing over every candidate: closest major first, then closest rank.
/// Both inputs are sorted by version. Returns sorted `(old_index, new_index)` pairs.
fn pair_indices_exhaustive(olds: &[PackageNode], news: &[PackageNode]) -> Vec<(usize, usize)> {
    let mut candidates: Vec<(u64, usize, usize, usize)> =
        Vec::with_capacity(olds.len() * news.len());
    for (oi, o) in olds.iter().enumerate() {
        for (ni, n) in news.iter().enumerate() {
            candidates.push((major_distance(o, n), oi.abs_diff(ni), oi, ni));
        }
    }
    candidates.sort_unstable();

    let mut old_used = vec![false; olds.len()];
    let mut new_used = vec![false; news.len()];
    let mut index_pairs = Vec::new();
    for (_, _, oi, ni) in candidates {
        if !old_used[oi] && !new_used[ni] {
            old_used[oi] = true;
            new_used[ni] = true;
            index_pairs.push((oi, ni));
        }
    }
    index_pairs.sort_unstable();
    index_pairs
}

/// Linear-memory pairing for very large version groups: within each major present on both
/// sides pair versions in order, then pair the leftovers in version order. Both inputs are
/// sorted by version. Returns sorted `(old_index, new_index)` pairs.
fn pair_indices_linear(olds: &[PackageNode], news: &[PackageNode]) -> Vec<(usize, usize)> {
    let mut by_major: BTreeMap<Option<u64>, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
    for (oi, o) in olds.iter().enumerate() {
        by_major
            .entry(major_of(&o.key.version))
            .or_default()
            .0
            .push(oi);
    }
    for (ni, n) in news.iter().enumerate() {
        by_major
            .entry(major_of(&n.key.version))
            .or_default()
            .1
            .push(ni);
    }
    let mut index_pairs = Vec::with_capacity(olds.len().min(news.len()));
    let mut left_old = Vec::new();
    let mut left_new = Vec::new();
    for (major, (os, ns)) in by_major {
        let shared = if major.is_some() {
            os.len().min(ns.len())
        } else {
            0
        };
        index_pairs.extend(os.iter().copied().zip(ns.iter().copied()).take(shared));
        left_old.extend_from_slice(&os[shared..]);
        left_new.extend_from_slice(&ns[shared..]);
    }
    left_old.sort_unstable();
    left_new.sort_unstable();
    index_pairs.extend(left_old.into_iter().zip(left_new));
    index_pairs.sort_unstable();
    index_pairs
}

fn classify_version_direction(
    ecosystem: crate::model::Ecosystem,
    olds: &[PackageNode],
    news: &[PackageNode],
) -> VersionDirection {
    if olds.len() != 1 || news.len() != 1 {
        return VersionDirection::Fork;
    }
    match compare_versions(ecosystem, &olds[0].key.version, &news[0].key.version) {
        Some(Ordering::Less) => VersionDirection::Upgrade,
        Some(Ordering::Greater) => VersionDirection::Downgrade,
        _ => VersionDirection::Sidegrade,
    }
}

/// Maximum number of hops shown in an introduction path. Longer paths keep their root-side and
/// package-side ends around an explicit elision marker; the true depth is still reported.
const MAX_INTRO_PATH_HOPS: usize = 64;
/// Maximum characters of one introduction-path element; longer labels end in `…`.
const MAX_INTRO_PATH_LABEL_CHARS: usize = 256;
const INTRO_PATH_HEAD: usize = MAX_INTRO_PATH_HOPS / 2;
const INTRO_PATH_TAIL: usize = MAX_INTRO_PATH_HOPS - INTRO_PATH_HEAD;

/// One BFS state: a node reached in one resolution instance.
struct PathState<'g> {
    key: &'g NodeKey,
    parent: Option<usize>,
    depth: usize,
    /// The state on this state's path at depth `min(depth, INTRO_PATH_HEAD - 1)`, so the
    /// root-side part of a long path is reconstructed without walking the whole path.
    anchor: usize,
}

/// Shortest root introduction paths, stored as BFS predecessors (O(states) memory). Paths are
/// reconstructed on demand, only for packages that appear in the diff.
struct PathIndex<'g> {
    graph: &'g LockfileGraph,
    edges: EdgeIndex<'g>,
    states: Vec<PathState<'g>>,
    first: HashMap<&'g NodeKey, usize>,
}

/// Every edge examined is charged to `budget`; once it is spent the search stops, and packages
/// not reached yet get no introduction path (`budget.skipped` records the cut).
fn compute_shortest_paths<'g>(graph: &'g LockfileGraph, budget: &mut WorkBudget) -> PathIndex<'g> {
    let edges = EdgeIndex::new(graph);
    let mut index = PathIndex {
        graph,
        edges: EdgeIndex {
            nodes: HashMap::new(),
        },
        states: Vec::new(),
        first: HashMap::new(),
    };
    // Visited (node, resolution instance) states. A pnpm package resolved in several peer
    // contexts is explored once per context, following only that context's edges.
    let mut visited: HashSet<(&NodeKey, Option<&str>)> = HashSet::new();
    let mut queue: VecDeque<(usize, Option<&str>)> = VecDeque::new();

    let seeds: Vec<&NodeKey> = if graph.roots.is_empty() {
        graph
            .nodes
            .iter()
            .filter(|(_, n)| n.direct)
            .map(|(k, _)| k)
            .collect()
    } else {
        graph
            .roots
            .iter()
            .filter_map(|r| graph.nodes.get_key_value(r).map(|(k, _)| k))
            .collect()
    };
    for key in seeds {
        if visited.insert((key, None)) {
            let idx = index.push(key, None);
            queue.push_back((idx, None));
        }
    }

    'search: while let Some((si, instance)) = queue.pop_front() {
        let key = index.states[si].key;
        let Some(node_edges) = edges.of(key) else {
            continue;
        };
        for edge in node_edges.for_instance(instance) {
            if !budget.charge() {
                budget.skipped += 1;
                break 'search;
            }
            let Some((target, _)) = edge
                .target_key
                .as_deref()
                .and_then(|tk| graph.nodes.get_key_value(tk))
            else {
                continue;
            };
            let target_instance = edge.target_instance.as_deref();
            if visited.insert((target, target_instance)) {
                let idx = index.push(target, Some(si));
                queue.push_back((idx, target_instance));
            }
        }
    }
    index.edges = edges;
    index
}

impl<'g> PathIndex<'g> {
    fn push(&mut self, key: &'g NodeKey, parent: Option<usize>) -> usize {
        let idx = self.states.len();
        let depth = parent.map_or(0, |p| self.states[p].depth + 1);
        let anchor = match parent {
            Some(p) if depth >= INTRO_PATH_HEAD => self.states[p].anchor,
            _ => idx,
        };
        self.states.push(PathState {
            key,
            parent,
            depth,
            anchor,
        });
        self.first.entry(key).or_insert(idx);
        idx
    }

    fn label(&self, si: usize) -> String {
        let key = self.states[si].key;
        match self.graph.nodes.get(key) {
            Some(node) if self.states[si].parent.is_none() && !self.graph.roots.is_empty() => {
                capped_label(&node.raw_name, "")
            }
            _ => capped_label(&key.name, &key.version),
        }
    }

    /// Labels and optional 1-based lockfile line numbers from `si` up `count` states
    /// (or to the root), in root-to-leaf order.
    fn labels_and_lines_up(&self, si: usize, count: usize) -> (Vec<String>, Vec<Option<usize>>) {
        let cap = count.min(self.states[si].depth + 1);
        let mut labels = Vec::with_capacity(cap);
        let mut lines = Vec::with_capacity(cap);
        let mut cur = Some(si);
        while let Some(c) = cur {
            if labels.len() == count {
                break;
            }
            labels.push(self.label(c));
            lines.push(
                self.graph
                    .nodes
                    .get(self.states[c].key)
                    .and_then(|n| n.line),
            );
            cur = self.states[c].parent;
        }
        labels.reverse();
        lines.reverse();
        (labels, lines)
    }
}

/// Shortest introduction path, per-hop lockfile line numbers, and depth for `node`. A package no
/// root reaches gets empty vectors (reachability unknown) rather than a fabricated path.
fn path_for(paths: &PathIndex<'_>, node: &PackageNode) -> (Vec<String>, Vec<Option<usize>>, usize) {
    let Some(&si) = paths.first.get(&node.key) else {
        return (Vec::new(), Vec::new(), 0);
    };
    let depth = paths.states[si].depth;
    let hops = depth + 1;
    if hops <= MAX_INTRO_PATH_HOPS {
        let (labels, lines) = paths.labels_and_lines_up(si, hops);
        return (labels, lines, depth);
    }
    let (mut path, mut lines) = paths.labels_and_lines_up(paths.states[si].anchor, INTRO_PATH_HEAD);
    path.push(format!(
        "... ({} intermediate packages omitted) ...",
        hops - INTRO_PATH_HEAD - INTRO_PATH_TAIL
    ));
    lines.push(None);
    let (tail_labels, tail_lines) = paths.labels_and_lines_up(si, INTRO_PATH_TAIL);
    path.extend(tail_labels);
    lines.extend(tail_lines);
    (path, lines, depth)
}

/// `name@version` (or `name` when the version is empty) as an introduction-path element of at
/// most [`MAX_INTRO_PATH_LABEL_CHARS`] characters plus a trailing `…` when truncated. Only the
/// kept prefix is copied, so a huge name costs O(cap) per path element.
fn capped_label(name: &str, version: &str) -> String {
    let sep = if version.is_empty() { "" } else { "@" };
    let mut chars = name.chars().chain(sep.chars()).chain(version.chars());
    let mut out: String = chars.by_ref().take(MAX_INTRO_PATH_LABEL_CHARS).collect();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

/// Outgoing edges of every node, partitioned once by owning resolution instance, so following
/// one instance's edges costs only those edges rather than a scan of every edge of the node.
struct EdgeIndex<'g> {
    nodes: HashMap<&'g NodeKey, NodeEdges<'g>>,
}

/// One node's edges as positions into its dependency list, in list order.
struct NodeEdges<'g> {
    all: &'g [DepEdge],
    /// Edges every instance follows (no owning instance).
    shared: Vec<usize>,
    /// Edges recorded for one instance only.
    by_instance: HashMap<&'g str, Vec<usize>>,
}

impl<'g> EdgeIndex<'g> {
    fn new(graph: &'g LockfileGraph) -> Self {
        let nodes = graph
            .nodes
            .iter()
            .map(|(k, n)| {
                let mut edges = NodeEdges {
                    all: &n.dependencies,
                    shared: Vec::new(),
                    by_instance: HashMap::new(),
                };
                for (i, e) in n.dependencies.iter().enumerate() {
                    match e.owner_instance.as_deref() {
                        Some(owner) => edges.by_instance.entry(owner).or_default().push(i),
                        None => edges.shared.push(i),
                    }
                }
                (k, edges)
            })
            .collect();
        Self { nodes }
    }

    fn of(&self, key: &NodeKey) -> Option<&NodeEdges<'g>> {
        self.nodes.get(key)
    }
}

impl<'g> NodeEdges<'g> {
    /// Edges a node follows when reached in resolution `instance`: instance-independent edges
    /// plus those of that instance, in dependency-list order. An instance that records no
    /// edges of its own has none beyond the instance-independent ones; it never borrows another
    /// instance's edges. Only when the instance is unknown (a traversal seed, or an edge that
    /// names no instance) is every edge followed. Yields exactly the edges it examines.
    fn for_instance<'a>(
        &'a self,
        instance: Option<&str>,
    ) -> impl Iterator<Item = &'g DepEdge> + 'a {
        let (left, right): (&'a [usize], &'a [usize]) = match instance {
            None => (&[], &[]),
            Some(inst) => (
                &self.shared,
                self.by_instance.get(inst).map_or(&[][..], Vec::as_slice),
            ),
        };
        let all = instance
            .is_none()
            .then_some(self.all.iter())
            .into_iter()
            .flatten();
        let merged = MergeAscending {
            left: left.iter().copied().peekable(),
            right: right.iter().copied().peekable(),
        }
        .map(move |i| &self.all[i]);
        all.chain(merged).inspect(|_| {
            #[cfg(test)]
            work::edge_step();
        })
    }
}

/// Merge of two ascending position lists.
struct MergeAscending<L: Iterator<Item = usize>, R: Iterator<Item = usize>> {
    left: std::iter::Peekable<L>,
    right: std::iter::Peekable<R>,
}

impl<L: Iterator<Item = usize>, R: Iterator<Item = usize>> Iterator for MergeAscending<L, R> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match (self.left.peek(), self.right.peek()) {
            (Some(a), Some(b)) if a <= b => self.left.next(),
            (Some(_), Some(_)) => self.right.next(),
            (Some(_), None) => self.left.next(),
            (None, _) => self.right.next(),
        }
    }
}

/// Test-only work counters (per thread) for the resource-bound regression tests.
#[cfg(test)]
mod work {
    use std::cell::Cell;
    thread_local! {
        static EDGES: Cell<u64> = const { Cell::new(0) };
        static GO: Cell<u64> = const { Cell::new(0) };
    }
    pub fn edge_step() {
        EDGES.with(|c| c.set(c.get() + 1));
    }
    pub fn go_step() {
        GO.with(|c| c.set(c.get() + 1));
    }
    /// Reset both counters.
    pub fn reset() {
        EDGES.with(|c| c.set(0));
        GO.with(|c| c.set(0));
    }
    pub fn edges() -> u64 {
        EDGES.with(Cell::get)
    }
    pub fn go() -> u64 {
        GO.with(Cell::get)
    }
}

/// An aggregate work budget (node visits and/or edge examinations).
struct WorkBudget {
    remaining: usize,
    /// Traversals cut short or not computed because the budget ran out.
    skipped: usize,
}

impl WorkBudget {
    fn new(total: usize) -> Self {
        Self {
            remaining: total,
            skipped: 0,
        }
    }

    /// Charge one unit of work; `false` once the budget is spent.
    fn charge(&mut self) -> bool {
        match self.remaining.checked_sub(1) {
            Some(rest) => {
                self.remaining = rest;
                true
            }
            None => false,
        }
    }
}

/// New nodes reachable from `starts` in the head graph, following resolution instances like
/// the path search. Every visited state and every examined edge (including edges to unknown
/// or already visited targets) is charged to `budget`; when it runs out the traversal stops
/// (the count so far is returned) and the package is recorded as skipped.
fn count_reachable_new_nodes(
    paths: &PathIndex<'_>,
    starts: &[PackageNode],
    new_keys: &HashSet<NodeKey>,
    budget: &mut WorkBudget,
) -> usize {
    let head = paths.graph;
    let mut visited: HashSet<(&NodeKey, Option<&str>)> = HashSet::new();
    let mut counted: HashSet<&NodeKey> = HashSet::new();
    let mut queue: VecDeque<(&NodeKey, Option<&str>)> = VecDeque::new();
    for s in starts {
        if let Some((k, _)) = head.nodes.get_key_value(&s.key) {
            counted.insert(k);
            if visited.insert((k, None)) {
                queue.push_back((k, None));
            }
        }
    }
    let mut count = 0usize;
    while let Some((curr, instance)) = queue.pop_front() {
        if !budget.charge() {
            budget.skipped += 1;
            return count;
        }
        let Some(node_edges) = paths.edges.of(curr) else {
            continue;
        };
        for edge in node_edges.for_instance(instance) {
            if !budget.charge() {
                budget.skipped += 1;
                return count;
            }
            let Some((target, _)) = edge
                .target_key
                .as_deref()
                .and_then(|tk| head.nodes.get_key_value(tk))
            else {
                continue;
            };
            let target_instance = edge.target_instance.as_deref();
            if visited.insert((target, target_instance)) {
                if counted.insert(target) && new_keys.contains(target) {
                    count += 1;
                }
                queue.push_back((target, target_instance));
            }
        }
    }
    count
}

/// Compute bounded deterministic reverse-dependency and forward-subtree blast radius for every
/// changed head node using a deduplicated O(V + E) concrete-node adjacency index and
/// generation-stamped visited tables.
fn compute_blast_radii(
    head: &LockfileGraph,
    changed_keys: &BTreeSet<&NodeKey>,
    intro_paths: &PathIndex<'_>,
    budget: &mut WorkBudget,
) -> BTreeMap<NodeKey, BlastRadius> {
    let mut out = BTreeMap::new();
    if changed_keys.is_empty() || head.nodes.is_empty() {
        return out;
    }

    let keys: Vec<&NodeKey> = head.nodes.keys().collect();
    let n = keys.len();
    let key_to_id: HashMap<&NodeKey, usize> =
        keys.iter().enumerate().map(|(i, &k)| (k, i)).collect();

    let explicit_roots: HashSet<&NodeKey> = head
        .roots
        .iter()
        .filter_map(|r| head.nodes.get_key_value(r).map(|(k, _)| k))
        .collect();
    let has_explicit_roots = !explicit_roots.is_empty();

    let mut is_root = vec![false; n];
    let mut is_workspace = vec![false; n];
    let mut fwd_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); n];

    let mut seen_targets: HashSet<usize> = HashSet::new();
    for (id, &key) in keys.iter().enumerate() {
        let node = &head.nodes[key];
        is_workspace[id] = matches!(node.source, PackageSource::Workspace);
        is_root[id] = if has_explicit_roots {
            explicit_roots.contains(key)
        } else {
            node.direct
        };
        seen_targets.clear();
        for edge in &node.dependencies {
            let Some(ref tk) = edge.target_key else {
                continue;
            };
            let Some(&tid) = key_to_id.get(tk.as_ref()) else {
                continue;
            };
            if seen_targets.insert(tid) {
                fwd_adj[id].push(tid);
                rev_adj[tid].push(id);
            }
        }
    }

    let mut visited_rev: Vec<u32> = vec![0; n];
    let mut visited_fwd: Vec<u32> = vec![0; n];
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut generation: u32 = 0;

    for &key in changed_keys {
        let Some(&start_id) = key_to_id.get(key) else {
            continue;
        };
        generation = generation.wrapping_add(1);
        if generation == 0 {
            visited_rev.fill(0);
            visited_fwd.fill(0);
            generation = 1;
        }

        let mut affected_roots = 0usize;
        let mut dependent_packages = 0usize;
        let mut reachable_subtree = 0usize;
        let mut truncated = false;

        // Reverse BFS: dependents and affected roots.
        queue.clear();
        visited_rev[start_id] = generation;
        if is_root[start_id] {
            affected_roots += 1;
        }
        queue.push_back(start_id);
        'rev: while let Some(curr) = queue.pop_front() {
            if !budget.charge() {
                truncated = true;
                break 'rev;
            }
            for &parent in &rev_adj[curr] {
                if !budget.charge() {
                    truncated = true;
                    break 'rev;
                }
                if visited_rev[parent] != generation {
                    visited_rev[parent] = generation;
                    if is_root[parent] {
                        affected_roots += 1;
                    }
                    if !is_workspace[parent] {
                        dependent_packages += 1;
                    }
                    queue.push_back(parent);
                }
            }
        }

        // Forward BFS: transitive subtree reachable from this changed package.
        queue.clear();
        visited_fwd[start_id] = generation;
        queue.push_back(start_id);
        'fwd: while let Some(curr) = queue.pop_front() {
            if !budget.charge() {
                truncated = true;
                break 'fwd;
            }
            for &child in &fwd_adj[curr] {
                if !budget.charge() {
                    truncated = true;
                    break 'fwd;
                }
                if visited_fwd[child] != generation {
                    visited_fwd[child] = generation;
                    if !is_workspace[child] {
                        reachable_subtree += 1;
                    }
                    queue.push_back(child);
                }
            }
        }

        if truncated {
            budget.skipped += 1;
        }

        let min_depth = intro_paths
            .first
            .get(key)
            .map(|&si| intro_paths.states[si].depth)
            .unwrap_or(0);

        let root_pts = (affected_roots.min(4) * 10) as u8;
        let dep_pts = if dependent_packages == 0 {
            0
        } else {
            (dependent_packages.min(100) * 40).div_ceil(100).min(40) as u8
        };
        let sub_pts = if reachable_subtree == 0 {
            0
        } else {
            (reachable_subtree.min(100) * 20).div_ceil(100).min(20) as u8
        };
        let blast_score = root_pts
            .saturating_add(dep_pts)
            .saturating_add(sub_pts)
            .min(100);

        out.insert(
            key.clone(),
            BlastRadius {
                affected_roots,
                dependent_packages,
                reachable_subtree,
                min_depth,
                blast_score,
                truncated,
            },
        );
    }

    out
}

#[cfg(test)]
mod multi_version_pairing_tests {
    use super::*;
    use crate::model::{Ecosystem, RuleId};
    use crate::parsers::parse_lockfile;
    use crate::rules::{evaluate_structural_rules, AuditOptions};

    fn cargo(versions: &[&str]) -> String {
        let mut s = String::from(
            "version = 4\n\n[[package]]\nname = \"demo-app\"\nversion = \"0.1.0\"\ndependencies = [\n",
        );
        for v in versions {
            s.push_str(&format!(" \"foo {v}\",\n"));
        }
        s.push_str("]\n");
        for v in versions {
            s.push_str(&format!(
                "\n[[package]]\nname = \"foo\"\nversion = \"{v}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
                "a".repeat(64)
            ));
        }
        s
    }

    fn diff_of(old: &[&str], new: &[&str]) -> GraphDiff {
        let b = parse_lockfile(Ecosystem::Cargo, &cargo(old), None).unwrap();
        let h = parse_lockfile(Ecosystem::Cargo, &cargo(new), None).unwrap();
        diff_graphs(&b, &h)
    }

    fn pairs(d: &GraphDiff) -> Vec<(String, String, VersionDirection)> {
        let mut v: Vec<_> = d
            .updated
            .iter()
            .map(|u| {
                assert_eq!(u.old_nodes.len(), 1);
                assert_eq!(u.new_nodes.len(), 1);
                (
                    u.old_nodes[0].key.version.clone(),
                    u.new_nodes[0].key.version.clone(),
                    u.direction,
                )
            })
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    #[test]
    fn double_bump_pairs_versions_by_major() {
        let d = diff_of(&["1.0.0", "2.0.0"], &["1.0.5", "2.0.3"]);
        assert_eq!(
            pairs(&d),
            vec![
                ("1.0.0".into(), "1.0.5".into(), VersionDirection::Upgrade),
                ("2.0.0".into(), "2.0.3".into(), VersionDirection::Upgrade),
            ]
        );
        assert!(d.updated.iter().all(|u| u.is_patch_or_minor));
    }

    #[test]
    fn double_downgrade_still_yields_lrd009() {
        let d = diff_of(&["1.5.0", "2.5.0"], &["1.4.0", "2.4.0"]);
        let f = evaluate_structural_rules(&d, &AuditOptions::new("Cargo.lock", 0));
        assert_eq!(
            f.iter().filter(|f| f.rule_id == RuleId::Lrd009).count(),
            2,
            "{f:#?}"
        );
    }

    #[test]
    fn linear_pairing_groups_by_major_then_pairs_leftovers() {
        let nodes = |vs: &[&str]| -> Vec<PackageNode> {
            let g = parse_lockfile(Ecosystem::Cargo, &cargo(vs), None).unwrap();
            let mut v: Vec<PackageNode> = g
                .nodes
                .into_values()
                .filter(|n| n.key.name == "foo")
                .collect();
            v.sort_by(|a, b| {
                compare_versions(Ecosystem::Cargo, &a.key.version, &b.key.version).unwrap()
            });
            v
        };
        let olds = nodes(&["1.0.0", "2.0.0", "3.0.0"]);
        let news = nodes(&["1.0.5", "2.0.3", "5.0.0"]);
        let pairs = pair_indices_linear(&olds, &news);
        assert_eq!(pairs, vec![(0, 0), (1, 1), (2, 2)]);
        assert_eq!(pair_indices_exhaustive(&olds, &news), pairs);
        let fewer = nodes(&["2.0.1"]);
        assert_eq!(pair_indices_linear(&olds, &fewer), vec![(1, 0)]);
    }

    #[test]
    fn extra_new_major_alongside_bump_is_an_addition() {
        let d = diff_of(&["1.0.0"], &["1.0.1", "2.0.0"]);
        assert_eq!(
            pairs(&d),
            vec![("1.0.0".into(), "1.0.1".into(), VersionDirection::Upgrade)]
        );
        assert!(d
            .added
            .iter()
            .any(|a| a.node.key.version == "2.0.0" && !a.is_new_name));
    }
}

#[cfg(test)]
mod review_regression_tests {
    use super::*;
    use crate::model::{Ecosystem, Finding, RuleId};
    use crate::parsers::parse_lockfile;
    use crate::rules::{evaluate_structural_rules, AuditOptions};

    const SHA_A: &str = "1111111111111111111111111111111111111111";
    const SHA_B: &str = "2222222222222222222222222222222222222222";

    fn cargo_git(revs: &[&str], with_official: bool) -> String {
        let mut s = String::from(
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n",
        );
        for r in revs {
            s.push_str(&format!(
                " \"foo 1.0.0 (git+https://example.com/example/foo?branch=main#{r})\",\n"
            ));
        }
        if with_official {
            s.push_str(" \"foo 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)\",\n");
        }
        s.push_str("]\n");
        for r in revs {
            s.push_str(&format!(
                "\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/example/foo?branch=main#{r}\"\n"
            ));
        }
        if with_official {
            s.push_str(&format!(
                "\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
                "a".repeat(64)
            ));
        }
        s
    }

    fn run(eco: Ecosystem, old: &str, new: &str) -> (GraphDiff, Vec<Finding>) {
        let b = parse_lockfile(eco, old, None).unwrap();
        let h = parse_lockfile(eco, new, None).unwrap();
        let d = diff_graphs(&b, &h);
        let f = evaluate_structural_rules(&d, &AuditOptions::new("lock", 0));
        (d, f)
    }

    // A git revision change at the same version must surface as a source mutation.
    #[test]
    fn git_revision_change_at_same_version_is_a_source_mutation() {
        let (d, f) = run(
            Ecosystem::Cargo,
            &cargo_git(&[SHA_A], false),
            &cargo_git(&[SHA_B], false),
        );
        assert_eq!(d.mutated_in_place.len(), 1, "{d:#?}");
        assert!(d.mutated_in_place[0].source_changed);
        assert!(f.iter().any(|f| f.rule_id == RuleId::Lrd002), "{f:#?}");
    }

    // Two simultaneous revisions of the same package/version are two distinct nodes.
    #[test]
    fn simultaneous_git_revisions_are_distinct_nodes() {
        let g = parse_lockfile(Ecosystem::Cargo, &cargo_git(&[SHA_A, SHA_B], false), None).unwrap();
        let foos = g.nodes.values().filter(|n| n.key.name == "foo").count();
        assert_eq!(foos, 2);
        let (d, _) = run(
            Ecosystem::Cargo,
            &cargo_git(&[SHA_A], false),
            &cargo_git(&[SHA_A, SHA_B], false),
        );
        assert_eq!(d.added.len(), 1, "{d:#?}");
    }

    fn uv_git(frag: Option<&str>) -> String {
        let git = match frag {
            Some(f) => format!("https://example.com/example/foo?branch=main#{f}"),
            None => "https://example.com/example/foo?branch=main".to_string(),
        };
        format!(
            "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\ndependencies = [{{ name = \"foo\" }}]\n\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = {{ git = \"{git}\" }}\n"
        )
    }

    // Pinned -> unpinned at the same version must raise LRD-011.
    #[test]
    fn git_pinned_to_unpinned_raises_lrd011() {
        let (d, f) = run(Ecosystem::Uv, &uv_git(Some(SHA_A)), &uv_git(None));
        assert_eq!(d.mutated_in_place.len(), 1, "{d:#?}");
        assert!(f.iter().any(|f| f.rule_id == RuleId::Lrd011), "{f:#?}");
    }

    // pnpm peer-context instances keep their own edges.
    #[test]
    fn pnpm_peer_contexts_keep_distinct_edges() {
        let base = "lockfileVersion: '9.0'\nimporters:\n  a:\n    dependencies:\n      foo:\n        specifier: ^1\n        version: 1.0.0(react@17.0.0)\n  b:\n    dependencies:\n      foo:\n        specifier: ^1\n        version: 1.0.0(react@18.0.0)\npackages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-foo}\n  react@17.0.0:\n    resolution: {integrity: sha512-r17}\n  react@18.0.0:\n    resolution: {integrity: sha512-r18}\nsnapshots:\n  foo@1.0.0(react@17.0.0):\n    dependencies:\n      react: 17.0.0\n  foo@1.0.0(react@18.0.0):\n    dependencies:\n      react: 18.0.0\n  react@17.0.0: {}\n  react@18.0.0: {}\n";
        let head = base
            .replace(
                "      react: 17.0.0\n",
                "      react: 17.0.0\n      bar: 1.0.0\n",
            )
            .replace(
                "      react: 18.0.0\n",
                "      react: 18.0.0\n      baz: 1.0.0\n",
            )
            .replace(
                "  react@17.0.0:\n    resolution",
                "  bar@1.0.0:\n    resolution: {integrity: sha512-bar}\n  baz@1.0.0:\n    resolution: {integrity: sha512-baz}\n  react@17.0.0:\n    resolution",
            )
            .replace(
                "  react@17.0.0: {}\n",
                "  bar@1.0.0: {}\n  baz@1.0.0: {}\n  react@17.0.0: {}\n",
            );
        let (d, _) = run(Ecosystem::Pnpm, base, &head);
        let path_of = |name: &str| {
            d.added
                .iter()
                .find(|a| a.node.key.name == name)
                .unwrap_or_else(|| panic!("{name} not added: {d:#?}"))
                .intro_path
                .clone()
        };
        assert_eq!(path_of("bar"), vec!["importer:a", "foo@1.0.0", "bar@1.0.0"]);
        assert_eq!(path_of("baz"), vec!["importer:b", "foo@1.0.0", "baz@1.0.0"]);
    }

    // A package the graph cannot reach gets no fabricated introduction path.
    #[test]
    fn unreachable_go_module_has_no_fabricated_intro_path() {
        let go_mod = "module example.com/app\n\ngo 1.22\n\nrequire example.com/a/lib v1.2.0\n";
        let base = "example.com/a/lib v1.2.0 h1:AAA=\nexample.com/a/lib v1.2.0/go.mod h1:BBB=\n";
        let head = format!("{base}example.com/z/other v0.1.0/go.mod h1:CCC=\n");
        let b = parse_lockfile(Ecosystem::GoSum, base, Some(go_mod)).unwrap();
        let h = parse_lockfile(Ecosystem::GoSum, &head, Some(go_mod)).unwrap();
        let d = diff_graphs(&b, &h);
        let other = d
            .added
            .iter()
            .find(|a| a.node.key.name == "example.com/z/other")
            .unwrap();
        assert!(other.intro_path.is_empty(), "{:?}", other.intro_path);
    }

    fn pnpm_one(resolution: &str) -> String {
        format!(
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n        specifier: ^1\n        version: 1.0.0\npackages:\n  foo@1.0.0:\n    resolution: {resolution}\nsnapshots:\n  foo@1.0.0: {{}}\n"
        )
    }

    // Deleting the only integrity value is a mutation evaluated by LRD-012.
    #[test]
    fn integrity_deletion_is_a_mutation_flagged_by_lrd012() {
        let (d, f) = run(
            Ecosystem::Pnpm,
            &pnpm_one("{integrity: sha512-AAAA}"),
            &pnpm_one("{tarball: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz}"),
        );
        assert_eq!(d.mutated_in_place.len(), 1, "{d:#?}");
        assert!(f.iter().any(|f| f.rule_id == RuleId::Lrd012), "{f:#?}");
    }

    fn uv_wheels(wheels: &[(&str, Option<&str>)]) -> String {
        let mut s = String::from(
            "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"foo\" }]\n\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://files.pythonhosted.org/packages/foo-1.0.0.tar.gz\", hash = \"sha256:aaaa\" }\nwheels = [\n",
        );
        for (name, hash) in wheels {
            match hash {
                Some(h) => s.push_str(&format!(
                    "  {{ url = \"https://files.pythonhosted.org/packages/{name}\", hash = \"sha256:{h}\" }},\n"
                )),
                None => s.push_str(&format!(
                    "  {{ url = \"https://files.pythonhosted.org/packages/{name}\" }},\n"
                )),
            }
        }
        s.push_str("]\n");
        s
    }

    // Adding a platform wheel stays benign; removing a wheel's hash does not.
    #[test]
    fn wheel_addition_is_benign_but_wheel_hash_removal_is_lrd012() {
        let one = uv_wheels(&[("foo-1.0.0-py3-none-linux.whl", Some("bbbb"))]);
        let two = uv_wheels(&[
            ("foo-1.0.0-py3-none-linux.whl", Some("bbbb")),
            ("foo-1.0.0-py3-none-macos.whl", Some("cccc")),
        ]);
        let (_, f) = run(Ecosystem::Uv, &one, &two);
        assert!(f.is_empty(), "{f:#?}");

        let unhashed = uv_wheels(&[("foo-1.0.0-py3-none-linux.whl", None)]);
        let (d, f) = run(Ecosystem::Uv, &one, &unhashed);
        assert_eq!(d.mutated_in_place.len(), 1, "{d:#?}");
        assert!(f.iter().any(|f| f.rule_id == RuleId::Lrd012), "{f:#?}");
    }

    // Dropping one of two coexisting same-version source variants is a removal.
    #[test]
    fn leftover_same_version_source_variant_is_reported_removed() {
        let (d, _) = run(
            Ecosystem::Cargo,
            &cargo_git(&[SHA_A], true),
            &cargo_git(&[], true),
        );
        assert_eq!(d.removed.len(), 1, "{d:#?}");
        assert!(matches!(
            d.removed[0].node.source,
            PackageSource::Git { .. }
        ));
    }
}

#[cfg(test)]
mod go_selection_tests {
    use super::*;
    use crate::model::{Ecosystem, RuleId};
    use crate::parsers::parse_lockfile;
    use crate::rules::{evaluate_structural_rules, AuditOptions};

    const NET_SUMS: &str = "golang.org/x/net v0.19.0 h1:AAA=\n\
golang.org/x/net v0.19.0/go.mod h1:BBB=\n\
golang.org/x/net v0.20.0 h1:CCC=\n\
golang.org/x/net v0.20.0/go.mod h1:DDD=\n\
golang.org/x/sys v0.16.0 h1:EEE=\n\
golang.org/x/sys v0.16.0/go.mod h1:FFF=\n";

    fn go_mod(requires: &str) -> String {
        format!("module example.com/app\n\ngo 1.22\n\nrequire (\n{requires})\n")
    }

    fn go_diff(base_sum: &str, base_mod: &str, head_sum: &str, head_mod: &str) -> GraphDiff {
        let b = parse_lockfile(Ecosystem::GoSum, base_sum, Some(base_mod)).unwrap();
        let h = parse_lockfile(Ecosystem::GoSum, head_sum, Some(head_mod)).unwrap();
        diff_graphs(&b, &h)
    }

    // Switching the required version between two already-cached sums is a downgrade.
    #[test]
    fn required_version_switch_between_cached_sums_is_an_update() {
        let base_mod = go_mod("\tgolang.org/x/net v0.20.0\n\tgolang.org/x/sys v0.16.0\n");
        let head_mod = go_mod("\tgolang.org/x/net v0.19.0\n\tgolang.org/x/sys v0.16.0\n");
        let d = go_diff(NET_SUMS, &base_mod, NET_SUMS, &head_mod);
        assert_eq!(d.updated.len(), 1, "{d:#?}");
        let u = &d.updated[0];
        assert_eq!(u.name, "golang.org/x/net");
        assert_eq!(u.old_nodes[0].key.version, "v0.20.0");
        assert_eq!(u.new_nodes[0].key.version, "v0.19.0");
        assert_eq!(u.direction, VersionDirection::Downgrade);
        assert_eq!(
            u.intro_path,
            vec!["example.com/app", "golang.org/x/net@v0.19.0"]
        );
        let f = evaluate_structural_rules(&d, &AuditOptions::new("go.sum", 0));
        assert!(f.iter().any(|f| f.rule_id == RuleId::Lrd009), "{f:#?}");

        // The reverse switch is an upgrade, with no downgrade finding.
        let d = go_diff(NET_SUMS, &head_mod, NET_SUMS, &base_mod);
        assert_eq!(d.updated.len(), 1, "{d:#?}");
        assert_eq!(d.updated[0].direction, VersionDirection::Upgrade);
        let f = evaluate_structural_rules(&d, &AuditOptions::new("go.sum", 0));
        assert!(!f.iter().any(|f| f.rule_id == RuleId::Lrd009), "{f:#?}");
    }

    // A newly cached version that becomes the selected one, while the old sum is kept,
    // is an update of the selected version rather than an unrelated addition.
    #[test]
    fn newly_cached_selected_version_with_retained_old_sum_is_an_update() {
        let base_sum =
            "golang.org/x/net v0.20.0 h1:CCC=\ngolang.org/x/net v0.20.0/go.mod h1:DDD=\n";
        let head_sum = format!(
            "golang.org/x/net v0.19.0 h1:AAA=\ngolang.org/x/net v0.19.0/go.mod h1:BBB=\n{base_sum}"
        );
        let d = go_diff(
            base_sum,
            &go_mod("\tgolang.org/x/net v0.20.0\n"),
            &head_sum,
            &go_mod("\tgolang.org/x/net v0.19.0\n"),
        );
        assert!(d.added.is_empty(), "{d:#?}");
        assert_eq!(d.updated.len(), 1, "{d:#?}");
        assert_eq!(d.updated[0].direction, VersionDirection::Downgrade);
    }

    // Direct/indirect selection changes and newly selected cached modules are reflected.
    #[test]
    fn selection_changes_are_recorded() {
        let base_mod = go_mod("\tgolang.org/x/net v0.20.0 // indirect\n");
        let head_mod = go_mod("\tgolang.org/x/net v0.20.0\n\tgolang.org/x/sys v0.16.0\n");
        let d = go_diff(NET_SUMS, &base_mod, NET_SUMS, &head_mod);
        let net = d
            .go_selection_changes
            .iter()
            .find(|c| c.module == "golang.org/x/net")
            .unwrap_or_else(|| panic!("{d:#?}"));
        assert_eq!(net.old.as_ref().map(|r| r.direct), Some(false));
        assert_eq!(net.new.as_ref().map(|r| r.direct), Some(true));
        // x/sys was cached but not required in base: it now enters the build.
        let sys = d
            .added
            .iter()
            .find(|a| a.node.key.name == "golang.org/x/sys")
            .unwrap_or_else(|| panic!("{d:#?}"));
        assert!(!sys.is_new_name);
        assert_eq!(
            sys.intro_path,
            vec!["example.com/app", "golang.org/x/sys@v0.16.0"]
        );
        // Unchanged requirements are not reported.
        let same = go_diff(NET_SUMS, &head_mod, NET_SUMS, &head_mod);
        assert!(same.go_selection_changes.is_empty() && same.added.is_empty());
    }

    // An unchanged replace for a version that is not selected on either side must not
    // hide a switch between cached versions.
    #[test]
    fn inactive_version_specific_replace_does_not_hide_a_selection_switch() {
        let rep = "\nreplace golang.org/x/net v0.18.0 => example.com/fork v0.18.0\n";
        let base_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.20.0\n"));
        let head_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.19.0\n"));
        let d = go_diff(NET_SUMS, &base_mod, NET_SUMS, &head_mod);
        assert_eq!(d.updated.len(), 1, "{d:#?}");
        assert_eq!(d.updated[0].direction, VersionDirection::Downgrade);
        let f = evaluate_structural_rules(&d, &AuditOptions::new("go.sum", 0));
        assert!(f.iter().any(|f| f.rule_id == RuleId::Lrd009), "{f:#?}");

        // Introduced alongside the switch, an inactive replace does not hide it either.
        let plain = go_mod("\tgolang.org/x/net v0.20.0\n");
        let d = go_diff(NET_SUMS, &plain, NET_SUMS, &head_mod);
        assert_eq!(d.updated.len(), 1, "{d:#?}");
        assert_eq!(d.updated[0].direction, VersionDirection::Downgrade);
    }

    // Control: a replacement active for the selected version (version-specific or
    // wildcard) is left to the replace diff.
    #[test]
    fn active_replacements_defer_to_the_replace_diff() {
        for rep in [
            "\nreplace golang.org/x/net v0.19.0 => example.com/fork v0.19.0\n",
            "\nreplace golang.org/x/net => example.com/fork v0.19.0\n",
        ] {
            let base_mod = go_mod("\tgolang.org/x/net v0.20.0\n");
            let head_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.19.0\n"));
            let d = go_diff(NET_SUMS, &base_mod, NET_SUMS, &head_mod);
            assert!(d.updated.is_empty(), "{rep}: {d:#?}");
            assert_eq!(d.replace_changes.len(), 1, "{rep}: {d:#?}");
        }
    }

    const FORK_SUMS: &str = "example.com/fork v0.19.0 h1:GGG=\n\
example.com/fork v0.19.0/go.mod h1:HHH=\n";

    // A requirement edit alone can activate a replace directive that is unchanged on both
    // sides, with the replacement already cached: the built source becomes the replacement.
    #[test]
    fn requirement_edit_activating_unchanged_replace_is_a_replacement_finding() {
        let sums = format!("{NET_SUMS}{FORK_SUMS}");
        for rep in [
            "\nreplace golang.org/x/net v0.19.0 => example.com/fork v0.19.0\n",
            "\nreplace (\n\tgolang.org/x/net v0.19.0 => example.com/fork v0.19.0\n\tgolang.org/x/net v0.18.0 => example.com/other v0.18.0\n)\n",
        ] {
            let base_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.20.0\n"));
            let head_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.19.0\n"));
            let d = go_diff(&sums, &base_mod, &sums, &head_mod);
            assert_eq!(d.replace_changes.len(), 1, "{rep}: {d:#?}");
            let c = &d.replace_changes[0];
            assert_eq!(c.new.new_path, "example.com/fork");
            let f = evaluate_structural_rules(&d, &AuditOptions::new("go.sum", 0));
            let lrd2 = f
                .iter()
                .find(|f| f.rule_id == RuleId::Lrd002)
                .unwrap_or_else(|| panic!("{rep}: {f:#?}"));
            assert_eq!(lrd2.severity, crate::model::Severity::High);
            assert!(lrd2.summary.contains("activated"), "{}", lrd2.summary);
            assert!(
                lrd2.evidence.iter().any(|e| e.contains("v0.20.0")),
                "{:?}",
                lrd2.evidence
            );
        }
    }

    // A requirement edit deactivating an unchanged replace puts the canonical (already
    // cached) module back into the build; dropping a replaced requirement removes the
    // replacement from the build.
    #[test]
    fn requirement_edit_deactivating_unchanged_replace_is_a_package_change() {
        let sums = format!("{NET_SUMS}{FORK_SUMS}");
        let rep = "\nreplace golang.org/x/net v0.19.0 => example.com/fork v0.19.0\n";
        let base_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.19.0\n"));
        let head_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.20.0\n"));
        let d = go_diff(&sums, &base_mod, &sums, &head_mod);
        assert!(d.replace_changes.is_empty(), "{d:#?}");
        let net = d
            .added
            .iter()
            .find(|a| a.node.key.name == "golang.org/x/net")
            .unwrap_or_else(|| panic!("{d:#?}"));
        assert_eq!(net.node.key.version, "v0.20.0");
        assert!(
            d.removed
                .iter()
                .any(|r| r.node.key.name == "example.com/fork"),
            "{d:#?}"
        );

        let head_mod = format!("{}{rep}", go_mod("\tgolang.org/x/sys v0.16.0\n"));
        let base_mod = format!(
            "{}{rep}",
            go_mod("\tgolang.org/x/net v0.19.0\n\tgolang.org/x/sys v0.16.0\n")
        );
        let d = go_diff(&sums, &base_mod, &sums, &head_mod);
        assert!(
            d.removed
                .iter()
                .any(|r| r.node.key.name == "example.com/fork"),
            "{d:#?}"
        );
        assert!(d.added.is_empty() && d.updated.is_empty(), "{d:#?}");

        // Dropping the directive itself (requirement unchanged) builds the cached module.
        let base_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.19.0\n"));
        let head_mod = go_mod("\tgolang.org/x/net v0.19.0\n");
        let d = go_diff(&sums, &base_mod, &sums, &head_mod);
        assert!(
            d.added
                .iter()
                .any(|a| a.node.key.name == "golang.org/x/net" && a.node.key.version == "v0.19.0"),
            "{d:#?}"
        );
    }

    // Dropping a same-module replace that selected a newer cached version (base builds
    // x/net v0.20.0 through `replace golang.org/x/net => golang.org/x/net v0.20.0`, head
    // builds the required v0.19.0) is a downgrade of the module actually built.
    #[test]
    fn dropping_same_module_replace_to_newer_version_is_a_downgrade() {
        let rep = "\nreplace golang.org/x/net => golang.org/x/net v0.20.0\n";
        let base_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.19.0\n"));
        let head_mod = go_mod("\tgolang.org/x/net v0.19.0\n");
        let d = go_diff(NET_SUMS, &base_mod, NET_SUMS, &head_mod);
        let net = d
            .updated
            .iter()
            .find(|u| u.name == "golang.org/x/net")
            .unwrap_or_else(|| panic!("expected an update: {d:#?}"));
        assert_eq!(net.direction, VersionDirection::Downgrade, "{d:#?}");
        assert!(net.old_nodes.iter().any(|n| n.key.version == "v0.20.0"));
        assert!(net.new_nodes.iter().any(|n| n.key.version == "v0.19.0"));
        assert!(
            !d.removed
                .iter()
                .any(|r| r.node.key.name == "golang.org/x/net"),
            "{d:#?}"
        );
        let findings = crate::rules::evaluate_structural_rules(
            &d,
            &crate::rules::AuditOptions::new("go.sum", 0),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == crate::model::RuleId::Lrd009
                    && f.package_name == "golang.org/x/net"),
            "{findings:#?}"
        );
    }

    // Control: an unchanged effective selection (a wildcard replace covering both required
    // versions) changes nothing that is built.
    #[test]
    fn unchanged_effective_selection_is_not_a_package_change() {
        let sums = format!("{NET_SUMS}{FORK_SUMS}");
        let rep = "\nreplace golang.org/x/net => example.com/fork v0.19.0\n";
        let base_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.20.0\n"));
        let head_mod = format!("{}{rep}", go_mod("\tgolang.org/x/net v0.19.0\n"));
        let d = go_diff(&sums, &base_mod, &sums, &head_mod);
        assert!(
            d.replace_changes.is_empty()
                && d.added.is_empty()
                && d.removed.is_empty()
                && d.updated.is_empty(),
            "{d:#?}"
        );
        assert_eq!(d.go_selection_changes.len(), 1);
    }

    // Requirement changes, including direct/indirect-only switches, reach the report
    // (JSON and every human-readable format).
    #[test]
    fn direct_indirect_only_changes_reach_the_report() {
        use crate::report::{
            html::render_html, markdown::render_markdown, terminal::render_terminal,
        };
        let base_mod = go_mod("\tgolang.org/x/net v0.20.0 // indirect\n");
        let head_mod = go_mod("\tgolang.org/x/net v0.20.0\n");
        let r = crate::audit_lockfile_diff(
            Ecosystem::GoSum,
            NET_SUMS,
            NET_SUMS,
            Some(&base_mod),
            Some(&head_mod),
            &AuditOptions::new("go.sum", 0),
        )
        .unwrap();
        let json = serde_json::to_value(&r).unwrap();
        let changes = json["go_requirement_changes"]
            .as_array()
            .unwrap_or_else(|| panic!("no go_requirement_changes in {json:#}"));
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(changes[0]["module"], "golang.org/x/net");
        assert_eq!(changes[0]["old"]["direct"], false);
        assert_eq!(changes[0]["new"]["direct"], true);
        for text in [
            render_terminal(&r, false),
            render_markdown(std::slice::from_ref(&r)),
            render_html(std::slice::from_ref(&r)).unwrap(),
        ] {
            assert!(text.contains("Go requirement changes"), "{text}");
            assert!(text.contains("indirect to direct"), "{text}");
        }
    }

    /// go.sum with `v1.0.0` and/or `v1.1.0` of `n` modules, and go.mod requiring `version`.
    fn many_modules(n: usize, versions: &[&str], required: &str) -> (String, String) {
        let mut sums = String::new();
        let mut reqs = String::new();
        for i in 0..n {
            let m = format!("example.com/m{i:05}");
            for v in versions {
                sums.push_str(&format!("{m} {v} h1:A{i}=\n{m} {v}/go.mod h1:B{i}=\n"));
            }
            reqs.push_str(&format!("\t{m} {required}\n"));
        }
        (sums, go_mod(&reqs))
    }

    // Reconciling many selection changes does work linear in the number of changes,
    // both when the go.sum diff is empty and when it already reported the new versions.
    #[test]
    fn many_module_selection_reconciliation_is_linear() {
        for n in [200usize, 2_000] {
            let both = ["v1.0.0", "v1.1.0"];
            let (sums, base_mod) = many_modules(n, &both, "v1.1.0");
            let (_, head_mod) = many_modules(n, &both, "v1.0.0");
            work::reset();
            let d = go_diff(&sums, &base_mod, &sums, &head_mod);
            let steps = work::go();
            assert_eq!(d.updated.len(), n);
            assert!(d
                .updated
                .iter()
                .all(|u| u.direction == VersionDirection::Downgrade));
            assert!(steps <= 8 * n as u64, "{n} modules: {steps} steps");

            // The newer go.sum also caches v1.0.0 (reported as additions before reconciliation).
            let (old_sums, _) = many_modules(n, &["v1.1.0"], "v1.1.0");
            work::reset();
            let d = go_diff(&old_sums, &base_mod, &sums, &head_mod);
            let steps = work::go();
            assert_eq!(d.updated.len(), n, "{:?}", d.summary);
            assert!(
                d.added.is_empty() && d.removed.is_empty(),
                "{:?}",
                d.summary
            );
            assert!(
                steps <= 8 * n as u64,
                "{n} modules with additions: {steps} steps"
            );
        }
    }
}

#[cfg(test)]
mod graph_budget_tests {
    use super::*;
    use crate::model::{Ecosystem, RuleId};
    use crate::parsers::parse_lockfile;
    use crate::rules::{
        evaluate_structural_rules, evaluate_typosquat_rules_with_budget, AuditOptions,
    };

    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    /// Cargo.lock: root `root_name` -> foo@`foo_ver`, foo -> `deps` (all registry crates).
    fn cargo(root_name: &str, foo_ver: &str, deps: &[String]) -> String {
        let ck = "a".repeat(64);
        let mut s = format!(
            "version = 4\n\n[[package]]\nname = \"{root_name}\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo\",\n]\n\n[[package]]\nname = \"foo\"\nversion = \"{foo_ver}\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{ck}\"\ndependencies = [\n"
        );
        for d in deps {
            s.push_str(&format!(" \"{d}\",\n"));
        }
        s.push_str("]\n");
        for d in deps {
            s.push_str(&format!(
                "\n[[package]]\nname = \"{d}\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{ck}\"\n"
            ));
        }
        s
    }

    fn parse(eco: Ecosystem, s: &str) -> LockfileGraph {
        parse_lockfile(eco, s, None).unwrap()
    }

    // An unrestricted long root name in a constructed graph is not copied into every path at full length.
    #[test]
    fn intro_path_elements_are_length_capped() {
        let root_name = "r".repeat(100_000);
        let build_graph = |ver: &str| {
            let mut g = LockfileGraph::new(Ecosystem::Cargo, "v4");
            let root_key = NodeKey::new(Ecosystem::Cargo, &root_name, "0.1.0", "workspace");
            let foo_key = NodeKey::new(Ecosystem::Cargo, "foo", ver, "official");
            g.roots.push(root_key.clone());
            g.nodes.insert(
                root_key.clone(),
                PackageNode {
                    key: root_key,
                    raw_name: root_name.clone(),
                    source: PackageSource::Workspace,
                    checksums: BTreeMap::new(),
                    dependencies: vec![DepEdge {
                        target_name: Arc::from("foo"),
                        target_version: Some(Arc::from(ver)),
                        target_key: Some(Arc::new(foo_key.clone())),
                        kind: crate::model::DepKind::Normal,
                        marker: None,
                        owner_instance: None,
                        target_instance: None,
                    }],
                    direct: true,
                    flags: crate::model::LockfileFlags::default(),
                    line: Some(1),
                },
            );
            g.nodes.insert(
                foo_key.clone(),
                PackageNode {
                    key: foo_key,
                    raw_name: "foo".to_string(),
                    source: PackageSource::OfficialRegistry {
                        url: "https://github.com/rust-lang/crates.io-index".to_string(),
                    },
                    checksums: BTreeMap::new(),
                    dependencies: Vec::new(),
                    direct: true,
                    flags: crate::model::LockfileFlags::default(),
                    line: Some(2),
                },
            );
            g
        };
        let b = build_graph("1.0.0");
        let h = build_graph("1.0.1");
        let d = diff_graphs(&b, &h);
        let path = &d.updated[0].intro_path;
        assert_eq!(path.len(), 2, "{path:?}");
        for label in path {
            assert!(
                label.chars().count() <= MAX_INTRO_PATH_LABEL_CHARS + 1,
                "label of {} chars",
                label.chars().count()
            );
        }
        assert!(path[0].starts_with("rrrr") && path[0].ends_with('…'));
        assert_eq!(path[1], "foo@1.0.1");
    }

    // Fan-out traversal has an aggregate visit budget; exceeding it stops and warns.
    #[test]
    fn fanout_visit_budget_stops_and_warns() {
        let deps: Vec<String> = (0..20).map(|i| format!("dep{i:02}")).collect();
        let b = parse(Ecosystem::Cargo, &cargo("app", "1.0.0", &[]));
        let h = parse(Ecosystem::Cargo, &cargo("app", "1.0.1", &deps));
        let d = diff_graphs(&b, &h);
        assert_eq!(d.updated[0].transitive_fanout, 20);
        assert!(d.warnings.is_empty(), "{:?}", d.warnings);

        let limited = diff_graphs_with_limits(
            &b,
            &h,
            DiffLimits {
                fanout_visit_budget: 5,
                ..DiffLimits::default()
            },
        );
        assert!(limited.updated[0].transitive_fanout <= 5);
        assert!(
            limited.warnings.iter().any(|w| w.contains("fan-out")),
            "{:?}",
            limited.warnings
        );
    }

    // Typosquat screening has an aggregate comparison budget; exceeding it stops and warns.
    #[test]
    fn typosquat_work_budget_stops_and_warns() {
        let names: Vec<String> = (0..50).map(|i| format!("lodashx{i:02}")).collect();
        let b = parse(Ecosystem::Cargo, &cargo("app", "1.0.0", &[]));
        let h = parse(Ecosystem::Cargo, &cargo("app", "1.0.0", &names));
        let d = diff_graphs(&b, &h);
        let opts = AuditOptions::new("Cargo.lock", 0);
        let mut warnings = Vec::new();
        evaluate_typosquat_rules_with_budget(&b, &d, &opts, u64::MAX, &mut warnings);
        assert!(warnings.is_empty(), "{warnings:?}");
        let mut warnings = Vec::new();
        evaluate_typosquat_rules_with_budget(&b, &d, &opts, 50, &mut warnings);
        assert!(
            warnings.iter().any(|w| w.contains("typosquat")),
            "{warnings:?}"
        );
    }

    fn pnpm(
        u_ver: &str,
        importer_a: &str,
        u_deps: &str,
        foo17_deps: &str,
        foo18_deps: &str,
        extra: &[&str],
    ) -> String {
        let mut packages = format!("  u@{u_ver}:\n    resolution: {{integrity: sha512-u}}\n  foo@1.0.0:\n    resolution: {{integrity: sha512-foo}}\n  react@17.0.0:\n    resolution: {{integrity: sha512-r17}}\n  react@18.0.0:\n    resolution: {{integrity: sha512-r18}}\n");
        let mut snaps = format!(
            "  u@{u_ver}:{u_deps}\n  foo@1.0.0(react@17.0.0):{foo17_deps}\n  foo@1.0.0(react@18.0.0):{foo18_deps}\n  react@17.0.0: {{}}\n  react@18.0.0: {{}}\n"
        );
        for x in extra {
            packages.push_str(&format!(
                "  {x}@1.0.0:\n    resolution: {{integrity: sha512-{x}}}\n"
            ));
            snaps.push_str(&format!("  {x}@1.0.0: {{}}\n"));
        }
        format!(
            "lockfileVersion: '9.0'\nimporters:\n  a:\n    dependencies:\n{importer_a}  b:\n    dependencies:\n      foo:\n        specifier: ^1\n        version: 1.0.0(react@18.0.0)\npackages:\n{packages}snapshots:\n{snaps}"
        )
    }

    // Fan-out follows only the peer instance the updated package actually reaches.
    #[test]
    fn fanout_respects_peer_instances() {
        let xs: Vec<String> = (0..12).map(|i| format!("x{i:02}")).collect();
        let x_refs: Vec<&str> = xs.iter().map(String::as_str).collect();
        let x_deps: String = xs.iter().fold(String::new(), |mut acc, x| {
            acc.push_str("\n      ");
            acc.push_str(x);
            acc.push_str(": 1.0.0");
            acc
        });
        let imp = |v: &str| format!("      u:\n        specifier: ^1\n        version: {v}\n");
        let base = pnpm(
            "1.0.0",
            &imp("1.0.0"),
            " {}",
            "\n    dependencies:\n      react: 17.0.0",
            "\n    dependencies:\n      react: 18.0.0",
            &[],
        );
        let head = pnpm(
            "1.0.1",
            &imp("1.0.1"),
            "\n    dependencies:\n      foo: 1.0.0(react@17.0.0)",
            "\n    dependencies:\n      react: 17.0.0",
            &format!("\n    dependencies:\n      react: 18.0.0{x_deps}"),
            &x_refs,
        );
        let b = parse(Ecosystem::Pnpm, &base);
        let h = parse(Ecosystem::Pnpm, &head);
        let d = diff_graphs(&b, &h);
        let u = d
            .updated
            .iter()
            .find(|u| u.name == "u")
            .unwrap_or_else(|| panic!("{d:#?}"));
        assert_eq!(
            u.transitive_fanout, 0,
            "x* hang off the react@18 instance only"
        );
        let f = evaluate_structural_rules(&d, &AuditOptions::new("pnpm-lock.yaml", 0));
        assert!(!f.iter().any(|f| f.rule_id == RuleId::Lrd010), "{f:#?}");
    }

    // An instance with no recorded edges has no outgoing edges; it does not borrow the
    // edges of other instances.
    #[test]
    fn path_search_does_not_borrow_edges_of_other_instances() {
        let imp_a = "      foo:\n        specifier: ^1\n        version: 1.0.0(react@17.0.0)\n";
        let base = pnpm("1.0.0", imp_a, " {}", " {}", " {}", &[]);
        let head = pnpm(
            "1.0.0",
            imp_a,
            " {}",
            " {}",
            "\n    dependencies:\n      bar: 1.0.0",
            &["bar"],
        );
        let b = parse(Ecosystem::Pnpm, &base);
        let h = parse(Ecosystem::Pnpm, &head);
        let d = diff_graphs(&b, &h);
        let bar = d
            .added
            .iter()
            .find(|a| a.node.key.name == "bar")
            .unwrap_or_else(|| panic!("{d:#?}"));
        assert_eq!(bar.intro_path, vec!["importer:b", "foo@1.0.0", "bar@1.0.0"]);
    }

    /// pnpm lockfile: importer -> u@`u_ver` -> `n` peer instances of hub (through aliases),
    /// each instance of hub -> its own peer.
    fn pnpm_hub(u_ver: &str, n: usize) -> String {
        let mut packages = format!(
            "  u@{u_ver}:\n    resolution: {{integrity: sha512-u}}\n  hub@1.0.0:\n    resolution: {{integrity: sha512-hub}}\n"
        );
        let mut u_deps = String::new();
        let mut snaps = String::new();
        for i in 0..n {
            packages.push_str(&format!(
                "  peer@1.0.{i}:\n    resolution: {{integrity: sha512-p{i}}}\n"
            ));
            u_deps.push_str(&format!("      h{i}: hub@1.0.0(peer@1.0.{i})\n"));
            snaps.push_str(&format!(
                "  hub@1.0.0(peer@1.0.{i}):\n    dependencies:\n      peer: 1.0.{i}\n  peer@1.0.{i}: {{}}\n"
            ));
        }
        format!(
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      u:\n        specifier: ^1\n        version: {u_ver}\npackages:\n{packages}snapshots:\n  u@{u_ver}:\n    dependencies:\n{u_deps}{snaps}"
        )
    }

    // Path search and fan-out examine each instance's own edges only, so a package with
    // many peer instances costs work linear in its edges, not instances x edges.
    #[test]
    fn instance_edge_work_is_linear_in_edges() {
        for n in [100usize, 1_500] {
            let b = parse(Ecosystem::Pnpm, &pnpm_hub("1.0.0", n));
            let h = parse(Ecosystem::Pnpm, &pnpm_hub("1.0.1", n));
            work::reset();
            let d = diff_graphs(&b, &h);
            let steps = work::edges();
            assert!(d.warnings.is_empty(), "{:?}", d.warnings);
            let u = d.updated.iter().find(|u| u.name == "u").unwrap();
            assert_eq!(u.depth, 1);
            // path search + fan-out each examine ~2n edges.
            assert!(
                steps <= 8 * n as u64,
                "{n} instances: {steps} edge examinations"
            );
        }
    }

    // The introduction-path search has its own edge budget; exceeding it stops and warns.
    #[test]
    fn path_search_edge_budget_stops_and_warns() {
        let b = parse(Ecosystem::Pnpm, &pnpm_hub("1.0.0", 20));
        let h = parse(Ecosystem::Pnpm, &pnpm_hub("1.0.1", 20));
        let d = diff_graphs(&b, &h);
        assert!(d.warnings.is_empty(), "{:?}", d.warnings);
        let limited = diff_graphs_with_limits(
            &b,
            &h,
            DiffLimits {
                path_edge_budget: 5,
                ..DiffLimits::default()
            },
        );
        assert!(
            limited
                .warnings
                .iter()
                .any(|w| w.contains("introduction-path search")),
            "{:?}",
            limited.warnings
        );
        // Packages reached before the budget ran out keep their paths.
        let u = limited.updated.iter().find(|u| u.name == "u").unwrap();
        assert_eq!(u.intro_path, vec!["importer:.", "u@1.0.1"]);
    }

    // Fan-out charges every examined edge, including edges to unknown targets.
    #[test]
    fn fanout_budget_charges_every_examined_edge() {
        let b = parse(Ecosystem::Pnpm, &pnpm_hub("1.0.0", 20));
        let h = parse(Ecosystem::Pnpm, &pnpm_hub("1.0.1", 20));
        // u (1 visit + 20 edges) + 20 hub instances (1 visit + 1 edge each) + 20 peers.
        let exact = diff_graphs_with_limits(
            &b,
            &h,
            DiffLimits {
                fanout_visit_budget: 81,
                ..DiffLimits::default()
            },
        );
        assert!(exact.warnings.is_empty(), "{:?}", exact.warnings);
        let short = diff_graphs_with_limits(
            &b,
            &h,
            DiffLimits {
                fanout_visit_budget: 80,
                ..DiffLimits::default()
            },
        );
        assert!(
            short.warnings.iter().any(|w| w.contains("fan-out")),
            "{:?}",
            short.warnings
        );
    }

    fn uv_foo(source: &str) -> String {
        format!(
            "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\ndependencies = [{{ name = \"foo\" }}]\n\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = {source}\n"
        )
    }

    // A same-version mutation to a remote source without any checksum is LRD-012.
    #[test]
    fn mutation_to_unhashed_registry_source_fires_lrd012() {
        let b = parse(Ecosystem::Uv, &uv_foo("{ directory = \"../foo\" }"));
        let h = parse(
            Ecosystem::Uv,
            &uv_foo("{ registry = \"https://pypi.org/simple\" }"),
        );
        let d = diff_graphs(&b, &h);
        assert_eq!(d.mutated_in_place.len(), 1, "{d:#?}");
        let f = evaluate_structural_rules(&d, &AuditOptions::new("uv.lock", 0));
        assert!(f.iter().any(|f| f.rule_id == RuleId::Lrd012), "{f:#?}");

        // Git sources carry no checksum in lockfiles: a revision change is not LRD-012.
        let git = |rev: &str| {
            uv_foo(&format!(
                "{{ git = \"https://example.com/example/foo?rev={rev}#{rev}\" }}"
            ))
        };
        let b = parse(Ecosystem::Uv, &git(&"1".repeat(40)));
        let h = parse(Ecosystem::Uv, &git(&"2".repeat(40)));
        let d = diff_graphs(&b, &h);
        assert_eq!(d.mutated_in_place.len(), 1, "{d:#?}");
        let f = evaluate_structural_rules(&d, &AuditOptions::new("uv.lock", 0));
        assert!(!f.iter().any(|f| f.rule_id == RuleId::Lrd012), "{f:#?}");
    }

    #[test]
    fn blast_radius_computes_diamond_counts_and_marks_truncation_on_budget_cap() {
        let base_doc = r#"version = 4

[[package]]
name = "app-a"
version = "0.1.0"
dependencies = ["mid-1", "mid-2"]

[[package]]
name = "app-b"
version = "0.1.0"
dependencies = ["mid-2"]

[[package]]
name = "mid-1"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"
dependencies = ["shared"]

[[package]]
name = "mid-2"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"
dependencies = ["shared"]

[[package]]
name = "shared"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3333333333333333333333333333333333333333333333333333333333333333"
dependencies = ["leaf"]

[[package]]
name = "leaf"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4444444444444444444444444444444444444444444444444444444444444444"
"#;
        let head_doc = base_doc.replace(
            "name = \"shared\"\nversion = \"1.0.0\"",
            "name = \"shared\"\nversion = \"1.0.1\"",
        );
        let b = parse(Ecosystem::Cargo, base_doc);
        let h = parse(Ecosystem::Cargo, &head_doc);
        let d = diff_graphs(&b, &h);
        let br = d
            .blast_radii
            .iter()
            .find(|(k, _)| k.name == "shared")
            .map(|(_, br)| br)
            .expect("blast radius for shared");
        assert_eq!(br.affected_roots, 2);
        assert_eq!(br.dependent_packages, 2);
        assert_eq!(br.reachable_subtree, 1);
        assert_eq!(br.min_depth, 2);
        assert!(!br.truncated);
        // 2 roots -> 20 pts; 2 dependents -> (80+99)/100 = 1 pt; 1 subtree -> (20+99)/100 = 1 pt => 22
        assert_eq!(br.blast_score, 22);
        assert_eq!(d.summary.max_blast_radius, Some(22));

        let capped = diff_graphs_with_limits(
            &b,
            &h,
            DiffLimits {
                blast_visit_budget: 2,
                ..DiffLimits::default()
            },
        );
        let br_cap = capped
            .blast_radii
            .iter()
            .find(|(k, _)| k.name == "shared")
            .map(|(_, br)| br)
            .unwrap();
        assert!(br_cap.truncated);
        assert!(
            capped
                .warnings
                .iter()
                .any(|w| w.contains("blast-radius analysis stopped")),
            "{:?}",
            capped.warnings
        );
    }
}
