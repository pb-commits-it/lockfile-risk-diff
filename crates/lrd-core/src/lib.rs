#![forbid(unsafe_code)]
//! Transitive lockfile diff, install-hook, typosquat, and registry transparency engine.

pub mod archive;
pub mod bench;
pub mod corpus;
pub mod diff;
pub mod error;
pub mod explain;
pub mod fonts;
pub(crate) mod json_guard;
pub mod model;
pub mod parsers;
pub mod policy;
pub mod replay;
pub mod report;
pub mod rules;
pub mod time_util;
pub mod transparency;
pub mod typosquat;
pub mod version;

use crate::diff::diff_graphs;
use crate::error::LrdError;
use crate::model::{AuditReport, Ecosystem, GraphDiff, LockfileGraph};
use crate::parsers::parse_lockfile;
use crate::policy::PolicyConfig;
use crate::rules::{
    build_report, evaluate_provider_rules_with_coverage, evaluate_structural_rules,
    evaluate_typosquat_rules_with_budget, AuditOptions, TYPOSQUAT_WORK_BUDGET,
};
use crate::transparency::{EvidenceProvider, OfflineProvider};

/// Workspace version constant.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Convenience offline structural + typosquat audit of two lockfile strings.
pub fn audit_lockfile_diff(
    ecosystem: Ecosystem,
    base_content: &str,
    head_content: &str,
    base_go_mod: Option<&str>,
    head_go_mod: Option<&str>,
    opts: &AuditOptions,
) -> Result<AuditReport, LrdError> {
    audit_lockfile_diff_with_provider(
        ecosystem,
        base_content,
        head_content,
        base_go_mod,
        head_go_mod,
        opts,
        &OfflineProvider,
        None,
    )
}

/// Full end-to-end audit with pluggable evidence provider (offline, bundle, or live HTTPS)
/// and optional repository `PolicyConfig`.
#[allow(clippy::too_many_arguments)]
pub fn audit_lockfile_diff_with_provider(
    ecosystem: Ecosystem,
    base_content: &str,
    head_content: &str,
    base_go_mod: Option<&str>,
    head_go_mod: Option<&str>,
    opts: &AuditOptions,
    provider: &dyn EvidenceProvider,
    policy: Option<&PolicyConfig>,
) -> Result<AuditReport, LrdError> {
    let (report, _, _, _) = audit_with_graphs_and_provider(
        ecosystem,
        base_content,
        head_content,
        base_go_mod,
        head_go_mod,
        opts,
        provider,
        policy,
    )?;
    Ok(report)
}

/// Full end-to-end audit returning `(AuditReport, base_graph, head_graph, GraphDiff)` so callers
/// such as `explain` can build witness trees directly from the audited graphs.
#[allow(clippy::too_many_arguments)]
pub fn audit_with_graphs_and_provider(
    ecosystem: Ecosystem,
    base_content: &str,
    head_content: &str,
    base_go_mod: Option<&str>,
    head_go_mod: Option<&str>,
    opts: &AuditOptions,
    provider: &dyn EvidenceProvider,
    policy: Option<&PolicyConfig>,
) -> Result<(AuditReport, LockfileGraph, LockfileGraph, GraphDiff), LrdError> {
    let mut effective_opts = opts.clone();
    effective_opts.transparency_mode = provider.mode();

    if let Some(pol) = policy {
        // Explicit caller settings (CLI flags) win over policy defaults.
        if let Some(days) = pol.freshness_days {
            if !opts.freshness_days_explicit {
                effective_opts.freshness_days = days;
            }
        }
        if let Some(threshold) = pol.fail_on_threshold()? {
            if !opts.fail_on_explicit {
                effective_opts.fail_on = threshold;
            }
        }
        for reg in &pol.trusted_registries {
            if !effective_opts.trusted_registries.contains(reg) {
                effective_opts.trusted_registries.push(reg.clone());
            }
        }
        if let Some(fan) = pol.fanout_threshold {
            effective_opts.fanout_threshold = fan;
        }
        for key in &pol.sumdb_keys {
            if !effective_opts.sumdb_keys.contains(key) {
                effective_opts.sumdb_keys.push(key.clone());
            }
        }
        if !pol.extra_corpus.is_empty() {
            effective_opts.extra_corpus.extend(pol.extra_corpus.clone());
        }
    }

    let base = parse_lockfile(ecosystem, base_content, base_go_mod)?;
    let head = parse_lockfile(ecosystem, head_content, head_go_mod)?;

    let mut warnings = Vec::new();
    warnings.extend(base.parse_warnings.clone());
    for w in &head.parse_warnings {
        if !warnings.contains(w) {
            warnings.push(w.clone());
        }
    }

    let graph_diff = diff_graphs(&base, &head);
    warnings.extend(graph_diff.warnings.iter().cloned());
    let mut findings = evaluate_structural_rules(&graph_diff, &effective_opts);
    findings.extend(evaluate_typosquat_rules_with_budget(
        &base,
        &graph_diff,
        &effective_opts,
        TYPOSQUAT_WORK_BUDGET,
        &mut warnings,
    ));
    let mut transparency = crate::model::TransparencyReport::default();
    let mut archive_coverage = crate::model::ArchiveCoverage::default();
    findings.extend(evaluate_provider_rules_with_coverage(
        &graph_diff,
        provider,
        &effective_opts,
        &mut warnings,
        &mut transparency,
        &mut archive_coverage,
    ));

    if let Some(pol) = policy {
        let lf = Some(effective_opts.lockfile_path.clone());
        findings.extend(pol.evaluate_denylist(&graph_diff, &lf));
        pol.apply_rule_overrides(&mut findings, &mut warnings);
        pol.apply_allowlists_strict(
            &mut findings,
            &lf,
            ecosystem,
            effective_opts.evaluated_at_unix,
            &mut warnings,
        );
    }

    let mut report = build_report(&graph_diff, findings, warnings, &effective_opts);
    report.transparency = transparency;
    report.archive_coverage = archive_coverage;
    Ok((report, base, head, graph_diff))
}
