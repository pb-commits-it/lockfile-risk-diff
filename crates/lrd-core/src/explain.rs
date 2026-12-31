//! Globally bounded deterministic dependency witness-tree builder and CLI `explain` renderer.
//!
//! Enumerates simple (cycle-free) root-to-target witness paths over a compact parent-pointer
//! arena with strict global target, visit, depth, arena-entry, and rendered-byte caps.

use crate::model::{
    arc_str_serde, opt_arc_str_serde, AuditReport, BlastRadius, DepKind, Ecosystem, Finding,
    GraphDiff, LockfileGraph, NodeKey, PackageSource, RuleId, Severity,
};
use crate::report::terminal::sanitize_terminal_text;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::sync::Arc;

/// Maximum number of target packages explained in a single `explain` invocation.
pub const MAX_EXPLAIN_TARGETS: usize = 64;
/// Maximum rendered output size in bytes for both terminal and JSON `explain` output (2 MiB).
pub const MAX_EXPLAIN_RENDER_BYTES: usize = 2 * 1024 * 1024;
/// Global node-visit cap across all targets in a single `explain` invocation.
pub const MAX_TOTAL_WITNESS_VISITS: usize = 500_000;
/// Default number of witness paths collected per target package.
pub const DEFAULT_MAX_PATHS: usize = 8;
/// Hard ceiling on witness paths per target package.
pub const MAX_PATHS_PER_TARGET: usize = 64;
/// Maximum path depth (hops from root to target).
pub const MAX_WITNESS_DEPTH: usize = 64;
/// Hard ceiling on parent-pointer arena entries per target (`<= 1.6 MiB` bounded heap).
pub const MAX_WITNESS_ARENA_ENTRIES: usize = 65_536;

/// Standalone rule reference metadata for `lockfile-risk-diff explain --rule <LRD-XXX>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleReference {
    pub code: String,
    pub title: String,
    pub default_severity: Severity,
    pub default_weight: u8,
    pub non_suppressible: bool,
    pub description: String,
    pub remediation: String,
}

/// Build the deterministic catalog entry for any of the 14 rules (`LRD-001`..`LRD-014`).
pub fn build_rule_reference(rule: RuleId) -> RuleReference {
    let remediation = match rule {
        RuleId::Lrd001 => "Regenerate the lockfile cleanly from trusted registries and verify why an existing package version changed digest.",
        RuleId::Lrd002 => "Restore the official HTTPS registry source or, for intentional corporate HTTPS mirrors, configure `trusted_registries` (or a time-bounded policy waiver).",
        RuleId::Lrd003 => "Inspect the package's install/build lifecycle script (`postinstall`, `build.rs`, `setup.py`, `.pth`, or cgo) before approving the upgrade.",
        RuleId::Lrd004 => "Do not merge: the lockfile hash disagreed with authoritative registry metadata or signed transparency logs.",
        RuleId::Lrd005 => "Wait out the freshness cooldown window or review the new release diff before merging.",
        RuleId::Lrd006 => "Verify out-of-band with the upstream maintainers that the ownership or repository transfer was legitimate.",
        RuleId::Lrd007 => "Upgrade to a non-yanked release with intact cryptographic provenance attestations.",
        RuleId::Lrd008 => "Verify the exact package spelling and registry scope; remove any typosquat or non-ASCII lookalike dependency.",
        RuleId::Lrd009 => "Confirm the version downgrade is intentional and does not re-introduce a patched vulnerability.",
        RuleId::Lrd010 => "Review why a patch or minor update introduced a large wave of new transitive dependencies.",
        RuleId::Lrd011 => "Pin git dependencies to an immutable 40/64-char commit SHA and prefer tagged Go module versions over pseudo-versions.",
        RuleId::Lrd012 => "Ensure all remote artifacts carry cryptographic hashes and avoid wheel-to-sdist regressions that force build-time code execution.",
        RuleId::Lrd013 => "Remove the denied package or source; `LRD-013` denylist violations are unwaivable by policy.",
        RuleId::Lrd014 => "Renew or shorten non-compliant waivers in policy; for bulk imports exceeding typosquat screening budget, lower `--fail-on` explicitly after offline review.",
    };
    RuleReference {
        code: rule.code().to_string(),
        title: rule.title().to_string(),
        default_severity: rule.default_severity(),
        default_weight: rule.default_weight(),
        non_suppressible: matches!(rule, RuleId::Lrd013 | RuleId::Lrd014),
        description: rule.description().to_string(),
        remediation: remediation.to_string(),
    }
}

/// Filter options for [`build_explain_report`].
#[derive(Debug, Clone, Default)]
pub struct ExplainOptions {
    pub package_filter: Option<String>,
    pub rule_filter: Option<RuleId>,
    pub max_paths: usize,
}

/// Prefix-trie node merging simple root-to-target witness paths for deterministic ASCII rendering.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct WitnessTreeNode {
    #[serde(with = "arc_str_serde")]
    pub label: Arc<str>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_kind: Option<DepKind>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_arc_str_serde"
    )]
    pub marker: Option<Arc<str>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_arc_str_serde"
    )]
    pub peer_context: Option<Arc<str>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<WitnessTreeNode>,
}

/// One finding explained for a target package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainedFinding {
    pub rule_id: RuleId,
    pub severity: Severity,
    pub summary: String,
    pub evidence: Vec<String>,
    pub remediation: String,
}

/// Witness-tree explanation for one target package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetExplanation {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub score: u8,
    pub max_severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blast_radius: Option<BlastRadius>,
    pub witness_paths_found: usize,
    pub witness_truncated: bool,
    pub witness_trees: Vec<WitnessTreeNode>,
    pub findings: Vec<ExplainedFinding>,
}

/// Globally bounded deterministic explanation report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainReport {
    pub lockfile_path: String,
    pub ecosystem: Ecosystem,
    pub evaluated_at: String,
    pub max_paths_per_target: usize,
    pub total_matching_targets: usize,
    pub truncated_targets: usize,
    #[serde(default)]
    pub truncated_output: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_reference: Option<RuleReference>,
    pub targets: Vec<TargetExplanation>,
}

/// One reconstructed root-to-target simple path: `(node_idx, Option<incoming_edge_idx>)`.
type RawWitnessPath = Vec<(u32, Option<u32>)>;

#[derive(Clone)]
struct EdgeAnnotation {
    kind: DepKind,
    marker: Option<Arc<str>>,
    peer_context: Option<Arc<str>>,
}

/// Compact fixed-size parent-pointer arena entry (`16` bytes; zero heap allocation per path state).
#[derive(Clone, Copy)]
struct ArenaEntry {
    node_idx: u32,
    parent: Option<u32>,
    depth: u16,
    edge_idx: u32, // u32::MAX means root of reverse search (target node)
}

/// Build a globally bounded deterministic [`ExplainReport`] over `head` and `report`.
pub fn build_explain_report(
    head: &LockfileGraph,
    diff: &GraphDiff,
    report: &AuditReport,
    opts: &ExplainOptions,
) -> ExplainReport {
    let max_paths = if opts.max_paths == 0 {
        DEFAULT_MAX_PATHS
    } else {
        opts.max_paths.min(MAX_PATHS_PER_TARGET)
    };
    let rule_reference = opts.rule_filter.map(build_rule_reference);

    // Group active findings by `(package_name, package_version)` respecting filters.
    let mut findings_by_pkg: BTreeMap<(String, String), Vec<&Finding>> = BTreeMap::new();
    for f in report.findings.iter().filter(|f| !f.suppressed) {
        if let Some(ref want_pkg) = opts.package_filter {
            if !package_matches_filter(report.ecosystem, want_pkg, &f.package_name) {
                continue;
            }
        }
        if let Some(want_rule) = opts.rule_filter {
            if f.rule_id != want_rule {
                continue;
            }
        }
        findings_by_pkg
            .entry((f.package_name.clone(), f.package_version.clone()))
            .or_default()
            .push(f);
    }

    // If `--package` was explicitly requested and had no findings, still explain its graph paths
    // if the package exists in `head`.
    if let Some(ref want_pkg) = opts.package_filter {
        if findings_by_pkg.is_empty() && opts.rule_filter.is_none() {
            for node in head.nodes.values() {
                if !matches!(node.source, PackageSource::Workspace)
                    && package_matches_filter(report.ecosystem, want_pkg, &node.key.name)
                {
                    findings_by_pkg
                        .entry((node.key.name.clone(), node.key.version.clone()))
                        .or_default();
                }
            }
        }
    }

    let risk_by_pkg: HashMap<(&str, &str), (u8, Severity, Option<&BlastRadius>)> = report
        .package_risks
        .iter()
        .map(|p| {
            (
                (p.name.as_str(), p.version.as_str()),
                (p.score, p.max_severity, p.blast_radius.as_ref()),
            )
        })
        .collect();

    let mut ranked: Vec<(Severity, u8, String, String, Vec<&Finding>)> = findings_by_pkg
        .into_iter()
        .map(|((name, version), fs)| {
            let (score, max_sev) = risk_by_pkg
                .get(&(name.as_str(), version.as_str()))
                .map(|(s, sev, _)| (*s, *sev))
                .unwrap_or_else(|| {
                    let sev = fs
                        .iter()
                        .map(|f| f.severity)
                        .max()
                        .unwrap_or(Severity::Info);
                    let score = fs
                        .iter()
                        .fold(0u8, |acc, f| acc.saturating_add(f.weight))
                        .min(100);
                    (score, sev)
                });
            (max_sev, score, name, version, fs)
        })
        .collect();

    // Deterministic priority: (max_severity DESC, score DESC, name ASC, version ASC).
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });

    let total_matching_targets = ranked.len();
    let truncated_targets = total_matching_targets.saturating_sub(MAX_EXPLAIN_TARGETS);
    ranked.truncate(MAX_EXPLAIN_TARGETS);

    // Precompute graph indices once for all selected targets.
    let index = WitnessGraphIndex::new(head);
    let mut remaining_visits = MAX_TOTAL_WITNESS_VISITS;

    let mut targets = Vec::with_capacity(ranked.len());
    for (max_severity, score, name, version, fs) in ranked {
        let target_indices = index.find_nodes(&name, &version);
        let mut raw_paths: Vec<RawWitnessPath> = Vec::new();
        let mut truncated = false;

        for &t_idx in &target_indices {
            if raw_paths.len() >= max_paths {
                break;
            }
            let need = max_paths - raw_paths.len();
            let (found, trunc) = index.enumerate_simple_paths(t_idx, need, &mut remaining_visits);
            raw_paths.extend(found);
            truncated |= trunc;
        }

        let witness_paths_found = raw_paths.len();
        let witness_trees = index.merge_into_prefix_trees(&raw_paths);
        let blast_radius = risk_by_pkg
            .get(&(name.as_str(), version.as_str()))
            .and_then(|(_, _, br)| (*br).cloned())
            .or_else(|| {
                diff.blast_radii
                    .iter()
                    .find(|(k, _)| k.name == name && k.version == version)
                    .map(|(_, br)| br.clone())
            });

        let explained_findings = fs
            .into_iter()
            .map(|f| ExplainedFinding {
                rule_id: f.rule_id,
                severity: f.severity,
                summary: f.summary.clone(),
                evidence: f.evidence.clone(),
                remediation: build_rule_reference(f.rule_id).remediation,
            })
            .collect();

        targets.push(TargetExplanation {
            ecosystem: report.ecosystem,
            name,
            version,
            score,
            max_severity,
            blast_radius,
            witness_paths_found,
            witness_truncated: truncated,
            witness_trees,
            findings: explained_findings,
        });
    }

    ExplainReport {
        lockfile_path: report.lockfile_path.clone(),
        ecosystem: report.ecosystem,
        evaluated_at: report.evaluated_at.clone(),
        max_paths_per_target: max_paths,
        total_matching_targets,
        truncated_targets,
        truncated_output: false,
        rule_reference,
        targets,
    }
}

/// Render an [`ExplainReport`] as deterministic, ANSI/bidi-sanitized ASCII witness trees,
/// enforcing [`MAX_EXPLAIN_RENDER_BYTES`] continuously during formatting.
pub fn render_explain_terminal(report: &ExplainReport) -> String {
    let mut out = String::new();
    let mut truncated_output = false;

    let push_line = |line: &str, buf: &mut String, trunc: &mut bool| -> bool {
        if *trunc {
            return false;
        }
        // Leave headroom for the explicit truncation notice.
        let cap = MAX_EXPLAIN_RENDER_BYTES.saturating_sub(128);
        if buf.len().saturating_add(line.len()).saturating_add(1) > cap {
            *trunc = true;
            return false;
        }
        buf.push_str(line);
        buf.push('\n');
        true
    };

    let header = format!(
        "lockfile-risk-diff explain | {} ({}) | Targets: {}/{}",
        sanitize_terminal_text(&report.lockfile_path),
        report.ecosystem.display_name(),
        report.targets.len(),
        report.total_matching_targets,
    );
    let _ = push_line(&header, &mut out, &mut truncated_output);

    if let Some(ref rref) = report.rule_reference {
        let _ = push_line(
            &format!(
                "\nRule {} — {} [default: {}]",
                rref.code,
                rref.title,
                rref.default_severity.upper_str()
            ),
            &mut out,
            &mut truncated_output,
        );
        let _ = push_line(
            &format!("  description: {}", rref.description),
            &mut out,
            &mut truncated_output,
        );
        let _ = push_line(
            &format!("  remediation: {}", rref.remediation),
            &mut out,
            &mut truncated_output,
        );
    }

    if report.truncated_targets > 0 {
        let _ = push_line(
            &format!(
                "Notice: showing top {} targets by risk ({} additional matching target(s) truncated by global cap of {}).",
                report.targets.len(),
                report.truncated_targets,
                MAX_EXPLAIN_TARGETS
            ),
            &mut out,
            &mut truncated_output,
        );
    }

    if report.targets.is_empty() {
        let _ = push_line(
            "No matching packages or active findings to explain.",
            &mut out,
            &mut truncated_output,
        );
    }

    for target in &report.targets {
        if truncated_output {
            break;
        }
        let target_hdr = format!(
            "\nPackage {}@{} [{} | score {}/100]",
            sanitize_terminal_text(&target.name),
            sanitize_terminal_text(&target.version),
            target.max_severity.upper_str(),
            target.score
        );
        if !push_line(&target_hdr, &mut out, &mut truncated_output) {
            break;
        }
        if let Some(ref br) = target.blast_radius {
            let cap_note = if br.truncated { " [capped]" } else { "" };
            let _ = push_line(
                &format!(
                    "  blast: {}/100{}, roots={}, dependents={}, subtree={}, min_depth={}",
                    br.blast_score,
                    cap_note,
                    br.affected_roots,
                    br.dependent_packages,
                    br.reachable_subtree,
                    br.min_depth
                ),
                &mut out,
                &mut truncated_output,
            );
        }

        if !target.findings.is_empty() {
            let _ = push_line("  findings:", &mut out, &mut truncated_output);
            for f in &target.findings {
                if !push_line(
                    &format!(
                        "    - [{}] {} — {}",
                        f.severity.upper_str(),
                        f.rule_id.code(),
                        sanitize_terminal_text(&f.summary)
                    ),
                    &mut out,
                    &mut truncated_output,
                ) {
                    break;
                }
                for ev in &f.evidence {
                    if !push_line(
                        &format!("      evidence: {}", sanitize_terminal_text(ev)),
                        &mut out,
                        &mut truncated_output,
                    ) {
                        break;
                    }
                }
                let _ = push_line(
                    &format!(
                        "      remediation: {}",
                        sanitize_terminal_text(&f.remediation)
                    ),
                    &mut out,
                    &mut truncated_output,
                );
            }
        }

        if target.witness_trees.is_empty() {
            let _ = push_line(
                "  witness tree: (no root introduction path found in head lockfile)",
                &mut out,
                &mut truncated_output,
            );
        } else {
            let trunc_note = if target.witness_truncated {
                " [truncated]"
            } else {
                ""
            };
            let _ = push_line(
                &format!(
                    "  witness tree ({} simple path(s){}):",
                    target.witness_paths_found, trunc_note
                ),
                &mut out,
                &mut truncated_output,
            );
            for root in &target.witness_trees {
                if truncated_output {
                    break;
                }
                let _ = push_line(
                    &format!("    {}", sanitize_terminal_text(&root.label)),
                    &mut out,
                    &mut truncated_output,
                );
                render_tree_children(&root.children, "    ", &mut out, &mut truncated_output);
            }
        }
    }

    if truncated_output {
        let _ = writeln!(
            out,
            "\n[explain output truncated at {} byte limit]",
            MAX_EXPLAIN_RENDER_BYTES
        );
    }

    out
}

/// Render a standalone [`RuleReference`] for terminal display.
pub fn render_rule_reference_terminal(rref: &RuleReference) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{} — {}", rref.code, rref.title);
    let _ = writeln!(
        out,
        "Default severity: {} (weight {})",
        rref.default_severity.upper_str(),
        rref.default_weight
    );
    let _ = writeln!(
        out,
        "Non-suppressible: {}",
        if rref.non_suppressible { "yes" } else { "no" }
    );
    let _ = writeln!(out, "Description: {}", rref.description);
    let _ = writeln!(out, "Remediation: {}", rref.remediation);
    out
}

struct BoundedJsonWriter {
    buf: Vec<u8>,
    cap: usize,
    exceeded: bool,
}

impl BoundedJsonWriter {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap.min(64 * 1024)),
            cap,
            exceeded: false,
        }
    }
}

impl std::io::Write for BoundedJsonWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.cap {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "explain JSON byte cap exceeded",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize one JSON value pretty-printed and indented by `indent` spaces per line, stopping
/// immediately without allocating past `cap` bytes. Returns `Ok(Some(text))` when it fits,
/// `Ok(None)` when `cap` was exceeded, or `Err(msg)` on serialization error.
fn serialize_pretty_indented_bounded<T: Serialize>(
    val: &T,
    indent: usize,
    cap: usize,
) -> Result<Option<String>, String> {
    let mut w = BoundedJsonWriter::new(cap);
    if let Err(e) = serde_json::to_writer_pretty(&mut w, val) {
        if w.exceeded {
            return Ok(None);
        }
        return Err(e.to_string());
    }
    let raw = String::from_utf8(w.buf).map_err(|e| e.to_string())?;
    let line_count = raw.bytes().filter(|&b| b == b'\n').count() + 1;
    let indented_len = raw.len().saturating_add(line_count.saturating_mul(indent));
    if indented_len > cap {
        return Ok(None);
    }
    let pad = " ".repeat(indent);
    let mut out = String::with_capacity(indented_len);
    for (idx, line) in raw.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&pad);
        out.push_str(line);
    }
    Ok(Some(out))
}

#[derive(Serialize)]
struct ExplainHeader<'a> {
    lockfile_path: &'a str,
    ecosystem: Ecosystem,
    evaluated_at: &'a str,
    max_paths_per_target: usize,
    total_matching_targets: usize,
    truncated_targets: usize,
    truncated_output: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_reference: Option<&'a RuleReference>,
}

fn assemble_explain_json_envelope(
    report: &ExplainReport,
    truncated_targets: usize,
    truncated_output: bool,
    accepted_targets: &[String],
) -> Result<String, String> {
    let header = ExplainHeader {
        lockfile_path: &report.lockfile_path,
        ecosystem: report.ecosystem,
        evaluated_at: &report.evaluated_at,
        max_paths_per_target: report.max_paths_per_target,
        total_matching_targets: report.total_matching_targets,
        truncated_targets,
        truncated_output,
        rule_reference: report.rule_reference.as_ref(),
    };
    let mut w = BoundedJsonWriter::new(MAX_EXPLAIN_RENDER_BYTES);
    if let Err(e) = serde_json::to_writer_pretty(&mut w, &header) {
        if w.exceeded {
            // Even the header alone exceeded the cap (e.g. a hostile multi-MiB lockfile_path).
            let compact = serde_json::json!({
                "lockfile_path": "(truncated)",
                "ecosystem": report.ecosystem,
                "evaluated_at": report.evaluated_at,
                "max_paths_per_target": report.max_paths_per_target,
                "total_matching_targets": report.total_matching_targets,
                "truncated_targets": report.total_matching_targets,
                "truncated_output": true,
                "targets": [],
            });
            return serde_json::to_string_pretty(&compact).map_err(|err| err.to_string());
        }
        return Err(e.to_string());
    }
    let mut out = String::from_utf8(w.buf).map_err(|e| e.to_string())?;
    // Replace trailing `\n}` with `,\n  "targets": [...]\n}`.
    if let Some(prefix) = out.strip_suffix("\n}") {
        let mut assembled = String::with_capacity(
            prefix.len() + 32 + accepted_targets.iter().map(|s| s.len() + 2).sum::<usize>(),
        );
        assembled.push_str(prefix);
        if accepted_targets.is_empty() {
            assembled.push_str(",\n  \"targets\": []\n}");
        } else {
            assembled.push_str(",\n  \"targets\": [\n");
            for (idx, chunk) in accepted_targets.iter().enumerate() {
                if idx > 0 {
                    assembled.push_str(",\n");
                }
                assembled.push_str(chunk);
            }
            assembled.push_str("\n  ]\n}");
        }
        out = assembled;
    }
    Ok(out)
}

/// Render an [`ExplainReport`] as JSON while strictly and incrementally enforcing
/// [`MAX_EXPLAIN_RENDER_BYTES`] during serialization (never serializing an unbounded report
/// and never cloning `ExplainReport`). Trailing targets beyond the cap are dropped with
/// `truncated_output = true` so output is always valid JSON within the byte bound.
pub fn render_explain_json(report: &ExplainReport) -> Result<String, String> {
    let base_envelope = assemble_explain_json_envelope(
        report,
        report.truncated_targets,
        report.truncated_output,
        &[],
    )?;
    // Reserve headroom for `"targets": [\n...\n  ]` and potential extra digits in `truncated_targets`.
    let envelope_overhead = base_envelope.len().saturating_add(64);
    if envelope_overhead >= MAX_EXPLAIN_RENDER_BYTES {
        return assemble_explain_json_envelope(
            report,
            report
                .truncated_targets
                .saturating_add(report.targets.len()),
            true,
            &[],
        );
    }

    let mut used = envelope_overhead;
    let mut accepted: Vec<String> = Vec::with_capacity(report.targets.len());
    let mut truncated_output = report.truncated_output;
    let mut extra_dropped = 0usize;

    for (idx, target) in report.targets.iter().enumerate() {
        let sep_cost = if accepted.is_empty() { 0 } else { 2 }; // ",\n"
        let remaining = MAX_EXPLAIN_RENDER_BYTES
            .saturating_sub(used)
            .saturating_sub(sep_cost);
        if remaining < 4 {
            truncated_output = true;
            extra_dropped = report.targets.len() - idx;
            break;
        }
        match serialize_pretty_indented_bounded(target, 4, remaining)? {
            Some(chunk) => {
                used = used.saturating_add(sep_cost).saturating_add(chunk.len());
                accepted.push(chunk);
            }
            None => {
                truncated_output = true;
                extra_dropped = report.targets.len() - idx;
                break;
            }
        }
    }

    let mut total_truncated = report.truncated_targets.saturating_add(extra_dropped);
    let mut rendered =
        assemble_explain_json_envelope(report, total_truncated, truncated_output, &accepted)?;
    while rendered.len() > MAX_EXPLAIN_RENDER_BYTES && !accepted.is_empty() {
        accepted.pop();
        total_truncated = total_truncated.saturating_add(1);
        truncated_output = true;
        rendered =
            assemble_explain_json_envelope(report, total_truncated, truncated_output, &accepted)?;
    }
    Ok(rendered)
}

fn render_tree_children(
    children: &[WitnessTreeNode],
    prefix: &str,
    out: &mut String,
    truncated: &mut bool,
) {
    let cap = MAX_EXPLAIN_RENDER_BYTES.saturating_sub(128);
    for (idx, child) in children.iter().enumerate() {
        if *truncated {
            return;
        }
        let is_last = idx + 1 == children.len();
        let branch = if is_last { "`-- " } else { "|-- " };
        let mut meta = Vec::new();
        if let Some(kind) = child.edge_kind {
            if kind != DepKind::Normal {
                meta.push(dep_kind_label(kind).to_string());
            }
        }
        if let Some(ref m) = child.marker {
            meta.push(format!("marker: {}", sanitize_terminal_text(m)));
        }
        if let Some(ref p) = child.peer_context {
            meta.push(format!("peer: {}", sanitize_terminal_text(p)));
        }
        let suffix = if meta.is_empty() {
            String::new()
        } else {
            format!(" [{}]", meta.join("; "))
        };
        let line = format!(
            "{prefix}{branch}{}{suffix}",
            sanitize_terminal_text(&child.label)
        );
        if out.len().saturating_add(line.len()).saturating_add(1) > cap {
            *truncated = true;
            return;
        }
        out.push_str(&line);
        out.push('\n');

        let child_prefix = if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}|   ")
        };
        render_tree_children(&child.children, &child_prefix, out, truncated);
    }
}

fn dep_kind_label(kind: DepKind) -> &'static str {
    match kind {
        DepKind::Normal => "normal",
        DepKind::Dev => "dev",
        DepKind::Build => "build",
        DepKind::Optional => "optional",
        DepKind::Peer => "peer",
    }
}

fn package_matches_filter(eco: Ecosystem, filter: &str, name: &str) -> bool {
    let f = filter.trim();
    match eco.registry_family() {
        crate::model::RegistryFamily::Pypi => {
            crate::model::normalize_pep503(f) == crate::model::normalize_pep503(name)
        }
        _ => f == name,
    }
}

struct WitnessGraphIndex<'g> {
    keys: Vec<&'g NodeKey>,
    labels: Vec<Arc<str>>,
    is_root: Vec<bool>,
    dist_from_root: Vec<u32>,
    edges: Vec<EdgeAnnotation>,
    /// For each reachable node `v`, incoming reachable `(parent_u, edge_annotation_idx)` sorted by
    /// `(dist_from_root[u], keys[u])` so shortest lexicographically smallest paths come first.
    rev_adj: Vec<Vec<(u32, u32)>>,
}

const MAX_WITNESS_LABEL_CHARS: usize = 256;

fn cap_witness_label(s: &str) -> Arc<str> {
    if s.len() <= MAX_WITNESS_LABEL_CHARS {
        return Arc::from(s);
    }
    let mut end = s.len();
    for (count, (idx, _)) in s.char_indices().enumerate() {
        if count == MAX_WITNESS_LABEL_CHARS {
            end = idx;
            break;
        }
    }
    if end == s.len() {
        Arc::from(s)
    } else {
        let mut truncated = String::with_capacity(end + 3);
        truncated.push_str(&s[..end]);
        truncated.push('…');
        Arc::from(truncated)
    }
}

impl<'g> WitnessGraphIndex<'g> {
    fn new(graph: &'g LockfileGraph) -> Self {
        let keys: Vec<&'g NodeKey> = graph.nodes.keys().collect();
        let n = keys.len();
        let key_to_idx: HashMap<&'g NodeKey, u32> = keys
            .iter()
            .enumerate()
            .map(|(i, &k)| (k, i as u32))
            .collect();

        let explicit_roots: HashSet<&'g NodeKey> = graph
            .roots
            .iter()
            .filter_map(|r| graph.nodes.get_key_value(r).map(|(k, _)| k))
            .collect();
        let has_explicit_roots = !explicit_roots.is_empty();

        let mut is_root = vec![false; n];
        let mut labels = Vec::with_capacity(n);
        let mut fwd_adj: Vec<Vec<u32>> = vec![Vec::new(); n];
        let mut rev_adj: Vec<Vec<(u32, u32)>> = vec![Vec::new(); n];
        let mut edges: Vec<EdgeAnnotation> = Vec::new();

        for (i, &key) in keys.iter().enumerate() {
            let node = &graph.nodes[key];
            let root = if has_explicit_roots {
                explicit_roots.contains(key)
            } else {
                node.direct
            };
            is_root[i] = root;
            labels.push(if root && has_explicit_roots {
                cap_witness_label(&node.raw_name)
            } else {
                cap_witness_label(&key.display_id())
            });

            let mut seen_target: HashSet<(u32, DepKind, Option<&str>, Option<&str>)> =
                HashSet::new();
            for e in &node.dependencies {
                let Some(ref tk) = e.target_key else {
                    continue;
                };
                let Some(&ti) = key_to_idx.get(tk.as_ref()) else {
                    continue;
                };
                let peer_arc = e.target_instance.as_ref().or(e.owner_instance.as_ref());
                let peer_str = peer_arc.map(Arc::as_ref);
                if seen_target.insert((ti, e.kind, e.marker.as_deref(), peer_str)) {
                    let edge_idx = edges.len() as u32;
                    edges.push(EdgeAnnotation {
                        kind: e.kind,
                        marker: e.marker.as_ref().map(Arc::clone),
                        peer_context: peer_arc.map(Arc::clone),
                    });
                    fwd_adj[i].push(ti);
                    rev_adj[ti as usize].push((i as u32, edge_idx));
                }
            }
        }

        // Single forward BFS from roots to compute `dist_from_root` (`O(V + E)`).
        let mut dist_from_root = vec![u32::MAX; n];
        let mut q = VecDeque::new();
        for (i, &root) in is_root.iter().enumerate() {
            if root {
                dist_from_root[i] = 0;
                q.push_back(i as u32);
            }
        }
        while let Some(u) = q.pop_front() {
            let next_d = dist_from_root[u as usize].saturating_add(1);
            for &v in &fwd_adj[u as usize] {
                if dist_from_root[v as usize] == u32::MAX {
                    dist_from_root[v as usize] = next_d;
                    q.push_back(v);
                }
            }
        }

        // Prune unreachable nodes & unreachable parents up front before sorting so reverse search
        // never scans dead subgraphs, then sort deterministically by `(dist_from_root, key)`.
        for (i, parents) in rev_adj.iter_mut().enumerate() {
            if dist_from_root[i] == u32::MAX {
                parents.clear();
                parents.shrink_to_fit();
                continue;
            }
            parents.retain(|&(p, _)| dist_from_root[p as usize] != u32::MAX);
            parents.sort_by(|a, b| {
                dist_from_root[a.0 as usize]
                    .cmp(&dist_from_root[b.0 as usize])
                    .then_with(|| keys[a.0 as usize].cmp(keys[b.0 as usize]))
                    .then_with(|| a.1.cmp(&b.1))
            });
        }

        Self {
            keys,
            labels,
            is_root,
            dist_from_root,
            edges,
            rev_adj,
        }
    }

    fn find_nodes(&self, name: &str, version: &str) -> Vec<u32> {
        self.keys
            .iter()
            .enumerate()
            .filter(|(_, k)| k.name == name && (version.is_empty() || k.version == version))
            .map(|(i, _)| i as u32)
            .collect()
    }

    /// Enumerate up to `max_paths` simple (cycle-free) paths from any root to `target_idx` over
    /// a fixed-cap parent-pointer arena (`NO Vec<Vec<NodeKey>>` queue blowup).
    ///
    /// Returns `(paths_root_to_target, truncated)` where each hop is `(node_idx, Option<edge_idx>)`.
    fn enumerate_simple_paths(
        &self,
        target_idx: u32,
        max_paths: usize,
        remaining_visits: &mut usize,
    ) -> (Vec<RawWitnessPath>, bool) {
        if max_paths == 0 || self.dist_from_root[target_idx as usize] == u32::MAX {
            return (Vec::new(), false);
        }

        let mut arena: Vec<ArenaEntry> = Vec::with_capacity(256);
        let mut stack: Vec<u32> = Vec::with_capacity(256);
        arena.push(ArenaEntry {
            node_idx: target_idx,
            parent: None,
            depth: 0,
            edge_idx: u32::MAX,
        });
        stack.push(0);

        let mut paths: Vec<RawWitnessPath> = Vec::new();
        let mut truncated = false;

        while let Some(ai) = stack.pop() {
            if paths.len() >= max_paths {
                break;
            }
            if *remaining_visits == 0 {
                truncated = true;
                break;
            }
            *remaining_visits -= 1;

            let entry = arena[ai as usize];
            if self.is_root[entry.node_idx as usize] {
                // Reconstruct root-to-target simple path from parent pointers in the arena.
                let mut hops: Vec<(u32, Option<u32>)> =
                    Vec::with_capacity(usize::from(entry.depth) + 1);
                let mut cur = Some(ai);
                let mut prev_edge: Option<u32> = None;
                while let Some(ci) = cur {
                    let e = arena[ci as usize];
                    hops.push((e.node_idx, prev_edge));
                    prev_edge = if e.edge_idx == u32::MAX {
                        None
                    } else {
                        Some(e.edge_idx)
                    };
                    cur = e.parent;
                }
                paths.push(hops);
                continue;
            }

            if usize::from(entry.depth) >= MAX_WITNESS_DEPTH {
                truncated = true;
                continue;
            }

            let parents = &self.rev_adj[entry.node_idx as usize];
            let arena_room = MAX_WITNESS_ARENA_ENTRIES.saturating_sub(arena.len());
            let take_count = parents.len().min(arena_room).min(*remaining_visits);
            if take_count < parents.len() {
                truncated = true;
            }
            if take_count == 0 {
                if *remaining_visits == 0 || arena.len() >= MAX_WITNESS_ARENA_ENTRIES {
                    break;
                }
                continue;
            }
            // Push highest-priority parents in reverse order so LIFO pops shortest +
            // lexicographically smallest first, charging every parent examined to the budget.
            for &(p_node, edge_idx) in parents[..take_count].iter().rev() {
                if *remaining_visits == 0 {
                    truncated = true;
                    break;
                }
                *remaining_visits -= 1;
                // Simple-path cycle check: walk ancestor pointers in arena (<= MAX_WITNESS_DEPTH).
                let mut repeated = false;
                let mut anc = Some(ai);
                while let Some(ci) = anc {
                    if arena[ci as usize].node_idx == p_node {
                        repeated = true;
                        break;
                    }
                    anc = arena[ci as usize].parent;
                }
                if repeated {
                    continue;
                }
                if arena.len() >= MAX_WITNESS_ARENA_ENTRIES {
                    truncated = true;
                    break;
                }
                let next_idx = arena.len() as u32;
                arena.push(ArenaEntry {
                    node_idx: p_node,
                    parent: Some(ai),
                    depth: entry.depth + 1,
                    edge_idx,
                });
                stack.push(next_idx);
            }
        }

        // If the stack still has unexplored reachable paths when we hit `max_paths`, mark
        // `truncated = false` (we satisfied `max_paths`) — only cap/budget exhaustion marks truncated.
        (paths, truncated)
    }

    fn merge_into_prefix_trees(&self, paths: &[RawWitnessPath]) -> Vec<WitnessTreeNode> {
        let mut roots: Vec<WitnessTreeNode> = Vec::new();
        for path in paths {
            if path.is_empty() {
                continue;
            }
            let (root_idx, _) = path[0];
            let root_label = Arc::clone(&self.labels[root_idx as usize]);
            let root_pos = match roots.iter().position(|n| n.label == root_label) {
                Some(pos) => pos,
                None => {
                    roots.push(WitnessTreeNode {
                        label: root_label,
                        edge_kind: None,
                        marker: None,
                        peer_context: None,
                        children: Vec::new(),
                    });
                    roots.len() - 1
                }
            };
            let mut cur = &mut roots[root_pos];
            for &(node_idx, edge_opt) in &path[1..] {
                let label = Arc::clone(&self.labels[node_idx as usize]);
                let (edge_kind, marker, peer_context) = match edge_opt {
                    Some(ei) => {
                        let ea = &self.edges[ei as usize];
                        (
                            Some(ea.kind),
                            ea.marker.as_ref().map(Arc::clone),
                            ea.peer_context.as_ref().map(Arc::clone),
                        )
                    }
                    None => (None, None, None),
                };
                let next_pos = match cur.children.iter().position(|c| {
                    c.label == label
                        && c.edge_kind == edge_kind
                        && c.marker == marker
                        && c.peer_context == peer_context
                }) {
                    Some(pos) => pos,
                    None => {
                        cur.children.push(WitnessTreeNode {
                            label,
                            edge_kind,
                            marker,
                            peer_context,
                            children: Vec::new(),
                        });
                        cur.children.len() - 1
                    }
                };
                cur = &mut cur.children[next_pos];
            }
        }
        sort_witness_tree(&mut roots);
        roots
    }
}

fn sort_witness_tree(nodes: &mut [WitnessTreeNode]) {
    nodes.sort_by(|a, b| {
        a.label
            .cmp(&b.label)
            .then_with(|| a.edge_kind.cmp(&b.edge_kind))
            .then_with(|| a.marker.cmp(&b.marker))
            .then_with(|| a.peer_context.cmp(&b.peer_context))
    });
    for n in nodes {
        sort_witness_tree(&mut n.children);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_with_graphs_and_provider;
    use crate::rules::AuditOptions;
    use crate::transparency::OfflineProvider;

    #[test]
    fn standalone_rule_catalog_covers_all_14_rules() {
        assert_eq!(RuleId::ALL.len(), 14);
        for rule in RuleId::ALL {
            let rref = build_rule_reference(rule);
            assert_eq!(rref.code, rule.code());
            assert!(!rref.title.is_empty());
            assert!(!rref.description.is_empty());
            assert!(!rref.remediation.is_empty());
            assert_eq!(
                rref.non_suppressible,
                matches!(rule, RuleId::Lrd013 | RuleId::Lrd014)
            );
            let txt = render_rule_reference_terminal(&rref);
            assert!(txt.contains(rule.code()));
        }
    }

    #[test]
    fn multi_root_diamond_merges_tree_and_excludes_cycles() {
        let base = "version = 4\n\n[[package]]\nname = \"app-a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"app-b\"\nversion = \"0.1.0\"\n";
        let head = r#"version = 4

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
dependencies = ["target", "mid-2"]

[[package]]
name = "mid-2"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"
dependencies = ["target", "mid-1"]

[[package]]
name = "target"
version = "1.0.0"
source = "git+https://evil.example/target.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
dependencies = ["mid-1"]
"#;
        let opts = AuditOptions::new("Cargo.lock", 1_798_632_000);
        let (report, _base_g, head_g, diff) = audit_with_graphs_and_provider(
            Ecosystem::Cargo,
            base,
            head,
            None,
            None,
            &opts,
            &OfflineProvider,
            None,
        )
        .unwrap();
        let explained = build_explain_report(
            &head_g,
            &diff,
            &report,
            &ExplainOptions {
                package_filter: Some("target".to_string()),
                rule_filter: None,
                max_paths: 8,
            },
        );
        assert_eq!(explained.targets.len(), 1);
        let t = &explained.targets[0];
        assert!(
            t.witness_paths_found >= 3,
            "paths: {}",
            t.witness_paths_found
        );
        assert_eq!(t.witness_trees.len(), 2, "two roots app-a and app-b");

        let term = render_explain_terminal(&explained);
        assert!(term.contains("app-a"), "{term}");
        assert!(term.contains("app-b"), "{term}");
        assert!(term.contains("|-- ") || term.contains("`-- "), "{term}");
        assert!(render_explain_json(&explained).is_ok());
    }

    #[test]
    fn renders_uv_markers_and_pnpm_peer_contexts_and_sanitizes_ansi_bidi() {
        let uv_base = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n";
        let uv_head = r#"version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "evil", marker = "sys_platform == 'linux'" }]

[[package]]
name = "evil"
version = "1.0.0"
source = { url = "https://evil.example/evil-1.0.0.tar.gz" }
"#;
        let opts = AuditOptions::new("uv.lock", 1_798_632_000);
        let (rep, _, head_g, diff) = audit_with_graphs_and_provider(
            Ecosystem::Uv,
            uv_base,
            uv_head,
            None,
            None,
            &opts,
            &OfflineProvider,
            None,
        )
        .unwrap();
        let ex = build_explain_report(&head_g, &diff, &rep, &ExplainOptions::default());
        let term = render_explain_terminal(&ex);
        assert!(term.contains("marker: sys_platform == 'linux'"), "{term}");

        // Hostile ANSI + bidi sequences in package/summary text must be stripped.
        let mut hostile = ex.clone();
        hostile.lockfile_path = "bad\x1b[31m\u{202E}lock".to_string();
        hostile.targets[0].name = "pkg\x1b[2J\u{2066}evil".to_string();
        let clean = render_explain_terminal(&hostile);
        assert!(
            !clean.contains('\x1b') && !clean.contains('\u{202E}') && !clean.contains('\u{2066}')
        );
    }

    #[test]
    fn enforces_max_explain_targets_and_render_byte_cap() {
        let base = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";
        let mut head = String::from(
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n",
        );
        for i in 0..80 {
            head.push_str(&format!(" \"evil-{i:03}\",\n"));
        }
        head.push_str("]\n");
        for i in 0..80 {
            head.push_str(&format!(
                "\n[[package]]\nname = \"evil-{i:03}\"\nversion = \"1.0.0\"\nsource = \"git+https://evil.example/p{i}.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
            ));
        }
        let opts = AuditOptions::new("Cargo.lock", 1_798_632_000);
        let (rep, _, head_g, diff) = audit_with_graphs_and_provider(
            Ecosystem::Cargo,
            base,
            &head,
            None,
            None,
            &opts,
            &OfflineProvider,
            None,
        )
        .unwrap();
        let ex = build_explain_report(&head_g, &diff, &rep, &ExplainOptions::default());
        assert_eq!(ex.total_matching_targets, 80);
        assert_eq!(ex.targets.len(), MAX_EXPLAIN_TARGETS);
        assert_eq!(ex.truncated_targets, 16);
        let term = render_explain_terminal(&ex);
        assert!(
            term.contains("16 additional matching target(s) truncated"),
            "{term}"
        );
        assert!(term.len() <= MAX_EXPLAIN_RENDER_BYTES);

        // Verify continuous render-byte truncation on an oversized synthetic ExplainReport.
        let mut huge = ex.clone();
        let big_ev = "A".repeat(120_000);
        for t in &mut huge.targets {
            for f in &mut t.findings {
                f.evidence.push(big_ev.clone());
            }
        }
        let term_huge = render_explain_terminal(&huge);
        assert!(
            term_huge.len() <= MAX_EXPLAIN_RENDER_BYTES,
            "terminal len {}",
            term_huge.len()
        );
        assert!(term_huge.contains("explain output truncated"));

        let json_huge = render_explain_json(&huge).unwrap();
        assert!(
            json_huge.len() <= MAX_EXPLAIN_RENDER_BYTES,
            "json len {}",
            json_huge.len()
        );
        let parsed: serde_json::Value = serde_json::from_str(&json_huge).unwrap();
        assert_eq!(parsed["truncated_output"], true);
    }
}
