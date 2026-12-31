pub mod cyclonedx;
pub mod html;
pub mod json;
pub mod markdown;
pub mod purl;
pub mod sarif;
pub mod spdx;
pub mod terminal;

use crate::model::{AuditReport, Ecosystem, GoSelectionChange, Severity};
use std::collections::BTreeMap;

/// Human-readable reports list at most this many go.mod requirement changes per lockfile;
/// the JSON report carries all of them.
pub const MAX_LISTED_REQUIREMENT_CHANGES: usize = 25;

/// Plain-text description of a go.mod requirement change (without the module path), for the
/// human-readable reports. The result holds untrusted versions: renderers escape it.
pub fn describe_requirement_change(c: &GoSelectionChange) -> String {
    let kind = |direct: bool| if direct { "direct" } else { "indirect" };
    match (&c.old, &c.new) {
        (Some(o), Some(n)) if o.version == n.version => {
            format!("{}, {} to {}", n.version, kind(o.direct), kind(n.direct))
        }
        (Some(o), Some(n)) => format!(
            "{} ({}) to {} ({})",
            o.version,
            kind(o.direct),
            n.version,
            kind(n.direct)
        ),
        (None, Some(n)) => format!("newly required at {} ({})", n.version, kind(n.direct)),
        (Some(o), None) => format!("no longer required (was {}, {})", o.version, kind(o.direct)),
        (None, None) => "unchanged".to_string(),
    }
}

/// The listed requirement changes of `report` and how many more are left out.
pub fn listed_requirement_changes(report: &AuditReport) -> (&[GoSelectionChange], usize) {
    let all = &report.go_requirement_changes;
    let shown = all.len().min(MAX_LISTED_REQUIREMENT_CHANGES);
    (&all[..shown], all.len() - shown)
}

/// Pull-request score across several lockfile reports, using the same documented formula as
/// a single report: `min(100, max package score + 10 * other packages with a High or
/// Critical finding)`.
///
/// Package risks are pooled across reports; the same `(ecosystem, name, version)` appearing
/// in several lockfiles counts once, with its highest score and severity. For one report the
/// result equals that report's `overall_score`.
pub fn aggregate_pr_score(reports: &[AuditReport]) -> u8 {
    let mut pooled: BTreeMap<(Ecosystem, &str, &str), (u8, Severity)> = BTreeMap::new();
    for risk in reports.iter().flat_map(|r| r.package_risks.iter()) {
        let entry = pooled
            .entry((risk.ecosystem, risk.name.as_str(), risk.version.as_str()))
            .or_insert((0, risk.max_severity));
        entry.0 = entry.0.max(risk.score.min(100));
        entry.1 = entry.1.max(risk.max_severity);
    }
    let mut scored: Vec<(u8, Severity)> = pooled.into_values().collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let Some(&(max_score, _)) = scored.first() else {
        return 0;
    };
    let others_high = scored
        .iter()
        .skip(1)
        .filter(|(_, sev)| *sev >= Severity::High)
        .count()
        .min(10) as u8;
    max_score.saturating_add(others_high * 10).min(100)
}

#[cfg(test)]
mod tests {
    use super::test_support::{finding, report, risk};
    use super::*;
    use crate::model::Severity;

    #[test]
    fn aggregate_score_counts_high_packages_across_lockfiles() {
        let a = report(
            "a/pnpm-lock.yaml",
            vec![finding("left-pad", Severity::High, "s")],
            vec![risk("left-pad", 40, Severity::High)],
            40,
            Vec::new(),
        );
        let b = report(
            "b/pnpm-lock.yaml",
            vec![finding("right-pad", Severity::High, "s")],
            vec![
                risk("right-pad", 40, Severity::High),
                risk("tiny", 5, Severity::Low),
            ],
            40,
            Vec::new(),
        );
        // Documented formula: max package score + 10 per other High/Critical package.
        assert_eq!(aggregate_pr_score(&[a.clone(), b.clone()]), 50);
        assert_eq!(aggregate_pr_score(std::slice::from_ref(&a)), 40);
        assert_eq!(aggregate_pr_score(&[]), 0);
        // The same package in two lockfiles counts once.
        assert_eq!(aggregate_pr_score(&[a.clone(), a.clone()]), 40);
        // Capped at 100.
        let many: Vec<_> = (0..12)
            .map(|i| {
                report(
                    "x",
                    Vec::new(),
                    vec![risk(&format!("p{i}"), 60, Severity::Critical)],
                    60,
                    Vec::new(),
                )
            })
            .collect();
        assert_eq!(aggregate_pr_score(&many), 100);
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::model::{
        AuditReport, DiffSummary, Ecosystem, Finding, PackageRisk, RuleId, Severity,
        TransparencyMode, TransparencyReport, Verdict,
    };

    pub(crate) fn finding(name: &str, severity: Severity, summary: &str) -> Finding {
        Finding {
            rule_id: RuleId::Lrd002,
            severity,
            weight: 40,
            ecosystem: Ecosystem::Pnpm,
            package_name: name.to_string(),
            package_version: "1.0.0".to_string(),
            summary: summary.to_string(),
            evidence: Vec::new(),
            intro_path: Vec::new(),
            intro_path_lines: Vec::new(),
            line: None,
            lockfile_path: None,
            suppressed: false,
            suppression_reason: None,
            non_suppressible: false,
        }
    }

    /// A Go report listing `extra + 1` requirement changes; the first one has a hostile module
    /// path and version (markup, terminal escapes, bidi controls, a link).
    pub(crate) fn go_report_with_requirement_changes(extra: usize) -> AuditReport {
        use crate::model::{GoRequirement, GoSelectionChange};
        let mut r = report("go.sum", Vec::new(), Vec::new(), 0, Vec::new());
        r.ecosystem = Ecosystem::GoSum;
        let req = |version: &str, direct: bool| {
            Some(GoRequirement {
                version: version.to_string(),
                direct,
            })
        };
        r.go_requirement_changes.push(GoSelectionChange {
            module: "evil.example/<script>x</script>|`\x1b[31m\u{202e}".to_string(),
            old: req("v1.0.0<img src=x>", false),
            new: req("v1.0.0<img src=x>", true),
        });
        for i in 0..extra {
            r.go_requirement_changes.push(GoSelectionChange {
                module: format!("example.com/m{i}"),
                old: None,
                new: req("v1.0.0", false),
            });
        }
        r
    }

    pub(crate) fn risk(name: &str, score: u8, max_severity: Severity) -> PackageRisk {
        PackageRisk {
            ecosystem: Ecosystem::Pnpm,
            name: name.to_string(),
            version: "1.0.0".to_string(),
            score,
            max_severity,
            finding_count: 1,
            intro_path: Vec::new(),
            blast_radius: None,
        }
    }

    pub(crate) fn report(
        path: &str,
        findings: Vec<Finding>,
        package_risks: Vec<PackageRisk>,
        overall_score: u8,
        warnings: Vec<String>,
    ) -> AuditReport {
        AuditReport {
            schema_version: "1.0".to_string(),
            ecosystem: Ecosystem::Pnpm,
            lockfile_path: path.to_string(),
            transparency_mode: TransparencyMode::Offline,
            evaluated_at: "2026-12-23T12:00:00Z".to_string(),
            fail_on: Some(Severity::High),
            verdict: Verdict::Fail,
            overall_score,
            max_severity: findings.iter().map(|f| f.severity).max(),
            summary: DiffSummary::default(),
            package_risks,
            findings,
            warnings,
            transparency: TransparencyReport::default(),
            go_requirement_changes: Vec::new(),
            archive_coverage: crate::model::ArchiveCoverage::default(),
            sbom_delta: None,
        }
    }
}
