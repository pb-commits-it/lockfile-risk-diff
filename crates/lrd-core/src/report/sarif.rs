//! SARIF 2.1.0 renderer for code-scanning dashboards.

use crate::model::{AuditReport, BlastRadius, RuleId, Severity};
use crate::report::purl::build_purl;
use serde_json::{json, Value};
use std::collections::HashMap;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/pb-commits-it/lockfile-risk-diff";

/// SARIF `level` for a severity.
pub const fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// GitHub-style numeric `security-severity` (0.0-10.0) for a severity.
const fn security_severity(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

/// Convert a lockfile path into a relative POSIX `artifactLocation.uri`.
///
/// Backslashes become `/`, leading `./` is dropped, absolute paths and drive letters are reduced
/// to their final component (SARIF consumers resolve relative URIs against the checkout), and
/// characters outside the RFC 3986 unreserved set (plus `/`) are percent-encoded.
pub fn sarif_artifact_uri(path: &str) -> String {
    let mut p = path.replace('\\', "/");
    while let Some(rest) = p.strip_prefix("./") {
        p = rest.to_string();
    }
    let has_drive =
        p.len() >= 2 && p.as_bytes()[1] == b':' && p.as_bytes()[0].is_ascii_alphabetic();
    if p.starts_with('/') || has_drive {
        p = p.rsplit('/').next().unwrap_or("").to_string();
    }
    let segments: Vec<&str> = p
        .split('/')
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .collect();
    let joined = segments.join("/");
    let mut out = String::with_capacity(joined.len());
    for b in joined.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.is_empty() {
        "lockfile".to_string()
    } else {
        out
    }
}

fn rule_descriptor(rule: RuleId) -> Value {
    json!({
        "id": rule.code(),
        "name": rule.title().replace(['/', ' ', '-'], ""),
        "shortDescription": { "text": rule.title() },
        "fullDescription": { "text": rule.description() },
        "defaultConfiguration": { "level": sarif_level(rule.default_severity()) },
        "help": { "text": rule.description() },
        "properties": {
            "tags": ["security", "supply-chain"],
            "security-severity": security_severity(rule.default_severity()),
        },
    })
}

/// Render one or more audit reports as a single SARIF 2.1.0 log (one run, all results,
/// per-hop `codeFlows`, and deterministic `invocations`).
pub fn render_sarif(reports: &[AuditReport]) -> Result<String, serde_json::Error> {
    let rules: Vec<Value> = RuleId::ALL.iter().map(|r| rule_descriptor(*r)).collect();
    let mut results = Vec::new();
    let mut notifications = Vec::new();

    let end_time_utc = reports
        .iter()
        .map(|r| r.evaluated_at.as_str())
        .max()
        .unwrap_or("1970-01-01T00:00:00Z");

    for report in reports {
        let default_uri = sarif_artifact_uri(&report.lockfile_path);

        for w in &report.warnings {
            notifications.push(json!({
                "level": "warning",
                "message": { "text": w },
            }));
        }

        let blast_by_pkg: HashMap<(&str, &str), &BlastRadius> = report
            .package_risks
            .iter()
            .filter_map(|p| {
                p.blast_radius
                    .as_ref()
                    .map(|br| ((p.name.as_str(), p.version.as_str()), br))
            })
            .collect();

        let purl_by_pkg: HashMap<(&str, &str), String> = report
            .sbom_delta
            .as_ref()
            .map(|delta| {
                let mut m = HashMap::new();
                for d in &delta.packages {
                    if let Some(p) = build_purl(d.ecosystem, d.sbom_name(), &d.version, &d.source) {
                        m.entry((d.name.as_str(), d.version.as_str())).or_insert(p);
                    }
                }
                m
            })
            .unwrap_or_default();

        for f in &report.findings {
            let uri = f
                .lockfile_path
                .as_deref()
                .map(sarif_artifact_uri)
                .unwrap_or_else(|| default_uri.clone());
            let mut physical = json!({ "artifactLocation": { "uri": uri } });
            let start_line = f.line.unwrap_or(1).max(1);
            physical["region"] = json!({ "startLine": start_line });
            let rule_index = RuleId::ALL
                .iter()
                .position(|r| *r == f.rule_id)
                .unwrap_or(0);

            let mut props = json!({
                "severity": f.severity.as_str(),
                "security-severity": security_severity(f.severity),
                "ecosystem": f.ecosystem.as_str(),
                "package": f.package_name,
                "version": f.package_version,
                "evidence": f.evidence,
                "introPath": f.intro_path,
            });
            if let Some(purl) =
                purl_by_pkg.get(&(f.package_name.as_str(), f.package_version.as_str()))
            {
                props["purl"] = json!(purl);
            }
            if let Some(br) =
                blast_by_pkg.get(&(f.package_name.as_str(), f.package_version.as_str()))
            {
                props["blastRadius"] = json!(br);
            }

            let mut result = json!({
                "ruleId": f.rule_id.code(),
                "ruleIndex": rule_index,
                "level": sarif_level(f.severity),
                "message": {
                    "text": format!(
                        "{} {}@{}: {}",
                        f.rule_id.code(),
                        f.package_name,
                        f.package_version,
                        f.summary
                    )
                },
                "locations": [{ "physicalLocation": physical }],
                "partialFingerprints": {
                    "lrdFinding/v1": format!(
                        "{}:{}:{}:{}",
                        f.rule_id.code(),
                        f.ecosystem.as_str(),
                        f.package_name,
                        f.package_version
                    )
                },
                "properties": props,
            });

            if !f.intro_path.is_empty() {
                let hop_count = f.intro_path.len();
                let locations: Vec<Value> = f
                    .intro_path
                    .iter()
                    .enumerate()
                    .map(|(idx, label)| {
                        let hop_line = f
                            .intro_path_lines
                            .get(idx)
                            .copied()
                            .flatten()
                            .unwrap_or(1)
                            .max(1);
                        let importance = if idx == 0 || idx + 1 == hop_count {
                            "essential"
                        } else {
                            "important"
                        };
                        json!({
                            "location": {
                                "physicalLocation": {
                                    "artifactLocation": { "uri": uri },
                                    "region": { "startLine": hop_line },
                                },
                                "message": { "text": format!("hop {idx}: {label}") },
                            },
                            "nestingLevel": idx,
                            "importance": importance,
                        })
                    })
                    .collect();
                result["codeFlows"] = json!([{
                    "threadFlows": [{
                        "locations": locations,
                    }]
                }]);
            }

            if f.suppressed {
                result["suppressions"] = json!([{
                    "kind": "external",
                    "justification": f.suppression_reason.clone().unwrap_or_default(),
                }]);
            }
            results.push(result);
        }
    }

    let mut invocation = json!({
        "executionSuccessful": true,
        "endTimeUtc": end_time_utc,
    });
    if !notifications.is_empty() {
        invocation["toolExecutionNotifications"] = json!(notifications);
    }

    let log = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "lockfile-risk-diff",
                    "version": crate::VERSION,
                    "semanticVersion": crate::VERSION,
                    "informationUri": INFORMATION_URI,
                    "rules": rules,
                }
            },
            "columnKind": "unicodeCodePoints",
            "invocations": [invocation],
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&log)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_lockfile_diff;
    use crate::model::Ecosystem;
    use crate::rules::AuditOptions;

    #[test]
    fn artifact_uris_are_relative_posix() {
        assert_eq!(
            sarif_artifact_uri("./web/pnpm-lock.yaml"),
            "web/pnpm-lock.yaml"
        );
        assert_eq!(sarif_artifact_uri("web\\Cargo.lock"), "web/Cargo.lock");
        assert_eq!(sarif_artifact_uri("/abs/path/go.sum"), "go.sum");
        assert_eq!(sarif_artifact_uri("C:\\x\\uv.lock"), "uv.lock");
        assert_eq!(sarif_artifact_uri("a b/../uv.lock"), "a%20b/uv.lock");
        assert_eq!(sarif_artifact_uri(""), "lockfile");
    }

    #[test]
    fn levels_map_severity() {
        assert_eq!(sarif_level(Severity::Critical), "error");
        assert_eq!(sarif_level(Severity::Medium), "warning");
        assert_eq!(sarif_level(Severity::Low), "note");
    }

    #[test]
    fn sarif_emits_code_flows_with_lockfile_hop_lines_and_deterministic_invocations() {
        let base = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"mid\"]\n\n[[package]]\nname = \"mid\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n";
        let head = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"mid\"]\n\n[[package]]\nname = \"mid\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\ndependencies = [\"evil\"]\n\n[[package]]\nname = \"evil\"\nversion = \"1.0.0\"\nsource = \"git+https://evil.example/evil.git#deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\"\n";

        let report = audit_lockfile_diff(
            Ecosystem::Cargo,
            base,
            head,
            None,
            None,
            &AuditOptions::new("Cargo.lock", 1_798_632_000),
        )
        .unwrap();
        let raw = render_sarif(&[report]).unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        let run = &v["runs"][0];
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
        assert_eq!(run["invocations"][0]["endTimeUtc"], "2026-12-30T12:00:00Z");

        let res = &run["results"][0];
        let locs = res["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap();
        assert_eq!(locs.len(), 3);
        assert_eq!(locs[0]["importance"], "essential");
        assert_eq!(locs[1]["importance"], "important");
        assert_eq!(locs[2]["importance"], "essential");
        // Line numbers strictly correspond to the [[package]] header lines in `head` (3, 8, 15).
        assert_eq!(
            locs[0]["location"]["physicalLocation"]["region"]["startLine"],
            3
        );
        assert_eq!(
            locs[1]["location"]["physicalLocation"]["region"]["startLine"],
            8
        );
        assert_eq!(
            locs[2]["location"]["physicalLocation"]["region"]["startLine"],
            15
        );
        assert!(res["properties"]["purl"]
            .as_str()
            .unwrap()
            .contains("vcs_url="));
        assert!(res["properties"]["blastRadius"].is_object());
    }
}
