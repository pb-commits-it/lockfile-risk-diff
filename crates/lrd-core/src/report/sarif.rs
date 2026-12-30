//! SARIF 2.1.0 renderer for code-scanning dashboards.

use crate::model::{AuditReport, RuleId, Severity};
use serde_json::{json, Value};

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

/// Render one or more audit reports as a single SARIF 2.1.0 log (one run, all results).
pub fn render_sarif(reports: &[AuditReport]) -> Result<String, serde_json::Error> {
    let rules: Vec<Value> = RuleId::ALL.iter().map(|r| rule_descriptor(*r)).collect();
    let mut results = Vec::new();
    for report in reports {
        let default_uri = sarif_artifact_uri(&report.lockfile_path);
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
                "properties": {
                    "severity": f.severity.as_str(),
                    "security-severity": security_severity(f.severity),
                    "ecosystem": f.ecosystem.as_str(),
                    "package": f.package_name,
                    "version": f.package_version,
                    "evidence": f.evidence,
                    "introPath": f.intro_path,
                },
            });
            if f.suppressed {
                result["suppressions"] = json!([{
                    "kind": "external",
                    "justification": f.suppression_reason.clone().unwrap_or_default(),
                }]);
            }
            results.push(result);
        }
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
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&log)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
