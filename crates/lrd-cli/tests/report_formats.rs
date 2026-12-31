//! Markdown, SARIF and self-contained HTML renderers, driven through the CLI with a hostile
//! package name so escaping is exercised end to end.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-fmt-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

const OLD: &str = r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash:
        specifier: ^4.17.21
        version: 4.17.21
packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-oldhash}
snapshots:
  lodash@4.17.21: {}
"#;

// Same version, different integrity (atomic swap), plus a new package whose tarball URL
// carries markup and a pipe.
const NEW: &str = r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash:
        specifier: ^4.17.21
        version: 4.17.21
      evil:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-swappedhash}
  evil@1.0.0:
    resolution: {tarball: 'https://cdn.example/x</script><img src=x onerror=alert(1)>|.tgz'}
snapshots:
  lodash@4.17.21: {}
  evil@1.0.0: {}
"#;

fn run(format: &str, dir: &Path) -> (Option<i32>, String) {
    let old = dir.join("old-pnpm-lock.yaml");
    let new = dir.join("pnpm-lock.yaml");
    fs::write(&old, OLD).unwrap();
    fs::write(&new, NEW).unwrap();
    let out_path = dir.join(format!("report.{format}"));
    let out = Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            "2026-12-23T12:00:00Z",
            "--format",
            format,
            "--output",
            out_path.to_str().unwrap(),
        ])
        .output()
        .expect("run");
    assert!(out.stdout.is_empty(), "--output must keep stdout empty");
    (
        out.status.code(),
        fs::read_to_string(out_path).expect("report written"),
    )
}

#[test]
fn html_report_is_self_contained_escaped_and_csp_locked() {
    let dir = temp_dir("html");
    let (code, html) = run("html", &dir);
    assert_eq!(code, Some(1));
    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("LRD-001"));
    assert!(html.contains("http-equiv=\"Content-Security-Policy\""));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("unsafe-inline"));
    assert!(html.contains("script-src 'sha256-"));
    assert!(html.contains("style-src 'sha256-"));
    assert!(
        !html.contains(" style=\""),
        "no style attributes allowed under the CSP"
    );
    assert!(!html.contains("<img"), "hostile markup must be escaped");
    assert_eq!(
        html.matches("</script>").count(),
        2,
        "only the two real script blocks close"
    );
    assert!(
        !html.contains("href=\"http"),
        "untrusted URLs must never become links"
    );
    assert!(!html.contains("src=\"http"));
    assert!(html.contains("data:font/woff2;base64,"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn markdown_report_escapes_and_keeps_table_shape() {
    let dir = temp_dir("md");
    let (code, md) = run("markdown", &dir);
    assert_eq!(code, Some(1));
    assert!(md.starts_with("## lockfile-risk-diff: FAIL"));
    // Raw markup may only survive inside code spans, which GitHub renders as literal text.
    for line in md.lines() {
        let mut in_code = false;
        let mut prose = String::new();
        for c in line.chars() {
            if c == '`' {
                in_code = !in_code;
            } else if !in_code {
                prose.push(c);
            }
        }
        assert!(
            !prose.contains('<')
                || prose.contains("<details>")
                || prose.contains("</details>")
                || prose.contains("<summary>"),
            "markup outside code: {line}"
        );
    }
    for line in md
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| Severity"))
    {
        assert_eq!(
            line.matches(" | ").count(),
            4,
            "row must have exactly 5 cells: {line}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sarif_report_is_valid_2_1_0_with_relative_uri_and_one_based_lines() {
    let dir = temp_dir("sarif");
    let (code, raw) = run("sarif", &dir);
    assert_eq!(code, Some(1));
    let v: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 14);
    assert!(rules.iter().any(|r| r["id"] == "LRD-013"));
    assert!(rules.iter().any(|r| r["id"] == "LRD-014"));
    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for r in results {
        let loc = &r["locations"][0]["physicalLocation"];
        let uri = loc["artifactLocation"]["uri"].as_str().unwrap();
        assert!(!uri.starts_with('/') && !uri.contains('\\'), "uri {uri}");
        assert!(loc["region"]["startLine"].as_u64().unwrap() >= 1);
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(run["tool"]["driver"]["rules"][idx]["id"], r["ruleId"]);
    }
    assert!(results.iter().any(|r| r["ruleId"] == "LRD-001"));
    let _ = fs::remove_dir_all(&dir);
}
