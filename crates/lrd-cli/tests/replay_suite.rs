//! End-to-end checks for the historical supply-chain replay suite (`lockfile-risk-diff replay`).

use serde_json::Value;
use std::collections::HashSet;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
}

fn replay_json() -> (Option<i32>, Value) {
    let out = bin()
        .args(["replay", "--format", "json"])
        .output()
        .expect("run replay");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "replay --format json must print a JSON summary ({e}); stdout: {stdout}; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), parsed)
}

#[test]
fn replay_json_reports_full_attack_recall_and_no_benign_false_positives() {
    let (code, summary) = replay_json();

    assert_eq!(summary["attack_total"], 29, "summary: {summary}");
    assert_eq!(summary["attack_passed"], 29, "summary: {summary}");
    assert_eq!(summary["benign_total"], 12, "summary: {summary}");
    assert_eq!(summary["benign_passed"], 12, "summary: {summary}");
    assert_eq!(summary["benign_high_false_positives"], 0);
    assert_eq!(summary["all_passed"], true);
    assert_eq!(code, Some(0), "all cases passing must exit 0");

    let cases = summary["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 41);

    let mut ids = HashSet::new();
    let mut attacks = 0;
    let mut benign = 0;
    for case in cases {
        let id = case["id"].as_str().expect("case id");
        assert!(ids.insert(id.to_string()), "duplicate case id {id}");
        assert_eq!(case["pass"], true, "case {id} failed: {case}");
        assert!(
            case["audit_us"].is_u64(),
            "case {id} must record audit time in microseconds"
        );
        match case["kind"].as_str() {
            Some("attack") => {
                attacks += 1;
                let expected = case["expected_rules"].as_array().expect("expected_rules");
                assert!(
                    !expected.is_empty(),
                    "attack case {id} has no expected rules"
                );
                let fired: HashSet<&str> = case["fired_rules"]
                    .as_array()
                    .expect("fired_rules")
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                for rule in expected {
                    let rule = rule.as_str().expect("rule id string");
                    assert!(fired.contains(rule), "{id}: expected {rule} to fire");
                }
                let sev = case["max_severity"].as_str().unwrap_or("none");
                assert!(
                    sev == "high" || sev == "critical",
                    "{id}: attack must reach high or critical, got {sev}"
                );
            }
            Some("benign") => {
                benign += 1;
                let sev = case["max_severity"].as_str().unwrap_or("none");
                assert!(
                    sev != "high" && sev != "critical",
                    "{id}: benign control must stay below high, got {sev}"
                );
            }
            other => panic!("{id}: unexpected kind {other:?}"),
        }
    }
    assert_eq!((attacks, benign), (29, 12));
}

#[test]
fn replay_single_case_terminal_and_markdown_outputs() {
    let out = bin()
        .args(["replay", "--case", "npm-02-ua-parser-js"])
        .output()
        .expect("run replay --case");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("npm-02-ua-parser-js"), "{stdout}");
    assert!(stdout.contains("PASS"), "{stdout}");
    assert!(stdout.contains("recall"), "{stdout}");

    let md = bin()
        .args([
            "replay",
            "--case",
            "go-24-sumdb-hash-swap",
            "--format",
            "markdown",
        ])
        .output()
        .expect("run replay markdown");
    assert_eq!(md.status.code(), Some(0));
    let md_out = String::from_utf8_lossy(&md.stdout);
    assert!(
        md_out.contains("replay/go-24-sumdb-hash-swap/go.sum"),
        "{md_out}"
    );
    assert!(md_out.contains("LRD-004"), "{md_out}");

    let unknown = bin()
        .args(["replay", "--case", "no-such-case"])
        .output()
        .expect("run replay unknown case");
    assert_eq!(unknown.status.code(), Some(2));
}
