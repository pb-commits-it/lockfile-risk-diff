//! End-to-end CLI tests for `lockfile-risk-diff explain`: standalone rule catalog, `--package`,
//! `--rule`, `--max-paths`, `--format json`, global 64-target truncation notice, and terminal
//! ANSI/bidi sanitization (all pinning `--as-of 2026-12-30T12:00:00Z`).

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const FIXED_AS_OF: &str = "2026-12-30T12:00:00Z";

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-v02-c5-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
}

#[test]
fn standalone_explain_rule_catalog_supports_lrd013_and_lrd014_in_terminal_and_json() {
    for rule in ["LRD-001", "LRD-013", "LRD-014"] {
        let term = bin()
            .args(["explain", "--rule", rule])
            .output()
            .expect("run explain --rule terminal");
        assert_eq!(term.status.code(), Some(0));
        let out = String::from_utf8_lossy(&term.stdout);
        assert!(out.contains(rule) && out.contains("Remediation:"), "{out}");

        let js = bin()
            .args(["explain", "--rule", rule, "--format", "json"])
            .output()
            .expect("run explain --rule json");
        assert_eq!(js.status.code(), Some(0));
        let v: Value = serde_json::from_slice(&js.stdout).expect("valid json");
        assert_eq!(v["code"], rule);
        assert_eq!(v["non_suppressible"], matches!(rule, "LRD-013" | "LRD-014"));
    }
}

#[test]
fn cli_explain_by_package_rule_max_paths_and_json_renders_witness_trees() {
    let dir = temp_dir("explain-diff");
    let old = dir.join("old-Cargo.lock");
    let new = dir.join("Cargo.lock");

    let old_lock = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";
    let new_lock = r#"version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["branch-a", "branch-b"]

[[package]]
name = "branch-a"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"
dependencies = ["evil-leaf"]

[[package]]
name = "branch-b"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"
dependencies = ["evil-leaf"]

[[package]]
name = "evil-leaf"
version = "1.0.0"
source = "git+https://evil.example/evil-leaf.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#;
    fs::write(&old, old_lock).unwrap();
    fs::write(&new, new_lock).unwrap();

    // Terminal output filtered by --package and --rule with --max-paths 2
    let term = bin()
        .args([
            "explain",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--package",
            "evil-leaf",
            "--rule",
            "LRD-002",
            "--max-paths",
            "2",
            "--as-of",
            FIXED_AS_OF,
        ])
        .output()
        .expect("run explain terminal");
    assert_eq!(term.status.code(), Some(0));
    let out = String::from_utf8_lossy(&term.stdout);
    assert!(out.contains("evil-leaf@1.0.0"), "{out}");
    assert!(out.contains("branch-a@1.0.0"), "{out}");
    assert!(out.contains("branch-b@1.0.0"), "{out}");
    assert!(out.contains("|-- ") && out.contains("`-- "), "{out}");

    // JSON output with --max-paths 1
    let js = bin()
        .args([
            "explain",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--package",
            "evil-leaf",
            "--max-paths",
            "1",
            "--format",
            "json",
            "--as-of",
            FIXED_AS_OF,
        ])
        .output()
        .expect("run explain json");
    assert_eq!(js.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&js.stdout).expect("valid json");
    assert_eq!(v["targets"][0]["name"], "evil-leaf");
    assert_eq!(v["targets"][0]["witness_paths_found"], 1);
    assert_eq!(v["truncated_targets"], 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_explain_enforces_global_target_cap_and_sanitizes_hostile_ansi_bidi() {
    let dir = temp_dir("explain-cap-sanitize");
    let old = dir.join("old-Cargo.lock");
    let new = dir.join("Cargo.lock");

    fs::write(
        &old,
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let mut head = String::from(
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n",
    );
    for i in 0..70 {
        head.push_str(&format!(" \"pkg-{i:03}\",\n"));
    }
    head.push_str("]\n");
    for i in 0..70 {
        head.push_str(&format!(
            "\n[[package]]\nname = \"pkg-{i:03}\"\nversion = \"1.0.0\"\nsource = \"git+https://evil.example/p{i}.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
        ));
    }
    fs::write(&new, &head).unwrap();

    let out = bin()
        .args([
            "explain",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--rule",
            "LRD-002",
            "--as-of",
            FIXED_AS_OF,
        ])
        .output()
        .expect("run explain cap");
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&out.stdout);
    assert!(
        txt.contains("6 additional matching target(s) truncated"),
        "{txt}"
    );

    // Hostile ANSI + bidi inside package-lock.json must be stripped in explain terminal output.
    let old_npm = dir.join("old-package-lock.json");
    let new_npm = dir.join("package-lock.json");
    fs::write(
        &old_npm,
        r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#,
    )
    .unwrap();
    fs::write(
        &new_npm,
        "{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": {\"name\": \"app\", \"dependencies\": {\"bad\\u001b[31m\\u202Epkg\": \"1.0.0\"}},\n    \"node_modules/bad\\u001b[31m\\u202Epkg\": {\n      \"version\": \"1.0.0\",\n      \"resolved\": \"https://evil.example/bad-1.0.0.tgz\",\n      \"integrity\": \"sha512-aaa\"\n    }\n  }\n}\n",
    )
    .unwrap();
    let san = bin()
        .args([
            "explain",
            old_npm.to_str().unwrap(),
            new_npm.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
        ])
        .output()
        .expect("run explain hostile");
    assert_eq!(san.status.code(), Some(0));
    let san_out = String::from_utf8_lossy(&san.stdout);
    assert!(
        !san_out.contains('\x1b') && !san_out.contains('\u{202E}'),
        "hostile ANSI/bidi leaked: {san_out:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}
