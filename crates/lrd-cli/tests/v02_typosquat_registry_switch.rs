//! End-to-end CLI tests for HTTPS official-registry enforcement, HTTPS->HTTP downgrade,
//! generalized dependency confusion, categorical non-ASCII rejection, token permutation,
//! npm scope confusion, and hardened LRD-006 maintainer & repository checks.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const FIXED_AS_OF: &str = "2026-12-30T12:00:00Z";

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-v02-c4-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
}

#[test]
fn cli_rejects_http_official_host_and_https_to_http_downgrade_as_high_lrd002() {
    let dir = temp_dir("http-official");
    let old = dir.join("old-pnpm-lock.yaml");
    let new = dir.join("pnpm-lock.yaml");

    let https_lock = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-aaa, tarball: 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz'}\nsnapshots:\n  left-pad@1.3.0: {}\n";
    let http_lock = https_lock.replace("https://", "http://");
    fs::write(&old, https_lock).unwrap();
    fs::write(&new, &http_lock).unwrap();

    let out = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run downgrade diff");
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "LRD-002" && f["severity"] == "high"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_flags_dependency_confusion_from_custom_registry_and_former_workspace_to_official() {
    let dir = temp_dir("dep-confusion");
    let old = dir.join("old-Cargo.lock");
    let new = dir.join("Cargo.lock");
    let pol = dir.join("policy.toml");

    fs::write(&pol, "trusted_registries = [\"cargo.internal.example\"]\n").unwrap();
    fs::write(
        &old,
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"corp-auth\", \"internal-core\"]\n\n[[package]]\nname = \"corp-auth\"\nversion = \"1.0.0\"\nsource = \"sparse+https://cargo.internal.example/index/\"\nchecksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n\n[[package]]\nname = \"internal-core\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        &new,
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"corp-auth\", \"internal-core\"]\n\n[[package]]\nname = \"corp-auth\"\nversion = \"1.0.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"2222222222222222222222222222222222222222222222222222222222222222\"\n\n[[package]]\nname = \"internal-core\"\nversion = \"0.1.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"3333333333333333333333333333333333333333333333333333333333333333\"\n",
    )
    .unwrap();

    let out = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--policy",
            pol.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run dep-confusion diff");
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["package_name"] == "corp-auth" && f["rule_id"] == "LRD-002"),
        "custom->official must fire LRD-002: {v}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["package_name"] == "internal-core" && f["rule_id"] == "LRD-002"),
        "workspace->official must fire LRD-002: {v}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_flags_non_ascii_token_permutation_and_scope_confusion_with_accurate_targets() {
    let dir = temp_dir("typosquat-v02");
    let old = dir.join("old-package-lock.json");
    let new = dir.join("package-lock.json");

    fs::write(
        &old,
        r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#,
    )
    .unwrap();
    fs::write(
        &new,
        "{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": {\n      \"name\": \"app\",\n      \"dependencies\": {\n        \"env-cross\": \"1.0.0\",\n        \"@babe1/core\": \"7.24.0\",\n        \"acme\\u202Eutils\": \"1.0.0\"\n      }\n    },\n    \"node_modules/env-cross\": {\n      \"version\": \"1.0.0\",\n      \"resolved\": \"https://registry.npmjs.org/env-cross/-/env-cross-1.0.0.tgz\",\n      \"integrity\": \"sha512-aaa\"\n    },\n    \"node_modules/@babe1/core\": {\n      \"version\": \"7.24.0\",\n      \"resolved\": \"https://registry.npmjs.org/@babe1/core/-/core-7.24.0.tgz\",\n      \"integrity\": \"sha512-bbb\"\n    },\n    \"node_modules/acme\\u202Eutils\": {\n      \"version\": \"1.0.0\",\n      \"resolved\": \"https://registry.npmjs.org/acme/-/acme-1.0.0.tgz\",\n      \"integrity\": \"sha512-ccc\"\n    }\n  }\n}\n",
    )
    .unwrap();

    let out = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run typosquat diff");
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| {
            f["rule_id"] == "LRD-008"
                && f["package_name"] == "env-cross"
                && f["summary"].as_str().unwrap().contains("cross-env")
        }),
        "env-cross must match cross-env: {v}"
    );
    assert!(
        findings.iter().any(|f| {
            f["rule_id"] == "LRD-008"
                && f["package_name"] == "@babe1/core"
                && f["summary"].as_str().unwrap().contains("@babel/core")
        }),
        "@babe1/core must match @babel/core: {v}"
    );
    assert!(
        findings.iter().any(|f| {
            f["rule_id"] == "LRD-008"
                && f["evidence"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e.as_str().unwrap_or("").contains("U+202E"))
        }),
        "bidi spoof must include U+202E witness: {v}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_flags_majority_maintainer_takeover_scp_owner_shift_and_unparseable_repo() {
    let dir = temp_dir("lrd006-v02");
    let old = dir.join("old-pnpm-lock.yaml");
    let new = dir.join("pnpm-lock.yaml");
    let bundle = dir.join("bundle");
    fs::create_dir_all(&bundle).unwrap();

    let lock = |ver: &str| {
        format!(
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      pkg-a:\n        specifier: ^{ver}\n        version: {ver}\n      pkg-b:\n        specifier: ^{ver}\n        version: {ver}\npackages:\n  pkg-a@{ver}:\n    resolution: {{integrity: sha512-a{ver}}}\n  pkg-b@{ver}:\n    resolution: {{integrity: sha512-b{ver}}}\nsnapshots:\n  pkg-a@{ver}: {{}}\n  pkg-b@{ver}: {{}}\n"
        )
    };
    fs::write(&old, lock("1.0.0")).unwrap();
    fs::write(&new, lock("1.0.1")).unwrap();
    fs::write(
        bundle.join("metadata.json"),
        r#"{
  "packages": {
    "npm:pkg-a@1.0.0": {
      "publisher": "alice",
      "maintainers": ["alice", "bob", "carol"],
      "repository_url": "https://code.example/org/pkg-a"
    },
    "npm:pkg-a@1.0.1": {
      "publisher": "alice",
      "maintainers": ["alice", "mallory", "eve"],
      "repository_url": "git@code.example:evil/pkg-a.git"
    },
    "npm:pkg-b@1.0.0": {
      "publisher": "alice",
      "maintainers": ["alice"],
      "repository_url": "https://code.example/org/pkg-b"
    },
    "npm:pkg-b@1.0.1": {
      "publisher": "alice",
      "maintainers": ["alice"],
      "repository_url": "not a url"
    }
  }
}"#,
    )
    .unwrap();

    let out = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--bundle",
            bundle.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run lrd006 bundle diff");
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let findings = v["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["package_name"] == "pkg-a"
        && f["rule_id"] == "LRD-006"
        && f["severity"] == "high"));
    assert!(findings.iter().any(|f| f["package_name"] == "pkg-b"
        && f["rule_id"] == "LRD-006"
        && f["severity"] == "high"));

    let _ = fs::remove_dir_all(&dir);
}
