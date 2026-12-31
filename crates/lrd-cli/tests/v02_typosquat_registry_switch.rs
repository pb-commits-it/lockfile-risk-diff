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

#[test]
fn cli_preserves_critical_severity_for_plaintext_http_tarballs_and_mismatches() {
    let dir = temp_dir("http-critical");

    let npm_base_empty = r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#;
    let npm_with = |ver: &str, url: &str| {
        format!(
            r#"{{
  "lockfileVersion": 3,
  "packages": {{
    "": {{"name": "app", "dependencies": {{"lodash": "{ver}"}}}},
    "node_modules/lodash": {{
      "version": "{ver}",
      "resolved": "{url}",
      "integrity": "sha512-aaa"
    }}
  }}
}}"#
        )
    };
    let pnpm_base_empty = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\npackages: {}\nsnapshots: {}\n";
    let pnpm_with = |ver: &str, url: &str| {
        format!(
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: {ver}\n        version: {ver}\npackages:\n  lodash@{ver}:\n    resolution: {{integrity: sha512-aaa, tarball: '{url}'}}\nsnapshots:\n  lodash@{ver}: {{}}\n"
        )
    };

    let npm_https_base = npm_with(
        "4.17.20",
        "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
    );
    let pnpm_https_base = pnpm_with(
        "4.17.20",
        "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
    );

    let critical_cases: &[(&str, &str, String, String)] = &[
        // Newly added untrusted http:// tarball (npm & pnpm).
        (
            "npm-new-untrusted-http",
            "package-lock.json",
            npm_base_empty.to_string(),
            npm_with("4.17.21", "http://evil.example/lodash-4.17.21.tgz"),
        ),
        (
            "pnpm-new-untrusted-http",
            "pnpm-lock.yaml",
            pnpm_base_empty.to_string(),
            pnpm_with("4.17.21", "http://evil.example/lodash-4.17.21.tgz"),
        ),
        // Bumped HTTPS -> HTTP onto untrusted tarball (npm & pnpm).
        (
            "npm-bump-untrusted-http",
            "package-lock.json",
            npm_https_base.clone(),
            npm_with("4.17.21", "http://evil.example/lodash-4.17.21.tgz"),
        ),
        (
            "pnpm-bump-untrusted-http",
            "pnpm-lock.yaml",
            pnpm_https_base.clone(),
            pnpm_with("4.17.21", "http://evil.example/lodash-4.17.21.tgz"),
        ),
        // Name-mismatched http:// tarball on official host, new & bumped (npm & pnpm).
        (
            "npm-new-mismatch-http",
            "package-lock.json",
            npm_base_empty.to_string(),
            npm_with(
                "4.17.21",
                "http://registry.npmjs.org/attacker-pkg/-/attacker-pkg-1.0.0.tgz",
            ),
        ),
        (
            "pnpm-new-mismatch-http",
            "pnpm-lock.yaml",
            pnpm_base_empty.to_string(),
            pnpm_with(
                "4.17.21",
                "http://registry.npmjs.org/attacker-pkg/-/attacker-pkg-1.0.0.tgz",
            ),
        ),
        (
            "npm-bump-mismatch-http",
            "package-lock.json",
            npm_https_base,
            npm_with(
                "4.17.21",
                "http://registry.npmjs.org/attacker-pkg/-/attacker-pkg-1.0.0.tgz",
            ),
        ),
        (
            "pnpm-bump-mismatch-http",
            "pnpm-lock.yaml",
            pnpm_https_base,
            pnpm_with(
                "4.17.21",
                "http://registry.npmjs.org/attacker-pkg/-/attacker-pkg-1.0.0.tgz",
            ),
        ),
    ];

    for (label, filename, base_txt, head_txt) in critical_cases {
        let old = dir.join(format!("old-{label}-{filename}"));
        let new = dir.join(format!("new-{label}-{filename}"));
        fs::write(&old, base_txt).unwrap();
        fs::write(&new, head_txt).unwrap();

        let out = bin()
            .args([
                "diff",
                old.to_str().unwrap(),
                new.to_str().unwrap(),
                "--as-of",
                FIXED_AS_OF,
                "--fail-on",
                "critical",
                "--format",
                "json",
            ])
            .output()
            .expect("run critical http diff");
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label}: expected exit 1 under --fail-on critical, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        assert!(
            v["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule_id"] == "LRD-002" && f["severity"] == "critical"),
            "{label}: expected Critical LRD-002, got {v}"
        );
    }

    // Control: canonical official-host plaintext http:// stays High (exit 0 on --fail-on critical,
    // exit 1 on --fail-on high).
    let ctrl_old = dir.join("ctrl-old-package-lock.json");
    let ctrl_new = dir.join("ctrl-new-package-lock.json");
    fs::write(&ctrl_old, npm_base_empty).unwrap();
    fs::write(
        &ctrl_new,
        npm_with(
            "4.17.21",
            "http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        ),
    )
    .unwrap();
    let ctrl_crit = bin()
        .args([
            "diff",
            ctrl_old.to_str().unwrap(),
            ctrl_new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--fail-on",
            "critical",
            "--format",
            "json",
        ])
        .output()
        .expect("run control critical");
    assert_eq!(ctrl_crit.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&ctrl_crit.stdout).expect("valid json");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "LRD-002" && f["severity"] == "high"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_rejects_official_host_tarball_scope_fragment_prefix_and_version_bypasses() {
    let dir = temp_dir("tarball-path-strict");

    let npm_empty = r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#;
    let pnpm_empty = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\npackages: {}\nsnapshots: {}\n";

    let bypass_urls = [
        (
            "scope-smuggle",
            "https://registry.npmjs.org/@attacker/lodash/-/lodash-4.17.21.tgz",
        ),
        (
            "fragment-spoof",
            "https://registry.npmjs.org/attacker-pkg/-/attacker-pkg-1.0.0.tgz#/lodash-4.17.21.tgz",
        ),
        (
            "prefix-spoof",
            "https://registry.npmjs.org/lodash-es/-/lodash-es-4.17.21.tgz",
        ),
        (
            "version-mismatch",
            "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
        ),
    ];

    for (label, url) in bypass_urls {
        let npm_old = dir.join(format!("old-npm-{label}-package-lock.json"));
        let npm_new = dir.join(format!("new-npm-{label}-package-lock.json"));
        fs::write(&npm_old, npm_empty).unwrap();
        fs::write(
            &npm_new,
            format!(
                r#"{{
  "lockfileVersion": 3,
  "packages": {{
    "": {{"name": "app", "dependencies": {{"lodash": "4.17.21"}}}},
    "node_modules/lodash": {{
      "version": "4.17.21",
      "resolved": "{url}",
      "integrity": "sha512-aaa"
    }}
  }}
}}"#
            ),
        )
        .unwrap();

        let out = bin()
            .args([
                "diff",
                npm_old.to_str().unwrap(),
                npm_new.to_str().unwrap(),
                "--as-of",
                FIXED_AS_OF,
                "--fail-on",
                "critical",
                "--format",
                "json",
            ])
            .output()
            .expect("run npm bypass diff");
        assert_eq!(
            out.status.code(),
            Some(1),
            "npm {label} must fail --fail-on critical: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        assert!(
            v["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule_id"] == "LRD-002" && f["severity"] == "critical"),
            "npm {label}: expected Critical LRD-002, got {v}"
        );

        let pnpm_old = dir.join(format!("old-pnpm-{label}-pnpm-lock.yaml"));
        let pnpm_new = dir.join(format!("new-pnpm-{label}-pnpm-lock.yaml"));
        fs::write(&pnpm_old, pnpm_empty).unwrap();
        fs::write(
            &pnpm_new,
            format!(
                "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: 4.17.21\n        version: 4.17.21\npackages:\n  lodash@4.17.21:\n    resolution: {{integrity: sha512-aaa, tarball: '{url}'}}\nsnapshots:\n  lodash@4.17.21: {{}}\n"
            ),
        )
        .unwrap();

        let out = bin()
            .args([
                "diff",
                pnpm_old.to_str().unwrap(),
                pnpm_new.to_str().unwrap(),
                "--as-of",
                FIXED_AS_OF,
                "--fail-on",
                "critical",
                "--format",
                "json",
            ])
            .output()
            .expect("run pnpm bypass diff");
        assert_eq!(
            out.status.code(),
            Some(1),
            "pnpm {label} must fail --fail-on critical: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        assert!(
            v["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule_id"] == "LRD-002" && f["severity"] == "critical"),
            "pnpm {label}: expected Critical LRD-002, got {v}"
        );
    }

    // Control: canonical percent-encoded scoped slash on registry.npmjs.org passes cleanly.
    let ok_old = dir.join("old-ok-package-lock.json");
    let ok_new = dir.join("new-ok-package-lock.json");
    fs::write(&ok_old, npm_empty).unwrap();
    fs::write(
        &ok_new,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"@babel/core": "7.24.0"}},
    "node_modules/@babel/core": {
      "version": "7.24.0",
      "resolved": "https://registry.npmjs.org/@babel%2fcore/-/core-7.24.0.tgz",
      "integrity": "sha512-aaa"
    }
  }
}"#,
    )
    .unwrap();
    let ok_out = bin()
        .args([
            "diff",
            ok_old.to_str().unwrap(),
            ok_new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run canonical scoped npm diff");
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_out.stdout)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_flags_dependency_confusion_when_workspace_or_private_copy_remains_in_head() {
    let dir = temp_dir("dep-confusion-retained");

    // 1. npm workspace: `packages/corp-ui` remains in head while `node_modules/corp-ui` switches
    //    from workspace symlink to `corp-ui@99.0.0` from `registry.npmjs.org`.
    let npm_old = dir.join("old-package-lock.json");
    let npm_new = dir.join("new-package-lock.json");
    fs::write(
        &npm_old,
        r#"{
  "name": "monorepo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "monorepo",
      "version": "1.0.0",
      "dependencies": { "corp-ui": "^1.0.0" }
    },
    "packages/corp-ui": {
      "version": "1.0.0"
    },
    "node_modules/corp-ui": {
      "resolved": "packages/corp-ui",
      "link": true
    }
  }
}"#,
    )
    .unwrap();
    fs::write(
        &npm_new,
        r#"{
  "name": "monorepo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "monorepo",
      "version": "1.0.0",
      "dependencies": { "corp-ui": "^1.0.0" }
    },
    "packages/corp-ui": {
      "version": "1.0.0"
    },
    "node_modules/corp-ui": {
      "version": "99.0.0",
      "resolved": "https://registry.npmjs.org/corp-ui/-/corp-ui-99.0.0.tgz",
      "integrity": "sha512-evil99"
    }
  }
}"#,
    )
    .unwrap();

    let npm_out = bin()
        .args([
            "diff",
            npm_old.to_str().unwrap(),
            npm_new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run npm workspace dep-confusion diff");
    assert_eq!(
        npm_out.status.code(),
        Some(1),
        "npm workspace confusion must fail: {}",
        String::from_utf8_lossy(&npm_out.stdout)
    );
    let nv: Value = serde_json::from_slice(&npm_out.stdout).expect("valid npm json");
    assert!(
        nv["findings"].as_array().unwrap().iter().any(|f| {
            f["package_name"] == "corp-ui"
                && f["rule_id"] == "LRD-002"
                && matches!(f["severity"].as_str(), Some("high" | "critical"))
        }),
        "expected High/Critical LRD-002 for retained npm workspace confusion: {nv}"
    );

    // 2. Cargo internal crate: `corp-auth 1.0.0` from custom registry remains in head while
    //    `corp-auth 99.0.0` from crates.io is added alongside it.
    let cargo_old = dir.join("old-Cargo.lock");
    let cargo_new = dir.join("new-Cargo.lock");
    let pol = dir.join("policy.toml");
    fs::write(&pol, "trusted_registries = [\"cargo.internal.example\"]\n").unwrap();
    fs::write(
        &cargo_old,
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"corp-auth 1.0.0\"]\n\n[[package]]\nname = \"corp-auth\"\nversion = \"1.0.0\"\nsource = \"sparse+https://cargo.internal.example/index/\"\nchecksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n",
    )
    .unwrap();
    fs::write(
        &cargo_new,
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"corp-auth 1.0.0\", \"corp-auth 99.0.0\"]\n\n[[package]]\nname = \"corp-auth\"\nversion = \"1.0.0\"\nsource = \"sparse+https://cargo.internal.example/index/\"\nchecksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n\n[[package]]\nname = \"corp-auth\"\nversion = \"99.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"2222222222222222222222222222222222222222222222222222222222222222\"\n",
    )
    .unwrap();

    let cargo_out = bin()
        .args([
            "diff",
            cargo_old.to_str().unwrap(),
            cargo_new.to_str().unwrap(),
            "--policy",
            pol.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run cargo coexisting dep-confusion diff");
    assert_eq!(
        cargo_out.status.code(),
        Some(1),
        "cargo coexisting confusion must fail: {}",
        String::from_utf8_lossy(&cargo_out.stdout)
    );
    let cv: Value = serde_json::from_slice(&cargo_out.stdout).expect("valid cargo json");
    assert!(
        cv["findings"].as_array().unwrap().iter().any(|f| {
            f["package_name"] == "corp-auth"
                && f["package_version"] == "99.0.0"
                && f["rule_id"] == "LRD-002"
                && f["severity"] == "high"
        }),
        "expected High LRD-002 for coexisting Cargo custom+crates.io confusion: {cv}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_trusted_registries_supports_https_npm_mirrors_and_rejects_mismatches_or_http() {
    let dir = temp_dir("trusted-npm-mirror");
    let pol = dir.join("policy.toml");
    fs::write(&pol, "trusted_registries = [\"npm.internal.example\"]\n").unwrap();

    let npm_old = dir.join("old-package-lock.json");
    let npm_ok = dir.join("ok-package-lock.json");
    let npm_bad_path = dir.join("bad-path-package-lock.json");
    let npm_http = dir.join("http-package-lock.json");
    let npm_no_hash = dir.join("no-hash-package-lock.json");

    fs::write(
        &npm_old,
        r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#,
    )
    .unwrap();
    fs::write(
        &npm_ok,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"corp-lib": "1.0.0", "@corp/ui": "2.0.0"}},
    "node_modules/corp-lib": {
      "version": "1.0.0",
      "resolved": "https://npm.internal.example/corp-lib/-/corp-lib-1.0.0.tgz",
      "integrity": "sha512-aaa"
    },
    "node_modules/@corp/ui": {
      "version": "2.0.0",
      "resolved": "https://npm.internal.example/artifactory/api/npm/npm-virtual/@corp/ui/-/ui-2.0.0.tgz",
      "integrity": "sha512-bbb"
    }
  }
}"#,
    )
    .unwrap();
    let ok = bin()
        .args([
            "diff",
            npm_old.to_str().unwrap(),
            npm_ok.to_str().unwrap(),
            "--policy",
            pol.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run trusted npm mirror diff");
    assert_eq!(
        ok.status.code(),
        Some(0),
        "trusted HTTPS npm mirror with canonical paths must pass: {}",
        String::from_utf8_lossy(&ok.stdout)
    );
    let ok_v: Value = serde_json::from_slice(&ok.stdout).expect("valid json");
    assert!(
        !ok_v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "LRD-002"),
        "unexpected LRD-002 on trusted HTTPS npm mirror: {ok_v}"
    );

    // Scoped path smuggling on a trusted mirror must remain Critical LRD-002.
    fs::write(
        &npm_bad_path,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"corp-lib": "1.0.0"}},
    "node_modules/corp-lib": {
      "version": "1.0.0",
      "resolved": "https://npm.internal.example/@attacker/corp-lib/-/corp-lib-1.0.0.tgz",
      "integrity": "sha512-aaa"
    }
  }
}"#,
    )
    .unwrap();
    let bad = bin()
        .args([
            "diff",
            npm_old.to_str().unwrap(),
            npm_bad_path.to_str().unwrap(),
            "--policy",
            pol.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--fail-on",
            "critical",
            "--format",
            "json",
        ])
        .output()
        .expect("run bad-path trusted mirror diff");
    assert_eq!(bad.status.code(), Some(1));
    let bad_v: Value = serde_json::from_slice(&bad.stdout).expect("valid json");
    assert!(bad_v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "LRD-002" && f["severity"] == "critical"));

    // Plaintext http:// on a trusted mirror must fail as High LRD-002.
    fs::write(
        &npm_http,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"corp-lib": "1.0.0"}},
    "node_modules/corp-lib": {
      "version": "1.0.0",
      "resolved": "http://npm.internal.example/corp-lib/-/corp-lib-1.0.0.tgz",
      "integrity": "sha512-aaa"
    }
  }
}"#,
    )
    .unwrap();
    let http_out = bin()
        .args([
            "diff",
            npm_old.to_str().unwrap(),
            npm_http.to_str().unwrap(),
            "--policy",
            pol.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run http trusted mirror diff");
    assert_eq!(http_out.status.code(), Some(1));
    let http_v: Value = serde_json::from_slice(&http_out.stdout).expect("valid json");
    assert!(http_v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "LRD-002" && f["severity"] == "high"));

    // Missing integrity on a trusted mirror must still raise Medium LRD-012.
    fs::write(
        &npm_no_hash,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"corp-lib": "1.0.0"}},
    "node_modules/corp-lib": {
      "version": "1.0.0",
      "resolved": "https://npm.internal.example/corp-lib/-/corp-lib-1.0.0.tgz"
    }
  }
}"#,
    )
    .unwrap();
    let nh_out = bin()
        .args([
            "diff",
            npm_old.to_str().unwrap(),
            npm_no_hash.to_str().unwrap(),
            "--policy",
            pol.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run unhashed trusted mirror diff");
    let nh_v: Value = serde_json::from_slice(&nh_out.stdout).expect("valid json");
    assert!(nh_v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "LRD-012"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_keeps_in_place_http_git_and_custom_registry_switches_critical_while_bumps_stay_high() {
    let dir = temp_dir("in-place-http-critical");

    let cargo_doc = |ver: &str, source: &str| {
        format!(
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"serde\"]\n\n[[package]]\nname = \"serde\"\nversion = \"{ver}\"\nsource = \"{source}\"\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
        )
    };
    let cargo_official_base = cargo_doc(
        "1.0.210",
        "registry+https://github.com/rust-lang/crates.io-index",
    );

    let npm_doc = |ver: &str, resolved: &str| {
        format!(
            r#"{{
  "lockfileVersion": 3,
  "packages": {{
    "": {{"name": "app", "dependencies": {{"lodash": "{ver}"}}}},
    "node_modules/lodash": {{
      "version": "{ver}",
      "resolved": "{resolved}",
      "integrity": "sha512-aaa"
    }}
  }}
}}"#
        )
    };
    let npm_official_base = npm_doc(
        "4.17.21",
        "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
    );

    let in_place_critical = [
        (
            "cargo-git-http",
            "Cargo.lock",
            cargo_official_base.clone(),
            cargo_doc("1.0.210", "git+http://evil.example/serde"),
        ),
        (
            "cargo-registry-http",
            "Cargo.lock",
            cargo_official_base.clone(),
            cargo_doc("1.0.210", "registry+http://evil.example/index/"),
        ),
        (
            "cargo-sparse-http",
            "Cargo.lock",
            cargo_official_base.clone(),
            cargo_doc("1.0.210", "sparse+http://evil.example/index/"),
        ),
        (
            "npm-git-http",
            "package-lock.json",
            npm_official_base,
            npm_doc(
                "4.17.21",
                "git+http://evil.example/lodash.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
        ),
    ];

    for (label, filename, base_txt, head_txt) in in_place_critical {
        let old = dir.join(format!("old-{label}-{filename}"));
        let new = dir.join(format!("new-{label}-{filename}"));
        fs::write(&old, base_txt).unwrap();
        fs::write(&new, head_txt).unwrap();

        let out = bin()
            .args([
                "diff",
                old.to_str().unwrap(),
                new.to_str().unwrap(),
                "--as-of",
                FIXED_AS_OF,
                "--fail-on",
                "critical",
                "--format",
                "json",
            ])
            .output()
            .expect("run in-place http critical diff");
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label}: expected exit 1 under --fail-on critical, got {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        assert!(
            v["findings"].as_array().unwrap().iter().any(|f| {
                f["rule_id"] == "LRD-002" && f["severity"] == "critical" && f["weight"] == 45
            }),
            "{label}: expected Critical (45) LRD-002, got {v}"
        );
    }

    // Version bumps to git or custom registries stay High (35) for both http:// and https://.
    for (label, head_src) in [
        ("bump-git-http", "git+http://evil.example/serde"),
        ("bump-git-https", "git+https://evil.example/serde"),
        ("bump-sparse-http", "sparse+http://evil.example/index/"),
        ("bump-sparse-https", "sparse+https://evil.example/index/"),
    ] {
        let old = dir.join(format!("old-{label}-Cargo.lock"));
        let new = dir.join(format!("new-{label}-Cargo.lock"));
        fs::write(&old, &cargo_official_base).unwrap();
        fs::write(&new, cargo_doc("1.0.211", head_src)).unwrap();

        let crit = bin()
            .args([
                "diff",
                old.to_str().unwrap(),
                new.to_str().unwrap(),
                "--as-of",
                FIXED_AS_OF,
                "--fail-on",
                "critical",
                "--format",
                "json",
            ])
            .output()
            .expect("run version-bump critical check");
        assert_eq!(
            crit.status.code(),
            Some(0),
            "{label}: version bump should stay High (not Critical): {}",
            String::from_utf8_lossy(&crit.stdout)
        );
        let v: Value = serde_json::from_slice(&crit.stdout).expect("valid json");
        assert!(
            v["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule_id"] == "LRD-002" && f["severity"] == "high"),
            "{label}: expected High LRD-002 on version bump, got {v}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_trusted_registries_pins_configured_non_root_url_path_prefix() {
    let dir = temp_dir("trusted-prefix");
    let pol = dir.join("policy.toml");
    fs::write(
        &pol,
        "trusted_registries = [\"https://npm.internal.example/artifactory/api/npm/npm-virtual/\"]\n",
    )
    .unwrap();

    let npm_old = dir.join("old-package-lock.json");
    fs::write(
        &npm_old,
        r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#,
    )
    .unwrap();

    // Matching path prefix passes cleanly with zero LRD-002.
    let npm_ok = dir.join("ok-package-lock.json");
    fs::write(
        &npm_ok,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"corp-lib": "1.0.0", "@corp/ui": "2.0.0"}},
    "node_modules/corp-lib": {
      "version": "1.0.0",
      "resolved": "https://npm.internal.example/artifactory/api/npm/npm-virtual/corp-lib/-/corp-lib-1.0.0.tgz",
      "integrity": "sha512-aaa"
    },
    "node_modules/@corp/ui": {
      "version": "2.0.0",
      "resolved": "https://npm.internal.example/artifactory/api/npm/npm-virtual/@corp/ui/-/ui-2.0.0.tgz",
      "integrity": "sha512-bbb"
    }
  }
}"#,
    )
    .unwrap();
    let ok = bin()
        .args([
            "diff",
            npm_old.to_str().unwrap(),
            npm_ok.to_str().unwrap(),
            "--policy",
            pol.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run prefix-matched diff");
    assert_eq!(
        ok.status.code(),
        Some(0),
        "matching path prefix must pass: {}",
        String::from_utf8_lossy(&ok.stdout)
    );

    // Sibling prefix (`npm-virtual-evil`) and unrelated path (`user-uploads`) must stay Critical LRD-002.
    for (label, url) in [
        (
            "sibling-prefix",
            "https://npm.internal.example/artifactory/api/npm/npm-virtual-evil/corp-lib/-/corp-lib-1.0.0.tgz",
        ),
        (
            "other-path",
            "https://npm.internal.example/user-uploads/corp-lib/-/corp-lib-1.0.0.tgz",
        ),
    ] {
        let npm_bad = dir.join(format!("bad-{label}-package-lock.json"));
        fs::write(
            &npm_bad,
            format!(
                r#"{{
  "lockfileVersion": 3,
  "packages": {{
    "": {{"name": "app", "dependencies": {{"corp-lib": "1.0.0"}}}},
    "node_modules/corp-lib": {{
      "version": "1.0.0",
      "resolved": "{url}",
      "integrity": "sha512-aaa"
    }}
  }}
}}"#
            ),
        )
        .unwrap();
        let bad = bin()
            .args([
                "diff",
                npm_old.to_str().unwrap(),
                npm_bad.to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--as-of",
                FIXED_AS_OF,
                "--fail-on",
                "critical",
                "--format",
                "json",
            ])
            .output()
            .expect("run prefix-mismatch diff");
        assert_eq!(
            bad.status.code(),
            Some(1),
            "{label}: mismatched mirror path prefix must fail --fail-on critical: {}",
            String::from_utf8_lossy(&bad.stdout)
        );
        let v: Value = serde_json::from_slice(&bad.stdout).expect("valid json");
        assert!(v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "LRD-002" && f["severity"] == "critical"));
    }

    let _ = fs::remove_dir_all(&dir);
}
