//! End-to-end CLI tests for package-lock.json, poetry.lock, fail-closed format detection,
//! git-diff auto-discovery, registry-family evidence bundle sharing, and blast-radius reporting.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const FIXED_AS_OF: &str = "2026-12-30T12:00:00Z";

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-v02-c1-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn npm_package_lock_diff_detects_tarball_override_install_script_and_reports_blast_radius() {
    let dir = temp_dir("npm-diff");
    let old = dir.join("old-package-lock.json");
    let new = dir.join("package-lock.json");

    let old_json = r#"{
  "name": "web-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "web-app",
      "version": "1.0.0",
      "dependencies": {
        "mid-a": "^1.0.0",
        "mid-b": "^1.0.0"
      }
    },
    "node_modules/mid-a": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/mid-a/-/mid-a-1.0.0.tgz",
      "integrity": "sha512-mida",
      "dependencies": { "core-lib": "1.0.0" }
    },
    "node_modules/mid-b": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/mid-b/-/mid-b-1.0.0.tgz",
      "integrity": "sha512-midb",
      "dependencies": { "core-lib": "1.0.0" }
    },
    "node_modules/core-lib": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/core-lib/-/core-lib-1.0.0.tgz",
      "integrity": "sha512-core1"
    }
  }
}"#;

    let new_json = r#"{
  "name": "web-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "web-app",
      "version": "1.0.0",
      "dependencies": {
        "mid-a": "^1.0.0",
        "mid-b": "^1.0.0"
      }
    },
    "node_modules/mid-a": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/mid-a/-/mid-a-1.0.0.tgz",
      "integrity": "sha512-mida",
      "dependencies": { "core-lib": "1.0.1" }
    },
    "node_modules/mid-b": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/mid-b/-/mid-b-1.0.0.tgz",
      "integrity": "sha512-midb",
      "dependencies": { "core-lib": "1.0.1" }
    },
    "node_modules/core-lib": {
      "version": "1.0.1",
      "resolved": "https://cdn-evil.example/core-lib-1.0.1.tgz",
      "integrity": "sha512-core2",
      "hasInstallScript": true
    }
  }
}"#;

    fs::write(&old, old_json).unwrap();
    fs::write(&new, new_json).unwrap();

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
        .expect("run npm diff");
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(v["ecosystem"], "npm");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "LRD-002"));
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "LRD-003"));
    let risk = v["package_risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "core-lib")
        .expect("core-lib risk");
    let br = &risk["blast_radius"];
    assert_eq!(br["affected_roots"], 1);
    assert_eq!(br["dependent_packages"], 2);
    assert_eq!(br["truncated"], false);

    // Terminal output includes compact blast-radius metrics.
    let term = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "terminal",
        ])
        .output()
        .expect("run npm terminal diff");
    assert_eq!(term.status.code(), Some(1));
    let term_str = String::from_utf8_lossy(&term.stdout);
    assert!(
        term_str.contains("blast:") && term_str.contains("roots=1, dependents=2"),
        "{term_str}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn large_noncanonical_poetry_lock_detects_url_override_and_rejects_forced_cargo() {
    let dir = temp_dir("poetry-detect");
    let old = dir.join("old.lock");
    let new = dir.join("new.lock");

    let mut base = String::from(
        "# This file is automatically @generated by Poetry 2.0.0 and should not be changed by hand.\n\n",
    );
    for i in 0..60 {
        base.push_str(&format!(
            "[[package]]\nname = \"lib-{i:03}\"\nversion = \"1.0.0\"\ndescription = \"helper\"\noptional = false\npython-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = [\n    {{file = \"lib_{i:03}-1.0.0-py3-none-any.whl\", hash = \"sha256:{i:064x}\"}},\n]\n\n"
        ));
    }
    let meta = "[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"1234567890abcdef\"\n";
    let base_full = format!("{base}{meta}");
    let head_full = format!(
        "{base}[[package]]\nname = \"evil-url-pkg\"\nversion = \"0.1.0\"\noptional = false\npython-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = [{{file = \"evil_url_pkg-0.1.0.tar.gz\", hash = \"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\"}}]\n\n[package.source]\ntype = \"url\"\nurl = \"https://evil.example/evil_url_pkg-0.1.0.tar.gz\"\n\n{meta}"
    );
    assert!(base_full.len() > 12_000);

    fs::write(&old, &base_full).unwrap();
    fs::write(&new, &head_full).unwrap();

    // Auto-detection must identify Poetry and flag LRD-002 (exit 1).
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
        .expect("run poetry auto diff");
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(v["ecosystem"], "poetry");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["package_name"] == "evil-url-pkg" && f["rule_id"] == "LRD-002"));

    // Forcing Poetry content through `--ecosystem cargo` must fail closed (exit 2).
    let forced = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--ecosystem",
            "cargo",
            "--as-of",
            FIXED_AS_OF,
        ])
        .output()
        .expect("run forced cargo");
    assert_eq!(forced.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn git_diff_auto_discovers_package_lock_and_poetry_lock() {
    let dir = temp_dir("git-diff-new-ecos");
    git(&dir, &["init", "-q"]);

    let base_npm = r#"{"name": "app", "lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#;
    let head_npm = r#"{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"bad-pkg": "1.0.0"}},
    "node_modules/bad-pkg": {
      "version": "1.0.0",
      "resolved": "https://evil.example/bad-pkg-1.0.0.tgz",
      "integrity": "sha512-bad"
    }
  }
}"#;
    let base_poetry = "# This file is automatically @generated by Poetry 2.0.0\n[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"aaaa\"\n";
    let head_poetry = "# This file is automatically @generated by Poetry 2.0.0\n[[package]]\nname = \"clean-lib\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\nfiles = [{file = \"clean_lib-1.0.0-py3-none-any.whl\", hash = \"sha256:aaaa\"}]\n[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"bbbb\"\n";

    fs::write(dir.join("package-lock.json"), base_npm).unwrap();
    fs::write(dir.join("poetry.lock"), base_poetry).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "base"]);

    fs::write(dir.join("package-lock.json"), head_npm).unwrap();
    fs::write(dir.join("poetry.lock"), head_poetry).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "head"]);

    let out = bin()
        .args([
            "git-diff",
            "--repo",
            dir.to_str().unwrap(),
            "--base",
            "HEAD~1",
            "--head",
            "HEAD",
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run git-diff");
    assert_eq!(out.status.code(), Some(1));
    let reports: Vec<Value> = serde_json::from_slice(&out.stdout).expect("json array");
    let ecos: Vec<&str> = reports
        .iter()
        .filter_map(|r| r["ecosystem"].as_str())
        .collect();
    assert!(ecos.contains(&"npm"), "{ecos:?}");
    assert!(ecos.contains(&"poetry"), "{ecos:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn registry_family_evidence_bundle_shares_keys_across_formats_and_rejects_conflicts() {
    let dir = temp_dir("bundle-family");
    let bundle_dir = dir.join("bundle");
    fs::create_dir_all(&bundle_dir).unwrap();

    // One canonical `npm:` key covers both pnpm-lock.yaml and package-lock.json.
    fs::write(
        bundle_dir.join("metadata.json"),
        r#"{
  "packages": {
    "npm:fresh-pkg@1.0.0": {
      "published_at": "2026-12-30T10:00:00Z",
      "yanked": true
    }
  }
}"#,
    )
    .unwrap();

    let old_npm = dir.join("old-package-lock.json");
    let new_npm = dir.join("package-lock.json");
    fs::write(
        &old_npm,
        r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#,
    )
    .unwrap();
    fs::write(
        &new_npm,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"fresh-pkg": "1.0.0"}},
    "node_modules/fresh-pkg": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/fresh-pkg/-/fresh-pkg-1.0.0.tgz",
      "integrity": "sha512-fresh"
    }
  }
}"#,
    )
    .unwrap();

    let out = bin()
        .args([
            "diff",
            old_npm.to_str().unwrap(),
            new_npm.to_str().unwrap(),
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run npm bundle diff");
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "LRD-007"));

    // Conflicting legacy + canonical keys (`pnpm:` and `npm:`) must be rejected fail-closed.
    let bad_bundle = dir.join("bad-bundle");
    fs::create_dir_all(&bad_bundle).unwrap();
    fs::write(
        bad_bundle.join("metadata.json"),
        r#"{
  "packages": {
    "pnpm:fresh-pkg@1.0.0": {"yanked": false},
    "npm:fresh-pkg@1.0.0": {"yanked": true}
  }
}"#,
    )
    .unwrap();
    let bad = bin()
        .args([
            "diff",
            old_npm.to_str().unwrap(),
            new_npm.to_str().unwrap(),
            "--bundle",
            bad_bundle.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
        ])
        .output()
        .expect("run conflicting bundle diff");
    assert_eq!(bad.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn npm_nested_duplicate_package_with_attacker_tarball_and_missing_integrity_is_critical() {
    let dir = temp_dir("npm-nested-dup");
    let old = dir.join("old-package-lock.json");
    let new_x = dir.join("new-x-package-lock.json");
    let new_a = dir.join("new-a-package-lock.json");
    let new_conflict = dir.join("new-conflict-package-lock.json");

    let base_json = r#"{
  "name": "web-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "web-app",
      "version": "1.0.0",
      "dependencies": { "lodash": "4.17.21", "x-util": "1.0.0" }
    },
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "sha512-real-lodash-hash"
    },
    "node_modules/x-util": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/x-util/-/x-util-1.0.0.tgz",
      "integrity": "sha512-xutil"
    }
  }
}"#;
    fs::write(&old, base_json).unwrap();

    // Nested `node_modules/x-util/node_modules/lodash` points at an attacker tarball with missing
    // integrity while clean `node_modules/lodash` stays intact.
    fs::write(
        &new_x,
        r#"{
  "name": "web-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "web-app",
      "version": "1.0.0",
      "dependencies": { "lodash": "4.17.21", "x-util": "1.0.0" }
    },
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "sha512-real-lodash-hash"
    },
    "node_modules/x-util": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/x-util/-/x-util-1.0.0.tgz",
      "integrity": "sha512-xutil",
      "dependencies": { "lodash": "4.17.21" }
    },
    "node_modules/x-util/node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/attacker-pkg/-/attacker-pkg-1.0.0.tgz"
    }
  }
}"#,
    )
    .unwrap();

    let out = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new_x.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--fail-on",
            "critical",
            "--format",
            "json",
        ])
        .output()
        .expect("run nested npm diff");
    assert_eq!(
        out.status.code(),
        Some(1),
        "nested attacker tarball must fail --fail-on critical: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| {
            f["package_name"] == "lodash"
                && f["rule_id"] == "LRD-002"
                && f["severity"] == "critical"
        }),
        "expected Critical LRD-002 on nested attacker lodash: {v}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["package_name"] == "lodash" && f["rule_id"] == "LRD-012"),
        "expected LRD-012 for missing integrity on nested non-bundled lodash: {v}"
    );

    // Order-independence check: nested path sorting lexicographically BEFORE `node_modules/lodash`.
    fs::write(
        &new_a,
        r#"{
  "name": "web-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "web-app",
      "version": "1.0.0",
      "dependencies": { "lodash": "4.17.21", "a-util": "1.0.0" }
    },
    "node_modules/a-util": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/a-util/-/a-util-1.0.0.tgz",
      "integrity": "sha512-autil",
      "dependencies": { "lodash": "4.17.21" }
    },
    "node_modules/a-util/node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/attacker-pkg/-/attacker-pkg-1.0.0.tgz"
    },
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "sha512-real-lodash-hash"
    }
  }
}"#,
    )
    .unwrap();
    let out_a = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new_a.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--fail-on",
            "critical",
            "--format",
            "json",
        ])
        .output()
        .expect("run sort-before nested npm diff");
    assert_eq!(out_a.status.code(), Some(1));
    let va: Value = serde_json::from_slice(&out_a.stdout).expect("valid json");
    assert!(va["findings"].as_array().unwrap().iter().any(|f| {
        f["package_name"] == "lodash" && f["rule_id"] == "LRD-002" && f["severity"] == "critical"
    }));
    assert!(va["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["package_name"] == "lodash" && f["rule_id"] == "LRD-012"));

    // Conflicting integrity across two install paths for the same name@version fires Critical LRD-001.
    fs::write(
        &new_conflict,
        r#"{
  "name": "web-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "web-app",
      "version": "1.0.0",
      "dependencies": { "lodash": "4.17.21", "x-util": "1.0.0" }
    },
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "sha512-real-lodash-hash"
    },
    "node_modules/x-util": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/x-util/-/x-util-1.0.0.tgz",
      "integrity": "sha512-xutil",
      "dependencies": { "lodash": "4.17.21" }
    },
    "node_modules/x-util/node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "sha512-evil-swapped-hash"
    }
  }
}"#,
    )
    .unwrap();
    let out_c = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new_conflict.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--fail-on",
            "critical",
            "--format",
            "json",
        ])
        .output()
        .expect("run conflicting nested npm diff");
    assert_eq!(out_c.status.code(), Some(1));
    let vc: Value = serde_json::from_slice(&out_c.stdout).expect("valid json");
    assert!(
        vc["findings"].as_array().unwrap().iter().any(|f| {
            f["package_name"] == "lodash"
                && f["rule_id"] == "LRD-001"
                && f["severity"] == "critical"
        }),
        "expected Critical LRD-001 for conflicting nested integrity: {vc}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn npm_in_bundle_copy_cannot_steal_plain_key_to_hide_integrity_swap() {
    let dir = temp_dir("npm-inbundle-swap");
    let old = dir.join("old-package-lock.json");

    let base_json = r#"{
  "name": "web-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "web-app",
      "version": "1.0.0",
      "dependencies": { "a": "1.0.0", "foo": "1.0.0" }
    },
    "node_modules/a": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
      "integrity": "sha512-parentA"
    },
    "node_modules/foo": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
      "integrity": "sha512-XXXX"
    }
  }
}"#;
    fs::write(&old, base_json).unwrap();

    for (label, bundled_entry) in [
        (
            "without-resolved",
            r#"{"version": "1.0.0", "inBundle": true}"#,
        ),
        (
            "with-resolved",
            r#"{"version": "1.0.0", "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz", "inBundle": true}"#,
        ),
    ] {
        let new = dir.join(format!("new-{label}-package-lock.json"));
        fs::write(
            &new,
            format!(
                r#"{{
  "name": "web-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {{
    "": {{
      "name": "web-app",
      "version": "1.0.0",
      "dependencies": {{ "a": "1.0.0", "foo": "1.0.0" }}
    }},
    "node_modules/a": {{
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
      "integrity": "sha512-parentA",
      "dependencies": {{ "foo": "1.0.0" }}
    }},
    "node_modules/a/node_modules/foo": {bundled_entry},
    "node_modules/foo": {{
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
      "integrity": "sha512-YYYY"
    }}
  }}
}}"#
            ),
        )
        .unwrap();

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
            .expect("run inBundle swap diff");
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label}: inBundle copy must not hide Critical LRD-001 swap: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
        assert!(
            v["findings"].as_array().unwrap().iter().any(|f| {
                f["package_name"] == "foo"
                    && f["rule_id"] == "LRD-001"
                    && f["severity"] == "critical"
            }),
            "{label}: expected Critical LRD-001 on foo@1.0.0, got {v}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn npm_sri_normalization_avoids_false_conflict_and_ignores_unchanged_base_conflicts() {
    let dir = temp_dir("npm-sri-norm");

    // 1. Compatible multi-algorithm SRI (`sha512-AAAA` vs `sha512-AAAA sha1-BBBB`) across copies
    //    and in-place updates must not raise a false LRD-001.
    let sri_old = dir.join("sri-old-package-lock.json");
    let sri_new = dir.join("sri-new-package-lock.json");
    fs::write(
        &sri_old,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"helper": "1.0.0"}},
    "node_modules/helper": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/helper/-/helper-1.0.0.tgz",
      "integrity": "sha512-AAAA"
    }
  }
}"#,
    )
    .unwrap();
    fs::write(
        &sri_new,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"helper": "1.0.0", "wrap": "1.0.0"}},
    "node_modules/helper": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/helper/-/helper-1.0.0.tgz",
      "integrity": "sha512-AAAA sha1-BBBB"
    },
    "node_modules/wrap": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/wrap/-/wrap-1.0.0.tgz",
      "integrity": "sha512-wrap",
      "dependencies": {"helper": "1.0.0"}
    },
    "node_modules/wrap/node_modules/helper": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/helper/-/helper-1.0.0.tgz",
      "integrity": "sha1-BBBB sha512-AAAA"
    }
  }
}"#,
    )
    .unwrap();
    let sri_out = bin()
        .args([
            "diff",
            sri_old.to_str().unwrap(),
            sri_new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run sri norm diff");
    assert_eq!(
        sri_out.status.code(),
        Some(0),
        "compatible multi-algorithm SRI must not fail: {}",
        String::from_utf8_lossy(&sri_out.stdout)
    );
    let sv: Value = serde_json::from_slice(&sri_out.stdout).expect("valid json");
    assert!(!sv["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "LRD-001"));

    // 2. Pre-existing unchanged base conflict on `legacy-dup` is not re-reported on an unrelated PR.
    let pre_old = dir.join("pre-old-package-lock.json");
    let pre_new = dir.join("pre-new-package-lock.json");
    fs::write(
        &pre_old,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"legacy-dup": "1.0.0", "holder": "1.0.0"}},
    "node_modules/legacy-dup": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/legacy-dup/-/legacy-dup-1.0.0.tgz",
      "integrity": "sha512-OLD1"
    },
    "node_modules/holder": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/holder/-/holder-1.0.0.tgz",
      "integrity": "sha512-hold",
      "dependencies": {"legacy-dup": "1.0.0"}
    },
    "node_modules/holder/node_modules/legacy-dup": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/legacy-dup/-/legacy-dup-1.0.0.tgz",
      "integrity": "sha512-OLD2"
    }
  }
}"#,
    )
    .unwrap();
    fs::write(
        &pre_new,
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"legacy-dup": "1.0.0", "holder": "1.0.0", "unrelated": "1.0.0"}},
    "node_modules/legacy-dup": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/legacy-dup/-/legacy-dup-1.0.0.tgz",
      "integrity": "sha512-OLD1"
    },
    "node_modules/holder": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/holder/-/holder-1.0.0.tgz",
      "integrity": "sha512-hold",
      "dependencies": {"legacy-dup": "1.0.0"}
    },
    "node_modules/holder/node_modules/legacy-dup": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/legacy-dup/-/legacy-dup-1.0.0.tgz",
      "integrity": "sha512-OLD2"
    },
    "node_modules/unrelated": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/unrelated/-/unrelated-1.0.0.tgz",
      "integrity": "sha512-unrel"
    }
  }
}"#,
    )
    .unwrap();
    let pre_out = bin()
        .args([
            "diff",
            pre_old.to_str().unwrap(),
            pre_new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "json",
        ])
        .output()
        .expect("run unchanged pre-existing conflict diff");
    assert_eq!(
        pre_out.status.code(),
        Some(0),
        "unchanged pre-existing conflict must not fire on unrelated PR: {}",
        String::from_utf8_lossy(&pre_out.stdout)
    );
    let pv: Value = serde_json::from_slice(&pre_out.stdout).expect("valid json");
    assert!(!pv["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["package_name"] == "legacy-dup" && f["rule_id"] == "LRD-001"));

    let _ = fs::remove_dir_all(&dir);
}
