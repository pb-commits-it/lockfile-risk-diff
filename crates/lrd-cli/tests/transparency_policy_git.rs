use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-tp-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
}

// Evidence bundles are supported on Unix-like systems only.
#[cfg(unix)]
#[test]
fn bundle_transparency_freshness_maintainer_shift_provenance_and_policy_allowlist() {
    let dir = temp_dir("bundle-policy");
    let old_lock = dir.join("old-pnpm-lock.yaml");
    let new_lock = dir.join("new-pnpm-lock.yaml");
    let bundle_dir = dir.join("bundle");
    fs::create_dir_all(bundle_dir.join("archives")).unwrap();

    fs::write(
        &old_lock,
        r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      ua-parser-js:
        specifier: ^0.7.28
        version: 0.7.28
packages:
  ua-parser-js@0.7.28:
    resolution: {integrity: sha512-oldhash}
snapshots:
  ua-parser-js@0.7.28: {}
"#,
    )
    .unwrap();

    fs::write(
        &new_lock,
        r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      ua-parser-js:
        specifier: ^0.7.28
        version: 0.7.29
packages:
  ua-parser-js@0.7.29:
    resolution: {integrity: sha512-wronghash}
snapshots:
  ua-parser-js@0.7.29: {}
"#,
    )
    .unwrap();

    // Evidence bundle metadata triggering LRD-004 (digest mismatch), LRD-005 (2h fresh),
    // LRD-006 (maintainer shift), and LRD-007 (yanked + provenance drop).
    fs::write(
        bundle_dir.join("metadata.json"),
        r#"{
  "packages": {
    "pnpm:ua-parser-js@0.7.28": {
      "checksums": {"tarball": "sha512-oldhash"},
      "published_at": "2025-01-10T00:00:00Z",
      "publisher": "owner-a",
      "maintainers": ["owner-a"],
      "repository_url": "https://example.com/owner-a/ua-parser-js",
      "yanked": false,
      "has_provenance": true
    },
    "pnpm:ua-parser-js@0.7.29": {
      "checksums": {"tarball": "sha512-realregistryhash"},
      "published_at": "2026-12-23T10:00:00Z",
      "publisher": "owner-b",
      "maintainers": ["owner-b"],
      "repository_url": "https://example.com/owner-b/ua-parser-js",
      "yanked": true,
      "has_provenance": false
    }
  }
}"#,
    )
    .unwrap();

    let out = bin()
        .args([
            "diff",
            old_lock.to_str().unwrap(),
            new_lock.to_str().unwrap(),
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--as-of",
            "2026-12-23T12:00:00Z",
            "--format",
            "json",
        ])
        .output()
        .expect("run bundle diff");

    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"LRD-004\""), "missing LRD-004: {stdout}");
    assert!(stdout.contains("\"LRD-005\""), "missing LRD-005: {stdout}");
    assert!(stdout.contains("\"LRD-006\""), "missing LRD-006: {stdout}");
    assert!(stdout.contains("\"LRD-007\""), "missing LRD-007: {stdout}");
    assert!(
        stdout.contains("\"transparency_mode\": \"bundle\""),
        "expected bundle mode: {stdout}"
    );

    // Test policy allowlist: expired entry emits warning and does NOT suppress;
    // active entry without allow_critical suppresses High (LRD-006) but NOT Critical (LRD-004).
    let policy_path = dir.join("lockfile-risk-diff.toml");
    fs::write(
        &policy_path,
        r#"freshness_days = 7

[[allowlist]]
package = "ua-parser-js"
rule = "LRD-006"
reason = "verified planned transfer"
expires = "2027-01-01T00:00:00Z"

[[allowlist]]
package = "ua-parser-js"
rule = "LRD-004"
reason = "attempted critical suppression without opt-in"
expires = "2027-01-01T00:00:00Z"

[[allowlist]]
package = "ua-parser-js"
rule = "LRD-007"
reason = "expired waiver"
expires = "2026-01-01T00:00:00Z"
"#,
    )
    .unwrap();

    let out_pol = bin()
        .args([
            "diff",
            old_lock.to_str().unwrap(),
            new_lock.to_str().unwrap(),
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--as-of",
            "2026-12-23T12:00:00Z",
            "--format",
            "json",
        ])
        .output()
        .expect("run policy diff");

    assert_eq!(
        out_pol.status.code(),
        Some(1),
        "Critical LRD-004 must still fail"
    );
    let sp = String::from_utf8_lossy(&out_pol.stdout);
    assert!(
        sp.contains("\"suppressed\": true"),
        "LRD-006 should be suppressed: {sp}"
    );
    assert!(
        sp.contains("expired"),
        "expired waiver should emit warning: {sp}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn git_diff_subcommand_discovers_changed_lockfiles_and_pairs_go_mod() {
    let dir = temp_dir("git-diff");

    let run_git = |args: &[&str]| {
        let status = Command::new("git")
            .current_dir(&dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {:?} failed", args);
    };

    run_git(&["init", "-b", "main"]);
    run_git(&["config", "--local", "user.name", "Test"]);
    run_git(&["config", "--local", "user.email", "test@example.com"]);
    run_git(&["config", "--local", "commit.gpgsign", "false"]);

    fs::write(
        dir.join("Cargo.lock"),
        r#"version = 4
[[package]]
name = "tokio"
version = "1.40.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"
"#,
    )
    .unwrap();
    run_git(&["add", "Cargo.lock"]);
    run_git(&["commit", "-m", "base"]);

    fs::write(
        dir.join("Cargo.lock"),
        r#"version = 4
[[package]]
name = "tokio"
version = "1.40.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9999999999999999999999999999999999999999999999999999999999999999"
"#,
    )
    .unwrap();
    run_git(&["add", "Cargo.lock"]);
    run_git(&["commit", "-m", "swap hash"]);

    let out = bin()
        .args([
            "git-diff",
            "--repo",
            dir.to_str().unwrap(),
            "--base",
            "HEAD~1",
            "--head",
            "HEAD",
            "--format",
            "json",
        ])
        .output()
        .expect("run git-diff");

    assert_eq!(
        out.status.code(),
        Some(1),
        "git-diff should fail on atomic hash swap"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"LRD-001\""),
        "expected LRD-001 from git-diff: {stdout}"
    );
    assert!(
        stdout.contains("Cargo.lock"),
        "expected Cargo.lock path: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}
