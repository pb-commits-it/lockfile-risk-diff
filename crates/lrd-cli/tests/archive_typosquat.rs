use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-at-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
}

#[test]
fn typosquat_detection_across_all_four_ecosystems() {
    let dir = temp_dir("typosquats");

    // 1. npm/pnpm: crossenv (delimiter removal of cross-env) & flatmap-stream (combo-squat of map-stream)
    let old_pnpm = dir.join("old-pnpm-lock.yaml");
    let new_pnpm = dir.join("new-pnpm-lock.yaml");
    fs::write(
        &old_pnpm,
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\npackages: {}\nsnapshots: {}\n",
    )
    .unwrap();
    fs::write(
        &new_pnpm,
        r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      crossenv:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  crossenv@1.0.0:
    resolution: {integrity: sha512-aaaa}
snapshots:
  crossenv@1.0.0: {}
"#,
    )
    .unwrap();

    let out = bin()
        .args([
            "diff",
            old_pnpm.to_str().unwrap(),
            new_pnpm.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "crossenv should fail on LRD-008"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"LRD-008\""), "expected LRD-008: {stdout}");
    assert!(
        stdout.contains("cross-env"),
        "expected match target cross-env: {stdout}"
    );

    // 2. PyPI/uv: reqeusts (DL transposition of requests) and colourama (DL edit of colorama)
    let old_uv = dir.join("old-uv.lock");
    let new_uv = dir.join("new-uv.lock");
    fs::write(&old_uv, "version = 1\n").unwrap();
    fs::write(
        &new_uv,
        r#"version = 1

[[package]]
name = "reqeusts"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://files.pythonhosted.org/packages/reqeusts-2.32.3-py3-none-any.whl", hash = "sha256:aaaa" }]
"#,
    )
    .unwrap();
    let out_uv = bin()
        .args([
            "diff",
            old_uv.to_str().unwrap(),
            new_uv.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_uv.status.code(), Some(1));
    let s_uv = String::from_utf8_lossy(&out_uv.stdout);
    assert!(
        s_uv.contains("\"LRD-008\""),
        "expected LRD-008 for reqeusts: {s_uv}"
    );
    assert!(
        s_uv.contains("requests"),
        "expected target requests: {s_uv}"
    );

    // 3. Cargo: rustdecimal (delimiter removal of rust_decimal)
    let old_cargo = dir.join("old-Cargo.lock");
    let new_cargo = dir.join("new-Cargo.lock");
    fs::write(&old_cargo, "version = 4\n").unwrap();
    fs::write(
        &new_cargo,
        r#"version = 4

[[package]]
name = "rustdecimal"
version = "1.23.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#,
    )
    .unwrap();
    let out_cargo = bin()
        .args([
            "diff",
            old_cargo.to_str().unwrap(),
            new_cargo.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_cargo.status.code(), Some(1));
    let s_cargo = String::from_utf8_lossy(&out_cargo.stdout);
    assert!(
        s_cargo.contains("\"LRD-008\""),
        "expected LRD-008 for rustdecimal: {s_cargo}"
    );
    assert!(
        s_cargo.contains("rust_decimal"),
        "expected target rust_decimal: {s_cargo}"
    );

    // 4. Go: github.com/boltdb-go/bolt (org combo-squat of github.com/boltdb/bolt)
    let old_go = dir.join("old-go.sum");
    let new_go = dir.join("new-go.sum");
    fs::write(&old_go, "").unwrap();
    fs::write(
        &new_go,
        "github.com/boltdb-go/bolt v1.3.1 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
    )
    .unwrap();
    let out_go = bin()
        .args([
            "diff",
            old_go.to_str().unwrap(),
            new_go.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_go.status.code(), Some(1));
    let s_go = String::from_utf8_lossy(&out_go.stdout);
    assert!(
        s_go.contains("\"LRD-008\""),
        "expected LRD-008 for boltdb-go: {s_go}"
    );
    assert!(
        s_go.contains("github.com/boltdb/bolt"),
        "expected target boltdb/bolt: {s_go}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn benign_popular_and_companion_packages_do_not_false_positive_typosquat() {
    let dir = temp_dir("typosquat-benign");
    let old_cargo = dir.join("old-Cargo.lock");
    let new_cargo = dir.join("new-Cargo.lock");
    fs::write(
        &old_cargo,
        r#"version = 4
[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"
"#,
    )
    .unwrap();
    fs::write(
        &new_cargo,
        r#"version = 4
[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"

[[package]]
name = "serde_json"
version = "1.0.132"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"

[[package]]
name = "serde_derive"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3333333333333333333333333333333333333333333333333333333333333333"
"#,
    )
    .unwrap();

    let out = bin()
        .args([
            "diff",
            old_cargo.to_str().unwrap(),
            new_cargo.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "benign serde companions must not trigger LRD-008: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = fs::remove_dir_all(&dir);
}
