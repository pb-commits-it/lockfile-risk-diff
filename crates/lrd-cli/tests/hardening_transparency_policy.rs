//! CLI-level regression tests for Go SumDB trust configuration, policy wiring
//! (`deny_unknown_fields`, `trusted_registries`, `fail_on`, `freshness_days`), and
//! `git-diff` path handling.

use lrd_core::transparency::{build_signed_go_sumdb_proof, BundleManifest, RegistryPackageMeta};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-htp-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
}

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out: Output = bin().args(args).output().expect("run binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

// ---------------------------------------------------------------------------
// Go SumDB trust configuration
// ---------------------------------------------------------------------------

const MUX_ZIP: &str = "h1:TuBL49tXwgrFYWhqrNgrUNEY92u81SPhu7sTdzQEiWY=";
const MUX_MOD: &str = "h1:AKf9I4AEqPTmMytcMc0KkNouC66V3BtZ4qD5fmWSiMQ=";
const GO_BASE: &str =
    "golang.org/x/sync v0.10.0 h1:AAAA=\ngolang.org/x/sync v0.10.0/go.mod h1:BBBB=\n";

/// Writes base/head go.sum files plus a bundle whose mux proof is signed by a test key.
/// Returns `(dir, old, new, bundle_dir, test_verifier_key)`.
fn go_sumdb_fixture(label: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, String) {
    let dir = temp_dir(label);
    let record = format!(
        "github.com/gorilla/mux v1.8.1 {MUX_ZIP}\ngithub.com/gorilla/mux v1.8.1/go.mod {MUX_MOD}\n"
    );
    let old = dir.join("old.sum");
    let new = dir.join("new.sum");
    fs::write(&old, GO_BASE).unwrap();
    fs::write(&new, format!("{GO_BASE}{record}")).unwrap();

    let proof = build_signed_go_sumdb_proof(
        [0x42u8; 32],
        "sum.example.test",
        &record,
        Some("golang.org/x/sync v0.10.0 h1:AAAA=\n"),
    );
    let key = proof.verifier_key.clone().unwrap();
    let mut manifest = BundleManifest::default();
    manifest.packages.insert(
        "go:github.com/gorilla/mux@v1.8.1".to_string(),
        RegistryPackageMeta {
            go_sumdb_proof: Some(proof),
            ..RegistryPackageMeta::default()
        },
    );
    let bundle = dir.join("bundle");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(
        bundle.join("metadata.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    (dir, old, new, bundle, key)
}

fn mux_check(stdout: &str) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_str(stdout).expect("json report");
    v["transparency"]["go_sumdb"]
        .as_array()
        .expect("transparency.go_sumdb array")
        .iter()
        .find(|c| c["module"] == "github.com/gorilla/mux")
        .cloned()
        .expect("mux transparency entry")
}

#[cfg(unix)]
#[test]
fn sumdb_self_signed_bundle_fails_without_configured_key() {
    let (dir, old, new, bundle, _key) = go_sumdb_fixture("sumdb-untrusted");
    let (code, stdout, stderr) = run(&[
        "diff",
        p(&old),
        p(&new),
        "--ecosystem",
        "go",
        "--bundle",
        p(&bundle),
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(1), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("\"LRD-004\""), "{stdout}");
    let check = mux_check(&stdout);
    assert_eq!(check["note_signature_verified"], false);
    assert_eq!(check["inclusion_verified"], false);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn sumdb_key_flag_trusts_additional_verifier() {
    let (dir, old, new, bundle, key) = go_sumdb_fixture("sumdb-flag");
    let (code, stdout, stderr) = run(&[
        "diff",
        p(&old),
        p(&new),
        "--ecosystem",
        "go",
        "--bundle",
        p(&bundle),
        "--sumdb-key",
        &key,
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(0), "stdout={stdout} stderr={stderr}");
    assert!(!stdout.contains("\"LRD-004\""), "{stdout}");
    let check = mux_check(&stdout);
    assert_eq!(check["note_signature_verified"], true);
    assert_eq!(check["inclusion_verified"], true);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn sumdb_key_from_policy_trusts_additional_verifier() {
    let (dir, old, new, bundle, key) = go_sumdb_fixture("sumdb-policy");
    let policy = dir.join("policy.toml");
    fs::write(&policy, format!("sumdb_keys = [\"{key}\"]\n")).unwrap();
    let (code, stdout, stderr) = run(&[
        "diff",
        p(&old),
        p(&new),
        "--ecosystem",
        "go",
        "--bundle",
        p(&bundle),
        "--policy",
        p(&policy),
        "--format",
        "json",
    ]);
    assert_eq!(code, Some(0), "stdout={stdout} stderr={stderr}");
    assert_eq!(mux_check(&stdout)["note_signature_verified"], true);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn invalid_sumdb_key_is_a_usage_error() {
    let (dir, old, new, bundle, _key) = go_sumdb_fixture("sumdb-bad");
    let (code, _stdout, stderr) = run(&[
        "diff",
        p(&old),
        p(&new),
        "--ecosystem",
        "go",
        "--bundle",
        p(&bundle),
        "--sumdb-key",
        "not-a-key",
    ]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("invalid --sumdb-key"), "{stderr}");
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Policy wiring
// ---------------------------------------------------------------------------

fn cargo_lock(serde_ver: &str, serde_source: &str) -> String {
    format!(
        r#"version = 4

[[package]]
name = "demo-app"
version = "0.1.0"
dependencies = [
 "serde",
]

[[package]]
name = "serde"
version = "{serde_ver}"
source = "{serde_source}"
checksum = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
"#
    )
}

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CUSTOM_REG: &str = "sparse+https://cargo.internal.example/index/";

#[test]
fn trusted_registry_in_policy_suppresses_lrd002() {
    let dir = temp_dir("trusted-reg");
    let old = dir.join("old-Cargo.lock");
    let new = dir.join("new-Cargo.lock");
    fs::write(&old, cargo_lock("1.0.200", CUSTOM_REG)).unwrap();
    fs::write(&new, cargo_lock("1.0.201", CUSTOM_REG)).unwrap();

    let base_args = [
        "diff",
        p(&old),
        p(&new),
        "--ecosystem",
        "cargo",
        "--format",
        "json",
    ];
    let (_, stdout, _) = run(&base_args);
    assert!(
        stdout.contains("\"LRD-002\""),
        "custom registry should be flagged without policy: {stdout}"
    );

    let policy = dir.join("policy.toml");
    fs::write(
        &policy,
        "trusted_registries = [\"cargo.internal.example\"]\n",
    )
    .unwrap();
    let mut args = base_args.to_vec();
    args.extend(["--policy", p(&policy)]);
    let (code, stdout, stderr) = run(&args);
    assert!(
        !stdout.contains("\"LRD-002\""),
        "trusted registry must not produce LRD-002: {stdout} {stderr}"
    );
    assert_eq!(code, Some(0), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn policy_fail_on_applies_unless_cli_flag_given() {
    // A crates.io downgrade only yields a Medium LRD-009.
    let dir = temp_dir("fail-on");
    let old = dir.join("old-Cargo.lock");
    let new = dir.join("new-Cargo.lock");
    fs::write(&old, cargo_lock("1.0.200", CRATES_IO)).unwrap();
    fs::write(&new, cargo_lock("1.0.100", CRATES_IO)).unwrap();
    let policy = dir.join("policy.toml");
    fs::write(&policy, "fail_on = \"medium\"\n").unwrap();

    let (code, stdout, _) = run(&["diff", p(&old), p(&new), "--format", "json"]);
    assert!(stdout.contains("\"LRD-009\""), "{stdout}");
    assert_eq!(code, Some(0), "default threshold High: Medium passes");

    let (code, stdout, _) = run(&[
        "diff",
        p(&old),
        p(&new),
        "--format",
        "json",
        "--policy",
        p(&policy),
    ]);
    assert_eq!(code, Some(1), "policy fail_on=medium applies: {stdout}");

    let (code, stdout, _) = run(&[
        "diff",
        p(&old),
        p(&new),
        "--format",
        "json",
        "--policy",
        p(&policy),
        "--fail-on",
        "high",
    ]);
    assert_eq!(code, Some(0), "explicit CLI --fail-on wins: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

fn pnpm_single(ver: &str) -> String {
    format!(
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      left-pad:\n        specifier: ^1.0.0\n        version: {ver}\npackages:\n  left-pad@{ver}:\n    resolution: {{integrity: sha512-abc{ver}}}\nsnapshots:\n  left-pad@{ver}: {{}}\n"
    )
}

#[cfg(unix)]
#[test]
fn explicit_cli_freshness_days_wins_over_policy() {
    let dir = temp_dir("freshness");
    let old = dir.join("old-pnpm-lock.yaml");
    let new = dir.join("new-pnpm-lock.yaml");
    fs::write(&old, pnpm_single("1.0.0")).unwrap();
    fs::write(&new, pnpm_single("1.0.1")).unwrap();
    let bundle = dir.join("bundle");
    fs::create_dir_all(&bundle).unwrap();
    // Published three days before the evaluation time.
    fs::write(
        bundle.join("metadata.json"),
        r#"{"packages": {"pnpm:left-pad@1.0.1": {"published_at": "2026-12-20T12:00:00Z"}}}"#,
    )
    .unwrap();
    let policy = dir.join("policy.toml");
    fs::write(&policy, "freshness_days = 1\n").unwrap();

    let common = [
        "diff",
        p(&old),
        p(&new),
        "--bundle",
        p(&bundle),
        "--as-of",
        "2026-12-23T12:00:00Z",
        "--format",
        "json",
        "--policy",
        p(&policy),
    ];
    let (_, stdout, _) = run(&common);
    assert!(
        !stdout.contains("\"LRD-005\""),
        "policy freshness_days=1 applies when the flag is absent: {stdout}"
    );

    let mut args = common.to_vec();
    args.extend(["--freshness-days", "7"]);
    let (_, stdout, _) = run(&args);
    assert!(
        stdout.contains("\"LRD-005\""),
        "explicit --freshness-days 7 must win over policy: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Terminal safety of error output
// ---------------------------------------------------------------------------

#[test]
fn error_messages_are_sanitized_before_printing() {
    let dir = temp_dir("err-sanitize");
    let hostile = dir.join("evil\u{1b}[2J\u{202E}kcol.oguc");
    let (code, _stdout, stderr) = run(&["diff", p(&hostile), p(&hostile)]);
    assert_eq!(code, Some(2));
    assert!(stderr.starts_with("error:"), "{stderr}");
    assert!(
        !stderr.contains('\u{1b}') && !stderr.contains('\u{202E}'),
        "raw control characters reached the terminal: {stderr:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}
