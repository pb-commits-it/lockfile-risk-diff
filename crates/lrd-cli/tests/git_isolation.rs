//! `git-diff` isolation and completeness: `go.mod`-only changes, per-side companion paths on
//! renames, inherited `GIT_*` environment, partial clones and unreadable required blobs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-gi-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Run git for fixture setup with a clean, deterministic environment.
fn git(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let out = cmd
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
            "-c",
            "protocol.file.allow=always",
        ])
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_all(dir: &Path, msg: &str) -> String {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
}

const LOCK_V1: &str = "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n";
const LOCK_V2: &str = "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.2.0\"\n";

const GO_MOD: &str = "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/net v0.20.0\n";
const GO_SUM: &str = "golang.org/x/net v0.20.0 h1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=\n\
golang.org/x/net v0.20.0/go.mod h1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=\n";

#[test]
fn go_mod_only_replace_change_is_audited() {
    let dir = temp_dir("gomod-only");
    git(&dir, &["init", "-q"]);
    fs::write(dir.join("go.mod"), GO_MOD).unwrap();
    fs::write(dir.join("go.sum"), GO_SUM).unwrap();
    commit_all(&dir, "base");
    // A replacement to a local directory adds no go.sum lines: only go.mod changes.
    fs::write(
        dir.join("go.mod"),
        format!("{GO_MOD}\nreplace golang.org/x/net => ../evil-net\n"),
    )
    .unwrap();
    commit_all(&dir, "head");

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
            "--fail-on",
            "medium",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(1),
        "go.mod-only replace must be audited and fail: {stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("LRD-002"), "{stdout}");
    assert!(stdout.contains("go.sum"), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inherited_git_dir_does_not_redirect_the_audited_repository() {
    let target = temp_dir("target");
    git(&target, &["init", "-q"]);
    fs::write(target.join("Cargo.lock"), LOCK_V1).unwrap();
    commit_all(&target, "base");
    fs::write(target.join("Cargo.lock"), LOCK_V2).unwrap();
    commit_all(&target, "head");

    let decoy = temp_dir("decoy");
    git(&decoy, &["init", "-q"]);
    fs::write(decoy.join("README"), "a").unwrap();
    commit_all(&decoy, "base");
    fs::write(decoy.join("README"), "b").unwrap();
    commit_all(&decoy, "head");

    let out = bin()
        .env("GIT_DIR", decoy.join(".git"))
        .env("GIT_WORK_TREE", &decoy)
        .env("GIT_OBJECT_DIRECTORY", decoy.join(".git/objects"))
        .args([
            "git-diff",
            "--repo",
            target.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("Cargo.lock"),
        "the --repo repository must be audited, not GIT_DIR: {stdout}"
    );
    let _ = fs::remove_dir_all(&target);
    let _ = fs::remove_dir_all(&decoy);
}

#[test]
fn unreadable_required_blob_is_exit_2_not_an_empty_lockfile() {
    let dir = temp_dir("corrupt");
    git(&dir, &["init", "-q"]);
    fs::write(dir.join("Cargo.lock"), LOCK_V1).unwrap();
    commit_all(&dir, "base");
    let blob = git(&dir, &["rev-parse", "HEAD:Cargo.lock"]);
    fs::write(dir.join("Cargo.lock"), LOCK_V2).unwrap();
    commit_all(&dir, "head");
    // Remove the base blob's loose object so reading it fails.
    let obj = dir.join(".git/objects").join(&blob[..2]).join(&blob[2..]);
    fs::remove_file(&obj).expect("loose base blob exists");

    let out = bin()
        .args([
            "git-diff",
            "--repo",
            dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "a missing required blob must be an error: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn partial_clone_missing_blob_fails_without_fetching() {
    let root = temp_dir("partial");
    let origin = root.join("origin");
    fs::create_dir_all(&origin).unwrap();
    git(&origin, &["init", "-q"]);
    git(&origin, &["config", "uploadpack.allowFilter", "true"]);
    git(
        &origin,
        &["config", "uploadpack.allowAnySHA1InWant", "true"],
    );
    fs::write(origin.join("Cargo.lock"), LOCK_V1).unwrap();
    commit_all(&origin, "base");
    fs::write(origin.join("Cargo.lock"), LOCK_V2).unwrap();
    commit_all(&origin, "head");

    let url = format!("file://{}", origin.display());
    git(
        &root,
        &[
            "clone",
            "-q",
            "--no-checkout",
            "--filter=blob:none",
            &url,
            "clone",
        ],
    );
    let clone = root.join("clone");
    let missing_before = git(
        &clone,
        &["rev-list", "--objects", "--missing=print", "--all"],
    );
    assert!(
        missing_before.lines().any(|l| l.starts_with('?')),
        "fixture must start with missing blobs"
    );

    let out = bin()
        .args([
            "git-diff",
            "--repo",
            clone.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "missing objects must fail closed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let missing_after = git(
        &clone,
        &["rev-list", "--objects", "--missing=print", "--all"],
    );
    assert_eq!(
        missing_before
            .lines()
            .filter(|l| l.starts_with('?'))
            .count(),
        missing_after.lines().filter(|l| l.starts_with('?')).count(),
        "git-diff must not lazily fetch missing objects"
    );
    let _ = fs::remove_dir_all(&root);
}
