//! Command-line input files are read through a bounded reader: oversized and non-regular
//! files are refused before their contents are read.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-ib-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

const LOCK: &str = "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n";

fn lockfiles(dir: &Path) -> (PathBuf, PathBuf) {
    let old = dir.join("old-Cargo.lock");
    let new = dir.join("Cargo.lock");
    fs::write(&old, LOCK).unwrap();
    fs::write(&new, LOCK).unwrap();
    (old, new)
}

/// Sparse file of `len` bytes (no disk usage, reads as zeros).
fn sparse(path: &Path, len: u64) {
    let f = fs::File::create(path).unwrap();
    f.set_len(len).unwrap();
}

fn diff(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
        .arg("diff")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

const OVER_LOCKFILE_CAP: u64 = 32 * 1024 * 1024 + 1;

#[test]
fn oversized_lockfile_is_refused_before_reading() {
    let dir = temp_dir("biglock");
    let (old, _) = lockfiles(&dir);
    let big = dir.join("Cargo.lock.big");
    sparse(&big, OVER_LOCKFILE_CAP);
    let (code, err) = diff(&[
        old.to_str().unwrap(),
        big.to_str().unwrap(),
        "--ecosystem",
        "cargo",
    ]);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("byte limit for"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oversized_go_mod_companion_is_refused() {
    let dir = temp_dir("biggomod");
    let old = dir.join("old-go.sum");
    let new = dir.join("go.sum");
    fs::write(&old, "").unwrap();
    fs::write(&new, "").unwrap();
    let big = dir.join("go.mod");
    sparse(&big, OVER_LOCKFILE_CAP);
    let (code, err) = diff(&[
        old.to_str().unwrap(),
        new.to_str().unwrap(),
        "--ecosystem",
        "go",
        "--new-go-mod",
        big.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("byte limit for"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oversized_policy_and_corpus_are_refused() {
    let dir = temp_dir("bigpolicy");
    let (old, new) = lockfiles(&dir);
    let policy = dir.join("lockfile-risk-diff.toml");
    let comment_line = format!("# {}\n", "x".repeat(1022));
    fs::write(&policy, comment_line.repeat(2048)).unwrap(); // 2 MiB of valid TOML comments
    let (code, err) = diff(&[
        old.to_str().unwrap(),
        new.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(2), "oversized policy must be refused: {err}");
    assert!(err.contains("byte limit for"), "{err}");

    let corpus = dir.join("corpus.txt");
    fs::write(&corpus, "name\n".repeat(400_000)).unwrap(); // 2 MB
    let (code, err) = diff(&[
        old.to_str().unwrap(),
        new.to_str().unwrap(),
        "--corpus",
        corpus.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(2), "oversized corpus must be refused: {err}");
    assert!(err.contains("byte limit for"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn non_regular_input_files_are_refused() {
    let dir = temp_dir("nonregular");
    let (old, new) = lockfiles(&dir);
    let (code, err) = diff(&[
        old.to_str().unwrap(),
        new.to_str().unwrap(),
        "--corpus",
        "/dev/null",
    ]);
    assert_eq!(
        code,
        Some(2),
        "a device must not be read as a corpus: {err}"
    );
    assert!(err.contains("not a regular file"), "{err}");

    let (code, err) = diff(&[old.to_str().unwrap(), dir.to_str().unwrap()]);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("not a regular file"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn small_regular_inputs_still_work() {
    let dir = temp_dir("ok");
    let (old, new) = lockfiles(&dir);
    let corpus = dir.join("corpus.txt");
    fs::write(&corpus, "internal-pkg\n").unwrap();
    let (code, err) = diff(&[
        old.to_str().unwrap(),
        new.to_str().unwrap(),
        "--corpus",
        corpus.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn fifo_inputs_are_refused_promptly() {
    use std::time::{Duration, Instant};
    let dir = temp_dir("fifo");
    let (old, _) = lockfiles(&dir);
    let fifo = dir.join("fifo-Cargo.lock");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    for args in [
        vec![old.to_str().unwrap(), fifo.to_str().unwrap()],
        vec![
            old.to_str().unwrap(),
            old.to_str().unwrap(),
            "--policy",
            fifo.to_str().unwrap(),
        ],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
            .arg("diff")
            .args(&args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Nothing ever writes to the FIFO: a blocking open would never return.
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("reading a FIFO input blocked: {args:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut err = String::new();
        std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut err).unwrap();
        assert_eq!(status.code(), Some(2), "{err}");
        assert!(err.contains("not a regular file"), "{err}");
    }
    let _ = fs::remove_dir_all(&dir);
}
