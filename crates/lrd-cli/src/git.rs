use lrd_core::model::Ecosystem;
use lrd_core::parsers::MAX_LOCKFILE_BYTES;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Wall-clock limit for any single `git` subprocess.
const GIT_TIMEOUT: Duration = Duration::from_secs(120);
/// Output cap for `git diff --name-status` (paths only).
const MAX_DIFF_OUTPUT: usize = 64 * 1024 * 1024;
/// Output cap for small metadata commands (`rev-parse`, `ls-tree` of one path).
const MAX_META_OUTPUT: usize = 1024 * 1024;
/// Retained standard error per subprocess (the rest is drained and discarded).
const MAX_STDERR: usize = 64 * 1024;

/// A changed lockfile discovered between two git commits, with its base/head contents
/// and optional companion `go.mod` contents.
#[derive(Debug, Clone)]
pub struct ChangedLockfile {
    pub path: String,
    pub ecosystem: Ecosystem,
    pub base_content: String,
    pub head_content: String,
    pub base_go_mod: Option<String>,
    pub head_go_mod: Option<String>,
}

/// One `--name-status` entry with decoded per-side paths.
struct DiffEntry {
    old_path: Option<String>,
    new_path: Option<String>,
}

/// Safely discover and extract all changed lockfiles between `base_ref` and `head_ref`
/// inside `repo_dir` without invoking a shell.
///
/// A changed `go.mod` is audited together with the `go.sum` beside it (read at both
/// revisions, even when unchanged), because `replace` and `require` edits need not touch
/// `go.sum`. For renames, base-side files are read from the old directory and head-side
/// files from the new one.
pub fn discover_changed_lockfiles(
    repo_dir: &Path,
    base_ref: &str,
    head_ref: &str,
) -> Result<Vec<ChangedLockfile>, String> {
    let base_sha = resolve_commit_sha(repo_dir, base_ref)?;
    let head_sha = resolve_commit_sha(repo_dir, head_ref)?;

    // Explicit `-M` keeps rename pairing independent of repository configuration;
    // `--no-ext-diff` / `--no-textconv` / an empty `core.fsmonitor` ensure no
    // repository-configured program is ever executed.
    let out = run_git(
        repo_dir,
        &[
            "diff",
            "--name-status",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            "-M",
            &base_sha,
            &head_sha,
            "--",
        ],
        MAX_DIFF_OUTPUT,
    )?;
    if !out.success {
        return Err(format!("git diff failed: {}", out.stderr.trim()));
    }
    let entries = parse_name_status(&out.stdout)?;

    let mut results = Vec::new();
    // `go.sum` paths (per side) already covered by an audited `go.sum` change. A side is only
    // recorded when the file exists on that side, so a deleted `go.sum` covers no head path
    // and an added one covers no base path.
    let mut covered_old: Vec<String> = Vec::new();
    let mut covered_new: Vec<String> = Vec::new();
    // Index into `results` of each audited pure `go.sum` deletion, by its base path.
    let mut deletions: Vec<(String, usize)> = Vec::new();

    for entry in &entries {
        let display_path = entry
            .new_path
            .as_deref()
            .or(entry.old_path.as_deref())
            .unwrap_or("");
        let Some(eco) = classify_lockfile_path(display_path) else {
            continue;
        };
        let base_content = match entry.old_path {
            Some(ref p) => read_required_blob(repo_dir, &base_sha, p)?,
            None => String::new(),
        };
        let head_content = match entry.new_path {
            Some(ref p) => read_required_blob(repo_dir, &head_sha, p)?,
            None => String::new(),
        };

        // Pair the sibling `go.mod` of each side when auditing `go.sum`.
        let (base_go_mod, head_go_mod) = if eco == Ecosystem::GoSum {
            let base_side = entry.old_path.as_deref().unwrap_or(display_path);
            let head_side = entry.new_path.as_deref().unwrap_or(display_path);
            if let Some(old) = &entry.old_path {
                covered_old.push(old.clone());
                if entry.new_path.is_none() {
                    deletions.push((old.clone(), results.len()));
                }
            }
            if let Some(new) = &entry.new_path {
                covered_new.push(new.clone());
            }
            (
                read_optional_blob(repo_dir, &base_sha, &sibling_path(base_side, "go.mod"))?,
                read_optional_blob(repo_dir, &head_sha, &sibling_path(head_side, "go.mod"))?,
            )
        } else {
            (None, None)
        };

        results.push(ChangedLockfile {
            path: display_path.to_string(),
            ecosystem: eco,
            base_content,
            head_content,
            base_go_mod,
            head_go_mod,
        });
    }

    // `go.mod` changes whose module directory had no `go.sum` change.
    for entry in &entries {
        let display_path = entry
            .new_path
            .as_deref()
            .or(entry.old_path.as_deref())
            .unwrap_or("");
        if !is_file_named(display_path, "go.mod") {
            continue;
        }
        let base_mod = entry.old_path.as_deref().unwrap_or(display_path);
        let head_mod = entry.new_path.as_deref().unwrap_or(display_path);
        let base_sum = sibling_path(base_mod, "go.sum");
        let head_sum = sibling_path(head_mod, "go.sum");
        // The head-side companion decides: if it is already audited (against its own go.mod
        // sibling) there is nothing to add. Only when no head companion exists does an audit
        // of the base companion (e.g. its deletion) cover this go.mod change.
        if covered_new.contains(&head_sum) {
            continue;
        }
        let head_content = read_optional_blob(repo_dir, &head_sha, &head_sum)?;
        if head_content.is_none() && covered_old.contains(&base_sum) {
            continue;
        }
        let base_content = read_optional_blob(repo_dir, &base_sha, &base_sum)?;
        if head_content.is_some() {
            covered_new.push(head_sum.clone());
        }
        if base_content.is_some() {
            covered_old.push(base_sum.clone());
        }

        let base_go_mod = match entry.old_path {
            Some(ref p) => Some(read_required_blob(repo_dir, &base_sha, p)?),
            None => None,
        };
        let head_go_mod = match entry.new_path {
            Some(ref p) => Some(read_required_blob(repo_dir, &head_sha, p)?),
            None => None,
        };
        let superseded = deletions.iter().position(|(p, _)| *p == base_sum);
        let path = if head_content.is_some() {
            head_sum
        } else if base_content.is_some() {
            base_sum
        } else {
            display_path.to_string()
        };
        let audit = ChangedLockfile {
            path,
            ecosystem: Ecosystem::GoSum,
            base_content: base_content.unwrap_or_default(),
            head_content: head_content.unwrap_or_default(),
            base_go_mod,
            head_go_mod,
        };
        // A moved module whose old `go.sum` was deleted: this pairing (old companion against
        // the new one) supersedes the audit of the bare deletion, which would otherwise
        // report every retained module as removed.
        match superseded {
            Some(pos) => {
                let (_, idx) = deletions.swap_remove(pos);
                results[idx] = audit;
            }
            None => results.push(audit),
        }
    }

    Ok(results)
}

/// Parse NUL-separated `--name-status -z` entries (`M\0path\0`, `A\0path\0`, `D\0path\0`,
/// `R100\0old\0new\0`).
fn parse_name_status(stdout: &[u8]) -> Result<Vec<DiffEntry>, String> {
    let tokens: Vec<&[u8]> = stdout
        .split(|&b| b == 0)
        .filter(|t| !t.is_empty())
        .collect();
    let mut entries = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let status = std::str::from_utf8(tokens[i]).unwrap_or("");
        i += 1;
        let paths_needed = if status.starts_with('R') || status.starts_with('C') {
            2
        } else {
            1
        };
        if i + paths_needed > tokens.len() {
            return Err("truncated git diff output".to_string());
        }
        let (old_raw, new_raw): (Option<&[u8]>, Option<&[u8]>) = if paths_needed == 2 {
            (Some(tokens[i]), Some(tokens[i + 1]))
        } else if status.starts_with('A') {
            (None, Some(tokens[i]))
        } else if status.starts_with('D') {
            (Some(tokens[i]), None)
        } else {
            (Some(tokens[i]), Some(tokens[i]))
        };
        i += paths_needed;
        match (decode_path(old_raw)?, decode_path(new_raw)?) {
            (PathDecode::Skip, _) | (_, PathDecode::Skip) => continue,
            (PathDecode::Path(old_path), PathDecode::Path(new_path)) => {
                entries.push(DiffEntry { old_path, new_path });
            }
        }
    }
    Ok(entries)
}

/// `git` invocation hardened against repository-configured program execution, inherited
/// environment redirection and network access.
///
/// - Every inherited `GIT_*` variable is removed (`GIT_DIR`, `GIT_WORK_TREE`,
///   `GIT_OBJECT_DIRECTORY`, `GIT_CONFIG_*`, `GIT_EXTERNAL_DIFF`, `GIT_SSH_COMMAND`, ...), so
///   only the repository given on the command line is read.
/// - Lazy fetching of missing objects in partial clones is disabled (`GIT_NO_LAZY_FETCH`) and,
///   for Git versions that predate that switch, every transport is refused
///   (`GIT_ALLOW_PROTOCOL` empty, `protocol.allow=never`), so a missing object is an error
///   rather than a network fetch through a repository-configured remote or helper.
/// - Replace refs are ignored so the objects read are the objects named by the commits.
/// - External diff drivers, text conversion, fsmonitor, hooks and credential helpers are
///   disabled.
fn git_command(repo_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(&key);
        }
    }
    cmd.current_dir(repo_dir)
        .env_remove("SSH_ASKPASS")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_PROTOCOL_FROM_USER", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args([
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.allow=never",
            "-c",
            "fetch.negotiationAlgorithm=noop",
            "-c",
            "credential.helper=",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

struct GitOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: String,
}

/// Run `git` with a wall-clock timeout and a bound on retained output. Exceeding either is an
/// error and the child is killed.
fn run_git(repo_dir: &Path, args: &[&str], max_stdout: usize) -> Result<GitOutput, String> {
    run_git_with_timeout(repo_dir, args, max_stdout, GIT_TIMEOUT)
}

fn run_git_with_timeout(
    repo_dir: &Path,
    args: &[&str],
    max_stdout: usize,
    timeout: Duration,
) -> Result<GitOutput, String> {
    let what = args.first().copied().unwrap_or("git");
    let mut child = git_command(repo_dir)
        .args(args)
        .spawn()
        .map_err(|e| format!("failed to run git {what}: {e}"))?;
    let overflow = Arc::new(AtomicBool::new(false));

    let mut stdout_pipe = child.stdout.take().ok_or("git stdout unavailable")?;
    let flag = Arc::clone(&overflow);
    let stdout_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let limit = u64::try_from(max_stdout)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let res = (&mut stdout_pipe).take(limit).read_to_end(&mut buf);
        if buf.len() > max_stdout {
            flag.store(true, Ordering::SeqCst);
        }
        res.map(|_| buf)
    });
    let mut stderr_pipe = child.stderr.take().ok_or("git stderr unavailable")?;
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stderr_pipe)
            .take(MAX_STDERR as u64)
            .read_to_end(&mut buf);
        let _ = std::io::copy(&mut stderr_pipe, &mut std::io::sink());
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + timeout;
    let mut pause = Duration::from_millis(1);
    let status = loop {
        if overflow.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "git {what} output exceeds the {max_stdout} byte limit"
            ));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to wait for git {what}: {e}"));
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "git {what} did not finish within {} seconds",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(20));
    };

    let stdout = stdout_reader
        .join()
        .map_err(|_| format!("git {what} output reader failed"))?
        .map_err(|e| format!("failed to read git {what} output: {e}"))?;
    let stderr = stderr_reader.join().unwrap_or_default();
    if stdout.len() > max_stdout {
        return Err(format!(
            "git {what} output exceeds the {max_stdout} byte limit"
        ));
    }
    Ok(GitOutput {
        success: status.success(),
        stdout,
        stderr,
    })
}

enum PathDecode {
    /// Decoded path (or `None` when this side of the change does not exist).
    Path(Option<String>),
    /// Non-UTF-8 path that cannot be a supported lockfile; safe to ignore.
    Skip,
}

/// Decode a path from `git diff -z` output. Non-UTF-8 paths whose file name is a supported
/// lockfile (or `go.mod`) are an error rather than being silently dropped.
fn decode_path(raw: Option<&[u8]>) -> Result<PathDecode, String> {
    let Some(raw) = raw else {
        return Ok(PathDecode::Path(None));
    };
    match std::str::from_utf8(raw) {
        Ok(p) => Ok(PathDecode::Path(Some(p.to_string()))),
        Err(_) => {
            let file_name = raw.rsplit(|&b| b == b'/').next().unwrap_or(raw);
            let relevant = std::str::from_utf8(file_name)
                .ok()
                .is_some_and(|n| classify_lockfile_path(n).is_some() || n == "go.mod");
            if relevant {
                Err(format!(
                    "changed lockfile path is not valid UTF-8: '{}'",
                    String::from_utf8_lossy(raw)
                ))
            } else {
                Ok(PathDecode::Skip)
            }
        }
    }
}

/// Whether `s` looks like a full git object id (SHA-1: 40 hex, SHA-256: 64 hex).
fn is_object_id(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_commit_sha(repo_dir: &Path, reference: &str) -> Result<String, String> {
    if reference.is_empty() || reference.starts_with('-') {
        return Err(format!("invalid git ref '{reference}'"));
    }
    let rev = format!("{reference}^{{commit}}");
    let out = run_git(
        repo_dir,
        &["rev-parse", "--verify", "--end-of-options", &rev],
        MAX_META_OUTPUT,
    )?;
    if !out.success {
        return Err(format!(
            "unable to resolve git ref '{reference}': {}",
            out.stderr.trim()
        ));
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !is_object_id(&sha) {
        return Err(format!("unexpected resolved commit SHA '{sha}'"));
    }
    Ok(sha)
}

/// What a commit's tree holds at a path.
enum TreeEntry {
    Absent,
    /// A non-blob entry (directory or submodule) occupies the path.
    NotAFile(String),
    Symlink,
    Blob {
        oid: String,
    },
}

/// Look up `rel_path` (repository-root relative) in `commit_sha`'s tree with `ls-tree`.
/// Git failures (including missing tree objects) are errors; only a path that is genuinely
/// not in the tree is `Absent`.
fn lookup_tree_entry(
    repo_dir: &Path,
    commit_sha: &str,
    rel_path: &str,
) -> Result<TreeEntry, String> {
    let out = run_git(
        repo_dir,
        &["ls-tree", "-z", "--full-tree", commit_sha, "--", rel_path],
        MAX_META_OUTPUT,
    )?;
    if !out.success {
        return Err(format!(
            "failed to list '{rel_path}' at {commit_sha}: {}",
            out.stderr.trim()
        ));
    }
    for record in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let text = std::str::from_utf8(record)
            .map_err(|_| format!("unexpected git ls-tree output for '{rel_path}'"))?;
        let Some((meta, path)) = text.split_once('\t') else {
            return Err(format!("unexpected git ls-tree output for '{rel_path}'"));
        };
        if path != rel_path {
            continue;
        }
        let mut fields = meta.split(' ');
        let (Some(mode), Some(kind), Some(oid)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(format!("unexpected git ls-tree output for '{rel_path}'"));
        };
        if !is_object_id(oid) {
            return Err(format!(
                "unexpected object id in git ls-tree output for '{rel_path}'"
            ));
        }
        return Ok(match (mode, kind) {
            ("120000", _) => TreeEntry::Symlink,
            (_, "blob") => TreeEntry::Blob {
                oid: oid.to_string(),
            },
            (_, other) => TreeEntry::NotAFile(other.to_string()),
        });
    }
    Ok(TreeEntry::Absent)
}

/// Read a blob that the diff says exists. Any failure (missing object, non-file entry,
/// oversize, invalid UTF-8) is an error.
fn read_required_blob(repo_dir: &Path, commit_sha: &str, rel_path: &str) -> Result<String, String> {
    match lookup_tree_entry(repo_dir, commit_sha, rel_path)? {
        TreeEntry::Blob { oid } => read_blob(repo_dir, commit_sha, rel_path, &oid),
        TreeEntry::Absent => Err(format!(
            "'{rel_path}' is missing at {commit_sha} although git diff reported it"
        )),
        TreeEntry::NotAFile(kind) => Err(format!(
            "'{rel_path}' at {commit_sha} is a {kind}, not a file"
        )),
        TreeEntry::Symlink => Err(format!(
            "'{rel_path}' at {commit_sha} is a symbolic link; refusing to audit it"
        )),
    }
}

/// Read an optional companion file: `None` only when the path is genuinely absent from the
/// tree (or occupied by a directory). Read failures are errors.
fn read_optional_blob(
    repo_dir: &Path,
    commit_sha: &str,
    rel_path: &str,
) -> Result<Option<String>, String> {
    match lookup_tree_entry(repo_dir, commit_sha, rel_path)? {
        TreeEntry::Blob { oid } => read_blob(repo_dir, commit_sha, rel_path, &oid).map(Some),
        TreeEntry::Absent => Ok(None),
        TreeEntry::NotAFile(kind) if kind == "tree" => Ok(None),
        TreeEntry::NotAFile(kind) => Err(format!(
            "'{rel_path}' at {commit_sha} is a {kind}, not a file"
        )),
        TreeEntry::Symlink => Err(format!(
            "'{rel_path}' at {commit_sha} is a symbolic link; refusing to audit it"
        )),
    }
}

fn read_blob(
    repo_dir: &Path,
    commit_sha: &str,
    rel_path: &str,
    oid: &str,
) -> Result<String, String> {
    let size_out = run_git(repo_dir, &["cat-file", "-s", oid], MAX_META_OUTPUT)?;
    if !size_out.success {
        return Err(format!(
            "failed to read '{rel_path}' at {commit_sha}: {}",
            size_out.stderr.trim()
        ));
    }
    let size: usize = String::from_utf8_lossy(&size_out.stdout)
        .trim()
        .parse()
        .map_err(|_| format!("invalid blob size for '{rel_path}' at {commit_sha}"))?;
    if size > MAX_LOCKFILE_BYTES {
        return Err(format!(
            "'{rel_path}' at {commit_sha} is {size} bytes, over the {MAX_LOCKFILE_BYTES} byte limit"
        ));
    }
    let blob_out = run_git(repo_dir, &["cat-file", "blob", oid], MAX_LOCKFILE_BYTES)?;
    if !blob_out.success {
        return Err(format!(
            "failed to read '{rel_path}' at {commit_sha}: {}",
            blob_out.stderr.trim()
        ));
    }
    String::from_utf8(blob_out.stdout)
        .map_err(|_| format!("'{rel_path}' at {commit_sha} is not valid UTF-8"))
}

fn classify_lockfile_path(path: &str) -> Option<Ecosystem> {
    let filename = path.rsplit('/').next().unwrap_or(path);
    match filename {
        "Cargo.lock" => Some(Ecosystem::Cargo),
        "uv.lock" => Some(Ecosystem::Uv),
        "poetry.lock" => Some(Ecosystem::Poetry),
        "pnpm-lock.yaml" | "pnpm-lock.yml" => Some(Ecosystem::Pnpm),
        "package-lock.json" | "npm-shrinkwrap.json" => Some(Ecosystem::Npm),
        "go.sum" => Some(Ecosystem::GoSum),
        _ => None,
    }
}

fn is_file_named(path: &str, name: &str) -> bool {
    path.rsplit('/').next().unwrap_or(path) == name
}

/// `dir/<name>` for the directory containing `path`.
fn sibling_path(path: &str, name: &str) -> String {
    match path.rsplit_once('/') {
        Some((dir, _)) => format!("{dir}/{name}"),
        None => name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    const LOCK_V1: &str = "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n";
    const LOCK_V2: &str = "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.2.0\"\n";
    const LOCK_GONE: &str = "version = 4\n\n[[package]]\nname = \"other\"\nversion = \"9.9.9\"\n";

    fn git(dir: &Path, args: &[&str]) -> String {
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
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn repo(label: &str, extra_init: &[&str]) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("lrd-git-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut init = vec!["init", "-q"];
        init.extend_from_slice(extra_init);
        git(&dir, &init);
        dir
    }

    fn commit_all(dir: &Path, msg: &str) -> String {
        git(dir, &["add", "-A"]);
        git(dir, &["commit", "-q", "-m", msg]);
        git(dir, &["rev-parse", "HEAD"])
    }

    #[test]
    fn sha256_object_ids_are_accepted() {
        let dir = repo("sha256", &["--object-format=sha256"]);
        fs::write(dir.join("Cargo.lock"), LOCK_V1).unwrap();
        let base = commit_all(&dir, "base");
        assert_eq!(base.len(), 64);
        fs::write(dir.join("Cargo.lock"), LOCK_V2).unwrap();
        commit_all(&dir, "head");
        let changed = discover_changed_lockfiles(&dir, "HEAD~1", "HEAD").expect("sha256 repo");
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].head_content, LOCK_V2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_delete_and_paths_with_spaces() {
        let dir = repo("paths", &[]);
        fs::create_dir_all(dir.join("old dir")).unwrap();
        fs::create_dir_all(dir.join("gone")).unwrap();
        fs::create_dir_all(dir.join("with space")).unwrap();
        fs::write(dir.join("old dir/Cargo.lock"), LOCK_V1).unwrap();
        fs::write(dir.join("gone/Cargo.lock"), LOCK_GONE).unwrap();
        fs::write(dir.join("with space/Cargo.lock"), LOCK_V1).unwrap();
        commit_all(&dir, "base");

        git(&dir, &["mv", "old dir", "new dir"]);
        git(&dir, &["rm", "-q", "gone/Cargo.lock"]);
        fs::write(dir.join("with space/Cargo.lock"), LOCK_V2).unwrap();
        commit_all(&dir, "head");
        // Rename detection must not depend on (repository-controlled) configuration.
        git(&dir, &["config", "diff.renames", "false"]);

        let mut changed = discover_changed_lockfiles(&dir, "HEAD~1", "HEAD").expect("diff");
        changed.sort_by(|a, b| a.path.cmp(&b.path));
        let paths: Vec<&str> = changed.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "gone/Cargo.lock",
                "new dir/Cargo.lock",
                "with space/Cargo.lock"
            ]
        );
        // Deleted: base content present, head empty.
        assert_eq!(changed[0].base_content, LOCK_GONE);
        assert!(changed[0].head_content.is_empty());
        // Renamed: base content read from the old path.
        assert_eq!(changed[1].base_content, LOCK_V1);
        assert_eq!(changed[1].head_content, LOCK_V1);
        // Modified path containing a space.
        assert_eq!(changed[2].base_content, LOCK_V1);
        assert_eq!(changed[2].head_content, LOCK_V2);
        let _ = fs::remove_dir_all(&dir);
    }

    const GO_MOD_A: &str = "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/net v0.20.0\n\tgolang.org/x/sys v0.16.0\n\tgolang.org/x/text v0.14.0\n)\n";
    const GO_SUM_A: &str =
        "golang.org/x/net v0.20.0 h1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=\n\
golang.org/x/net v0.20.0/go.mod h1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=\n\
golang.org/x/sys v0.16.0 h1:ccccccccccccccccccccccccccccccccccccccccccc=\n\
golang.org/x/sys v0.16.0/go.mod h1:ddddddddddddddddddddddddddddddddddddddddddd=\n";

    #[test]
    fn go_mod_only_change_pairs_unchanged_go_sum() {
        let dir = repo("gomod-only", &[]);
        fs::create_dir_all(dir.join("svc")).unwrap();
        fs::write(dir.join("svc/go.mod"), GO_MOD_A).unwrap();
        fs::write(dir.join("svc/go.sum"), GO_SUM_A).unwrap();
        commit_all(&dir, "base");
        let head_mod = format!("{GO_MOD_A}\nreplace golang.org/x/net => ../net\n");
        fs::write(dir.join("svc/go.mod"), &head_mod).unwrap();
        commit_all(&dir, "head");

        let changed = discover_changed_lockfiles(&dir, "HEAD~1", "HEAD").expect("diff");
        assert_eq!(changed.len(), 1, "go.mod-only change must yield a Go audit");
        let c = &changed[0];
        assert_eq!(c.ecosystem, Ecosystem::GoSum);
        assert_eq!(c.path, "svc/go.sum");
        assert_eq!(c.base_content, GO_SUM_A);
        assert_eq!(c.head_content, GO_SUM_A);
        assert_eq!(c.base_go_mod.as_deref(), Some(GO_MOD_A));
        assert_eq!(c.head_go_mod.as_deref(), Some(head_mod.as_str()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renamed_module_reads_companions_from_each_side() {
        let dir = repo("gomod-rename", &[]);
        fs::create_dir_all(dir.join("old")).unwrap();
        fs::write(dir.join("old/go.mod"), GO_MOD_A).unwrap();
        fs::write(dir.join("old/go.sum"), GO_SUM_A).unwrap();
        commit_all(&dir, "base");
        git(&dir, &["mv", "old", "new"]);
        let head_mod = format!("{GO_MOD_A}// moved\n");
        let head_sum = format!("{GO_SUM_A}golang.org/x/text v0.14.0/go.mod h1:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee=\n");
        fs::write(dir.join("new/go.mod"), &head_mod).unwrap();
        fs::write(dir.join("new/go.sum"), &head_sum).unwrap();
        commit_all(&dir, "head");

        let changed = discover_changed_lockfiles(&dir, "HEAD~1", "HEAD").expect("diff");
        assert_eq!(changed.len(), 1, "{changed:?}");
        let c = &changed[0];
        assert_eq!(c.path, "new/go.sum");
        assert_eq!(c.base_content, GO_SUM_A);
        assert_eq!(c.head_content, head_sum);
        assert_eq!(
            c.base_go_mod.as_deref(),
            Some(GO_MOD_A),
            "base go.mod from old dir"
        );
        assert_eq!(c.head_go_mod.as_deref(), Some(head_mod.as_str()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renamed_go_mod_with_deleted_old_go_sum_pairs_the_new_companion() {
        let dir = repo("gomod-rename-sum-deleted", &[]);
        fs::create_dir_all(dir.join("old")).unwrap();
        fs::create_dir_all(dir.join("new")).unwrap();
        fs::write(dir.join("old/go.mod"), GO_MOD_A).unwrap();
        fs::write(dir.join("old/go.sum"), GO_SUM_A).unwrap();
        // A stale go.sum already sits in the destination directory.
        let stale_sum =
            "example.com/stale v1.0.0/go.mod h1:fffffffffffffffffffffffffffffffffffffffffff=\n";
        fs::write(dir.join("new/go.sum"), stale_sum).unwrap();
        commit_all(&dir, "base");
        git(&dir, &["mv", "old/go.mod", "new/go.mod"]);
        git(&dir, &["rm", "-q", "old/go.sum"]);
        let head_mod = format!("{GO_MOD_A}// moved\n");
        fs::write(dir.join("new/go.mod"), &head_mod).unwrap();
        commit_all(&dir, "head");

        let changed = discover_changed_lockfiles(&dir, "HEAD~1", "HEAD").expect("diff");
        let paired: Vec<&ChangedLockfile> =
            changed.iter().filter(|c| c.path == "new/go.sum").collect();
        assert_eq!(
            paired.len(),
            1,
            "new companion must be audited: {changed:?}"
        );
        let c = paired[0];
        assert_eq!(c.ecosystem, Ecosystem::GoSum);
        assert_eq!(c.base_content, GO_SUM_A, "base go.sum from the old dir");
        assert_eq!(c.head_content, stale_sum);
        assert_eq!(c.base_go_mod.as_deref(), Some(GO_MOD_A));
        assert_eq!(c.head_go_mod.as_deref(), Some(head_mod.as_str()));
        // The deleted old go.sum is subsumed by the paired audit, not reported twice.
        assert_eq!(changed.len(), 1, "{changed:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_output_over_the_limit_is_an_error() {
        let dir = repo("outcap", &[]);
        fs::write(dir.join("Cargo.lock"), LOCK_V1).unwrap();
        commit_all(&dir, "base");
        let err = run_git(&dir, &["rev-parse", "HEAD"], 8)
            .err()
            .expect("output cap must be enforced");
        assert!(err.contains("byte limit"), "{err}");
        let ok = run_git(&dir, &["rev-parse", "HEAD"], MAX_META_OUTPUT).expect("small output");
        assert!(ok.success);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_optional_go_mod_is_none_not_an_error() {
        let dir = repo("gosum-nomod", &[]);
        fs::write(dir.join("go.sum"), GO_SUM_A).unwrap();
        commit_all(&dir, "base");
        fs::write(dir.join("go.sum"), format!("{GO_SUM_A}\n")).unwrap();
        commit_all(&dir, "head");
        let changed = discover_changed_lockfiles(&dir, "HEAD~1", "HEAD").expect("diff");
        assert_eq!(changed.len(), 1);
        assert!(changed[0].base_go_mod.is_none());
        assert!(changed[0].head_go_mod.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_lockfile_path_is_an_error_not_silently_dropped() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let dir = repo("nonutf8", &[]);
        fs::write(dir.join("README"), "x").unwrap();
        commit_all(&dir, "base");
        let odd = dir.join(OsStr::from_bytes(b"sub\xff"));
        fs::create_dir_all(&odd).unwrap();
        fs::write(odd.join("Cargo.lock"), LOCK_V1).unwrap();
        commit_all(&dir, "head");
        let err = discover_changed_lockfiles(&dir, "HEAD~1", "HEAD")
            .expect_err("non-UTF-8 lockfile path must be reported");
        assert!(err.contains("UTF-8"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn repository_diff_and_fsmonitor_programs_are_not_executed() {
        let dir = repo("noexec", &[]);
        let marker = dir.join("executed-marker");
        let script = dir.join("hook.sh");
        fs::write(
            &script,
            format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
        )
        .unwrap();
        git(&dir, &["update-index", "--chmod=+x", "--add", "hook.sh"]);
        std::process::Command::new("chmod")
            .args(["+x", script.to_str().unwrap()])
            .status()
            .unwrap();
        fs::write(dir.join("Cargo.lock"), LOCK_V1).unwrap();
        commit_all(&dir, "base");
        fs::write(dir.join("Cargo.lock"), LOCK_V2).unwrap();
        commit_all(&dir, "head");
        let s = script.to_str().unwrap();
        git(&dir, &["config", "diff.external", s]);
        git(&dir, &["config", "core.fsmonitor", s]);
        fs::write(dir.join(".gitattributes"), "*.lock diff=conv\n").unwrap();
        git(&dir, &["config", "diff.conv.textconv", s]);

        let changed = discover_changed_lockfiles(&dir, "HEAD~1", "HEAD").expect("diff");
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].head_content, LOCK_V2);
        assert!(
            !marker.exists(),
            "repository-configured program was executed"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
