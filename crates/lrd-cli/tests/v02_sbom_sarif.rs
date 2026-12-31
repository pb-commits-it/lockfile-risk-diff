//! End-to-end CLI tests for CycloneDX 1.5, SPDX 2.3, and enriched SARIF 2.1.0 outputs
//! across single-lockfile `diff`, multi-lockfile `git-diff`, empty diffs, and byte determinism.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const FIXED_AS_OF: &str = "2026-12-30T12:00:00Z";

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-v02-c3-{label}-{}-{n}", std::process::id()));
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

fn matches_cyclonedx_15_serial(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("urn:uuid:") else {
        return false;
    };
    let b = rest.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        let ok = match i {
            8 | 13 | 18 | 23 => c == b'-',
            14 => matches!(c, b'1'..=b'5'),
            19 => matches!(c, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        };
        if !ok {
            return false;
        }
    }
    true
}

#[test]
fn cli_cyclonedx_spdx_and_enriched_sarif_are_schema_conformant_and_byte_deterministic() {
    let dir = temp_dir("single");
    let old = dir.join("old-Cargo.lock");
    let new = dir.join("Cargo.lock");

    let old_lock = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"removed-dep\", \"mid\"]\n\n[[package]]\nname = \"removed-dep\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n\n[[package]]\nname = \"mid\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"2222222222222222222222222222222222222222222222222222222222222222\"\n";
    let new_lock = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"mid\"]\n\n[[package]]\nname = \"mid\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"2222222222222222222222222222222222222222222222222222222222222222\"\ndependencies = [\"injected\"]\n\n[[package]]\nname = \"injected\"\nversion = \"1.0.0\"\nsource = \"git+https://evil.example/injected.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n";

    fs::write(&old, old_lock).unwrap();
    fs::write(&new, new_lock).unwrap();

    // CycloneDX 1.5
    let cdx1 = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "cyclonedx",
        ])
        .output()
        .expect("run cdx 1");
    let cdx2 = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "cyclonedx",
        ])
        .output()
        .expect("run cdx 2");
    assert_eq!(cdx1.status.code(), Some(1));
    assert_eq!(
        cdx1.stdout, cdx2.stdout,
        "CycloneDX output must be byte-deterministic"
    );
    let cdx: Value = serde_json::from_slice(&cdx1.stdout).expect("valid cyclonedx json");
    assert_eq!(cdx["specVersion"], "1.5");
    assert!(matches_cyclonedx_15_serial(
        cdx["serialNumber"].as_str().unwrap()
    ));
    let comps = cdx["components"].as_array().unwrap();
    assert_eq!(comps.len(), 2, "mid (mutated deps) + injected (added)");
    assert!(
        comps.iter().all(|c| c["name"] != "removed-dep"),
        "removed-dep must not appear in active components[]"
    );
    let injected = comps
        .iter()
        .find(|c| c["name"] == "injected")
        .expect("injected component");
    assert!(injected["purl"]
        .as_str()
        .unwrap()
        .contains("vcs_url=git%2B"));
    assert!(cdx["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| !d["dependsOn"].as_array().unwrap().is_empty()));
    assert_eq!(cdx["annotations"].as_array().unwrap().len(), 1);
    assert!(cdx["annotations"][0]["text"]
        .as_str()
        .unwrap()
        .contains("removed-dep"));

    // SPDX 2.3
    let spdx1 = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "spdx",
        ])
        .output()
        .expect("run spdx 1");
    let spdx2 = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "spdx",
        ])
        .output()
        .expect("run spdx 2");
    assert_eq!(spdx1.status.code(), Some(1));
    assert_eq!(
        spdx1.stdout, spdx2.stdout,
        "SPDX output must be byte-deterministic"
    );
    let spdx: Value = serde_json::from_slice(&spdx1.stdout).expect("valid spdx json");
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    assert_eq!(spdx["creationInfo"]["created"], FIXED_AS_OF);
    let pkgs = spdx["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 2);
    assert!(pkgs.iter().all(|p| p["name"] != "removed-dep"));
    let spdx_inj = pkgs
        .iter()
        .find(|p| p["name"] == "injected")
        .expect("injected spdx package");
    assert_eq!(spdx_inj["filesAnalyzed"], false);
    assert!(spdx["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["relationshipType"] == "DEPENDS_ON"));

    // Enriched SARIF 2.1.0
    let sarif_out = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "sarif",
        ])
        .output()
        .expect("run sarif");
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&sarif_out.stdout).expect("valid sarif json");
    let run = &sarif["runs"][0];
    assert_eq!(run["invocations"][0]["endTimeUtc"], FIXED_AS_OF);
    let locs = run["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    assert_eq!(locs.len(), 3);
    assert_eq!(
        locs[0]["location"]["physicalLocation"]["region"]["startLine"],
        3
    );
    assert_eq!(
        locs[1]["location"]["physicalLocation"]["region"]["startLine"],
        8
    );
    assert_eq!(
        locs[2]["location"]["physicalLocation"]["region"]["startLine"],
        15
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn git_diff_empty_and_multi_lockfile_sbom_exports_are_valid() {
    let dir = temp_dir("git-multi");
    git(&dir, &["init", "-q"]);
    fs::write(dir.join("README.txt"), "v1\n").unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "base"]);

    // Commit with zero lockfile changes -> valid empty CycloneDX & SPDX documents.
    fs::write(dir.join("README.txt"), "v2\n").unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "no-lockfiles"]);

    for fmt in ["cyclonedx", "spdx"] {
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
                fmt,
            ])
            .output()
            .expect("run empty git-diff sbom");
        assert_eq!(out.status.code(), Some(0));
        let v: Value = serde_json::from_slice(&out.stdout).expect("valid empty sbom json");
        if fmt == "cyclonedx" {
            assert_eq!(v["components"].as_array().unwrap().len(), 0);
        } else {
            assert_eq!(v["packages"].as_array().unwrap().len(), 0);
        }
    }

    // Add two lockfiles in one commit -> multi-lockfile SBOM export.
    fs::create_dir_all(dir.join("a")).unwrap();
    fs::create_dir_all(dir.join("b")).unwrap();
    let npm_lock = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"@babel/core": "7.24.0"}},
    "node_modules/@babel/core": {
      "version": "7.24.0",
      "resolved": "https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz",
      "integrity": "sha512-YWJj"
    }
  }
}"#;
    fs::write(dir.join("a/package-lock.json"), npm_lock).unwrap();
    fs::write(dir.join("b/package-lock.json"), npm_lock).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "two-lockfiles"]);

    let cdx_out = bin()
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
            "cyclonedx",
        ])
        .output()
        .expect("run multi cdx");
    assert_eq!(cdx_out.status.code(), Some(0));
    let cdx: Value = serde_json::from_slice(&cdx_out.stdout).expect("valid multi cdx");
    let comps = cdx["components"].as_array().unwrap();
    assert_eq!(comps.len(), 2);
    assert_ne!(comps[0]["bom-ref"], comps[1]["bom-ref"]);
    assert_eq!(comps[0]["purl"], "pkg:npm/%40babel/core@7.24.0");

    let spdx_out = bin()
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
            "spdx",
        ])
        .output()
        .expect("run multi spdx");
    assert_eq!(spdx_out.status.code(), Some(0));
    let spdx: Value = serde_json::from_slice(&spdx_out.stdout).expect("valid multi spdx");
    let pkgs = spdx["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 2);
    assert_ne!(pkgs[0]["SPDXID"], pkgs[1]["SPDXID"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_poetry_sbom_and_sarif_preserve_dots_in_pypi_purls_and_names() {
    let dir = temp_dir("poetry-dots");
    let old = dir.join("old-poetry.lock");
    let new = dir.join("poetry.lock");

    let base = "# This file is automatically @generated by Poetry 2.0.0\n\n[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"1111\"\n";
    let head = r#"# This file is automatically @generated by Poetry 2.0.0

[[package]]
name = "zope.interface"
version = "7.0"
groups = ["main"]
files = [
    {file = "zope.interface-7.0-cp312-cp312-manylinux_2_5_x86_64.whl", hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
]

[metadata]
lock-version = "2.0"
content-hash = "2222"
"#;
    fs::write(&old, base).unwrap();
    fs::write(&new, head).unwrap();

    let cdx_out = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "cyclonedx",
        ])
        .output()
        .expect("run poetry cdx");
    assert_eq!(cdx_out.status.code(), Some(0));
    let cdx: Value = serde_json::from_slice(&cdx_out.stdout).expect("valid cdx json");
    let comps = cdx["components"].as_array().unwrap();
    assert_eq!(comps.len(), 1);
    assert_eq!(comps[0]["name"], "zope.interface");
    assert_eq!(comps[0]["purl"], "pkg:pypi/zope.interface@7.0");
    assert_eq!(comps[0]["hashes"][0]["alg"], "SHA-256");
    assert_eq!(comps[0]["hashes"][0]["content"].as_str().unwrap().len(), 64);
    assert_eq!(cdx["compositions"][0]["aggregate"], "incomplete");
    assert!(
        cdx["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| !d["dependsOn"].as_array().unwrap().is_empty()),
        "delta SBOM must not emit empty dependsOn arrays: {cdx}"
    );

    let spdx_out = bin()
        .args([
            "diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "spdx",
        ])
        .output()
        .expect("run poetry spdx");
    assert_eq!(spdx_out.status.code(), Some(0));
    let spdx: Value = serde_json::from_slice(&spdx_out.stdout).expect("valid spdx json");
    let pkgs = spdx["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0]["name"], "zope.interface");
    assert_eq!(
        pkgs[0]["externalRefs"][0]["referenceLocator"],
        "pkg:pypi/zope.interface@7.0"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sbom_validates_hash_lengths_filters_placeholder_urls_and_emits_empty_spdx_describes() {
    let dir = temp_dir("sbom-polish");

    // 1. Short/invalid base64 SHA-512 (3 bytes) is omitted while a genuine 64-byte SHA-512 is emitted.
    let npm_old = dir.join("old-package-lock.json");
    let npm_new = dir.join("new-package-lock.json");
    let valid_sha512_b64 =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    fs::write(
        &npm_old,
        r#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}"#,
    )
    .unwrap();
    fs::write(
        &npm_new,
        format!(
            r#"{{
  "lockfileVersion": 3,
  "packages": {{
    "": {{"name": "app", "dependencies": {{"short-hash": "1.0.0", "valid-hash": "1.0.0"}}}},
    "node_modules/short-hash": {{
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/short-hash/-/short-hash-1.0.0.tgz",
      "integrity": "sha512-YWJj"
    }},
    "node_modules/valid-hash": {{
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/valid-hash/-/valid-hash-1.0.0.tgz",
      "integrity": "sha512-{valid_sha512_b64}"
    }}
  }}
}}"#
        ),
    )
    .unwrap();
    let cdx_out = bin()
        .args([
            "diff",
            npm_old.to_str().unwrap(),
            npm_new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "cyclonedx",
        ])
        .output()
        .expect("run hash validation cdx");
    let cdx: Value = serde_json::from_slice(&cdx_out.stdout).expect("valid cdx json");
    let comps = cdx["components"].as_array().unwrap();
    let short_c = comps.iter().find(|c| c["name"] == "short-hash").unwrap();
    assert!(
        short_c.get("hashes").is_none(),
        "invalid 3-byte SHA-512 must not be emitted: {short_c}"
    );
    let valid_c = comps.iter().find(|c| c["name"] == "valid-hash").unwrap();
    assert_eq!(valid_c["hashes"][0]["alg"], "SHA-512");
    assert_eq!(valid_c["hashes"][0]["content"].as_str().unwrap().len(), 128);

    // 2. Non-URL placeholders in poetry sources must become NOASSERTION in SPDX and omit invalid qualifiers in PURL.
    let p_old = dir.join("old-poetry.lock");
    let p_new = dir.join("new-poetry.lock");
    fs::write(
        &p_old,
        "# This file is automatically @generated by Poetry 2.0.0\n\n[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"1\"\n",
    )
    .unwrap();
    fs::write(
        &p_new,
        "# This file is automatically @generated by Poetry 2.0.0\n\n[[package]]\nname = \"weird-src\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\nfiles = [{file = \"weird_src-1.0.0-py3-none-any.whl\", hash = \"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}]\n\n[package.source]\ntype = \"unknown-kind\"\n\n[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"2\"\n",
    )
    .unwrap();
    let spdx_out = bin()
        .args([
            "diff",
            p_old.to_str().unwrap(),
            p_new.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "spdx",
        ])
        .output()
        .expect("run placeholder spdx");
    let spdx: Value = serde_json::from_slice(&spdx_out.stdout).expect("valid spdx json");
    let wp = &spdx["packages"][0];
    assert_eq!(wp["downloadLocation"], "NOASSERTION");
    let purl = wp["externalRefs"][0]["referenceLocator"].as_str().unwrap();
    assert!(
        !purl.contains("repository_url="),
        "placeholder must not be emitted as repository_url qualifier: {purl}"
    );

    // 3. Removal-only SPDX diff still emits required `SPDXRef-DOCUMENT DESCRIBES NONE`.
    let rem_spdx = bin()
        .args([
            "diff",
            p_new.to_str().unwrap(),
            p_old.to_str().unwrap(),
            "--as-of",
            FIXED_AS_OF,
            "--format",
            "spdx",
        ])
        .output()
        .expect("run removal-only spdx");
    assert_eq!(rem_spdx.status.code(), Some(0));
    let rv: Value = serde_json::from_slice(&rem_spdx.stdout).expect("valid removal spdx");
    assert_eq!(rv["packages"].as_array().unwrap().len(), 0);
    assert!(
        rv["relationships"].as_array().unwrap().iter().any(|r| {
            r["spdxElementId"] == "SPDXRef-DOCUMENT"
                && r["relationshipType"] == "DESCRIBES"
                && r["relatedSpdxElement"] == "NONE"
        }),
        "removal-only SPDX document must emit DESCRIBES -> NONE: {rv}"
    );

    let _ = fs::remove_dir_all(&dir);
}
