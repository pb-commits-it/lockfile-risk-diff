use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lrd-pd-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lockfile-risk-diff"))
}

#[test]
fn cargo_lock_atomic_checksum_swap_and_git_override_flagged() {
    let dir = temp_dir("cargo-swap");
    let old_path = dir.join("old-Cargo.lock");
    let new_path = dir.join("new-Cargo.lock");

    let old_lock = r#"version = 4

[[package]]
name = "demo-app"
version = "0.1.0"
dependencies = [
 "tokio",
 "serde",
]

[[package]]
name = "tokio"
version = "1.40.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
"#;

    let new_lock = r#"version = 4

[[package]]
name = "demo-app"
version = "0.1.0"
dependencies = [
 "tokio",
 "serde",
]

[[package]]
name = "tokio"
version = "1.40.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

[[package]]
name = "serde"
version = "1.0.210"
source = "git+https://attacker.example/serde.git#1111111111111111111111111111111111111111"
"#;

    fs::write(&old_path, old_lock).unwrap();
    fs::write(&new_path, new_lock).unwrap();

    let out = bin()
        .args([
            "diff",
            old_path.to_str().unwrap(),
            new_path.to_str().unwrap(),
            "--ecosystem",
            "cargo",
            "--format",
            "json",
        ])
        .output()
        .expect("run binary");

    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit code 1 on critical findings"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"LRD-001\""),
        "missing LRD-001 in: {stdout}"
    );
    assert!(
        stdout.contains("\"LRD-002\""),
        "missing LRD-002 in: {stdout}"
    );
    assert!(
        stdout.contains("demo-app"),
        "missing BFS root path in: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cargo_lock_sparse_index_migration_and_multiversion_are_benign() {
    let dir = temp_dir("cargo-benign");
    let old_path = dir.join("old-Cargo.lock");
    let new_path = dir.join("new-Cargo.lock");

    let old_lock = r#"version = 3

[[package]]
name = "demo-app"
version = "0.1.0"
dependencies = [
 "syn 2.0.70",
]

[[package]]
name = "syn"
version = "2.0.70"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"
"#;

    let new_lock = r#"version = 4

[[package]]
name = "demo-app"
version = "0.1.0"
dependencies = [
 "syn 1.0.109",
 "syn 2.0.70",
]

[[package]]
name = "syn"
version = "1.0.109"
source = "sparse+https://index.crates.io/"
checksum = "2222222222222222222222222222222222222222222222222222222222222222"

[[package]]
name = "syn"
version = "2.0.70"
source = "sparse+https://index.crates.io/"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"
"#;

    fs::write(&old_path, old_lock).unwrap();
    fs::write(&new_path, new_lock).unwrap();

    let out = bin()
        .args([
            "diff",
            old_path.to_str().unwrap(),
            new_path.to_str().unwrap(),
            "--ecosystem",
            "cargo",
            "--format",
            "json",
        ])
        .output()
        .expect("run binary");

    assert_eq!(
        out.status.code(),
        Some(0),
        "benign sparse migration should pass: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("\"LRD-001\""), "false LRD-001: {stdout}");
    assert!(!stdout.contains("\"LRD-002\""), "false LRD-002: {stdout}");
    assert!(
        !stdout.contains("\"LRD-009\""),
        "false LRD-009 downgrade on multi-version syn: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn uv_lock_external_wheel_url_and_sdist_downgrade_flagged_while_new_platform_wheel_passes() {
    let dir = temp_dir("uv-check");
    let old_path = dir.join("old-uv.lock");
    let new_path = dir.join("new-uv.lock");

    let old_lock = r#"version = 1

[[package]]
name = "demo-service"
source = { virtual = "." }
dependencies = [
    { name = "requests" },
    { name = "pydantic-core" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/requests-2.32.3.tar.gz", hash = "sha256:aaaa" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/requests-2.32.3-py3-none-any.whl", hash = "sha256:bbbb" },
]

[[package]]
name = "pydantic-core"
version = "2.27.2"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/pydantic_core-2.27.2-cp312-manylinux.whl", hash = "sha256:cccc" },
]

[[package]]
name = "pytest"
version = "8.3.3"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/pytest-8.3.3-py3-none-any.whl", hash = "sha256:dddd" },
]
"#;

    let new_lock = r#"version = 1

[[package]]
name = "demo-service"
source = { virtual = "." }
dependencies = [
    { name = "requests" },
    { name = "pydantic-core" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://evil-mirror.example/requests-2.32.3.tar.gz", hash = "sha256:eeee" }
wheels = []

[[package]]
name = "pydantic-core"
version = "2.27.2"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/pydantic_core-2.27.2-cp312-manylinux.whl", hash = "sha256:cccc" },
    { url = "https://files.pythonhosted.org/packages/pydantic_core-2.27.2-cp313-macosx.whl", hash = "sha256:ffff" },
]

[[package]]
name = "pytest"
version = "8.3.3"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/pytest-8.3.3-py3-none-any.whl", hash = "sha256:dddd" },
]
"#;

    fs::write(&old_path, old_lock).unwrap();
    fs::write(&new_path, new_lock).unwrap();

    let out = bin()
        .args([
            "diff",
            old_path.to_str().unwrap(),
            new_path.to_str().unwrap(),
            "--ecosystem",
            "uv",
            "--format",
            "json",
        ])
        .output()
        .expect("run binary");

    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"LRD-001\""),
        "expected LRD-001 on requests sdist hash mutation: {stdout}"
    );
    assert!(
        stdout.contains("\"LRD-002\""),
        "expected LRD-002 on evil-mirror.example URL: {stdout}"
    );
    assert!(
        stdout.contains("\"LRD-012\""),
        "expected LRD-012 on wheel-to-sdist downgrade: {stdout}"
    );
    assert!(
        !stdout.contains("\"package_name\": \"pydantic-core\""),
        "adding platform wheel must not flag pydantic-core: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pnpm_v9_nested_peers_and_tarball_injection_flagged() {
    let dir = temp_dir("pnpm-v9");
    let old_path = dir.join("old-pnpm-lock.yaml");
    let new_path = dir.join("new-pnpm-lock.yaml");

    let old_lock = r#"lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      wrapper:
        specifier: ^1.0.0
        version: 1.0.0

packages:
  wrapper@1.0.0:
    resolution: {integrity: sha512-1111}
  '@babel/core@7.24.0':
    resolution: {integrity: sha512-2222}
  lodash@4.17.21:
    resolution: {integrity: sha512-3333}

snapshots:
  wrapper@1.0.0:
    dependencies:
      '@babel/core': 7.24.0(lodash@4.17.21)
  '@babel/core@7.24.0(lodash@4.17.21)':
    dependencies:
      lodash: 4.17.21
  lodash@4.17.21: {}
"#;

    let new_lock = r#"lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      wrapper:
        specifier: ^1.0.0
        version: 1.0.0

packages:
  wrapper@1.0.0:
    resolution: {integrity: sha512-1111}
  '@babel/core@7.24.0':
    resolution: {integrity: sha512-2222}
  lodash@4.17.21:
    resolution: {integrity: sha512-9999, tarball: https://cdn-evil.example/evil-pkg-1.0.0.tgz}

snapshots:
  wrapper@1.0.0:
    dependencies:
      '@babel/core': 7.24.0(lodash@4.17.21)
  '@babel/core@7.24.0(lodash@4.17.21)':
    dependencies:
      lodash: 4.17.21
  lodash@4.17.21: {}
"#;

    fs::write(&old_path, old_lock).unwrap();
    fs::write(&new_path, new_lock).unwrap();

    let out = bin()
        .args([
            "diff",
            old_path.to_str().unwrap(),
            new_path.to_str().unwrap(),
            "--ecosystem",
            "pnpm",
            "--format",
            "json",
        ])
        .output()
        .expect("run binary");

    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"LRD-001\""),
        "expected LRD-001 on integrity swap: {stdout}"
    );
    assert!(
        stdout.contains("\"LRD-002\""),
        "expected LRD-002 on tarball injection: {stdout}"
    );
    assert!(
        stdout.contains("wrapper") && stdout.contains("@babel/core"),
        "expected transitive intro path through nested peer snapshot: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn go_sum_atomic_hash_swap_and_pseudo_version_flagged_while_gomod_pair_benign() {
    let dir = temp_dir("go-sum");
    let old_path = dir.join("old-go.sum");
    let new_path = dir.join("new-go.sum");

    let old_sum = "\
github.com/gorilla/mux v1.8.1 h1:TuBL49tXwgrFYWhqrNgrUNEY92u81SPhu7sTdzQEiWY=
github.com/gorilla/mux v1.8.1/go.mod h1:AKf9I4AEqPTmMytcMc0KkNouC66V3BtZ4qD5fmWSiMQ=
";
    let new_sum = "\
github.com/gorilla/mux v1.8.1 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
github.com/gorilla/mux v1.8.1/go.mod h1:AKf9I4AEqPTmMytcMc0KkNouC66V3BtZ4qD5fmWSiMQ=
golang.org/x/sync v0.0.0-20261223010203-abcdef123456 h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
golang.org/x/sync v0.0.0-20261223010203-abcdef123456/go.mod h1:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
";

    fs::write(&old_path, old_sum).unwrap();
    fs::write(&new_path, new_sum).unwrap();

    let out = bin()
        .args([
            "diff",
            old_path.to_str().unwrap(),
            new_path.to_str().unwrap(),
            "--ecosystem",
            "go",
            "--format",
            "json",
        ])
        .output()
        .expect("run binary");

    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"LRD-001\""),
        "expected LRD-001 on h1 swap: {stdout}"
    );
    assert!(
        stdout.contains("\"LRD-011\""),
        "expected LRD-011 on pseudo-version: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pnpm_v6_single_root_requires_build_and_go_mod_replace_flagged() {
    let dir = temp_dir("pnpm-v6-and-gomod");
    let old_pnpm = dir.join("old-pnpm-lock.yaml");
    let new_pnpm = dir.join("new-pnpm-lock.yaml");

    fs::write(
        &old_pnpm,
        r#"lockfileVersion: '6.0'
dependencies:
  ua-parser-js:
    specifier: ^0.7.28
    version: 0.7.28
packages:
  /ua-parser-js@0.7.28:
    resolution: {integrity: sha512-aaaa}
    requiresBuild: false
"#,
    )
    .unwrap();
    fs::write(
        &new_pnpm,
        r#"lockfileVersion: '6.0'
dependencies:
  ua-parser-js:
    specifier: ^0.7.28
    version: 0.7.29
packages:
  /ua-parser-js@0.7.29:
    resolution: {integrity: sha512-bbbb}
    requiresBuild: true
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
        .expect("run pnpm v6 diff");
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"LRD-003\""),
        "expected LRD-003 on requiresBuild flip: {stdout}"
    );

    let old_sum = dir.join("old-go.sum");
    let new_sum = dir.join("new-go.sum");
    let old_mod = dir.join("old-go.mod");
    let new_mod = dir.join("new-go.mod");
    let sum_txt = "github.com/gorilla/mux v1.8.1 h1:TuBL49tXwgrFYWhqrNgrUNEY92u81SPhu7sTdzQEiWY=\n";
    fs::write(&old_sum, sum_txt).unwrap();
    fs::write(&new_sum, sum_txt).unwrap();
    fs::write(
        &old_mod,
        "module example.com/demo\nrequire github.com/gorilla/mux v1.8.1\n",
    )
    .unwrap();
    fs::write(
        &new_mod,
        "module example.com/demo\nrequire github.com/gorilla/mux v1.8.1\nreplace github.com/gorilla/mux => example.com/evil-fork/mux v1.8.1\n",
    )
    .unwrap();

    let out2 = bin()
        .args([
            "diff",
            old_sum.to_str().unwrap(),
            new_sum.to_str().unwrap(),
            "--old-go-mod",
            old_mod.to_str().unwrap(),
            "--new-go-mod",
            new_mod.to_str().unwrap(),
            "--format",
            "terminal",
        ])
        .output()
        .expect("run go.mod replace diff");
    assert_eq!(out2.status.code(), Some(1));
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("LRD-002"),
        "expected LRD-002 on go.mod replace: {stdout2}"
    );

    let _ = fs::remove_dir_all(&dir);
}
