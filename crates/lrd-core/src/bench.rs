//! Deterministic CPU micro- and macro-benchmarks behind `lockfile-risk-diff bench`.
//!
//! Every workload is generated in memory from fixed inputs, so numbers are comparable across
//! runs and machines. Times are wall-clock from `std::time::Instant`.

use crate::archive::{inspect_archive, ArchiveLimits};
use crate::corpus::builtin_corpus;
use crate::error::LrdError;
use crate::explain::{build_explain_report, render_explain_terminal, ExplainOptions};
use crate::model::{Ecosystem, RuleId, Severity};
use crate::rules::AuditOptions;
use crate::transparency::OfflineProvider;
use crate::typosquat::{DlScratch, TyposquatIndex};
use crate::{audit_lockfile_diff, audit_with_graphs_and_provider, time_util::parse_rfc3339_utc};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Serialize;
use std::fmt::Write as _;
use std::io::Write;
use std::time::Instant;

/// Latency distribution in microseconds.
#[derive(Debug, Clone, Serialize)]
pub struct Distribution {
    pub iterations: usize,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub max_us: u64,
}

impl Distribution {
    pub fn from_samples(mut s: Vec<u64>) -> Self {
        s.sort_unstable();
        let pick = |q: f64| {
            let idx = ((s.len() as f64 - 1.0) * q).round() as usize;
            s[idx.min(s.len() - 1)]
        };
        Self {
            iterations: s.len(),
            min_us: s[0],
            p50_us: pick(0.50),
            p95_us: pick(0.95),
            max_us: s[s.len() - 1],
        }
    }
}

/// Large pnpm lockfile PR diff workload.
#[derive(Debug, Clone, Serialize)]
pub struct LockfileDiffBench {
    pub base_lines: usize,
    pub head_lines: usize,
    pub base_packages: usize,
    pub head_packages: usize,
    pub injected_rules_fired: Vec<String>,
    pub injected_detected: bool,
    pub latency: Distribution,
}

/// Typosquat screening throughput workload.
#[derive(Debug, Clone, Serialize)]
pub struct TyposquatBench {
    pub corpus_size: usize,
    pub candidates: usize,
    pub flagged: usize,
    pub index_build_us: u64,
    pub screen: Distribution,
}

/// Decompression-bomb rejection workload.
#[derive(Debug, Clone, Serialize)]
pub struct BombBench {
    pub compressed_bytes: usize,
    pub declared_expanded_bytes: u64,
    pub stream_cap_bytes: usize,
    pub rejected: bool,
    pub error: String,
    pub reject: Distribution,
}

/// Large 1,500-package layered DAG benchmark covering parse, diff, blast-radius, rules,
/// and bounded `explain` witness-tree rendering.
#[derive(Debug, Clone, Serialize)]
pub struct LargeGraphBench {
    pub ecosystem: String,
    pub base_lines: usize,
    pub head_lines: usize,
    pub base_packages: usize,
    pub head_packages: usize,
    pub injected_rules_fired: Vec<String>,
    pub injected_detected: bool,
    pub max_blast_radius: u8,
    pub latency: Distribution,
    pub explain_latency: Distribution,
}

/// Full benchmark result.
#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub lockfile_diff: LockfileDiffBench,
    pub large_cargo_diff: LargeGraphBench,
    pub large_npm_diff: LargeGraphBench,
    pub typosquat: TyposquatBench,
    pub archive_bomb: BombBench,
}

fn elapsed_us(t: Instant) -> u64 {
    t.elapsed().as_micros().min(u128::from(u64::MAX)) as u64
}

/// Deterministic xorshift for reproducible synthetic names/versions.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

const SYLLABLES: &[&str] = &[
    "ka", "lo", "mi", "ne", "su", "ta", "ri", "vo", "ze", "pa", "qu", "do", "fi", "gu", "hy", "jo",
    "wex", "byn", "cor", "dal",
];

fn synth_name(rng: &mut Rng, i: usize) -> String {
    let mut s = String::new();
    for _ in 0..3 {
        s.push_str(SYLLABLES[(rng.next() % SYLLABLES.len() as u64) as usize]);
    }
    format!("{s}-{i:04}")
}

fn integrity(rng: &mut Rng) -> String {
    let mut s = String::from("sha512-");
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for _ in 0..86 {
        s.push(B64[(rng.next() % 64) as usize] as char);
    }
    s.push_str("==");
    s
}

/// Build a pnpm v9 lockfile with `n` packages in a layered DAG; `bump` bumps the patch
/// version of every `bump`-th package; `inject` adds a fresh transitive package with a
/// URL-tarball resolution four hops below the root.
pub fn synth_pnpm_v9(n: usize, bump: Option<usize>, inject: bool) -> String {
    let mut rng = Rng(0x5eed_1234_abcd_0042);
    let names: Vec<String> = (0..n).map(|i| synth_name(&mut rng, i)).collect();
    let versions: Vec<String> = (0..n)
        .map(|i| {
            let patch = if bump.is_some_and(|b| i % b == 3) {
                1
            } else {
                0
            };
            format!("{}.{}.{}", 1 + i % 5, i % 17, patch)
        })
        .collect();
    let mut integ_rng = Rng(0x0dd_c0ffee);
    let integrities: Vec<String> = (0..n).map(|_| integrity(&mut integ_rng)).collect();
    // Layered DAG: package i depends on up to three packages in the next layer.
    let deps = |i: usize| -> Vec<usize> {
        let first = i * 3 + 1;
        (first..first + 3).filter(|j| *j < n).collect()
    };

    let mut out = String::new();
    out.push_str("lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n  .:\n    dependencies:\n");
    for i in 0..3.min(n) {
        let _ = write!(
            out,
            "      {}:\n        specifier: ^{}\n        version: {}\n",
            names[i], versions[i], versions[i]
        );
    }
    out.push_str("\npackages:\n\n");
    for i in 0..n {
        let _ = write!(
            out,
            "  {}@{}:\n    resolution: {{integrity: {}}}\n    engines: {{node: '>=18'}}\n\n",
            names[i], versions[i], integrities[i]
        );
    }
    if inject {
        out.push_str("  left-pad-utils@0.0.1:\n    resolution: {tarball: https://cdn-mirror.example/left-pad-utils-0.0.1.tgz}\n\n");
    }
    out.push_str("snapshots:\n\n");
    for i in 0..n {
        let d = deps(i);
        let injected_here = inject && i == 40;
        if d.is_empty() && !injected_here {
            let _ = write!(out, "  {}@{}: {{}}\n\n", names[i], versions[i]);
            continue;
        }
        let _ = writeln!(out, "  {}@{}:\n    dependencies:", names[i], versions[i]);
        for j in d {
            let _ = writeln!(out, "      {}: {}", names[j], versions[j]);
        }
        if injected_here {
            out.push_str("      left-pad-utils: 0.0.1\n");
        }
        out.push('\n');
    }
    if inject {
        out.push_str("  left-pad-utils@0.0.1: {}\n");
    }
    out
}

/// 6,000+ line pnpm v9 PR diff with a transitive URL-tarball injection.
pub fn bench_lockfile_diff(iterations: usize) -> Result<LockfileDiffBench, LrdError> {
    let n = 820;
    let base = synth_pnpm_v9(n, None, false);
    let head = synth_pnpm_v9(n, Some(10), true);
    let as_of = parse_rfc3339_utc("2026-12-23T12:00:00Z")?;
    let opts = AuditOptions::new("bench/pnpm-lock.yaml", as_of);
    let mut samples = Vec::with_capacity(iterations);
    let mut last = None;
    for _ in 0..iterations.max(1) {
        let t = Instant::now();
        let report = audit_lockfile_diff(Ecosystem::Pnpm, &base, &head, None, None, &opts)?;
        samples.push(elapsed_us(t));
        last = Some(report);
    }
    let report = last.expect("at least one iteration");
    let injected: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.package_name == "left-pad-utils" && !f.suppressed)
        .map(|f| f.rule_id.code().to_string())
        .collect();
    let detected = report.findings.iter().any(|f| {
        f.package_name == "left-pad-utils"
            && f.rule_id == RuleId::Lrd002
            && f.severity >= Severity::High
    });
    Ok(LockfileDiffBench {
        base_lines: base.lines().count(),
        head_lines: head.lines().count(),
        base_packages: report.summary.base_packages,
        head_packages: report.summary.head_packages,
        injected_rules_fired: injected,
        injected_detected: detected,
        latency: Distribution::from_samples(samples),
    })
}

/// Screen 1,000 newly added npm names (one third near-misses of popular packages).
pub fn bench_typosquat(iterations: usize) -> TyposquatBench {
    let corpus = builtin_corpus(Ecosystem::Pnpm);
    let t = Instant::now();
    let index = TyposquatIndex::build(Ecosystem::Pnpm, &[], &[]);
    let index_build_us = elapsed_us(t);
    let mut rng = Rng(0xfeed_beef_1234_5678);
    let mut candidates = Vec::with_capacity(1000);
    for i in 0..1000 {
        if i % 3 == 0 && !corpus.is_empty() {
            // Swap two adjacent characters of a popular name (transposition squat).
            let base: Vec<char> = corpus[(rng.next() % corpus.len() as u64) as usize]
                .chars()
                .collect();
            let mut c = base.clone();
            if c.len() > 4 {
                let p = 1 + (rng.next() as usize % (c.len() - 3));
                c.swap(p, p + 1);
            }
            candidates.push(c.into_iter().collect::<String>());
        } else {
            candidates.push(synth_name(&mut rng, i));
        }
    }
    let mut scratch = DlScratch::default();
    let mut samples = Vec::with_capacity(iterations);
    let mut flagged = 0;
    for _ in 0..iterations.max(1) {
        let t = Instant::now();
        flagged = candidates
            .iter()
            .filter(|c| index.check(c, &mut scratch).is_some())
            .count();
        samples.push(elapsed_us(t));
    }
    TyposquatBench {
        corpus_size: corpus.len(),
        candidates: candidates.len(),
        flagged,
        index_build_us,
        screen: Distribution::from_samples(samples),
    }
}

/// A gzip tarball whose single entry expands past the stream cap (highly compressible zeros).
pub fn bench_archive_bomb(iterations: usize) -> Result<BombBench, LrdError> {
    let limits = ArchiveLimits::default();
    let expanded: u64 = limits.max_stream_bytes as u64 + (64 << 20);
    // Hand-build a tar stream: one header for `package/blob.bin` of `expanded` bytes, then zeros.
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    let mut h = [0u8; 512];
    let name = b"package/blob.bin";
    h[..name.len()].copy_from_slice(name);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    let size = format!("{expanded:011o}\0");
    h[124..136].copy_from_slice(size.as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    gz.write_all(&h)?;
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..(expanded >> 20) {
        gz.write_all(&zeros)?;
    }
    let bytes = gz.finish()?;

    let mut samples = Vec::with_capacity(iterations);
    let mut rejected = true;
    let mut error = String::new();
    for _ in 0..iterations.max(1) {
        let t = Instant::now();
        let r = inspect_archive(Ecosystem::Pnpm, &bytes);
        samples.push(elapsed_us(t));
        match r {
            Err(e) => error = e.to_string(),
            Ok(_) => rejected = false,
        }
    }
    Ok(BombBench {
        compressed_bytes: bytes.len(),
        declared_expanded_bytes: expanded,
        stream_cap_bytes: limits.max_stream_bytes,
        rejected,
        error,
        reject: Distribution::from_samples(samples),
    })
}

/// Build a deterministic `Cargo.lock` v4 layered DAG with `n` packages; `bump` bumps the patch
/// version of every `bump`-th package; `inject` adds a transitive git override four hops below root.
pub fn synth_cargo_v4(n: usize, bump: Option<usize>, inject: bool) -> String {
    let mut rng = Rng(0x5eed_cafe_1234_0004);
    let names: Vec<String> = (0..n).map(|i| synth_name(&mut rng, i)).collect();
    let versions: Vec<String> = (0..n)
        .map(|i| {
            let patch = if bump.is_some_and(|b| i % b == 3) {
                1
            } else {
                0
            };
            format!("{}.{}.{}", 1 + i % 5, i % 17, patch)
        })
        .collect();
    let deps = |i: usize| -> Vec<usize> {
        let first = i * 3 + 1;
        (first..first + 3).filter(|j| *j < n).collect()
    };

    let mut out = String::with_capacity(n * 220);
    out.push_str("# This file is automatically @generated by Cargo.\nversion = 4\n\n[[package]]\nname = \"bench-workspace\"\nversion = \"0.1.0\"\ndependencies = [\n");
    for name in names.iter().take(3.min(n)) {
        let _ = writeln!(out, " \"{name}\",");
    }
    out.push_str("]\n");

    for i in 0..n {
        let _ = write!(
            out,
            "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{:064x}\"\n",
            names[i],
            versions[i],
            (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x517c_c1b7_2722_0a95
        );
        let d = deps(i);
        let injected_here = inject && i == 40;
        if !d.is_empty() || injected_here {
            out.push_str("dependencies = [\n");
            for j in d {
                let _ = writeln!(out, " \"{}\",", names[j]);
            }
            if injected_here {
                out.push_str(" \"injected-crate\",\n");
            }
            out.push_str("]\n");
        }
    }
    if inject {
        out.push_str("\n[[package]]\nname = \"injected-crate\"\nversion = \"0.0.1\"\nsource = \"git+https://code-mirror.example/injected-crate.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n");
    }
    out
}

/// Build a deterministic `package-lock.json` v3 layered DAG with `n` packages; `bump` bumps the
/// patch version of every `bump`-th package; `inject` adds a transitive tarball override with
/// `hasInstallScript: true` four hops below root.
pub fn synth_npm_v3(n: usize, bump: Option<usize>, inject: bool) -> String {
    let mut rng = Rng(0x5eed_babe_5678_0003);
    let names: Vec<String> = (0..n).map(|i| synth_name(&mut rng, i)).collect();
    let versions: Vec<String> = (0..n)
        .map(|i| {
            let patch = if bump.is_some_and(|b| i % b == 3) {
                1
            } else {
                0
            };
            format!("{}.{}.{}", 1 + i % 5, i % 17, patch)
        })
        .collect();
    let mut integ_rng = Rng(0x0dd_beef);
    let integrities: Vec<String> = (0..n).map(|_| integrity(&mut integ_rng)).collect();
    let deps = |i: usize| -> Vec<usize> {
        let first = i * 3 + 1;
        (first..first + 3).filter(|j| *j < n).collect()
    };

    let mut out = String::with_capacity(n * 280);
    out.push_str("{\n  \"name\": \"bench-npm\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": {\n      \"name\": \"bench-npm\",\n      \"version\": \"1.0.0\",\n      \"dependencies\": {");
    for i in 0..3.min(n) {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\": \"^{}\"", names[i], versions[i]);
    }
    out.push_str("}\n    }");

    for i in 0..n {
        let _ = write!(
            out,
            ",\n    \"node_modules/{}\": {{\n      \"version\": \"{}\",\n      \"resolved\": \"https://registry.npmjs.org/{}/-/{}-{}.tgz\",\n      \"integrity\": \"{}\"",
            names[i], versions[i], names[i], names[i], versions[i], integrities[i]
        );
        let d = deps(i);
        let injected_here = inject && i == 40;
        if !d.is_empty() || injected_here {
            out.push_str(",\n      \"dependencies\": {");
            let mut first_dep = true;
            for j in d {
                if !first_dep {
                    out.push(',');
                }
                first_dep = false;
                let _ = write!(out, "\"{}\": \"{}\"", names[j], versions[j]);
            }
            if injected_here {
                if !first_dep {
                    out.push(',');
                }
                out.push_str("\"injected-npm-pkg\": \"0.0.1\"");
            }
            out.push('}');
        }
        out.push_str("\n    }");
    }
    if inject {
        out.push_str(",\n    \"node_modules/injected-npm-pkg\": {\n      \"version\": \"0.0.1\",\n      \"resolved\": \"https://cdn-mirror.example/injected-npm-pkg-0.0.1.tgz\",\n      \"integrity\": \"sha512-injected==\",\n      \"hasInstallScript\": true\n    }");
    }
    out.push_str("\n  }\n}\n");
    out
}

fn run_large_graph_bench(
    ecosystem: Ecosystem,
    label: &str,
    base: &str,
    head: &str,
    injected_name: &str,
    iterations: usize,
) -> Result<LargeGraphBench, LrdError> {
    let as_of = parse_rfc3339_utc("2026-12-30T12:00:00Z")?;
    let opts = AuditOptions::new(label, as_of);
    let iters = iterations.max(1);
    let mut audit_samples = Vec::with_capacity(iters);
    let mut explain_samples = Vec::with_capacity(iters);
    let mut last_report = None;

    for _ in 0..iters {
        let t = Instant::now();
        let (report, _base_g, head_g, diff) = audit_with_graphs_and_provider(
            ecosystem,
            base,
            head,
            None,
            None,
            &opts,
            &OfflineProvider,
            None,
        )?;
        audit_samples.push(elapsed_us(t));

        let te = Instant::now();
        let explained = build_explain_report(
            &head_g,
            &diff,
            &report,
            &ExplainOptions {
                package_filter: Some(injected_name.to_string()),
                rule_filter: None,
                max_paths: 8,
            },
        );
        let _rendered = render_explain_terminal(&explained);
        explain_samples.push(elapsed_us(te));
        last_report = Some(report);
    }

    let report = last_report.expect("at least one iteration");
    let injected_rules: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.package_name == injected_name && !f.suppressed)
        .map(|f| f.rule_id.code().to_string())
        .collect();
    let detected = report.findings.iter().any(|f| {
        f.package_name == injected_name
            && f.rule_id == RuleId::Lrd002
            && f.severity >= Severity::High
    });
    Ok(LargeGraphBench {
        ecosystem: ecosystem.as_str().to_string(),
        base_lines: base.lines().count(),
        head_lines: head.lines().count(),
        base_packages: report.summary.base_packages,
        head_packages: report.summary.head_packages,
        injected_rules_fired: injected_rules,
        injected_detected: detected,
        max_blast_radius: report.summary.max_blast_radius.unwrap_or(0),
        latency: Distribution::from_samples(audit_samples),
        explain_latency: Distribution::from_samples(explain_samples),
    })
}

/// 1,500-package Cargo.lock v4 layered DAG diff + blast-radius + explain benchmark.
pub fn bench_large_cargo_diff(iterations: usize) -> Result<LargeGraphBench, LrdError> {
    let base = synth_cargo_v4(1500, None, false);
    let head = synth_cargo_v4(1500, Some(15), true);
    run_large_graph_bench(
        Ecosystem::Cargo,
        "bench/Cargo.lock",
        &base,
        &head,
        "injected-crate",
        iterations,
    )
}

/// 1,500-package package-lock.json v3 layered DAG diff + blast-radius + explain benchmark.
pub fn bench_large_npm_diff(iterations: usize) -> Result<LargeGraphBench, LrdError> {
    let base = synth_npm_v3(1500, None, false);
    let head = synth_npm_v3(1500, Some(15), true);
    run_large_graph_bench(
        Ecosystem::Npm,
        "bench/package-lock.json",
        &base,
        &head,
        "injected-npm-pkg",
        iterations,
    )
}

/// Run every benchmark with the given iteration count.
pub fn run_bench(iterations: usize) -> Result<BenchReport, LrdError> {
    Ok(BenchReport {
        lockfile_diff: bench_lockfile_diff(iterations)?,
        large_cargo_diff: bench_large_cargo_diff(iterations)?,
        large_npm_diff: bench_large_npm_diff(iterations)?,
        typosquat: bench_typosquat(iterations),
        archive_bomb: bench_archive_bomb(iterations.clamp(1, 5))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_lockfile_is_large_and_injection_is_caught() {
        let b = bench_lockfile_diff(1).unwrap();
        assert!(b.head_lines >= 6_000, "head has {} lines", b.head_lines);
        assert_eq!(b.base_packages, 820);
        assert_eq!(b.head_packages, 821);
        assert!(b.injected_detected, "fired: {:?}", b.injected_rules_fired);
    }

    #[test]
    fn typosquat_bench_flags_near_misses() {
        let t = bench_typosquat(1);
        assert_eq!(t.candidates, 1000);
        assert!(t.flagged >= 250, "flagged {}", t.flagged);
    }

    #[test]
    fn distribution_percentiles() {
        let d = Distribution::from_samples((1..=100).collect());
        assert_eq!((d.min_us, d.p50_us, d.p95_us, d.max_us), (1, 51, 95, 100));
    }

    #[test]
    fn large_1500_package_cargo_and_npm_benches_detect_injections_and_score_blast_radius() {
        let c = bench_large_cargo_diff(1).unwrap();
        assert_eq!(c.base_packages, 1500);
        assert_eq!(c.head_packages, 1501);
        assert!(
            c.injected_detected,
            "cargo fired: {:?}",
            c.injected_rules_fired
        );
        assert!(c.max_blast_radius > 0);

        let n = bench_large_npm_diff(1).unwrap();
        assert_eq!(n.base_packages, 1500);
        assert_eq!(n.head_packages, 1501);
        assert!(
            n.injected_detected,
            "npm fired: {:?}",
            n.injected_rules_fired
        );
        assert!(n.max_blast_radius > 0);
    }
}
