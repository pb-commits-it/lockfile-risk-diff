//! Allocation budgets for the diff engine and the typosquat edit distance.
//!
//! A per-thread counting allocator measures the peak number of live bytes allocated while a
//! closure runs, so each test asserts a memory ceiling for a modest synthetic workload.

use lrd_core::diff::diff_graphs;
use lrd_core::explain::{
    build_explain_report, render_explain_json, ExplainOptions, ExplainReport, ExplainedFinding,
    TargetExplanation, MAX_EXPLAIN_RENDER_BYTES,
};
use lrd_core::model::{
    DepEdge, DepKind, Ecosystem, LockfileFlags, LockfileGraph, NodeKey, PackageNode, PackageSource,
    RuleId, Severity,
};
use lrd_core::parsers::parse_lockfile;
use lrd_core::typosquat::{damerau_levenshtein, DlScratch, TyposquatIndex};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Probe;

thread_local! {
    static CURRENT: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn track(delta: isize) {
    let _ = CURRENT.try_with(|c| {
        let v = c.get() + delta;
        c.set(v);
        let _ = PEAK.try_with(|p| {
            if v > p.get() {
                p.set(v);
            }
        });
    });
}

unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            track(layout.size() as isize);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        track(-(layout.size() as isize));
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            track(new_size as isize - layout.size() as isize);
        }
        p
    }
}

#[global_allocator]
static GLOBAL: Probe = Probe;

/// Run `f`, returning its output and the peak live bytes it allocated on this thread.
fn peak_bytes<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let start = CURRENT.with(Cell::get);
    PEAK.with(|p| p.set(start));
    let out = f();
    let peak = PEAK.with(Cell::get);
    (out, usize::try_from(peak - start).unwrap_or(0))
}

const MIB: usize = 1024 * 1024;

fn checksum(i: usize) -> String {
    format!("{i:064x}")
}

/// One root depending on every listed version of `foo`.
fn many_versions(versions: &[String]) -> String {
    let mut s = String::from(
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n",
    );
    for v in versions {
        s.push_str(&format!(" \"foo {v}\",\n"));
    }
    s.push_str("]\n");
    for (i, v) in versions.iter().enumerate() {
        s.push_str(&format!(
            "\n[[package]]\nname = \"foo\"\nversion = \"{v}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
            checksum(i)
        ));
    }
    s
}

#[test]
fn version_pairing_does_not_allocate_the_cartesian_product() {
    let n = 1500;
    let olds: Vec<String> = (0..n).map(|i| format!("1.0.{i}")).collect();
    let news: Vec<String> = (0..n).map(|i| format!("1.1.{i}")).collect();
    let base = parse_lockfile(Ecosystem::Cargo, &many_versions(&olds), None).unwrap();
    let head = parse_lockfile(Ecosystem::Cargo, &many_versions(&news), None).unwrap();
    let (diff, peak) = peak_bytes(|| diff_graphs(&base, &head));
    assert_eq!(
        diff.updated.len() + diff.added.len(),
        n,
        "every new version is reported"
    );
    assert!(peak < 24 * MIB, "pairing peak {} MiB", peak / MIB);
}

/// A dependency chain `c0 -> c1 -> ... -> c{n-1}`; `last` is the version of the final crate.
fn chain(n: usize, last: &str) -> String {
    let mut s = String::from(
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"c0\",\n]\n",
    );
    for i in 0..n {
        let version = if i + 1 == n { last } else { "1.0.0" };
        s.push_str(&format!(
            "\n[[package]]\nname = \"c{i}\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
            checksum(i)
        ));
        if i + 1 < n {
            s.push_str(&format!("dependencies = [\n \"c{}\",\n]\n", i + 1));
        }
    }
    s
}

#[test]
fn shortest_paths_store_predecessors_not_full_paths() {
    let n = 2500;
    let base = parse_lockfile(Ecosystem::Cargo, &chain(n, "1.0.0"), None).unwrap();
    let head = parse_lockfile(Ecosystem::Cargo, &chain(n, "1.0.1"), None).unwrap();
    let (diff, peak) = peak_bytes(|| diff_graphs(&base, &head));
    assert_eq!(diff.updated.len(), 1);
    let u = &diff.updated[0];
    assert_eq!(u.depth, n, "true depth is preserved");
    assert!(u.intro_path.len() <= 80, "displayed path is bounded");
    assert_eq!(u.intro_path.first().map(String::as_str), Some("app"));
    assert_eq!(
        u.intro_path.last().map(String::as_str),
        Some(format!("c{}@1.0.1", n - 1).as_str())
    );
    assert!(peak < 24 * MIB, "path peak {} MiB", peak / MIB);
}

#[test]
fn edit_distance_uses_rolling_rows() {
    let a: String = "abcdefghij".repeat(400);
    let b: String = "abcdefghik".repeat(400);
    let mut scratch = DlScratch::default();
    let (d, peak) = peak_bytes(|| damerau_levenshtein(&a, &b, a.len(), &mut scratch));
    assert_eq!(d, 400);
    assert!(peak < MIB, "edit distance peak {} KiB", peak / 1024);
    // Early exit and small inputs are unchanged.
    assert_eq!(damerau_levenshtein("serde", "sedre", 2, &mut scratch), 1);
    assert_eq!(damerau_levenshtein("serde", "tokio", 2, &mut scratch), 3);
}

#[test]
fn blast_radius_on_wide_diamond_dag_respects_memory_budget() {
    let width = 300;
    let build = |leaf_ver: &str| {
        let mut s = String::from(
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n",
        );
        for i in 0..width {
            s.push_str(&format!(" \"mid-{i}\",\n"));
        }
        s.push_str("]\n");
        for i in 0..width {
            s.push_str(&format!(
                "\n[[package]]\nname = \"mid-{i}\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\ndependencies = [\n \"shared-leaf\",\n]\n",
                checksum(i)
            ));
        }
        s.push_str(&format!(
            "\n[[package]]\nname = \"shared-leaf\"\nversion = \"{leaf_ver}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
            checksum(width + 1)
        ));
        s
    };
    let base = parse_lockfile(Ecosystem::Cargo, &build("1.0.0"), None).unwrap();
    let head = parse_lockfile(Ecosystem::Cargo, &build("1.0.1"), None).unwrap();
    let (diff, peak) = peak_bytes(|| diff_graphs(&base, &head));
    let br = diff
        .blast_radii
        .iter()
        .find(|(k, _)| k.name == "shared-leaf")
        .map(|(_, br)| br)
        .expect("shared-leaf blast radius");
    assert_eq!(br.affected_roots, 1);
    assert_eq!(br.dependent_packages, width);
    assert!(!br.truncated);
    assert!(peak < 24 * MIB, "blast radius peak {} MiB", peak / MIB);
}

#[test]
fn large_typed_npm_and_poetry_parsing_respects_memory_budget() {
    let n = 4000;
    let mut npm = String::from("{\n  \"name\": \"big-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": {\"name\": \"big-app\", \"version\": \"1.0.0\", \"dependencies\": {\"p0\": \"1.0.0\"}},\n");
    for i in 0..n {
        let comma = if i + 1 == n { "" } else { "," };
        npm.push_str(&format!(
            "    \"node_modules/p{i}\": {{\"version\": \"1.0.0\", \"resolved\": \"https://registry.npmjs.org/p{i}/-/p{i}-1.0.0.tgz\", \"integrity\": \"sha512-aaaa{i:04}\"}}{comma}\n"
        ));
    }
    npm.push_str("  }\n}\n");

    let (npm_graph, npm_peak) =
        peak_bytes(|| parse_lockfile(Ecosystem::Npm, &npm, None).expect("parse large npm"));
    assert_eq!(npm_graph.nodes.len(), n + 1);
    assert!(npm_peak < 32 * MIB, "npm parse peak {} MiB", npm_peak / MIB);

    let mut poetry = String::from("# This file is automatically @generated by Poetry 2.0.0\n\n");
    for i in 0..2000 {
        poetry.push_str(&format!(
            "[[package]]\nname = \"pypkg-{i}\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\nfiles = [{{file = \"pypkg_{i}-1.0.0-py3-none-any.whl\", hash = \"sha256:{i:064x}\"}}]\n\n"
        ));
    }
    poetry.push_str("[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"1234\"\n");

    let (poetry_graph, poetry_peak) = peak_bytes(|| {
        parse_lockfile(Ecosystem::Poetry, &poetry, None).expect("parse large poetry")
    });
    assert_eq!(poetry_graph.nodes.len(), 2001);
    assert!(
        poetry_peak < 32 * MIB,
        "poetry parse peak {} MiB",
        poetry_peak / MIB
    );
}

#[test]
fn explain_witness_dense_lattice_respects_memory_budget() {
    // 64-layer x 2-node diamond lattice (`l0..l63` -> `sink`: 2^64 distinct simple paths at depth 64).
    let layers = 64usize;
    let build = |sink_src: &str| {
        let mut s = String::from("version = 4\n");
        for l in 0..layers {
            for side in ["a", "b"] {
                let deps = if l + 1 < layers {
                    format!(" \"l{}-a\",\n \"l{}-b\",\n", l + 1, l + 1)
                } else {
                    " \"sink\",\n".to_string()
                };
                if l == 0 {
                    // Layer 0 nodes are workspace roots (depth 0).
                    s.push_str(&format!(
                        "\n[[package]]\nname = \"l0-{side}\"\nversion = \"0.1.0\"\ndependencies = [\n{deps}]\n"
                    ));
                } else {
                    s.push_str(&format!(
                        "\n[[package]]\nname = \"l{l}-{side}\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{:064x}\"\ndependencies = [\n{deps}]\n",
                        l * 2 + usize::from(side == "b")
                    ));
                }
            }
        }
        s.push_str(&format!(
            "\n[[package]]\nname = \"sink\"\nversion = \"1.0.0\"\nsource = \"{sink_src}\"\nchecksum = \"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\"\n"
        ));
        s
    };
    let base_s = build("registry+https://github.com/rust-lang/crates.io-index");
    let head_s =
        build("git+https://evil.example/sink.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let opts = lrd_core::rules::AuditOptions::new("Cargo.lock", 1_798_632_000);
    let (report, _b, head_g, diff) = lrd_core::audit_with_graphs_and_provider(
        Ecosystem::Cargo,
        &base_s,
        &head_s,
        None,
        None,
        &opts,
        &lrd_core::transparency::OfflineProvider,
        None,
    )
    .unwrap();

    let (explained, peak) = peak_bytes(|| {
        lrd_core::explain::build_explain_report(
            &head_g,
            &diff,
            &report,
            &lrd_core::explain::ExplainOptions {
                package_filter: Some("sink".to_string()),
                rule_filter: None,
                max_paths: 64,
            },
        )
    });
    assert_eq!(explained.targets.len(), 1);
    assert!(explained.targets[0].witness_paths_found > 0);
    assert!(
        peak < 24 * MIB,
        "explain witness lattice peak {} MiB",
        peak / MIB
    );
}

#[test]
fn hostile_oversized_names_and_markers_fail_closed_within_budget() {
    let long_npm = "a".repeat(500);
    let npm_doc = format!(
        r#"{{"lockfileVersion": 3, "packages": {{"": {{"name": "app"}}, "node_modules/{long_npm}": {{"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "sha512-aaa"}}}}}}"#
    );
    let (res, peak) = peak_bytes(|| parse_lockfile(Ecosystem::Npm, &npm_doc, None));
    assert!(res.is_err(), "oversized npm package name must fail closed");
    assert!(peak < 8 * MIB, "oversized npm peak {} MiB", peak / MIB);

    let long_marker = "python_version >= '3.9' and ".repeat(200);
    let poetry_doc = format!(
        "[[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\n[package.dependencies]\nbeta = {{version = \"*\", markers = \"{long_marker}\"}}\n[[package]]\nname = \"beta\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\n"
    );
    let (res_p, peak_p) = peak_bytes(|| parse_lockfile(Ecosystem::Poetry, &poetry_doc, None));
    assert!(res_p.is_err(), "oversized Poetry marker must fail closed");
    assert!(
        peak_p < 8 * MIB,
        "oversized poetry peak {} MiB",
        peak_p / MIB
    );
}

#[test]
fn hostile_poetry_nxm_fanout_fails_closed_within_budget() {
    // Sub-megabyte poetry.lock with 2,000 versions of `target` x 2,000 dependents on `target = "*"`
    // (4,000,000 potential N*M edges) must fail closed quickly within bounded memory.
    let mut doc = String::from("# This file is automatically @generated by Poetry 2.0.0\n\n");
    for i in 0..2000 {
        doc.push_str(&format!(
            "[[package]]\nname = \"target\"\nversion = \"0.0.{i}\"\ngroups = [\"main\"]\n"
        ));
    }
    for i in 0..2000 {
        doc.push_str(&format!(
            "[[package]]\nname = \"dep-{i}\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\n[package.dependencies]\ntarget = \"*\"\n"
        ));
    }
    doc.push_str("[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"abcd\"\n");
    assert!(doc.len() < MIB, "hostile fixture should be sub-megabyte");

    let start = Instant::now();
    let (res, peak) = peak_bytes(|| parse_lockfile(Ecosystem::Poetry, &doc, None));
    let elapsed = start.elapsed();
    assert!(res.is_err(), "2000x2000 Poetry fan-out must fail closed");
    assert!(
        peak < 32 * MIB,
        "hostile poetry N*M peak {} MiB",
        peak / MIB
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "hostile poetry N*M took {elapsed:?}"
    );
}

#[test]
fn hostile_npm_deeply_nested_slash_path_fails_closed_within_budget() {
    // Sub-megabyte package-lock.json with 65,536 '/' segments in a packages key must fail closed
    // instead of quadratic directory-climbing allocations.
    let deep_key = "a/".repeat(65_536);
    let doc = format!(
        r#"{{"lockfileVersion": 3, "packages": {{"": {{"name": "app"}}, "{deep_key}pkg": {{"version": "1.0.0", "dependencies": {{"missing": "1.0.0"}}}}}}}}"#
    );
    assert!(
        doc.len() < MIB,
        "hostile npm fixture should be sub-megabyte"
    );

    let start = Instant::now();
    let (res, peak) = peak_bytes(|| parse_lockfile(Ecosystem::Npm, &doc, None));
    let elapsed = start.elapsed();
    assert!(
        res.is_err(),
        "65536-segment npm path must fail closed immediately"
    );
    assert!(peak < 16 * MIB, "hostile npm path peak {} MiB", peak / MIB);
    assert!(
        elapsed < Duration::from_secs(2),
        "hostile npm path took {elapsed:?}"
    );
}

#[test]
fn hostile_hyphen_heavy_npm_typosquat_names_stay_bounded() {
    let idx = TyposquatIndex::build(
        Ecosystem::Npm,
        &[format!("@{}/leaf", "a-".repeat(40) + "s")],
        &[],
    );
    let huge_hyphen = format!("{}a", "a-".repeat(25_000));
    let medium_names: Vec<String> = (0..1000)
        .map(|i| format!("{}p{i:04}", "a-".repeat(80)))
        .collect();

    let start = Instant::now();
    let (hits, peak) = peak_bytes(|| {
        let mut sc = DlScratch::with_budget(50_000);
        let huge_hit = idx.check(&huge_hyphen, &mut sc);
        assert!(
            huge_hit.is_some(),
            "oversized >214-byte npm name must be rejected by grammar"
        );
        // Non-registry path-sourced huge name must also short-circuit without quadratic work.
        assert!(idx.check_fast_o_len(&huge_hyphen, false).is_none());

        let mut count = 0usize;
        for name in &medium_names {
            if idx
                .check_fast_o_len_with_budget(name, true, &mut sc)
                .is_some()
            {
                count += 1;
            }
        }
        count
    });
    let elapsed = start.elapsed();
    assert_eq!(hits, 0);
    assert!(peak < 8 * MIB, "hyphen typosquat peak {} MiB", peak / MIB);
    assert!(
        elapsed < Duration::from_secs(2),
        "hyphen typosquat took {elapsed:?}"
    );
}

#[test]
fn hostile_explain_unreachable_fanin_and_oversized_json_stay_bounded() {
    // 1. Graph with 4,000 unreachable nodes all pointing into `sink` plus 500 reachable parents.
    let mut head = LockfileGraph::new(Ecosystem::Cargo, "v4");
    let root_key = NodeKey::new(Ecosystem::Cargo, "app", "0.1.0", "workspace");
    let sink_key = NodeKey::new(
        Ecosystem::Cargo,
        "sink",
        "1.0.0",
        "git:https://evil.example/sink.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    let sink_arc = Arc::new(sink_key.clone());
    head.roots.push(root_key.clone());

    let mut root_edges = Vec::new();
    for i in 0..500 {
        let name = format!("reach-{i:04}");
        let k = NodeKey::new(Ecosystem::Cargo, &name, "1.0.0", "official");
        let k_arc = Arc::new(k.clone());
        root_edges.push(DepEdge {
            target_name: Arc::from(name.as_str()),
            target_version: Some(Arc::from("1.0.0")),
            target_key: Some(Arc::clone(&k_arc)),
            kind: DepKind::Normal,
            marker: None,
            owner_instance: None,
            target_instance: None,
        });
        head.nodes.insert(
            k.clone(),
            PackageNode {
                key: k,
                raw_name: name,
                source: PackageSource::OfficialRegistry {
                    url: "https://index.crates.io/".to_string(),
                },
                checksums: BTreeMap::new(),
                dependencies: vec![DepEdge {
                    target_name: Arc::from("sink"),
                    target_version: Some(Arc::from("1.0.0")),
                    target_key: Some(Arc::clone(&sink_arc)),
                    kind: DepKind::Normal,
                    marker: None,
                    owner_instance: None,
                    target_instance: None,
                }],
                direct: true,
                flags: LockfileFlags::default(),
                line: Some(i + 2),
            },
        );
    }
    for i in 0..4000 {
        let name = format!("dead-{i:04}");
        let k = NodeKey::new(Ecosystem::Cargo, &name, "1.0.0", "official");
        head.nodes.insert(
            k.clone(),
            PackageNode {
                key: k,
                raw_name: name,
                source: PackageSource::OfficialRegistry {
                    url: "https://index.crates.io/".to_string(),
                },
                checksums: BTreeMap::new(),
                dependencies: vec![DepEdge {
                    target_name: Arc::from("sink"),
                    target_version: Some(Arc::from("1.0.0")),
                    target_key: Some(Arc::clone(&sink_arc)),
                    kind: DepKind::Normal,
                    marker: None,
                    owner_instance: None,
                    target_instance: None,
                }],
                direct: false,
                flags: LockfileFlags::default(),
                line: Some(i + 1000),
            },
        );
    }
    head.nodes.insert(
        root_key.clone(),
        PackageNode {
            key: root_key,
            raw_name: "app".to_string(),
            source: PackageSource::Workspace,
            checksums: BTreeMap::new(),
            dependencies: root_edges,
            direct: true,
            flags: LockfileFlags::default(),
            line: Some(1),
        },
    );
    head.nodes.insert(
        sink_key.clone(),
        PackageNode {
            key: sink_key,
            raw_name: "sink".to_string(),
            source: PackageSource::Git {
                url: "https://evil.example/sink.git".to_string(),
                rev: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                pinned: true,
            },
            checksums: BTreeMap::new(),
            dependencies: Vec::new(),
            direct: false,
            flags: LockfileFlags::default(),
            line: Some(6000),
        },
    );

    let base = LockfileGraph::new(Ecosystem::Cargo, "v4");
    let diff = diff_graphs(&base, &head);
    let opts = lrd_core::rules::AuditOptions::new("Cargo.lock", 1_798_632_000);
    let fs = lrd_core::rules::evaluate_structural_rules(&diff, &opts);
    let report = lrd_core::rules::build_report(&diff, fs, Vec::new(), &opts);

    let start = Instant::now();
    let (explained, build_peak) = peak_bytes(|| {
        build_explain_report(
            &head,
            &diff,
            &report,
            &ExplainOptions {
                package_filter: Some("sink".to_string()),
                rule_filter: None,
                max_paths: 64,
            },
        )
    });
    assert_eq!(explained.targets.len(), 1);
    assert_eq!(explained.targets[0].witness_paths_found, 64);
    assert!(
        build_peak < 24 * MIB,
        "explain fan-in build peak {} MiB",
        build_peak / MIB
    );
    assert!(start.elapsed() < Duration::from_secs(3));

    // 2. Oversized 12.8 MiB ExplainReport JSON serialization must stream incrementally without
    //    cloning the whole report or ever allocating past the 2 MiB output cap.
    let big_ev = "X".repeat(200_000);
    let targets: Vec<TargetExplanation> = (0..64)
        .map(|i| TargetExplanation {
            ecosystem: Ecosystem::Cargo,
            name: format!("pkg-{i:02}"),
            version: "1.0.0".to_string(),
            score: 45,
            max_severity: Severity::Critical,
            blast_radius: None,
            witness_paths_found: 0,
            witness_truncated: false,
            witness_trees: Vec::new(),
            findings: vec![ExplainedFinding {
                rule_id: RuleId::Lrd002,
                severity: Severity::Critical,
                summary: "hostile evidence payload".to_string(),
                evidence: vec![big_ev.clone()],
                remediation: "remove".to_string(),
            }],
        })
        .collect();
    let huge_report = ExplainReport {
        lockfile_path: "Cargo.lock".to_string(),
        ecosystem: Ecosystem::Cargo,
        evaluated_at: "2026-12-30T12:00:00Z".to_string(),
        max_paths_per_target: 8,
        total_matching_targets: 64,
        truncated_targets: 0,
        truncated_output: false,
        rule_reference: None,
        targets,
    };

    let (json_out, json_peak) =
        peak_bytes(|| render_explain_json(&huge_report).expect("bounded explain json"));
    assert!(
        json_out.len() <= MAX_EXPLAIN_RENDER_BYTES,
        "explain json exceeded cap: {}",
        json_out.len()
    );
    assert!(
        json_peak < 8 * MIB,
        "incremental explain json peak {} MiB (input report was ~12.8 MiB)",
        json_peak / MIB
    );
    let roundtrip: ExplainReport =
        serde_json::from_str(&json_out).expect("bounded output must be valid ExplainReport JSON");
    assert!(roundtrip.truncated_output);
    assert!(roundtrip.truncated_targets > 0);
}

#[test]
fn hostile_npm_10000_conflicting_copies_stays_within_memory_budget() {
    // 10,000 nested copies of `d@1.0.0` carrying 10,000 distinct integrity hashes (sub-2 MiB JSON).
    // Must stay O(K) in memory (shared capped HashConflict) rather than O(K^2) hash cloning.
    let n = 10_000usize;
    let mut doc = String::with_capacity(n * 120);
    doc.push_str(
        "{\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"app\",\"version\":\"1.0.0\"}",
    );
    for i in 0..n {
        doc.push_str(&format!(
            ",\"node_modules/x{i}/node_modules/d\":{{\"version\":\"1.0.0\",\"resolved\":\"https://registry.npmjs.org/d/-/d-1.0.0.tgz\",\"integrity\":\"sha512-h{i:05}\"}}"
        ));
    }
    doc.push_str("}}");

    let base = parse_lockfile(
        Ecosystem::Npm,
        "{\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"app\",\"version\":\"1.0.0\"}}}",
        None,
    )
    .unwrap();
    let opts = lrd_core::rules::AuditOptions::new("package-lock.json", 1_798_632_000);

    let (head, parse_peak) = peak_bytes(|| {
        parse_lockfile(Ecosystem::Npm, &doc, None).expect("parse 10k conflicting npm")
    });
    assert!(
        parse_peak < 48 * MIB,
        "10k conflicting npm parse peak {} MiB (expected O(K) < 48 MiB)",
        parse_peak / MIB
    );

    let (report, audit_peak) = peak_bytes(|| {
        let diff = diff_graphs(&base, &head);
        let findings = lrd_core::rules::evaluate_structural_rules(&diff, &opts);
        lrd_core::rules::build_report(&diff, findings, Vec::new(), &opts)
    });
    assert!(
        audit_peak < 64 * MIB,
        "10k conflicting npm diff+rules+report peak {} MiB (expected O(K) < 64 MiB)",
        audit_peak / MIB
    );
    let lrd1: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == RuleId::Lrd001 && f.package_name == "d")
        .collect();
    assert_eq!(
        lrd1.len(),
        1,
        "expected exactly one deduplicated Critical LRD-001 finding, got {}",
        lrd1.len()
    );
    assert_eq!(lrd1[0].severity, Severity::Critical);
    let ev = &lrd1[0].evidence[0];
    assert!(
        ev.contains("10000 distinct hashes (showing 8)"),
        "expected capped sample summary in evidence, got: {ev}"
    );
    assert!(ev.len() < 512, "evidence string must stay bounded: {ev}");
}

#[test]
fn hostile_poetry_exact_eq_fast_path_and_range_scan_cap_stay_bounded() {
    // 1. 8,000 versions of `target` x 8,000 dependents using `==0.0.1` must resolve in O(1) per
    //    dependency via the exact-version fast path within bounded memory.
    let n = 8_000usize;
    let build = |spec: &str| {
        let mut s = String::with_capacity(n * 120);
        s.push_str("# This file is automatically @generated by Poetry 2.0.0\n\n");
        for i in 0..n {
            s.push_str(&format!(
                "[[package]]\nname = \"target\"\nversion = \"0.0.{i}\"\ngroups = [\"main\"]\n"
            ));
        }
        for i in 0..n {
            s.push_str(&format!(
                "[[package]]\nname = \"dep-{i}\"\nversion = \"1.0.0\"\ngroups = [\"main\"]\n[package.dependencies]\ntarget = \"{spec}\"\n"
            ));
        }
        s.push_str("[metadata]\nlock-version = \"2.0\"\ncontent-hash = \"abcd\"\n");
        s
    };

    let exact_doc = build("==0.0.1");
    let (exact_graph, exact_peak) =
        peak_bytes(|| parse_lockfile(Ecosystem::Poetry, &exact_doc, None));
    let exact_graph = exact_graph.expect("exact ==0.0.1 must resolve via O(1) fast path");
    assert_eq!(exact_graph.nodes.len(), 2 * n + 1);
    assert!(
        exact_peak < 96 * MIB,
        "poetry 8000x8000 exact == fast path peak {} MiB",
        exact_peak / MIB
    );
    let dep0 = exact_graph
        .nodes
        .values()
        .find(|node| node.key.name == "dep-0")
        .expect("dep-0");
    assert_eq!(dep0.dependencies.len(), 1);
    assert_eq!(
        dep0.dependencies[0]
            .target_key
            .as_ref()
            .map(|k| k.version.as_str()),
        Some("0.0.1")
    );

    // 2. Non-exact range over 8,000 versions must fail closed immediately instead of scanning 64M pairs.
    let range_doc = build(">=0.0.7999");
    let (range_res, range_peak) =
        peak_bytes(|| parse_lockfile(Ecosystem::Poetry, &range_doc, None));
    assert!(
        range_res.is_err(),
        "range constraint over 8,000 versions must fail closed on candidate-scan cap"
    );
    assert!(
        range_peak < 96 * MIB,
        "poetry range-scan fail-closed peak {} MiB",
        range_peak / MIB
    );
}
