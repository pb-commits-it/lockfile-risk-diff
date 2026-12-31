//! Allocation budgets for the diff engine and the typosquat edit distance.
//!
//! A per-thread counting allocator measures the peak number of live bytes allocated while a
//! closure runs, so each test asserts a memory ceiling for a modest synthetic workload.

use lrd_core::diff::diff_graphs;
use lrd_core::model::Ecosystem;
use lrd_core::parsers::parse_lockfile;
use lrd_core::typosquat::{damerau_levenshtein, DlScratch};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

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
