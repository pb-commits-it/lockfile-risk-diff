//! Keeps README numbers, the results plate, bundled fonts and `docs/bench/results.json` in agreement.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Same formatting as `scripts/gen_plates.py::fmt_ms`.
fn fmt_ms(us: f64) -> String {
    let ms = us / 1000.0;
    if ms < 100.0 {
        format!("{ms:.1} ms")
    } else {
        format!("{ms:.0} ms")
    }
}

fn num(v: &serde_json::Value, path: &[&str]) -> f64 {
    let mut cur = v;
    for p in path {
        cur = &cur[*p];
    }
    cur.as_f64()
        .unwrap_or_else(|| panic!("missing number at {path:?}"))
}

fn walk_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn has_internal_review_prefix(line: &str) -> bool {
    let Some(after_slash) = line.trim_start().strip_prefix("//") else {
        return false;
    };
    let rest = after_slash.trim_start();
    let bytes = rest.as_bytes();
    if bytes.len() < 3 || !matches!(bytes[0], b'F' | b'H' | b'M' | b'N' | b'P' | b'R' | b'Q') {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 1 {
        return false;
    }
    let tail = &rest[i..];
    tail.starts_with(':') || tail.starts_with(" control:") || tail.starts_with(" / ")
}

fn strip_svg_metadata(svg: &str) -> String {
    let Some(start) = svg.find("<metadata>") else {
        return svg.to_string();
    };
    let Some(end) = svg[start..].find("</metadata>") else {
        return svg.to_string();
    };
    format!(
        "{}{}",
        &svg[..start],
        &svg[start + end + "</metadata>".len()..]
    )
}

#[test]
fn readme_and_plates_match_measured_results() {
    let results: serde_json::Value =
        serde_json::from_str(&read("docs/bench/results.json")).expect("results.json");
    let readme = read("README.md");
    let writeup = read("docs/WRITEUP.md");
    let plate = read("assets/results-plate.svg");
    let plate_dark = read("assets/results-plate-dark.svg");

    let r = &results["replay"];
    let attacks = num(r, &["attack_total"]) as u64;
    let detected = num(r, &["attack_detected"]) as u64;
    let benign = num(r, &["benign_total"]) as u64;
    let benign_bad = num(r, &["benign_high_or_worse"]) as u64;
    let late = num(r, &["late_review_8d_blocked"]) as u64;

    let mut expect_readme = vec![
        format!("**{detected}/{attacks}**"),
        format!("**{benign_bad}/{benign}**"),
        format!("**{late}/{attacks}**"),
        format!("**{}**", fmt_ms(num(r, &["audit_us_median"]))),
        format!(
            "**{}** / {}",
            fmt_ms(num(
                &results,
                &["bench", "lockfile_diff", "latency", "p50_us"]
            )),
            fmt_ms(num(
                &results,
                &["bench", "lockfile_diff", "latency", "p95_us"]
            ))
        ),
        format!(
            "**{}**",
            fmt_ms(num(&results, &["bench", "typosquat", "screen", "p50_us"]))
        ),
        format!(
            "**{}**",
            fmt_ms(num(
                &results,
                &["bench", "archive_bomb", "reject", "p50_us"]
            ))
        ),
        format!(
            "**{}** / {}",
            fmt_ms(num(
                &results,
                &["bench", "large_cargo_diff", "latency", "p50_us"]
            )),
            fmt_ms(num(
                &results,
                &["bench", "large_cargo_diff", "latency", "p95_us"]
            ))
        ),
        format!(
            "**{}** / {}",
            fmt_ms(num(
                &results,
                &["bench", "large_npm_diff", "latency", "p50_us"]
            )),
            fmt_ms(num(
                &results,
                &["bench", "large_npm_diff", "latency", "p95_us"]
            ))
        ),
    ];

    for key in ["large_cargo_diff", "large_npm_diff"] {
        let b = &results["bench"][key];
        assert_eq!(
            b["base_packages"].as_u64(),
            Some(1500),
            "{key} base_packages must be 1500"
        );
        assert_eq!(
            b["head_packages"].as_u64(),
            Some(1501),
            "{key} head_packages must be 1501"
        );
        assert_eq!(
            b["injected_detected"].as_bool(),
            Some(true),
            "{key} injected_detected must be true"
        );
        assert!(
            b["explain_latency"]["p50_us"].as_u64().is_some(),
            "{key} must record explain_latency.p50_us"
        );
    }

    assert!(
        results.get("commit").is_none(),
        "results.json must record release version rather than a commit SHA"
    );
    let version = results["version"].as_str().expect("results.json version");
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    expect_readme.push(format!("v{version}"));

    assert!(
        results["host"].get("load_1m").is_none(),
        "results.json must omit live host load_1m"
    );
    assert!(
        results["host"].get("load_1m_after").is_none(),
        "results.json must omit live host load_1m_after"
    );
    let cpu = results["host"]["cpu"]
        .as_str()
        .expect("results.json host.cpu");
    assert_eq!(cpu, "8-core x86_64 Linux CPU");
    expect_readme.push(cpu.to_string());

    assert!(
        !readme.contains("load average") && !readme.contains("1-minute load"),
        "README must not record live host load averages"
    );
    assert!(
        !writeup.contains("1-minute load") && !writeup.contains("CPU model"),
        "docs/WRITEUP.md must describe release version and CPU class without live load"
    );

    let lines = num(&results, &["bench", "lockfile_diff", "head_lines"]) as u64;
    expect_readme.push(format!(
        "{},{:03}-line pnpm v9 diff",
        lines / 1000,
        lines % 1000
    ));
    for needle in &expect_readme {
        assert!(
            readme.contains(needle.as_str()),
            "README is missing `{needle}`"
        );
    }

    for svg in [&plate, &plate_dark] {
        let headline = format!("{detected} of {attacks} replayed attack patterns blocked");
        assert!(svg.contains(&headline), "plate headline out of date");
        assert!(svg.contains(&fmt_ms(num(r, &["audit_us_median"]))));
        assert!(svg.contains(cpu), "plate missing sanitized host CPU class");
        assert!(
            svg.contains(&format!("v{version}")),
            "plate missing release version"
        );
        assert!(
            !svg.contains("1-minute load"),
            "plate must not record live host load"
        );
        assert!(svg.contains("data:font/woff2;base64,"));
    }
}

#[test]
fn readme_and_plates_match_builtin_corpus_counts() {
    use lrd_core::corpus::{builtin_corpus, total_corpus_size};
    use lrd_core::model::Ecosystem;

    let npm = builtin_corpus(Ecosystem::Pnpm).len();
    let pypi = builtin_corpus(Ecosystem::Uv).len();
    let cargo = builtin_corpus(Ecosystem::Cargo).len();
    let go = builtin_corpus(Ecosystem::GoSum).len();
    let total = total_corpus_size();
    assert_eq!(total, npm + pypi + cargo + go);

    let readme = read("README.md");
    let summary = format!("({total} names: {npm} npm, {pypi} PyPI, {cargo} crates.io, {go} Go)");
    assert!(
        readme.contains(&summary),
        "README corpus summary missing `{summary}`"
    );
    assert!(
        readme.contains(&format!("against {npm} protected names")),
        "README typosquat benchmark row must match npm corpus size ({npm})"
    );

    let results: serde_json::Value =
        serde_json::from_str(&read("docs/bench/results.json")).expect("results.json");
    assert_eq!(
        num(&results, &["bench", "typosquat", "corpus_size"]) as usize,
        npm,
        "results.json typosquat corpus_size must match npm corpus size"
    );

    for rel in ["assets/results-plate.svg", "assets/results-plate-dark.svg"] {
        let svg = read(rel);
        assert!(
            svg.contains(&format!("against {npm} npm names")),
            "{rel} must match npm corpus size ({npm})"
        );
    }
}

#[test]
fn repo_tree_hygiene_invariants() {
    assert!(
        !root().join(".github").exists(),
        ".github directory must not exist (local verification only)"
    );

    // Opt-in strict top-level tree allowlist (enabled inside clean git-archive verifications).
    if std::env::var("LRD_STRICT_TREE").as_deref() == Ok("1") {
        let expected: BTreeSet<String> = [
            ".gitignore",
            "Cargo.lock",
            "Cargo.toml",
            "LICENSE",
            "README.md",
            "THIRD_PARTY_NOTICES.md",
            "assets",
            "crates",
            "deny.toml",
            "docs",
            "scripts",
            "tools",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();
        let mut actual: BTreeSet<String> = BTreeSet::new();
        for entry in fs::read_dir(root()).expect("read repo root") {
            let entry = entry.expect("dir entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            // Skip `.git` whether it is a directory or a worktree pointer file.
            if name == ".git" {
                continue;
            }
            actual.insert(name);
        }
        assert_eq!(
            actual, expected,
            "strict top-level tree allowlist mismatch under LRD_STRICT_TREE=1"
        );
    }

    let gen_plates = read("scripts/gen_plates.py");
    let second_line = gen_plates.lines().nth(1).unwrap_or_default();
    assert!(
        second_line.starts_with("\"\"\"Generate the light/dark editorial SVG plates"),
        "scripts/gen_plates.py docstring must stay neutral: {second_line}"
    );

    const ALLOWED_GITHUB_URLS: &[&str] = &[
        "https://github.com/rust-lang/crates.io-index",
        "https://github.com/pb-commits-it/lockfile-risk-diff",
    ];
    let mut rs_files = Vec::new();
    walk_rs_files(&root().join("crates"), &mut rs_files);
    assert!(!rs_files.is_empty());

    let mut review_hits = Vec::new();
    let mut url_hits = Vec::new();
    for path in rs_files {
        let text = fs::read_to_string(&path).expect("read rs file");
        let rel = path
            .strip_prefix(root())
            .unwrap_or(&path)
            .display()
            .to_string();
        for (idx, line) in text.lines().enumerate() {
            if has_internal_review_prefix(line) {
                review_hits.push(format!("{rel}:{}: {}", idx + 1, line.trim()));
            }
            for scheme in ["https://github.com/", "http://github.com/"] {
                let mut search_from = 0;
                while let Some(pos) = line[search_from..].find(scheme) {
                    let start = search_from + pos;
                    let after_scheme = &line[start + scheme.len()..];
                    if after_scheme
                        .chars()
                        .next()
                        .is_some_and(|ch| ch.is_ascii_alphanumeric())
                    {
                        let rest = &line[start..];
                        let end = rest
                            .find(|ch: char| {
                                ch.is_whitespace()
                                    || matches!(ch, '"' | '\'' | ')' | '}' | ',' | '\\')
                            })
                            .unwrap_or(rest.len());
                        let url = &rest[..end];
                        if !ALLOWED_GITHUB_URLS.contains(&url) {
                            url_hits.push(format!("{rel}:{}: {url}", idx + 1));
                        }
                    }
                    search_from = start + scheme.len();
                }
            }
        }
    }
    assert!(
        review_hits.is_empty(),
        "internal review-finding comment prefixes remain:\n{}",
        review_hits.join("\n")
    );
    assert!(
        url_hits.is_empty(),
        "synthetic github.com URLs remain in crates/:\n{}",
        url_hits.join("\n")
    );
}

#[test]
fn bundled_fonts_and_plates_carry_ofl_notices_and_respect_rfn() {
    let notices = read("THIRD_PARTY_NOTICES.md");
    for needle in [
        "SIL OPEN FONT LICENSE Version 1.1",
        "Instrument Serif",
        "Inter Tight",
        "LRD Mono",
        "Copyright 2017 IBM Corp.",
    ] {
        assert!(
            notices.contains(needle),
            "THIRD_PARTY_NOTICES.md missing `{needle}`"
        );
    }

    let fonts_dir = root().join("assets/fonts");
    for expected in [
        "instrument-serif-latin-400-normal.woff2",
        "inter-tight-latin-400-normal.woff2",
        "inter-tight-latin-600-normal.woff2",
        "lrd-mono-latin-400-normal.woff2",
        "lrd-mono-latin-600-normal.woff2",
    ] {
        assert!(
            fonts_dir.join(expected).is_file(),
            "missing bundled font {expected}"
        );
    }
    for removed in [
        "ibm-plex-mono-latin-400-normal.woff2",
        "ibm-plex-mono-latin-600-normal.woff2",
    ] {
        assert!(
            !fonts_dir.join(removed).exists(),
            "obsolete font file must be removed: {removed}"
        );
    }

    let families: BTreeSet<&str> = lrd_core::fonts::FONT_FACES
        .iter()
        .map(|f| f.family)
        .collect();
    assert_eq!(
        families,
        BTreeSet::from(["Instrument Serif", "Inter Tight", "LRD Mono"])
    );

    let css = lrd_core::fonts::font_face_css();
    assert!(css.contains("SIL OPEN FONT LICENSE Version 1.1"));
    assert!(css.contains("LRD Mono"));

    let html = lrd_core::report::html::render_html(&[]).expect("render_html");
    assert!(html.contains("SIL OPEN FONT LICENSE Version 1.1"));
    assert!(html.contains("--mono:\"LRD Mono\""));
    assert!(html.contains("style-src 'sha256-"));

    for rel in [
        "assets/architecture-plate.svg",
        "assets/architecture-plate-dark.svg",
        "assets/results-plate.svg",
        "assets/results-plate-dark.svg",
    ] {
        let svg = read(rel);
        assert!(svg.contains("<metadata>"), "{rel} missing <metadata>");
        assert!(svg.contains("</metadata>"), "{rel} missing </metadata>");
        assert!(
            svg.contains("SIL OPEN FONT LICENSE Version 1.1"),
            "{rel} missing OFL 1.1 text in <metadata>"
        );
        assert!(
            svg.contains("Copyright 2017 IBM Corp."),
            "{rel} missing IBM copyright notice in <metadata>"
        );
        assert!(
            svg.contains("LRD Mono"),
            "{rel} missing LRD Mono font-family"
        );
        assert!(
            svg.contains("data:font/woff2;base64,"),
            "{rel} missing embedded WOFF2 data URI"
        );
        assert!(
            !svg.contains("<!--"),
            "{rel} must not embed OFL text or comments as XML <!-- --> comments"
        );
        for forbidden in ["url(http", "<link", "<script", "<image", "@import"] {
            assert!(
                !svg.contains(forbidden),
                "{rel} must not contain external reference `{forbidden}`"
            );
        }
        let body_without_meta =
            strip_svg_metadata(&svg).replace("xmlns=\"http://www.w3.org/2000/svg\"", "");
        assert!(
            !body_without_meta.contains("IBM Plex Mono"),
            "{rel} must not use the Reserved Font Name outside <metadata>"
        );
        assert!(
            !body_without_meta.contains("http://") && !body_without_meta.contains("https://"),
            "{rel} contains unexpected URL outside xmlns/<metadata>"
        );
    }

    let verify_mjs = read("tools/ui/verify.mjs");
    assert!(verify_mjs.contains("\"LRD Mono\""));
    let readme = read("README.md");
    assert!(readme.contains("LRD Mono"));
    assert!(readme.contains("THIRD_PARTY_NOTICES.md"));
}
