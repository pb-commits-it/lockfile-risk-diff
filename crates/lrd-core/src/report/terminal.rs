use crate::model::{AuditReport, BlastRadius, Severity, Verdict};
use std::collections::HashMap;
use std::fmt::Write;

/// Unicode bidirectional formatting controls that can visually reorder terminal text
/// ("Trojan Source"): LRM/RLM, ALM, embeddings/overrides and isolates.
fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Strip ANSI escape sequences, C0/C1 control characters and Unicode bidi controls from
/// untrusted lockfile/archive text before printing to a terminal.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Skip CSI (`ESC [ ... final`) or OSC (`ESC ] ... BEL/ST`) escape sequences.
            if let Some(&next) = chars.peek() {
                if next == '[' {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                    continue;
                } else if next == ']' {
                    chars.next();
                    for c in chars.by_ref() {
                        if c == '\x07' || c == '\\' {
                            break;
                        }
                    }
                    continue;
                }
            }
            continue;
        }
        if ch == '\u{009b}' {
            // 8-bit C1 CSI introducer (`0x9b ... final`).
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if is_bidi_control(ch) {
            continue;
        }
        let code = ch as u32;
        if code < 0x20 || (0x7f..=0x9f).contains(&code) {
            if ch == '\t' {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Render an `AuditReport` as a concise, ANSI-aware terminal summary.
pub fn render_terminal(report: &AuditReport, use_color: bool) -> String {
    let mut out = String::new();
    let (v_start, reset) = if use_color {
        match report.verdict {
            Verdict::Fail => ("\x1b[1;31m", "\x1b[0m"),
            Verdict::Warn => ("\x1b[1;33m", "\x1b[0m"),
            Verdict::Pass => ("\x1b[1;32m", "\x1b[0m"),
        }
    } else {
        ("", "")
    };

    let _ = writeln!(
        out,
        "lockfile-risk-diff | {} ({}) | Verdict: {}{}{} | Score: {}/100 | Mode: {}",
        sanitize_terminal_text(&report.lockfile_path),
        report.ecosystem.display_name(),
        v_start,
        report.verdict.as_str(),
        reset,
        report.overall_score,
        report.transparency_mode.as_str(),
    );
    let _ = writeln!(
        out,
        "Packages: {} -> {} (+{} added, -{} removed, ~{} updated, !{} mutated in place, max depth {})",
        report.summary.base_packages,
        report.summary.head_packages,
        report.summary.added_count,
        report.summary.removed_count,
        report.summary.updated_count,
        report.summary.mutated_count,
        report.summary.max_new_depth,
    );
    if let Some(line) = report.archive_coverage.summary_line() {
        let _ = writeln!(out, "Archive coverage: {line}");
    }

    let active: Vec<_> = report.findings.iter().filter(|f| !f.suppressed).collect();
    let blast_lookup: HashMap<(&str, &str), &BlastRadius> = report
        .package_risks
        .iter()
        .filter_map(|p| {
            p.blast_radius
                .as_ref()
                .map(|br| ((p.name.as_str(), p.version.as_str()), br))
        })
        .collect();
    if active.is_empty() {
        let _ = writeln!(out, "No active risk findings.");
    } else {
        let _ = writeln!(out, "\nFindings ({}):", active.len());
        for f in active {
            let sev_col = if use_color {
                match f.severity {
                    Severity::Critical => "\x1b[1;31m",
                    Severity::High => "\x1b[31m",
                    Severity::Medium => "\x1b[33m",
                    Severity::Low => "\x1b[36m",
                    Severity::Info => "\x1b[90m",
                }
            } else {
                ""
            };
            let line_str = f.line.map(|l| format!(":{l}")).unwrap_or_default();
            let _ = writeln!(
                out,
                "  [{}{}{}] {} {}@{}{} — {}",
                sev_col,
                f.severity.upper_str(),
                reset,
                f.rule_id.code(),
                sanitize_terminal_text(&f.package_name),
                sanitize_terminal_text(&f.package_version),
                line_str,
                sanitize_terminal_text(&f.summary),
            );
            if !f.intro_path.is_empty() {
                let chain: Vec<String> = f
                    .intro_path
                    .iter()
                    .map(|s| sanitize_terminal_text(s))
                    .collect();
                let _ = writeln!(out, "    path: {}", chain.join(" -> "));
            }
            if let Some(br) =
                blast_lookup.get(&(f.package_name.as_str(), f.package_version.as_str()))
            {
                let cap_note = if br.truncated { " [capped]" } else { "" };
                let _ = writeln!(
                    out,
                    "    blast: {}/100{}, roots={}, dependents={}, subtree={}",
                    br.blast_score,
                    cap_note,
                    br.affected_roots,
                    br.dependent_packages,
                    br.reachable_subtree
                );
            }
            for ev in &f.evidence {
                let _ = writeln!(out, "    evidence: {}", sanitize_terminal_text(ev));
            }
        }
    }

    let (changes, more) = super::listed_requirement_changes(report);
    if !changes.is_empty() {
        let _ = writeln!(out, "\nGo requirement changes (go.mod):");
        for c in changes {
            let _ = writeln!(
                out,
                "  - {}: {}",
                sanitize_terminal_text(&c.module),
                sanitize_terminal_text(&super::describe_requirement_change(c))
            );
        }
        if more > 0 {
            let _ = writeln!(out, "  - ... and {more} more (see the JSON report)");
        }
    }

    if !report.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings:");
        for w in &report.warnings {
            let _ = writeln!(out, "  - {}", sanitize_terminal_text(w));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_and_control_sequences() {
        let hostile = "evil\x1b[31m-pkg\x1b[0m\r\n\x07\u{009b}2Jclean";
        assert_eq!(sanitize_terminal_text(hostile), "evil-pkgclean");
    }

    // The go.mod requirement note is sanitized and capped.
    #[test]
    fn requirement_changes_are_sanitized_and_capped() {
        let r = crate::report::test_support::go_report_with_requirement_changes(30);
        let out = render_terminal(&r, false);
        assert!(out.contains("Go requirement changes"), "{out}");
        assert!(out.contains("indirect to direct"), "{out}");
        assert!(
            !out.contains('\x1b') && !out.contains('\u{202e}'),
            "{out:?}"
        );
        assert!(out.contains("and 6 more"), "{out}");
        assert!(!out.contains("example.com/m24") && out.contains("example.com/m23"));
    }

    #[test]
    fn strips_bidi_controls() {
        let hostile = "safe\u{202E}gpj.exe\u{202A}\u{202B}\u{202C}\u{202D}\u{2066}\u{2067}\u{2068}\u{2069}\u{200E}\u{200F}end";
        assert_eq!(sanitize_terminal_text(hostile), "safegpj.exeend");
    }
}
