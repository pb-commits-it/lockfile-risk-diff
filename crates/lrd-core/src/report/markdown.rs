//! GitHub-flavoured Markdown renderer for pull-request comments.
//!
//! Every untrusted string (package names, versions, URLs, evidence) is escaped so a hostile
//! lockfile cannot inject HTML, break table layout, or smuggle links into the comment.
//! Free text goes through [`escape_prose`], which also renders any word that GitHub's
//! autolink extension would turn into a link (`http://`, `www.`, e-mail addresses, ...)
//! as an inline code span, where autolinking never applies.

use crate::model::{AuditReport, Finding, Severity, Verdict};
use std::fmt::Write;

/// Escape text for use inside Markdown prose or a table cell.
pub fn escape_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '|' => out.push_str("&#124;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '#' | '!' | '~' | '{' | '}' | '+' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' | '\r' | '\t' => out.push(' '),
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => {}
            c if is_bidi_control(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Whether a whitespace-free token could start a GFM extended autolink (URL with a scheme,
/// `www.` host, `mailto:`/`xmpp:` or e-mail address). Deliberately broader than the
/// specification: any `@` or `://` counts.
fn has_autolink_trigger(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.contains("://")
        || lower.contains("www.")
        || lower.contains("mailto:")
        || lower.contains("xmpp:")
        || lower.contains('@')
}

/// Escape untrusted free text for Markdown prose or a table cell (`in_table`).
///
/// Control and bidi characters are removed first; words that could then become automatic
/// links are emitted as inline code spans; everything else goes through [`escape_markdown`].
pub fn escape_prose(input: &str, in_table: bool) -> String {
    // Normalize first: control and bidi characters are removed before looking for autolink
    // triggers, so one cannot split `https://` or `www.` during detection and have it rejoined
    // when escaping strips the character.
    let flat = clean_code_text(input);
    flat.split(' ')
        .map(|token| {
            if has_autolink_trigger(token) {
                code_span(token, in_table)
            } else {
                escape_markdown(token)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn clean_code_text(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .filter(|c| {
            !((*c as u32) < 0x20 || (0x7f..=0x9f).contains(&(*c as u32)) || is_bidi_control(*c))
        })
        .collect()
}

/// Inline code span with a backtick fence longer than any backtick run in the content.
///
/// Inside a table cell, pipes are entity-escaped (GitHub splits cells on `|` even in code).
pub fn code_span(input: &str, in_table: bool) -> String {
    let mut text = clean_code_text(input);
    if in_table {
        text = text.replace('|', "\u{2223}");
    }
    let mut longest = 0usize;
    let mut run = 0usize;
    for c in text.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(longest + 1);
    let pad = if text.starts_with('`') || text.ends_with('`') || text.is_empty() {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{text}{pad}{fence}")
}

const fn severity_badge(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

fn finding_row(out: &mut String, f: &Finding) {
    let pkg = code_span(&format!("{}@{}", f.package_name, f.package_version), true);
    let line = f
        .line
        .map(|l| format!("L{l}"))
        .unwrap_or_else(|| "-".to_string());
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} |",
        severity_badge(f.severity),
        f.rule_id.code(),
        pkg,
        line,
        escape_prose(&f.summary, true)
    );
}

/// Render one or more reports as a single Markdown PR comment.
pub fn render_markdown(reports: &[AuditReport]) -> String {
    let mut out = String::new();
    let worst = reports.iter().map(|r| r.verdict).max_by_key(|v| match v {
        Verdict::Pass => 0,
        Verdict::Warn => 1,
        Verdict::Fail => 2,
    });
    let total_active: usize = reports
        .iter()
        .map(|r| r.findings.iter().filter(|f| !f.suppressed).count())
        .sum();
    let _ = writeln!(
        out,
        "## lockfile-risk-diff: {}, PR score {}/100 ({} active finding{} across {} lockfile{})\n",
        worst.map(|v| v.as_str()).unwrap_or("PASS"),
        super::aggregate_pr_score(reports),
        total_active,
        if total_active == 1 { "" } else { "s" },
        reports.len(),
        if reports.len() == 1 { "" } else { "s" },
    );

    for r in reports {
        let _ = writeln!(
            out,
            "### {} ({}): {}, lockfile score {}/100\n",
            code_span(&r.lockfile_path, false),
            r.ecosystem.display_name(),
            r.verdict.as_str(),
            r.overall_score
        );
        let s = &r.summary;
        let _ = writeln!(
            out,
            "{} -> {} packages: {} added, {} removed, {} updated, {} changed in place; deepest new path {}. Evidence mode: {}; evaluated at {}.\n",
            s.base_packages,
            s.head_packages,
            s.added_count,
            s.removed_count,
            s.updated_count,
            s.mutated_count,
            s.max_new_depth,
            r.transparency_mode.as_str(),
            escape_markdown(&r.evaluated_at),
        );
        if let Some(line) = r.archive_coverage.summary_line() {
            let _ = writeln!(out, "Archive coverage: {}.\n", escape_markdown(&line));
        }
        let active: Vec<&Finding> = r.findings.iter().filter(|f| !f.suppressed).collect();
        if active.is_empty() {
            let _ = writeln!(out, "No active findings.\n");
        } else {
            let _ = writeln!(out, "| Severity | Rule | Package | Line | Summary |");
            let _ = writeln!(out, "|---|---|---|---|---|");
            for f in &active {
                finding_row(&mut out, f);
            }
            out.push('\n');
            let _ = writeln!(
                out,
                "<details><summary>Evidence and introduction paths</summary>\n"
            );
            for f in &active {
                let _ = writeln!(
                    out,
                    "- **{}** {}: {}",
                    f.rule_id.code(),
                    code_span(&format!("{}@{}", f.package_name, f.package_version), false),
                    escape_markdown(f.rule_id.title())
                );
                if !f.intro_path.is_empty() {
                    let chain: Vec<String> =
                        f.intro_path.iter().map(|p| code_span(p, false)).collect();
                    let _ = writeln!(out, "  - path: {}", chain.join(" -> "));
                }
                for ev in &f.evidence {
                    let _ = writeln!(out, "  - {}", code_span(ev, false));
                }
            }
            let _ = writeln!(out, "\n</details>\n");
        }
        let suppressed: Vec<&Finding> = r.findings.iter().filter(|f| f.suppressed).collect();
        if !suppressed.is_empty() {
            let _ = writeln!(out, "Suppressed by policy ({}):\n", suppressed.len());
            for f in suppressed {
                let _ = writeln!(
                    out,
                    "- {} {}: {}",
                    f.rule_id.code(),
                    code_span(&format!("{}@{}", f.package_name, f.package_version), false),
                    escape_prose(f.suppression_reason.as_deref().unwrap_or(""), false)
                );
            }
            out.push('\n');
        }
        let (changes, more) = super::listed_requirement_changes(r);
        if !changes.is_empty() {
            let _ = writeln!(out, "Go requirement changes (go.mod):\n");
            for c in changes {
                let _ = writeln!(
                    out,
                    "- {}: {}",
                    code_span(&c.module, false),
                    escape_prose(&super::describe_requirement_change(c), false)
                );
            }
            if more > 0 {
                let _ = writeln!(out, "- ... and {more} more (see the JSON report)");
            }
            out.push('\n');
        }
        if !r.warnings.is_empty() {
            let _ = writeln!(out, "Warnings:\n");
            for w in &r.warnings {
                let _ = writeln!(out, "- {}", escape_prose(w, false));
            }
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_pipes_and_links() {
        let e = escape_markdown("<img src=x onerror=alert(1)>|[x](https://evil)");
        assert!(!e.contains('<'));
        assert!(!e.contains('|'));
        assert!(e.contains("\\[x\\]\\(https://evil\\)"));
    }

    /// Remove every inline code span (a backtick run up to the next run of equal length).
    fn strip_code_spans(md: &str) -> String {
        let b: Vec<char> = md.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == '`' {
                let start = i;
                while i < b.len() && b[i] == '`' {
                    i += 1;
                }
                let n = i - start;
                let mut j = i;
                let mut closed = None;
                while j < b.len() {
                    if b[j] == '`' {
                        let s = j;
                        while j < b.len() && b[j] == '`' {
                            j += 1;
                        }
                        if j - s == n {
                            closed = Some(j);
                            break;
                        }
                    } else {
                        j += 1;
                    }
                }
                match closed {
                    Some(end) => {
                        out.push(' ');
                        i = end;
                    }
                    None => out.extend(&b[start..i]),
                }
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        out
    }

    // The go.mod requirement note escapes untrusted module paths and versions.
    #[test]
    fn requirement_changes_are_escaped_and_capped() {
        let r = crate::report::test_support::go_report_with_requirement_changes(30);
        let md = render_markdown(std::slice::from_ref(&r));
        assert!(md.contains("Go requirement changes"), "{md}");
        assert!(md.contains("indirect to direct"), "{md}");
        let prose = strip_code_spans(&md);
        assert!(!prose.contains('<') && !prose.contains('\x1b'), "{prose}");
        assert!(!md.contains('\u{202e}'));
        assert!(md.contains("and 6 more"), "{md}");
    }

    fn has_email_like(text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        chars.iter().enumerate().any(|(i, &c)| {
            c == '@'
                && i > 0
                && chars[i - 1].is_ascii_alphanumeric()
                && chars[i + 1..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                    .any(|&c| c == '.')
        })
    }

    #[test]
    fn hostile_text_cannot_create_autolinks() {
        use super::super::test_support::{finding, report};
        let hostile = [
            "see https://evil.example/pwn now",
            "HTTP://EVIL.EXAMPLE",
            "visit www.evil.example today",
            "(www.evil.example)",
            "*www.evil.example*",
            "_https://evil.example_",
            "~ftp://evil.example~",
            "mail ops@evil.example please",
            "mailto:ops@evil.example",
            "xmpp:ops@evil.example",
            "pulled by @babel/core@7.0.0",
            "`` https://evil.example ``",
            "a|https://evil.example|b",
            "tab\thttps://evil.example\nnewline www.evil.example",
            "\\https://evil.example",
            "&#58; https&#58;//evil.example",
        ];
        let mut findings = Vec::new();
        for (i, s) in hostile.iter().enumerate() {
            let mut f = finding(&format!("www.pkg{i}.example"), Severity::High, s);
            f.evidence = vec![(*s).to_string()];
            findings.push(f);
            let mut sup = finding("x", Severity::Low, s);
            sup.suppressed = true;
            sup.suppression_reason = Some((*s).to_string());
            findings.push(sup);
        }
        let warnings: Vec<String> = hostile.iter().map(|s| (*s).to_string()).collect();
        let md = render_markdown(&[report(
            "https://evil.example/pnpm-lock.yaml",
            findings,
            Vec::new(),
            50,
            warnings,
        )]);
        let outside = strip_code_spans(&md).to_ascii_lowercase();
        for trigger in ["http://", "https://", "ftp://", "www.", "mailto:", "xmpp:"] {
            assert!(
                !outside.contains(trigger),
                "autolink trigger {trigger:?} survives outside code spans:\n{outside}"
            );
        }
        assert!(
            !has_email_like(&outside),
            "email autolink survives:\n{outside}"
        );
        // Table rows keep their shape.
        for line in md.lines().filter(|l| l.starts_with("| HIGH")) {
            assert_eq!(line.matches(" | ").count(), 4, "{line}");
        }
    }

    #[test]
    fn control_and_bidi_chars_cannot_split_an_autolink_trigger() {
        let hostile = [
            "ht\u{202e}tps://evil.example",
            "https:\u{200f}//evil.example",
            "https:/\u{7}/evil.example",
            "www\u{200f}.evil.example",
            "w\u{2066}ww.evil.example",
            "www\u{1b}.evil.example",
            "mail\u{202e}to:ops",
            "xm\u{200e}pp:ops",
            "ops\u{200f}@evil.example",
        ];
        for h in hostile {
            for in_table in [false, true] {
                let out = escape_prose(h, in_table);
                let outside = strip_code_spans(&out).to_ascii_lowercase();
                for trigger in ["://", "www.", "mailto:", "xmpp:", "@"] {
                    assert!(
                        !outside.contains(trigger),
                        "{h:?} -> {out:?}: trigger {trigger:?} survives outside code spans"
                    );
                }
                assert!(
                    !out.chars().any(|c| is_bidi_control(c) || c.is_control()),
                    "{out:?}"
                );
            }
        }
    }

    #[test]
    fn multi_lockfile_header_shows_the_aggregate_pr_score() {
        use super::super::test_support::{finding, report, risk};
        let a = report(
            "a/pnpm-lock.yaml",
            vec![finding("left-pad", Severity::High, "s")],
            vec![risk("left-pad", 40, Severity::High)],
            40,
            Vec::new(),
        );
        let b = report(
            "b/pnpm-lock.yaml",
            vec![finding("right-pad", Severity::High, "s")],
            vec![risk("right-pad", 40, Severity::High)],
            40,
            Vec::new(),
        );
        let md = render_markdown(&[a, b]);
        let header = md.lines().next().unwrap();
        assert!(header.contains("PR score 50/100"), "{header}");
        assert!(md.contains("lockfile score 40/100"), "{md}");
    }

    #[test]
    fn code_span_fence_outgrows_content() {
        assert_eq!(code_span("a``b", false), "```a``b```");
        assert_eq!(code_span("`x", false), "`` `x ``");
        assert_eq!(code_span("a|b", true), "`a\u{2223}b`");
        assert_eq!(code_span("a\nb\u{202e}", false), "`a b`");
    }
}
