//! Self-contained HTML report (light and dark themes, no network, strict hash-based CSP).
//!
//! Security contract:
//! - Every untrusted string is HTML-escaped; URLs are rendered as inert `<code>`, never links.
//! - The only stylesheet and script are inline blocks whitelisted by SHA-256 hash in the
//!   document's Content-Security-Policy; no `unsafe-inline`, no `style=` attributes, and the
//!   script only toggles attributes.
//! - Report data is embedded as JSON with `<`, `>`, `&`, U+2028 and U+2029 escaped.

use crate::fonts::font_face_css;
use crate::model::{AuditReport, Finding, PackageRisk, RuleId, Severity, Verdict};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::fmt::Write;

/// Escape text for HTML element content and quoted attribute values.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => {}
            c if (0x7f..=0x9f).contains(&(c as u32)) => {}
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Serialize a value as JSON that is safe to embed inside `<script type="application/json">`.
pub fn json_for_script<T: serde::Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let raw = serde_json::to_string(value)?;
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// `sha256-<base64>` CSP source for an inline block.
pub fn csp_hash(content: &str) -> String {
    let digest = Sha256::digest(content.as_bytes());
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

const STYLE: &str = r#"
:root{--paper:#EDEBE6;--paper-hi:#F4F2EE;--paper-lo:#E3E1DB;--ink:#1B1B22;--ink-2:#3D3D47;--ink-3:#52525C;--cy:#1F3FA8;--cy-ink:#1F3FA8;--cy-soft:rgba(31,63,168,.10);--verm:#D8432A;--verm-ink:#A82B16;--verm-soft:rgba(216,67,42,.11);--rule:rgba(27,27,34,.26);--rule-soft:rgba(27,27,34,.13);--grid-dot:rgba(27,27,34,.08);--crit-bg:#A82B16;--crit-fg:#F4F2EE;--serif:"Instrument Serif",Georgia,serif;--sans:"Inter Tight",system-ui,-apple-system,sans-serif;--mono:"LRD Mono",ui-monospace,monospace;color-scheme:light}
[data-theme="dark"]{--paper:#0A1834;--paper-hi:#10224A;--paper-lo:#07122A;--ink:#E9E6DD;--ink-2:#C4C7D1;--ink-3:#9FA8BC;--cy:#1F3FA8;--cy-ink:#88AEFF;--cy-soft:rgba(136,174,255,.16);--verm:#EE5C40;--verm-ink:#FF9680;--verm-soft:rgba(238,92,64,.17);--rule:rgba(233,230,221,.28);--rule-soft:rgba(233,230,221,.15);--grid-dot:rgba(233,230,221,.08);--crit-bg:#FF9680;--crit-fg:#0A1834;color-scheme:dark}
*,*::before,*::after{box-sizing:border-box}
html{background:var(--paper);color:var(--ink);font-family:var(--sans);line-height:1.45;-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;background-image:radial-gradient(var(--grid-dot) 1px,transparent 0);background-size:20px 20px}
[data-still="1"] *{transition:none!important;animation:none!important}
.skip{position:absolute;left:-9999px;top:0;background:var(--ink);color:var(--paper);padding:12px 16px;font-family:var(--mono);font-size:13px;z-index:9}
.skip:focus{left:12px;top:12px}
:focus-visible{outline:2px solid var(--verm);outline-offset:2px}
code{font-family:var(--mono);font-size:.92em;background:var(--paper-lo);padding:1px 5px;overflow-wrap:anywhere;word-break:break-word}
.shell{max-width:1320px;margin:0 auto;padding:0 20px 40px}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:8px 16px;min-height:60px;border-bottom:1px solid var(--rule);flex-wrap:wrap}
.brand{display:flex;align-items:baseline;gap:10px;min-width:0;flex-wrap:wrap}
.brand-name{font-family:var(--mono);font-size:13px;letter-spacing:.04em;text-transform:uppercase;font-weight:600}
.brand-meta{font-size:12px;color:var(--ink-3)}
.btn{font-family:var(--mono);font-size:12px;font-weight:600;min-height:44px;min-width:44px;padding:6px 14px;border:1px solid var(--rule);background:var(--paper-hi);color:var(--ink);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:6px}
.btn:hover{background:var(--paper-lo);border-color:var(--ink)}
.btn[aria-pressed="true"]{background:var(--cy-soft);border-color:var(--cy-ink);color:var(--cy-ink)}
.hero{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:18px 28px;align-items:end;padding:26px 0 22px;border-bottom:1.5px solid var(--ink)}
.eyebrow{font-family:var(--mono);font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--ink-3);margin:0 0 6px}
h1{font-family:var(--serif);font-weight:400;font-size:clamp(30px,3.6vw,48px);line-height:1.04;letter-spacing:-.01em;margin:0 0 10px}
h2{font-family:var(--serif);font-weight:400;font-size:clamp(24px,2.3vw,32px);line-height:1.1;margin:0}
h3{font-family:var(--mono);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.06em;margin:0 0 10px;color:var(--ink-2)}
.lede{margin:0;font-size:15px;color:var(--ink-2);max-width:62ch}
.verdict{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-top:14px}
.pill{display:inline-flex;align-items:center;min-height:30px;padding:3px 10px;border:1px solid var(--rule);font-family:var(--mono);font-size:12px;font-weight:600;letter-spacing:.03em}
.pill-fail{background:var(--crit-bg);color:var(--crit-fg);border-color:var(--crit-bg)}
.pill-warn{background:var(--verm-soft);color:var(--verm-ink);border-color:var(--verm)}
.pill-pass{background:var(--cy-soft);color:var(--cy-ink);border-color:var(--cy-ink)}
.metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));border:1.5px solid var(--ink);background:var(--paper-hi)}
.metric{padding:12px 14px;border-right:1px solid var(--rule-soft);border-bottom:1px solid var(--rule-soft);min-width:0}
.metric:nth-child(3n){border-right:0}
.metric:nth-last-child(-n+3){border-bottom:0}
.metric dt{font-family:var(--mono);font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--ink-3)}
.metric dd{margin:2px 0 0;font-family:var(--serif);font-size:30px;line-height:1.1;font-variant-numeric:tabular-nums}
.metric dd small{font-family:var(--mono);font-size:12px;color:var(--ink-3)}
.lockfile{padding:26px 0 8px;border-bottom:1px solid var(--rule);content-visibility:auto;contain-intrinsic-size:auto 1200px}
.lockfile-head h2{font-family:var(--mono);font-weight:600;font-size:clamp(16px,1.5vw,20px);letter-spacing:0;overflow-wrap:anywhere;min-width:0}
.lockfile-head{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:8px 16px;margin-bottom:14px}
.lockfile-meta{font-family:var(--mono);font-size:12px;color:var(--ink-3)}
.layout{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,360px);gap:22px;align-items:start}
.filters{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 12px;padding:0;border:0}
.filters legend{font-family:var(--mono);font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--ink-3);padding:0;margin-bottom:6px;width:100%}
.status{font-size:13px;color:var(--ink-2);margin:0 0 12px;min-height:1.4em}
.findings{list-style:none;margin:0;padding:0;display:grid;gap:10px}
.finding{overflow-wrap:anywhere;border:1px solid var(--rule);border-left:4px solid var(--ink-3);background:var(--paper-hi);padding:14px 16px;min-width:0}
.finding[hidden]{display:none}
.finding.sev-critical{border-left-color:var(--crit-bg)}
.finding.sev-high{border-left-color:var(--verm)}
.finding.sev-medium{border-left-color:var(--cy-ink)}
.finding.is-suppressed{opacity:.78;border-style:dashed}
.finding-head{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;margin-bottom:6px}
.sev{display:inline-flex;align-items:center;min-height:24px;padding:2px 8px;font-family:var(--mono);font-size:11px;font-weight:600;letter-spacing:.05em;border:1px solid var(--rule)}
.sev-b-critical{background:var(--crit-bg);color:var(--crit-fg);border-color:var(--crit-bg)}
.sev-b-high{background:var(--verm-soft);color:var(--verm-ink);border-color:var(--verm)}
.sev-b-medium{background:var(--cy-soft);color:var(--cy-ink);border-color:var(--cy-ink)}
.sev-b-low,.sev-b-info{background:var(--paper-lo);color:var(--ink-2)}
.rule{font-family:var(--mono);font-size:12px;font-weight:600;color:var(--ink-2)}
.rule-title{font-size:14px;font-weight:600}
.pkg{font-family:var(--mono);font-size:14px;font-weight:600;margin:4px 0 6px;overflow-wrap:anywhere}
.summary{margin:0 0 8px;font-size:14.5px;color:var(--ink)}
.path{display:flex;flex-wrap:wrap;align-items:center;gap:4px;list-style:none;margin:0 0 8px;padding:0;font-family:var(--mono);font-size:12px;color:var(--ink-2)}
.path li{display:inline-flex;align-items:center;gap:4px;overflow-wrap:anywhere}
.path li+li::before{content:"\2192";color:var(--ink-3)}
.evidence{margin:0;padding-left:18px;font-size:13px;color:var(--ink-2)}
.evidence li{margin:2px 0}
.meta-line{margin:8px 0 0;font-family:var(--mono);font-size:11.5px;color:var(--ink-3)}
.empty{border:1px dashed var(--rule);padding:18px;background:var(--paper-hi);font-size:14px}
.panel{border:1.5px solid var(--ink);background:var(--paper-hi);padding:14px 16px;margin-bottom:14px;min-width:0;overflow-wrap:anywhere}
.risk-list{list-style:none;margin:0;padding:0;display:grid;gap:8px}
.risk{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 10px;align-items:center}
.risk-name{font-family:var(--mono);font-size:12.5px;font-weight:600;overflow-wrap:anywhere;min-width:0}
.risk-score{font-family:var(--mono);font-size:12.5px;font-variant-numeric:tabular-nums}
.risk-bar{grid-column:1/-1;display:block;width:100%;height:6px}
.risk-bar .track{fill:var(--rule-soft)}
.risk-bar .fill{fill:var(--cy-ink)}
.risk-bar .fill.hot{fill:var(--verm)}
.warn-list{margin:0;padding-left:18px;font-size:13px;color:var(--ink-2)}
.rules{margin:0;font-size:13px}
.rules dt{font-family:var(--mono);font-size:12px;font-weight:600;margin-top:8px}
.rules dd{margin:2px 0 0;color:var(--ink-2)}
details>summary{cursor:pointer;min-height:44px;display:flex;align-items:center;font-family:var(--mono);font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.foot{padding:22px 0 0;font-size:12.5px;color:var(--ink-3)}
@media (max-width:1000px){.hero{grid-template-columns:minmax(0,1fr)}.layout{grid-template-columns:minmax(0,1fr)}}
@media (max-width:560px){.shell{padding:0 14px 32px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.metric:nth-child(3n){border-right:1px solid var(--rule-soft)}.metric:nth-child(2n){border-right:0}.metric:nth-last-child(-n+3){border-bottom:1px solid var(--rule-soft)}.metric:nth-last-child(-n+2){border-bottom:0}.metric dd{font-size:26px}.finding{padding:12px}}
@media print{.btn,.filters,.skip{display:none}}
"#;

const SCRIPT: &str = r#"(function(){var d=document,r=d.documentElement,q=new URLSearchParams(location.search);function ld(k){try{return localStorage.getItem(k)}catch(e){return null}}function sv(k,v){try{localStorage.setItem(k,v)}catch(e){}}var t=q.get("theme");if(t!=="dark"&&t!=="light"){t=ld("lrd-theme");}if(t!=="dark"&&t!=="light"){t=(window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches)?"dark":"light";}if(q.get("still")==="1"){r.setAttribute("data-still","1");}var b=d.getElementById("theme-toggle");function ap(x){r.setAttribute("data-theme",x);if(b){b.setAttribute("aria-pressed",x==="dark"?"true":"false");}}ap(t);if(b){b.addEventListener("click",function(){var n=r.getAttribute("data-theme")==="dark"?"light":"dark";ap(n);sv("lrd-theme",n);});}var bars=d.querySelectorAll("[data-filter-group]");for(var i=0;i<bars.length;i++){(function(bar){var sec=bar.closest("section");var btns=bar.querySelectorAll("button[data-filter]");var st=sec?sec.querySelector("[data-filter-status]"):null;function run(f){var items=sec?sec.querySelectorAll("[data-sev]"):[];var shown=0;for(var j=0;j<items.length;j++){var ok=f==="all"||items[j].getAttribute("data-sev")===f;if(ok){items[j].removeAttribute("hidden");shown++;}else{items[j].setAttribute("hidden","");}}for(var k=0;k<btns.length;k++){btns[k].setAttribute("aria-pressed",btns[k].getAttribute("data-filter")===f?"true":"false");}if(st){st.textContent="Showing "+shown+" of "+items.length+" findings";}}for(var k=0;k<btns.length;k++){btns[k].addEventListener("click",function(){run(this.getAttribute("data-filter"));});}})(bars[i]);}})();"#;

const fn sev_class(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

const fn sev_label(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

fn verdict_rank(v: Verdict) -> u8 {
    match v {
        Verdict::Pass => 0,
        Verdict::Warn => 1,
        Verdict::Fail => 2,
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{n} {one}")
    } else {
        format!("{n} {many}")
    }
}

fn render_finding(out: &mut String, f: &Finding) {
    let sev = sev_class(f.severity);
    let suppressed = if f.suppressed { " is-suppressed" } else { "" };
    let _ = write!(
        out,
        "<li class=\"finding sev-{sev}{suppressed}\" data-sev=\"{sev}\"><div class=\"finding-head\"><span class=\"sev sev-b-{sev}\">{}</span><span class=\"rule\">{}</span><span class=\"rule-title\">{}</span>",
        sev_label(f.severity),
        f.rule_id.code(),
        escape_html(f.rule_id.title())
    );
    if f.suppressed {
        out.push_str("<span class=\"sev\">Suppressed</span>");
    }
    let _ = write!(
        out,
        "</div><p class=\"pkg\">{}@{}</p><p class=\"summary\">{}</p>",
        escape_html(&f.package_name),
        escape_html(&f.package_version),
        escape_html(&f.summary)
    );
    if !f.intro_path.is_empty() {
        out.push_str("<ol class=\"path\" aria-label=\"Introduction path from a root\">");
        for hop in &f.intro_path {
            let _ = write!(out, "<li>{}</li>", escape_html(hop));
        }
        out.push_str("</ol>");
    }
    if !f.evidence.is_empty() {
        out.push_str("<ul class=\"evidence\">");
        for ev in &f.evidence {
            let _ = write!(out, "<li><code>{}</code></li>", escape_html(ev));
        }
        out.push_str("</ul>");
    }
    let mut meta = vec![format!("weight {}", f.weight)];
    if let Some(line) = f.line {
        meta.push(format!("lockfile line {line}"));
    }
    if let Some(reason) = f.suppression_reason.as_deref() {
        meta.push(format!("suppressed: {}", escape_html(reason)));
    }
    let _ = write!(
        out,
        "<p class=\"meta-line\">{}</p></li>",
        meta.join(" \u{00b7} ")
    );
}

fn render_risk(out: &mut String, p: &PackageRisk) {
    let width = u32::from(p.score.min(100)) * 2;
    let hot = if p.max_severity >= Severity::High {
        " hot"
    } else {
        ""
    };
    let _ = write!(
        out,
        "<li class=\"risk\"><span class=\"risk-name\">{}@{}</span><span class=\"risk-score\">{}/100 \u{00b7} {}</span><svg class=\"risk-bar\" viewBox=\"0 0 200 6\" preserveAspectRatio=\"none\" aria-hidden=\"true\" focusable=\"false\"><rect class=\"track\" width=\"200\" height=\"6\"/><rect class=\"fill{hot}\" width=\"{width}\" height=\"6\"/></svg></li>",
        escape_html(&p.name),
        escape_html(&p.version),
        p.score,
        sev_label(p.max_severity)
    );
}

fn render_lockfile(out: &mut String, idx: usize, r: &AuditReport) {
    let active = r.findings.iter().filter(|f| !f.suppressed).count();
    let _ = write!(
        out,
        "<section class=\"lockfile\" aria-labelledby=\"lf-{idx}\"><div class=\"lockfile-head\"><h2 id=\"lf-{idx}\">{}</h2><span class=\"lockfile-meta\">{} \u{00b7} {} \u{00b7} lockfile score {}/100 \u{00b7} {}</span></div>",
        escape_html(&r.lockfile_path),
        escape_html(r.ecosystem.display_name()),
        r.verdict.as_str(),
        r.overall_score,
        plural(active, "active finding", "active findings")
    );
    out.push_str("<div class=\"layout\"><div>");
    if r.findings.is_empty() {
        let _ = write!(
            out,
            "<p class=\"empty\">No findings. {} compared against {} in the base lockfile.</p>",
            plural(r.summary.head_packages, "package", "packages"),
            r.summary.base_packages
        );
    } else {
        let _ = write!(
            out,
            "<fieldset class=\"filters\" data-filter-group=\"\"><legend>Filter by severity</legend><button type=\"button\" class=\"btn\" data-filter=\"all\" aria-pressed=\"true\">All {}</button>",
            r.findings.len()
        );
        for sev in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            let n = r.findings.iter().filter(|f| f.severity == sev).count();
            if n > 0 {
                let _ = write!(
                    out,
                    "<button type=\"button\" class=\"btn\" data-filter=\"{}\" aria-pressed=\"false\">{} {n}</button>",
                    sev_class(sev),
                    sev_label(sev)
                );
            }
        }
        let _ = write!(
            out,
            "</fieldset><p class=\"status\" role=\"status\" data-filter-status=\"\">Showing {n} of {n} findings</p><ol class=\"findings\">",
            n = r.findings.len()
        );
        for f in &r.findings {
            render_finding(out, f);
        }
        out.push_str("</ol>");
    }
    let _ = write!(
        out,
        "</div><aside aria-label=\"Package risk and warnings for {}\">",
        escape_html(&r.lockfile_path)
    );
    if !r.package_risks.is_empty() {
        out.push_str("<div class=\"panel\"><h3>Package risk</h3><ol class=\"risk-list\">");
        for p in r.package_risks.iter().take(12) {
            render_risk(out, p);
        }
        out.push_str("</ol></div>");
    }
    let s = &r.summary;
    let _ = write!(
        out,
        "<div class=\"panel\"><h3>Graph change</h3><p class=\"lockfile-meta\">{} \u{2192} {} packages \u{00b7} +{} \u{00b7} \u{2212}{} \u{00b7} ~{} \u{00b7} {} changed in place \u{00b7} deepest new path {}</p><p class=\"lockfile-meta\">evidence mode {} \u{00b7} fail on {}</p></div>",
        s.base_packages,
        s.head_packages,
        s.added_count,
        s.removed_count,
        s.updated_count,
        s.mutated_count,
        s.max_new_depth,
        r.transparency_mode.as_str(),
        r.fail_on.map(sev_class).unwrap_or("none")
    );
    if let Some(line) = r.archive_coverage.summary_line() {
        let _ = write!(
            out,
            "<div class=\"panel\"><h3>Archive coverage</h3><p class=\"lockfile-meta\">{}</p></div>",
            escape_html(&line)
        );
    }
    if !r.transparency.go_sumdb.is_empty() {
        out.push_str("<div class=\"panel\"><h3>Checksum database</h3><ul class=\"warn-list\">");
        for c in &r.transparency.go_sumdb {
            let state = match (c.note_signature_verified, c.inclusion_verified) {
                (true, true) => "signed tree head and inclusion proof verified",
                (true, false) => "signed tree head verified; inclusion not proven",
                _ => "not verified",
            };
            let _ = write!(
                out,
                "<li><code>{}@{}</code> {}</li>",
                escape_html(&c.module),
                escape_html(&c.version),
                state
            );
        }
        out.push_str("</ul></div>");
    }
    let (changes, more) = super::listed_requirement_changes(r);
    if !changes.is_empty() {
        out.push_str(
            "<div class=\"panel\"><h3>Go requirement changes</h3><ul class=\"warn-list\">",
        );
        for c in changes {
            let _ = write!(
                out,
                "<li><code>{}</code> {}</li>",
                escape_html(&c.module),
                escape_html(&super::describe_requirement_change(c))
            );
        }
        if more > 0 {
            let _ = write!(out, "<li>... and {more} more (see the JSON report)</li>");
        }
        out.push_str("</ul></div>");
    }
    if !r.warnings.is_empty() {
        out.push_str("<div class=\"panel\"><h3>Warnings</h3><ul class=\"warn-list\">");
        for w in &r.warnings {
            let _ = write!(out, "<li>{}</li>", escape_html(w));
        }
        out.push_str("</ul></div>");
    }
    out.push_str("</aside></div></section>");
}

/// Render one or more audit reports into a single self-contained HTML document.
pub fn render_html(reports: &[AuditReport]) -> Result<String, serde_json::Error> {
    let style = format!("{}{}", font_face_css(), STYLE);
    let csp = format!(
        "default-src 'none'; style-src {}; script-src {}; font-src data:; img-src data:; base-uri 'none'; form-action 'none'; object-src 'none'",
        csp_hash(&style),
        csp_hash(SCRIPT)
    );
    let data = json_for_script(&reports)?;

    let worst = reports
        .iter()
        .map(|r| r.verdict)
        .max_by_key(|v| verdict_rank(*v))
        .unwrap_or(Verdict::Pass);
    let all: Vec<&Finding> = reports.iter().flat_map(|r| r.findings.iter()).collect();
    let active: Vec<&&Finding> = all.iter().filter(|f| !f.suppressed).collect();
    let count = |sev: Severity| active.iter().filter(|f| f.severity == sev).count();
    let crit = count(Severity::Critical);
    let high = count(Severity::High);
    let score = super::aggregate_pr_score(reports);
    let (base_pkgs, head_pkgs, added, changed) = reports.iter().fold((0, 0, 0, 0), |acc, r| {
        (
            acc.0 + r.summary.base_packages,
            acc.1 + r.summary.head_packages,
            acc.2 + r.summary.added_count,
            acc.3 + r.summary.updated_count + r.summary.mutated_count,
        )
    });
    let headline = match worst {
        Verdict::Fail => format!(
            "{} need{} review before merge",
            plural(crit + high, "high-risk finding", "high-risk findings"),
            if crit + high == 1 { "s" } else { "" }
        ),
        Verdict::Warn => "Lockfile changes worth a second look".to_string(),
        Verdict::Pass => "No high-risk lockfile changes".to_string(),
    };
    let pill = match worst {
        Verdict::Fail => "pill-fail",
        Verdict::Warn => "pill-warn",
        Verdict::Pass => "pill-pass",
    };
    let evaluated = reports
        .first()
        .map(|r| r.evaluated_at.clone())
        .unwrap_or_default();
    let mode = reports
        .first()
        .map(|r| r.transparency_mode.as_str())
        .unwrap_or("offline");

    let mut out = String::with_capacity(style.len() + 32 * 1024);
    let _ = write!(
        out,
        "<!doctype html>\n<html lang=\"en\" data-theme=\"light\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\"><meta name=\"referrer\" content=\"no-referrer\"><meta name=\"description\" content=\"Lockfile pull-request risk report\"><title>lockfile-risk-diff: {} \u{00b7} {}</title><style>{style}</style></head><body><a class=\"skip\" href=\"#main\">Skip to findings</a><div class=\"shell\"><header class=\"topbar\"><div class=\"brand\"><span class=\"brand-name\">lockfile-risk-diff</span><span class=\"brand-meta\">v{} \u{00b7} {} mode \u{00b7} evaluated {}</span></div><button id=\"theme-toggle\" class=\"btn\" type=\"button\" aria-pressed=\"false\">Dark theme</button></header><main id=\"main\">",
        worst.as_str(),
        plural(active.len(), "finding", "findings"),
        crate::VERSION,
        mode,
        escape_html(&evaluated)
    );
    let _ = write!(
        out,
        "<section class=\"hero\" aria-labelledby=\"headline\"><div><p class=\"eyebrow\">Pull-request lockfile audit</p><h1 id=\"headline\">{}</h1><p class=\"lede\">{} compared across {}. Install hooks, checksum swaps, source overrides, fresh publishes, maintainer changes and look-alike names are flagged with their introduction path where the lockfile records the dependency graph.</p><div class=\"verdict\"><span class=\"pill {pill}\">{}</span><span class=\"pill\">PR score {score}/100</span><span class=\"pill\">{} critical</span><span class=\"pill\">{} high</span></div></div><dl class=\"metrics\"><div class=\"metric\"><dt>Packages</dt><dd>{head_pkgs} <small>from {base_pkgs}</small></dd></div><div class=\"metric\"><dt>Added</dt><dd>{added}</dd></div><div class=\"metric\"><dt>Changed</dt><dd>{changed}</dd></div><div class=\"metric\"><dt>Critical</dt><dd>{crit}</dd></div><div class=\"metric\"><dt>High</dt><dd>{high}</dd></div><div class=\"metric\"><dt>Other</dt><dd>{}</dd></div></dl></section>",
        escape_html(&headline),
        plural(head_pkgs, "locked package", "locked packages"),
        plural(reports.len(), "lockfile", "lockfiles"),
        worst.as_str(),
        crit,
        high,
        active.len() - crit - high
    );
    for (i, r) in reports.iter().enumerate() {
        render_lockfile(&mut out, i, r);
    }
    out.push_str("<section class=\"foot\" aria-labelledby=\"rules-h\"><details><summary id=\"rules-h\">Rule reference</summary><dl class=\"rules\">");
    for rule in RuleId::ALL {
        let _ = write!(
            out,
            "<dt>{} \u{00b7} {}</dt><dd>{}</dd>",
            rule.code(),
            escape_html(rule.title()),
            escape_html(rule.description())
        );
    }
    let _ = write!(
        out,
        "</dl></details><p>Self-contained report: no network requests, fonts embedded, raw data in the <code>report-data</code> JSON block. Package URLs are shown as text and never linked.</p></section></main></div><script type=\"application/json\" id=\"report-data\">{data}</script><script>{SCRIPT}</script></body></html>"
    );
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let html = render_html(&[a, b]).unwrap();
        assert!(
            html.contains("PR score 50/100"),
            "aggregate PR score missing"
        );
        assert!(
            html.contains("lockfile score 40/100"),
            "per-lockfile score must be labelled"
        );
    }

    // The go.mod requirement note escapes untrusted text and needs no inline style.
    #[test]
    fn requirement_changes_are_escaped_and_capped() {
        let r = crate::report::test_support::go_report_with_requirement_changes(30);
        let html = render_html(std::slice::from_ref(&r)).unwrap();
        let body = html.split("id=\"report-data\"").next().unwrap();
        assert!(body.contains("<h3>Go requirement changes</h3>"));
        assert!(body.contains("indirect to direct"));
        assert!(!body.contains("<script>x") && !body.contains("<img"));
        assert!(body.contains("&lt;script&gt;x&lt;/script&gt;"));
        assert!(!html.contains(" style=\"") && !body.contains('\u{202e}'));
        assert!(body.contains("and 6 more"));
    }

    #[test]
    fn escapes_markup_and_bidi() {
        assert_eq!(
            escape_html("<script>\"x\"&'y'\u{202e}"),
            "&lt;script&gt;&quot;x&quot;&amp;&#39;y&#39;"
        );
    }

    #[test]
    fn script_json_cannot_close_tag() {
        let s = json_for_script(&vec!["</script><b>&\u{2028}"]).unwrap();
        assert!(!s.contains("</"));
        assert!(!s.contains('<') && !s.contains('>') && !s.contains('&'));
        assert!(s.contains("\\u2028"));
    }

    #[test]
    fn script_only_toggles_attributes() {
        assert!(!SCRIPT.contains(".style"));
        assert!(!SCRIPT.contains("innerHTML"));
        assert!(!STYLE.contains("@import"));
        assert!(!STYLE.contains("url(http"));
    }
}
