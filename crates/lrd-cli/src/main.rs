#![forbid(unsafe_code)]

mod git;

use clap::{Args, Parser, Subcommand, ValueEnum};
use lrd_core::explain::{
    build_explain_report, build_rule_reference, render_explain_json, render_explain_terminal,
    render_rule_reference_terminal, ExplainOptions, DEFAULT_MAX_PATHS,
};
use lrd_core::model::{AuditReport, Ecosystem, RuleId, Severity, Verdict};
use lrd_core::parsers::detect_ecosystem;
use lrd_core::policy::{PolicyCheckReport, PolicyConfig};
use lrd_core::replay::{run_selected, ReplaySummary};
use lrd_core::report::{
    cyclonedx::render_cyclonedx,
    html::render_html,
    json::render_json,
    markdown::render_markdown,
    sarif::render_sarif,
    spdx::render_spdx,
    terminal::{render_terminal, sanitize_terminal_text},
};
use lrd_core::rules::AuditOptions;
use lrd_core::time_util::{now_unix_secs, parse_rfc3339_utc};
use lrd_core::transparency::{
    parse_c2sp_verifier_key, EvidenceBundleProvider, EvidenceProvider, LiveRegistryEndpoints,
    LiveRegistryProvider, OfflineProvider,
};
use lrd_core::{audit_lockfile_diff_with_provider, audit_with_graphs_and_provider};
use std::fs;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

#[derive(Parser, Debug)]
#[command(
    name = "lockfile-risk-diff",
    version,
    about = "Transitive lockfile diff, install-hook, typosquat, and registry transparency PR auditor"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Debug, Clone)]
struct CommonAuditArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    format: OutputFormat,
    /// Write the rendered report to this file instead of standard output.
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,
    /// Fail (exit code 1) when any active finding meets or exceeds this severity
    /// [default: high, or the policy `fail_on` value when a policy sets one].
    #[arg(long, value_enum)]
    fail_on: Option<FailOnArg>,
    /// Evaluation reference timestamp (RFC 3339 UTC, e.g. 2026-12-23T12:00:00Z).
    #[arg(long)]
    as_of: Option<String>,
    /// Freshness risk window in days [default: 7, or the policy `freshness_days` value].
    #[arg(long)]
    freshness_days: Option<u64>,
    /// Optional extra newline-delimited protected package names for typosquat checks.
    #[arg(long)]
    corpus: Option<PathBuf>,
    /// Optional path to `lockfile-risk-diff.toml` or `.json` policy/allowlist configuration.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Optional air-gapped evidence bundle directory (`metadata.json` + `archives/`).
    #[arg(long)]
    bundle: Option<PathBuf>,
    /// Query live HTTPS registries (crates.io sparse index, PyPI, npm, Go SumDB).
    #[arg(long, default_value_t = false)]
    online: bool,
    /// Permit registry mirrors on literal loopback addresses (HTTP allowed) when `--online` is
    /// enabled. Hostnames that merely resolve to loopback are still blocked.
    #[arg(long, default_value_t = false)]
    allow_local_registry: bool,
    /// Also download and inspect package archives when `--online` is enabled.
    #[arg(long, default_value_t = false)]
    fetch_archives: bool,
    /// Additional trusted Go checksum database verifier key (`name+hash+key`); repeatable.
    /// The official sum.golang.org key is always trusted.
    #[arg(long = "sumdb-key", value_name = "VKEY")]
    sumdb_keys: Vec<String>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Audit the diff between two lockfile snapshots (base vs head).
    Diff {
        /// Base (old) lockfile path.
        old: PathBuf,
        /// Head (new) lockfile path.
        new: PathBuf,
        /// Lockfile ecosystem (defaults to auto-detection from filename/content).
        #[arg(long, value_enum, default_value_t = EcosystemArg::Auto)]
        ecosystem: EcosystemArg,
        /// Optional companion base go.mod file for Go diffs.
        #[arg(long)]
        old_go_mod: Option<PathBuf>,
        /// Optional companion head go.mod file for Go diffs.
        #[arg(long)]
        new_go_mod: Option<PathBuf>,
        #[command(flatten)]
        common: CommonAuditArgs,
    },
    /// Discover and audit all changed lockfiles between two git commits in a repository.
    GitDiff {
        /// Path to the git repository (defaults to current working directory).
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Base git commit/ref.
        #[arg(long, default_value = "HEAD~1")]
        base: String,
        /// Head git commit/ref.
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[command(flatten)]
        common: CommonAuditArgs,
    },
    /// Replay the built-in offline suite of historical supply-chain attack patterns and benign
    /// control pull requests through the full audit pipeline.
    Replay {
        /// Output format.
        #[arg(long, value_enum, default_value_t = ReplayFormat::Terminal)]
        format: ReplayFormat,
        /// Write the rendered output to this file instead of standard output.
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Run only the case with this id (e.g. `npm-02-ua-parser-js`).
        #[arg(long = "case", value_name = "ID")]
        case_id: Option<String>,
    },
    /// Run deterministic CPU benchmarks: replay suite, a 6,000+ line pnpm diff, typosquat
    /// screening of 1,000 names, and decompression-bomb rejection.
    Bench {
        /// Iterations per workload (bomb rejection is capped at 5).
        #[arg(long, default_value_t = 30)]
        iterations: usize,
        /// Emit JSON instead of a text summary.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Validate and audit a TOML or JSON policy file (waiver expiry, horizons, Critical overrides).
    PolicyCheck {
        /// Path to the policy file (`.toml` or `.json`).
        #[arg(long)]
        policy: PathBuf,
        /// Evaluation reference timestamp (RFC 3339 UTC, e.g. 2026-12-30T12:00:00Z).
        #[arg(long)]
        as_of: Option<String>,
        /// Fail (exit code 1) on warnings, expiring waivers, or Critical rule overrides as well as errors.
        #[arg(long, default_value_t = false)]
        strict: bool,
        /// Output format.
        #[arg(long, value_enum, default_value_t = PolicyCheckFormat::Terminal)]
        format: PolicyCheckFormat,
    },
    /// Explain findings via bounded simple-path ASCII dependency witness trees or inspect a rule catalog entry.
    Explain {
        /// Base (old) lockfile path (omit with `--rule` for standalone rule reference).
        old: Option<PathBuf>,
        /// Head (new) lockfile path (omit with `--rule` for standalone rule reference).
        new: Option<PathBuf>,
        /// Filter explanation to a specific package name.
        #[arg(long)]
        package: Option<String>,
        /// Filter explanation to a specific rule ID (e.g. `LRD-002`, `LRD-013`, `LRD-014`).
        #[arg(long)]
        rule: Option<String>,
        /// Maximum simple witness paths collected per target package (default 8, hard cap 64).
        #[arg(long, default_value_t = DEFAULT_MAX_PATHS)]
        max_paths: usize,
        /// Lockfile ecosystem (defaults to auto-detection from filename/content).
        #[arg(long, value_enum, default_value_t = EcosystemArg::Auto)]
        ecosystem: EcosystemArg,
        /// Optional companion base go.mod file for Go diffs.
        #[arg(long)]
        old_go_mod: Option<PathBuf>,
        /// Optional companion head go.mod file for Go diffs.
        #[arg(long)]
        new_go_mod: Option<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = ExplainFormat::Terminal)]
        format: ExplainFormat,
        /// Optional path to `lockfile-risk-diff.toml` or `.json` policy configuration.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Optional air-gapped evidence bundle directory (`metadata.json` + `archives/`).
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Evaluation reference timestamp (RFC 3339 UTC, e.g. 2026-12-30T12:00:00Z).
        #[arg(long)]
        as_of: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ExplainFormat {
    Terminal,
    Json,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum PolicyCheckFormat {
    Terminal,
    Json,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ReplayFormat {
    Terminal,
    Json,
    Markdown,
    Html,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum EcosystemArg {
    Auto,
    Cargo,
    Uv,
    Poetry,
    Pnpm,
    Npm,
    Go,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
    Terminal,
    Json,
    Markdown,
    Sarif,
    Html,
    Cyclonedx,
    Spdx,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FailOnArg {
    Critical,
    High,
    Medium,
    Low,
    None,
}

impl From<FailOnArg> for Option<Severity> {
    fn from(arg: FailOnArg) -> Self {
        match arg {
            FailOnArg::Critical => Some(Severity::Critical),
            FailOnArg::High => Some(Severity::High),
            FailOnArg::Medium => Some(Severity::Medium),
            FailOnArg::Low => Some(Severity::Low),
            FailOnArg::None => None,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {}", sanitize_terminal_text(&msg));
            ExitCode::from(2)
        }
    }
}

/// Size cap for lockfiles and `go.mod` companions read from the command line.
const MAX_LOCKFILE_INPUT: u64 = lrd_core::parsers::MAX_LOCKFILE_BYTES as u64;
/// Size cap for policy and extra-corpus files.
const MAX_CONFIG_INPUT: u64 = 1024 * 1024;

/// Read a UTF-8 input file through a bounded reader.
///
/// Refuses anything that is not a regular file (directories, devices, FIFOs, sockets) and any
/// file whose size exceeds `max` *before* reading its contents; the read itself is also
/// capped, so a file that grows after the check cannot exceed the limit either. The file is
/// opened without blocking (or, where no non-blocking open flag is known, on a helper thread
/// with a timeout) and checked on the opened handle, so a FIFO cannot stall it.
fn read_input_file(path: &Path, max: u64, what: &str) -> Result<String, String> {
    let shown = path.display();
    use lrd_core::transparency::{open_regular_file, OpenRegularError};
    let (file, meta) = open_regular_file(path).map_err(|e| match e {
        OpenRegularError::Io(e) => format!("failed to read '{shown}': {e}"),
        OpenRegularError::NotRegular => format!("'{shown}' is not a regular file ({what})"),
        e @ OpenRegularError::TimedOut => format!("'{shown}' is {e} ({what})"),
    })?;
    if meta.len() > max {
        return Err(format!(
            "'{shown}' is {} bytes, over the {max} byte limit for {what}",
            meta.len()
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{shown}': {e}"))?;
    if buf.len() as u64 > max {
        return Err(format!(
            "'{shown}' grew past the {max} byte limit for {what} while being read"
        ));
    }
    String::from_utf8(buf).map_err(|_| format!("'{shown}' is not valid UTF-8"))
}

fn build_provider(common: &CommonAuditArgs) -> Result<Box<dyn EvidenceProvider>, String> {
    if common.bundle.is_some() && common.online {
        return Err("cannot specify both --bundle and --online".to_string());
    }
    if let Some(ref bdir) = common.bundle {
        let p = EvidenceBundleProvider::load_dir(bdir).map_err(|e| e.to_string())?;
        return Ok(Box::new(p));
    }
    if common.online {
        let p = LiveRegistryProvider::new(
            LiveRegistryEndpoints::default(),
            common.allow_local_registry,
            common.fetch_archives,
        );
        return Ok(Box::new(p));
    }
    Ok(Box::new(OfflineProvider))
}

fn build_options(
    lockfile_label: String,
    common: &CommonAuditArgs,
) -> Result<(AuditOptions, Option<PolicyConfig>), String> {
    let eval_ts = match common.as_of {
        Some(ref raw) => parse_rfc3339_utc(raw).map_err(|e| e.to_string())?,
        None => now_unix_secs(),
    };
    let mut opts = AuditOptions::new(lockfile_label, eval_ts);
    if let Some(f) = common.fail_on {
        opts.fail_on = f.into();
        opts.fail_on_explicit = true;
    }
    if let Some(days) = common.freshness_days {
        opts.freshness_days = days;
        opts.freshness_days_explicit = true;
    }
    for key in &common.sumdb_keys {
        parse_c2sp_verifier_key(key).map_err(|e| format!("invalid --sumdb-key: {e}"))?;
        opts.sumdb_keys.push(key.clone());
    }

    if let Some(ref corpus_path) = common.corpus {
        let raw = read_input_file(corpus_path, MAX_CONFIG_INPUT, "a corpus file")?;
        opts.extra_corpus = raw.lines().map(ToString::to_string).collect();
    }

    let policy = match common.policy {
        Some(ref p) => {
            let raw = read_input_file(p, MAX_CONFIG_INPUT, "a policy file")?;
            Some(PolicyConfig::parse_auto(p, &raw).map_err(|e| e.to_string())?)
        }
        None => None,
    };

    Ok((opts, policy))
}

fn render_reports(
    reports: &[AuditReport],
    format: OutputFormat,
    color: bool,
) -> Result<String, String> {
    Ok(match format {
        OutputFormat::Terminal => reports
            .iter()
            .map(|r| render_terminal(r, color))
            .collect::<Vec<_>>()
            .join("\n"),
        OutputFormat::Json => match reports {
            [single] => render_json(single).map_err(|e| e.to_string())?,
            many => serde_json::to_string_pretty(many).map_err(|e| e.to_string())?,
        },
        OutputFormat::Markdown => render_markdown(reports),
        OutputFormat::Sarif => render_sarif(reports).map_err(|e| e.to_string())?,
        OutputFormat::Html => render_html(reports).map_err(|e| e.to_string())?,
        OutputFormat::Cyclonedx => render_cyclonedx(reports)?,
        OutputFormat::Spdx => render_spdx(reports)?,
    })
}

fn emit_reports(reports: &[AuditReport], common: &CommonAuditArgs) -> Result<(), String> {
    match common.output {
        Some(ref path) => {
            let rendered = render_reports(reports, common.format, false)?;
            fs::write(path, rendered.as_bytes())
                .map_err(|e| format!("failed to write '{}': {e}", path.display()))
        }
        None => {
            let color = matches!(common.format, OutputFormat::Terminal)
                && std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none();
            println!("{}", render_reports(reports, common.format, color)?);
            Ok(())
        }
    }
}

fn render_replay_terminal(summary: &ReplaySummary) -> String {
    let codes = |rules: &[lrd_core::model::RuleId]| {
        if rules.is_empty() {
            "-".to_string()
        } else {
            rules
                .iter()
                .map(|r| r.code().trim_start_matches("LRD-"))
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    let mut out = String::new();
    out.push_str(&format!(
        "{:<42} {:<5} {:<12} {:<20} {:<8} {:<6} {:>9}\n",
        "CASE", "ECO", "EXPECTED", "FIRED", "MAX", "RESULT", "AUDIT us"
    ));
    for c in &summary.cases {
        let max = c.max_severity.map(|s| s.as_str()).unwrap_or("none");
        let result = if c.pass { "PASS" } else { "FAIL" };
        out.push_str(&format!(
            "{:<42} {:<5} {:<12} {:<20} {:<8} {:<6} {:>9}\n",
            sanitize_terminal_text(&c.id),
            c.ecosystem.as_str(),
            codes(&c.expected_rules),
            codes(&c.fired_rules),
            max,
            result,
            c.audit_us
        ));
        if let Some(ref err) = c.error {
            out.push_str(&format!("    error: {}\n", sanitize_terminal_text(err)));
        }
    }
    out.push('\n');
    out.push_str(&format!(
        "attack recall (blocked at >= high, all expected rules fired): {}\n",
        summary.attack_recall
    ));
    out.push_str(&format!(
        "benign false positives (any finding >= high): {} ({} controls carry low/medium findings)\n",
        summary.benign_false_positive_rate, summary.benign_with_low_or_medium
    ));
    out.push_str(&format!(
        "total audit time: {:.3} ms over {} cases\n",
        summary.total_audit_us as f64 / 1000.0,
        summary.cases.len()
    ));
    out.push_str(&format!(
        "setup time (archives, digests, signed proofs, bundles): {:.3} ms\n",
        summary.setup_us as f64 / 1000.0
    ));
    out
}

fn run_replay(
    format: ReplayFormat,
    output: Option<PathBuf>,
    case_id: Option<String>,
) -> Result<ExitCode, String> {
    let summary = run_selected(case_id.as_deref()).ok_or_else(|| {
        format!(
            "unknown replay case '{}'",
            case_id.as_deref().unwrap_or_default()
        )
    })?;
    let reports: Vec<AuditReport> = summary
        .cases
        .iter()
        .filter_map(|c| c.report.clone())
        .collect();
    let rendered = match format {
        ReplayFormat::Terminal => render_replay_terminal(&summary),
        ReplayFormat::Json => serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?,
        ReplayFormat::Markdown => render_markdown(&reports),
        ReplayFormat::Html => render_html(&reports).map_err(|e| e.to_string())?,
    };
    match output {
        Some(path) => fs::write(&path, rendered.as_bytes())
            .map_err(|e| format!("failed to write '{}': {e}", path.display()))?,
        None => println!("{rendered}"),
    }
    let complete = summary.attack_passed == summary.attack_total
        && summary.benign_high_false_positives == 0
        && summary.all_passed;
    Ok(if complete {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Replay {
            format,
            output,
            case_id,
        } => run_replay(format, output, case_id),
        Commands::Bench { iterations, json } => run_bench_cmd(iterations, json),
        Commands::PolicyCheck {
            policy,
            as_of,
            strict,
            format,
        } => run_policy_check(&policy, as_of.as_deref(), strict, format),
        Commands::Explain {
            old,
            new,
            package,
            rule,
            max_paths,
            ecosystem,
            old_go_mod,
            new_go_mod,
            format,
            policy,
            bundle,
            as_of,
        } => run_explain(
            old, new, package, rule, max_paths, ecosystem, old_go_mod, new_go_mod, format, policy,
            bundle, as_of,
        ),
        Commands::Diff {
            old,
            new,
            ecosystem,
            old_go_mod,
            new_go_mod,
            common,
        } => {
            let old_text = read_input_file(&old, MAX_LOCKFILE_INPUT, "a lockfile")?;
            let new_text = read_input_file(&new, MAX_LOCKFILE_INPUT, "a lockfile")?;

            let eco = match ecosystem {
                EcosystemArg::Auto => detect_ecosystem(&new, &new_text)
                    .or_else(|_| detect_ecosystem(&old, &old_text))
                    .map_err(|e| e.to_string())?,
                EcosystemArg::Cargo => Ecosystem::Cargo,
                EcosystemArg::Uv => Ecosystem::Uv,
                EcosystemArg::Poetry => Ecosystem::Poetry,
                EcosystemArg::Pnpm => Ecosystem::Pnpm,
                EcosystemArg::Npm => Ecosystem::Npm,
                EcosystemArg::Go => Ecosystem::GoSum,
            };

            let old_gomod_txt = match old_go_mod {
                Some(p) => Some(read_input_file(&p, MAX_LOCKFILE_INPUT, "a go.mod file")?),
                None => None,
            };
            let new_gomod_txt = match new_go_mod {
                Some(p) => Some(read_input_file(&p, MAX_LOCKFILE_INPUT, "a go.mod file")?),
                None => None,
            };

            let provider = build_provider(&common)?;
            let (opts, policy) = build_options(new.display().to_string(), &common)?;

            let report = audit_lockfile_diff_with_provider(
                eco,
                &old_text,
                &new_text,
                old_gomod_txt.as_deref(),
                new_gomod_txt.as_deref(),
                &opts,
                provider.as_ref(),
                policy.as_ref(),
            )
            .map_err(|e| e.to_string())?;

            emit_reports(std::slice::from_ref(&report), &common)?;
            Ok(if report.verdict == Verdict::Fail {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Commands::GitDiff {
            repo,
            base,
            head,
            common,
        } => {
            let changed = git::discover_changed_lockfiles(&repo, &base, &head)?;
            if changed.is_empty() {
                if matches!(common.format, OutputFormat::Terminal) && common.output.is_none() {
                    println!(
                        "No supported lockfiles changed between {} and {}.",
                        sanitize_terminal_text(&base),
                        sanitize_terminal_text(&head)
                    );
                } else {
                    emit_reports(&[], &common)?;
                }
                return Ok(ExitCode::SUCCESS);
            }

            let provider = build_provider(&common)?;
            let mut reports = Vec::with_capacity(changed.len());
            let mut any_fail = false;

            for item in changed {
                let (opts, policy) = build_options(item.path.clone(), &common)?;
                let report = audit_lockfile_diff_with_provider(
                    item.ecosystem,
                    &item.base_content,
                    &item.head_content,
                    item.base_go_mod.as_deref(),
                    item.head_go_mod.as_deref(),
                    &opts,
                    provider.as_ref(),
                    policy.as_ref(),
                )
                .map_err(|e| e.to_string())?;
                if report.verdict == Verdict::Fail {
                    any_fail = true;
                }
                reports.push(report);
            }

            emit_reports(&reports, &common)?;

            Ok(if any_fail {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

#[derive(serde::Serialize)]
struct BenchOutput {
    /// Sum of per-case audit time (parse, diff, archive inspection, rules) per replay run.
    replay_audit_us: lrd_core::bench::Distribution,
    /// Wall time of a whole replay run including building archives, proofs and bundles.
    replay_wall_us: lrd_core::bench::Distribution,
    replay_setup_us_median: u64,
    replay_attack_detected: usize,
    replay_attack_total: usize,
    replay_benign_high_or_worse: usize,
    replay_benign_total: usize,
    /// Attack cases still blocked when reviewed 8 days late (fresh-publish signal expired).
    late_review_8d_blocked: Vec<String>,
    #[serde(flatten)]
    bench: lrd_core::bench::BenchReport,
}

fn run_bench_cmd(iterations: usize, json: bool) -> Result<ExitCode, String> {
    let iterations = iterations.max(1);
    let mut audit = Vec::with_capacity(iterations);
    let mut setup = Vec::with_capacity(iterations);
    let mut wall = Vec::with_capacity(iterations);
    let mut last = None;
    for _ in 0..iterations {
        let t = std::time::Instant::now();
        let s = lrd_core::replay::run_all();
        wall.push(t.elapsed().as_micros() as u64);
        audit.push(s.total_audit_us);
        setup.push(s.setup_us);
        last = Some(s);
    }
    let summary = last.ok_or("no replay iterations")?;
    setup.sort_unstable();
    let bench = lrd_core::bench::run_bench(iterations).map_err(|e| e.to_string())?;
    let out = BenchOutput {
        replay_audit_us: lrd_core::bench::Distribution::from_samples(audit),
        replay_wall_us: lrd_core::bench::Distribution::from_samples(wall),
        replay_setup_us_median: setup[setup.len() / 2],
        replay_attack_detected: summary.attack_passed,
        replay_attack_total: summary.attack_total,
        replay_benign_high_or_worse: summary.benign_high_false_positives,
        replay_benign_total: summary.benign_total,
        late_review_8d_blocked: lrd_core::replay::late_review_blocked(8).0,
        bench,
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        let ms = |us: u64| us as f64 / 1000.0;
        println!(
            "replay ({} attack + {} benign cases): audit p50 {:.2} ms, p95 {:.2} ms; wall incl. setup p50 {:.2} ms; recall {}/{}, benign high-or-worse {}/{}",
            out.replay_attack_total,
            out.replay_benign_total,
            ms(out.replay_audit_us.p50_us),
            ms(out.replay_audit_us.p95_us),
            ms(out.replay_wall_us.p50_us),
            out.replay_attack_detected,
            out.replay_attack_total,
            out.replay_benign_high_or_worse,
            out.replay_benign_total
        );
        println!(
            "late review (+8 days, fresh-publish signal expired): {}/{} attack cases still blocked",
            out.late_review_8d_blocked.len(),
            out.replay_attack_total
        );
        let d = &out.bench.lockfile_diff;
        println!(
            "pnpm diff ({} -> {} lines, {} packages): p50 {:.2} ms, p95 {:.2} ms; injected package detected: {}",
            d.base_lines, d.head_lines, d.head_packages, ms(d.latency.p50_us), ms(d.latency.p95_us), d.injected_detected
        );
        let lc = &out.bench.large_cargo_diff;
        println!(
            "cargo diff ({} -> {} lines, {} packages): p50 {:.2} ms, p95 {:.2} ms; explain p50 {:.2} ms; max blast {}/100; detected: {}",
            lc.base_lines,
            lc.head_lines,
            lc.head_packages,
            ms(lc.latency.p50_us),
            ms(lc.latency.p95_us),
            ms(lc.explain_latency.p50_us),
            lc.max_blast_radius,
            lc.injected_detected
        );
        let ln = &out.bench.large_npm_diff;
        println!(
            "npm diff ({} -> {} lines, {} packages): p50 {:.2} ms, p95 {:.2} ms; explain p50 {:.2} ms; max blast {}/100; detected: {}",
            ln.base_lines,
            ln.head_lines,
            ln.head_packages,
            ms(ln.latency.p50_us),
            ms(ln.latency.p95_us),
            ms(ln.explain_latency.p50_us),
            ln.max_blast_radius,
            ln.injected_detected
        );
        let t = &out.bench.typosquat;
        println!(
            "typosquat ({} names vs {} corpus): p50 {:.2} ms, p95 {:.2} ms; flagged {}",
            t.candidates,
            t.corpus_size,
            ms(t.screen.p50_us),
            ms(t.screen.p95_us),
            t.flagged
        );
        let b = &out.bench.archive_bomb;
        println!(
            "archive bomb ({} compressed bytes, {} declared): rejected {} in p50 {:.2} ms",
            b.compressed_bytes,
            b.declared_expanded_bytes,
            b.rejected,
            ms(b.reject.p50_us)
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn render_policy_check_terminal(path: &Path, report: &PolicyCheckReport, strict: bool) -> String {
    let mut out = String::new();
    let ok = if strict {
        report.strict_passed
    } else {
        report.passed
    };
    let status = if ok { "PASS" } else { "FAIL" };
    out.push_str(&format!(
        "lockfile-risk-diff policy-check | {} | Status: {status} | Evaluated at: {}\n",
        sanitize_terminal_text(&path.display().to_string()),
        report.evaluated_at
    ));
    out.push_str(&format!(
        "Rules: {} denylist, {} allowlist, {} overrides ({} critical overrides)\n",
        report.denylist_count,
        report.allowlist_count,
        report.rule_override_count,
        report.critical_overrides.len()
    ));
    if !report.errors.is_empty() {
        out.push_str("\nErrors:\n");
        for e in &report.errors {
            out.push_str(&format!("  - {}\n", sanitize_terminal_text(e)));
        }
    }
    if !report.warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for w in &report.warnings {
            out.push_str(&format!("  - {}\n", sanitize_terminal_text(w)));
        }
    }
    if !report.critical_overrides.is_empty() {
        out.push_str("\nCritical overrides:\n");
        for c in &report.critical_overrides {
            out.push_str(&format!("  - {}\n", sanitize_terminal_text(c)));
        }
    }
    out
}

fn run_policy_check(
    policy_path: &Path,
    as_of: Option<&str>,
    strict: bool,
    format: PolicyCheckFormat,
) -> Result<ExitCode, String> {
    let eval_ts = match as_of {
        Some(raw) => parse_rfc3339_utc(raw).map_err(|e| e.to_string())?,
        None => now_unix_secs(),
    };
    let raw = read_input_file(policy_path, MAX_CONFIG_INPUT, "a policy file")?;
    let cfg = PolicyConfig::parse_auto(policy_path, &raw).map_err(|e| e.to_string())?;
    let report = cfg.check_policy(eval_ts);
    let rendered = match format {
        PolicyCheckFormat::Terminal => render_policy_check_terminal(policy_path, &report, strict),
        PolicyCheckFormat::Json => {
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        }
    };
    println!("{rendered}");
    let ok = if strict {
        report.strict_passed
    } else {
        report.passed
    };
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[allow(clippy::too_many_arguments)]
fn run_explain(
    old: Option<PathBuf>,
    new: Option<PathBuf>,
    package: Option<String>,
    rule: Option<String>,
    max_paths: usize,
    ecosystem: EcosystemArg,
    old_go_mod: Option<PathBuf>,
    new_go_mod: Option<PathBuf>,
    format: ExplainFormat,
    policy_path: Option<PathBuf>,
    bundle: Option<PathBuf>,
    as_of: Option<String>,
) -> Result<ExitCode, String> {
    let parsed_rule = match rule {
        Some(ref r) => Some(RuleId::from_str(r)?),
        None => None,
    };

    match (old, new) {
        (None, None) => {
            let Some(rule_id) = parsed_rule else {
                return Err(
                    "explain requires `<old> <new>` lockfile paths or standalone `--rule <LRD-XXX>`"
                        .to_string(),
                );
            };
            let rref = build_rule_reference(rule_id);
            let rendered = match format {
                ExplainFormat::Terminal => render_rule_reference_terminal(&rref),
                ExplainFormat::Json => {
                    serde_json::to_string_pretty(&rref).map_err(|e| e.to_string())?
                }
            };
            println!("{rendered}");
            Ok(ExitCode::SUCCESS)
        }
        (Some(old_path), Some(new_path)) => {
            let old_text = read_input_file(&old_path, MAX_LOCKFILE_INPUT, "a lockfile")?;
            let new_text = read_input_file(&new_path, MAX_LOCKFILE_INPUT, "a lockfile")?;
            let eco = match ecosystem {
                EcosystemArg::Auto => detect_ecosystem(&new_path, &new_text)
                    .or_else(|_| detect_ecosystem(&old_path, &old_text))
                    .map_err(|e| e.to_string())?,
                EcosystemArg::Cargo => Ecosystem::Cargo,
                EcosystemArg::Uv => Ecosystem::Uv,
                EcosystemArg::Poetry => Ecosystem::Poetry,
                EcosystemArg::Pnpm => Ecosystem::Pnpm,
                EcosystemArg::Npm => Ecosystem::Npm,
                EcosystemArg::Go => Ecosystem::GoSum,
            };
            let old_gomod_txt = match old_go_mod {
                Some(p) => Some(read_input_file(&p, MAX_LOCKFILE_INPUT, "a go.mod file")?),
                None => None,
            };
            let new_gomod_txt = match new_go_mod {
                Some(p) => Some(read_input_file(&p, MAX_LOCKFILE_INPUT, "a go.mod file")?),
                None => None,
            };
            let eval_ts = match as_of {
                Some(ref raw) => parse_rfc3339_utc(raw).map_err(|e| e.to_string())?,
                None => now_unix_secs(),
            };
            let opts = AuditOptions::new(new_path.display().to_string(), eval_ts);
            let policy = match policy_path {
                Some(ref p) => {
                    let raw = read_input_file(p, MAX_CONFIG_INPUT, "a policy file")?;
                    Some(PolicyConfig::parse_auto(p, &raw).map_err(|e| e.to_string())?)
                }
                None => None,
            };
            let provider: Box<dyn EvidenceProvider> = match bundle {
                Some(ref bdir) => {
                    Box::new(EvidenceBundleProvider::load_dir(bdir).map_err(|e| e.to_string())?)
                }
                None => Box::new(OfflineProvider),
            };
            let (report, _base_g, head_g, diff) = audit_with_graphs_and_provider(
                eco,
                &old_text,
                &new_text,
                old_gomod_txt.as_deref(),
                new_gomod_txt.as_deref(),
                &opts,
                provider.as_ref(),
                policy.as_ref(),
            )
            .map_err(|e| e.to_string())?;

            let explained = build_explain_report(
                &head_g,
                &diff,
                &report,
                &ExplainOptions {
                    package_filter: package,
                    rule_filter: parsed_rule,
                    max_paths,
                },
            );
            let rendered = match format {
                ExplainFormat::Terminal => render_explain_terminal(&explained),
                ExplainFormat::Json => render_explain_json(&explained)?,
            };
            println!("{rendered}");
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            Err("explain requires both `<old>` and `<new>` lockfile paths when diffing".to_string())
        }
    }
}
