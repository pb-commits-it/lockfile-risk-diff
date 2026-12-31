use crate::error::LrdError;
use crate::json_guard::{validate_no_duplicate_keys, MAX_JSON_DEPTH};
use crate::model::{
    normalize_pep503, Ecosystem, Finding, GraphDiff, PackageNode, PackageSource, RegistryFamily,
    RuleId, Severity,
};
use crate::time_util::{format_rfc3339_utc, parse_rfc3339_utc};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

/// Maximum accepted value for `max_waiver_days` and `expiring_within_days` (10 years).
pub const MAX_WAIVER_DAYS_LIMIT: u64 = 3_650;

/// Valid `DenyRule.source_kind` strings.
const VALID_SOURCE_KINDS: &[&str] = &[
    "tarball_url",
    "git",
    "custom_registry",
    "path",
    "official_registry",
];

/// Repository policy configuration loaded from TOML or JSON (`lockfile-risk-diff.toml` / `.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub freshness_days: Option<u64>,
    pub fanout_threshold: Option<usize>,
    pub fail_on: Option<String>,
    /// Custom registry hosts (or URLs) whose packages are not reported as default source overrides.
    /// Never exempts a package from `[[denylist]]` rules.
    #[serde(default)]
    pub trusted_registries: Vec<String>,
    #[serde(default)]
    pub extra_corpus: Vec<String>,
    /// Additional trusted Go SumDB verifier keys (`name+hash+key`); the official
    /// `sum.golang.org` key is always trusted.
    #[serde(default)]
    pub sumdb_keys: Vec<String>,
    /// Mandatory, unwaivable package/source denylist rules (`LRD-013`).
    #[serde(default)]
    pub denylist: Vec<DenyRule>,
    /// Per-rule enablement and severity overrides keyed by normalized `RuleId`.
    #[serde(default)]
    pub rules: RuleOverridesMap,
    #[serde(default)]
    pub allowlist: Vec<AllowlistEntry>,
    /// Maximum allowed waiver horizon from evaluation time in days (`1..=3650`).
    pub max_waiver_days: Option<u64>,
    /// When true, expired allowlist entries emit a non-suppressible High `LRD-014` finding.
    #[serde(default)]
    pub fail_on_expired_waiver: bool,
    /// Emit warnings for allowlist entries expiring within this many days (`0..=3650`; `0` disables).
    pub expiring_within_days: Option<u64>,
    /// Emit warnings for active allowlist entries that matched zero findings during an audit.
    #[serde(default)]
    pub warn_unused_allowlist: bool,
}

/// Mandatory denylist rule producing a permanently unwaivable `LRD-013` finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyRule {
    pub package: Option<String>,
    pub package_prefix: Option<String>,
    /// Canonical registry family (`cargo`, `pypi`, `npm`, `go`).
    pub ecosystem: Option<String>,
    /// Optional narrower lockfile format (`cargo`, `uv`, `poetry`, `pnpm`, `npm`, `go`).
    pub lockfile_format: Option<String>,
    pub version: Option<String>,
    /// One of `tarball_url`, `git`, `custom_registry`, `path`, `official_registry`.
    pub source_kind: Option<String>,
    pub severity: Option<String>,
    pub reason: String,
}

/// Per-rule override entry inside `[rules."LRD-XXX"]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleOverride {
    pub enabled: Option<bool>,
    pub severity: Option<String>,
    /// Explicit opt-in required to disable or downgrade a Critical rule or runtime Critical finding.
    #[serde(default)]
    pub allow_disable_critical: bool,
}

/// Map of `RuleId -> RuleOverride` that normalizes keys via `RuleId::from_str` and rejects
/// duplicate or case-alias keys (e.g. `"LRD-009"` and `"lrd-009"`) in both TOML and JSON.
#[derive(Debug, Clone, Default)]
pub struct RuleOverridesMap(BTreeMap<RuleId, RuleOverride>);

impl RuleOverridesMap {
    pub fn get(&self, rule_id: &RuleId) -> Option<&RuleOverride> {
        self.0.get(rule_id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&RuleId, &RuleOverride)> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl Serialize for RuleOverridesMap {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k.code(), v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for RuleOverridesMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RuleOverridesVisitor;

        impl<'de> Visitor<'de> for RuleOverridesVisitor {
            type Value = RuleOverridesMap;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map from rule ID (e.g. LRD-009) to rule override settings")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut map = BTreeMap::new();
                while let Some((raw_key, val)) = access.next_entry::<String, RuleOverride>()? {
                    let rule_id = RuleId::from_str(&raw_key).map_err(de::Error::custom)?;
                    if map.contains_key(&rule_id) {
                        return Err(de::Error::custom(format!(
                            "duplicate or case-alias rule override key '{raw_key}' for {}",
                            rule_id.code()
                        )));
                    }
                    map.insert(rule_id, val);
                }
                Ok(RuleOverridesMap(map))
            }
        }

        deserializer.deserialize_map(RuleOverridesVisitor)
    }
}

/// Time-bounded, justified allowlist entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntry {
    pub package: String,
    pub rule: Option<String>,
    pub version: Option<String>,
    /// Optional canonical registry family scope (`cargo`, `pypi`, `npm`, `go`).
    pub ecosystem: Option<String>,
    /// Optional narrower lockfile format scope (`cargo`, `uv`, `poetry`, `pnpm`, `npm`, `go`).
    pub lockfile_format: Option<String>,
    pub reason: String,
    /// Mandatory RFC 3339 UTC expiration timestamp (expired entries stop suppressing and emit a warning).
    pub expires: String,
    /// Explicit opt-in required to suppress `Critical` findings (never applies to `LRD-013`/`LRD-014`).
    #[serde(default)]
    pub allow_critical: bool,
}

/// Standalone audit result for `lockfile-risk-diff policy-check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyCheckReport {
    pub valid: bool,
    pub evaluated_at: String,
    pub denylist_count: usize,
    pub allowlist_count: usize,
    pub rule_override_count: usize,
    pub expired_waivers: Vec<String>,
    pub expiring_soon_waivers: Vec<String>,
    pub over_limit_waivers: Vec<String>,
    pub critical_overrides: Vec<String>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub passed: bool,
    pub strict_passed: bool,
}

impl PolicyConfig {
    pub fn parse_toml(content: &str) -> Result<Self, LrdError> {
        let cfg: Self = toml::from_str(content)
            .map_err(|e| LrdError::Policy(format!("invalid policy TOML: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn parse_json(content: &str) -> Result<Self, LrdError> {
        validate_no_duplicate_keys(content, MAX_JSON_DEPTH)
            .map_err(|e| LrdError::Policy(format!("invalid policy JSON: {e}")))?;
        let cfg: Self = serde_json::from_str(content)
            .map_err(|e| LrdError::Policy(format!("invalid policy JSON: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Detect TOML vs JSON from the file extension (`.json`) or leading `{` and parse fail-closed.
    pub fn parse_auto(path: &Path, content: &str) -> Result<Self, LrdError> {
        let is_json_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if is_json_ext || content.trim_start().starts_with('{') {
            Self::parse_json(content)
        } else {
            Self::parse_toml(content)
        }
    }

    /// Parsed `fail_on` threshold: `Ok(None)` when unset, `Ok(Some(None))` for `"none"`.
    pub fn fail_on_threshold(&self) -> Result<Option<Option<Severity>>, LrdError> {
        match self.fail_on.as_deref() {
            None => Ok(None),
            Some(f) if f.eq_ignore_ascii_case("none") => Ok(Some(None)),
            Some(f) => Severity::from_str(f)
                .map(|s| Some(Some(s)))
                .map_err(LrdError::Policy),
        }
    }

    pub fn validate(&self) -> Result<(), LrdError> {
        if let Some(ref f) = self.fail_on {
            if !f.eq_ignore_ascii_case("none") {
                Severity::from_str(f).map_err(LrdError::Policy)?;
            }
        }
        if let Some(days) = self.max_waiver_days {
            if days == 0 || days > MAX_WAIVER_DAYS_LIMIT {
                return Err(LrdError::Policy(format!(
                    "max_waiver_days must be in 1..={MAX_WAIVER_DAYS_LIMIT} (got {days})"
                )));
            }
        }
        if let Some(days) = self.expiring_within_days {
            if days > MAX_WAIVER_DAYS_LIMIT {
                return Err(LrdError::Policy(format!(
                    "expiring_within_days must be in 0..={MAX_WAIVER_DAYS_LIMIT} (got {days})"
                )));
            }
        }
        for (idx, key) in self.sumdb_keys.iter().enumerate() {
            crate::transparency::parse_c2sp_verifier_key(key)
                .map_err(|e| LrdError::Policy(format!("sumdb_keys[{idx}]: {e}")))?;
        }

        // Validate denylist rules.
        for (idx, rule) in self.denylist.iter().enumerate() {
            if rule.reason.trim().is_empty() {
                return Err(LrdError::Policy(format!(
                    "denylist[{idx}]: 'reason' is required"
                )));
            }
            if let Some(ref p) = rule.package {
                if p.trim().is_empty() {
                    return Err(LrdError::Policy(format!(
                        "denylist[{idx}]: 'package' must not be empty"
                    )));
                }
            }
            if let Some(ref p) = rule.package_prefix {
                if p.trim().is_empty() {
                    return Err(LrdError::Policy(format!(
                        "denylist[{idx}]: 'package_prefix' must not be empty"
                    )));
                }
            }
            let has_selector = rule.package.is_some()
                || rule.package_prefix.is_some()
                || rule.ecosystem.is_some()
                || rule.lockfile_format.is_some()
                || rule.version.is_some()
                || rule.source_kind.is_some();
            if !has_selector {
                return Err(LrdError::Policy(format!(
                    "denylist[{idx}]: at least one selector ('package', 'package_prefix', 'ecosystem', 'lockfile_format', 'version', or 'source_kind') is required"
                )));
            }
            validate_scope(
                &format!("denylist[{idx}]"),
                rule.ecosystem.as_deref(),
                rule.lockfile_format.as_deref(),
            )?;
            if let Some(ref sk) = rule.source_kind {
                let norm = sk.trim().to_ascii_lowercase();
                if !VALID_SOURCE_KINDS.contains(&norm.as_str()) {
                    return Err(LrdError::Policy(format!(
                        "denylist[{idx}]: unknown source_kind '{sk}' (expected one of {})",
                        VALID_SOURCE_KINDS.join(", ")
                    )));
                }
            }
            if let Some(ref sev) = rule.severity {
                Severity::from_str(sev)
                    .map_err(|e| LrdError::Policy(format!("denylist[{idx}]: {e}")))?;
            }
        }

        // Validate per-rule overrides.
        for (&rule_id, ov) in self.rules.iter() {
            let parsed_sev = match ov.severity.as_deref() {
                Some(s) => Some(
                    Severity::from_str(s)
                        .map_err(|e| LrdError::Policy(format!("rules.{}: {e}", rule_id.code())))?,
                ),
                None => None,
            };

            if matches!(rule_id, RuleId::Lrd013 | RuleId::Lrd014) {
                if ov.enabled == Some(false) {
                    return Err(LrdError::Policy(format!(
                        "rules.{}: {} is permanently non-disableable",
                        rule_id.code(),
                        rule_id.code()
                    )));
                }
                if let Some(sev) = parsed_sev {
                    if sev < rule_id.default_severity() {
                        return Err(LrdError::Policy(format!(
                            "rules.{}: {} cannot be downgraded below {}",
                            rule_id.code(),
                            rule_id.code(),
                            rule_id.default_severity()
                        )));
                    }
                }
                continue;
            }

            if rule_id.default_severity() == Severity::Critical {
                if ov.enabled == Some(false) && !ov.allow_disable_critical {
                    return Err(LrdError::Policy(format!(
                        "rules.{}: disabling default-Critical rule requires 'allow_disable_critical = true'",
                        rule_id.code()
                    )));
                }
                if let Some(sev) = parsed_sev {
                    if sev < Severity::Critical && !ov.allow_disable_critical {
                        return Err(LrdError::Policy(format!(
                            "rules.{}: downgrading default-Critical rule to '{}' requires 'allow_disable_critical = true'",
                            rule_id.code(),
                            sev
                        )));
                    }
                }
            }
        }

        // Validate allowlist entries.
        for (idx, entry) in self.allowlist.iter().enumerate() {
            if entry.package.trim().is_empty() {
                return Err(LrdError::Policy(format!(
                    "allowlist[{idx}]: 'package' must not be empty"
                )));
            }
            if entry.reason.trim().is_empty() {
                return Err(LrdError::Policy(format!(
                    "allowlist[{idx}] ('{}'): 'reason' is required",
                    entry.package
                )));
            }
            parse_rfc3339_utc(&entry.expires).map_err(|_| {
                LrdError::Policy(format!(
                    "allowlist[{idx}] ('{}'): invalid RFC 3339 'expires' timestamp '{}'",
                    entry.package, entry.expires
                ))
            })?;
            if let Some(ref r) = entry.rule {
                let parsed = RuleId::from_str(r).map_err(|e| {
                    LrdError::Policy(format!("allowlist[{idx}] ('{}'): {e}", entry.package))
                })?;
                if matches!(parsed, RuleId::Lrd013 | RuleId::Lrd014) {
                    return Err(LrdError::Policy(format!(
                        "allowlist[{idx}] ('{}'): {} findings are unwaivable and cannot appear in allowlist",
                        entry.package,
                        parsed.code()
                    )));
                }
            }
            validate_scope(
                &format!("allowlist[{idx}] ('{}')", entry.package),
                entry.ecosystem.as_deref(),
                entry.lockfile_format.as_deref(),
            )?;
        }
        Ok(())
    }

    /// Evaluate `[[denylist]]` rules over added, updated, and mutated packages in `diff`.
    /// Emitted `LRD-013` findings are permanently `non_suppressible: true`. `trusted_registries`
    /// never exempts a package from matching a denylist rule.
    pub fn evaluate_denylist(
        &self,
        diff: &GraphDiff,
        lockfile_path: &Option<String>,
    ) -> Vec<Finding> {
        if self.denylist.is_empty() {
            return Vec::new();
        }
        let mut findings = Vec::new();

        let mut inspect_node =
            |node: &PackageNode, intro_path: &[String], intro_path_lines: &[Option<usize>]| {
                for rule in &self.denylist {
                    if !deny_rule_matches(rule, node) {
                        continue;
                    }
                    let sev = rule
                        .severity
                        .as_deref()
                        .and_then(|s| Severity::from_str(s).ok())
                        .unwrap_or(Severity::Critical);
                    let weight = synced_weight_for_severity(RuleId::Lrd013.default_weight(), sev);
                    findings.push(Finding {
                        rule_id: RuleId::Lrd013,
                        severity: sev,
                        weight,
                        ecosystem: node.key.ecosystem,
                        package_name: node.key.name.clone(),
                        package_version: node.key.version.clone(),
                        summary: format!(
                            "Policy denylist violation on {}@{}: {}",
                            node.key.name, node.key.version, rule.reason
                        ),
                        evidence: vec![
                            format!("source: {}", node.source.describe()),
                            format!("denylist reason: {}", rule.reason),
                        ],
                        intro_path: intro_path.to_vec(),
                        intro_path_lines: intro_path_lines.to_vec(),
                        line: node.line,
                        lockfile_path: lockfile_path.clone(),
                        suppressed: false,
                        suppression_reason: None,
                        non_suppressible: true,
                    });
                }
            };

        for a in &diff.added {
            inspect_node(&a.node, &a.intro_path, &a.intro_path_lines);
        }
        for u in &diff.updated {
            for nn in &u.new_nodes {
                inspect_node(nn, &u.intro_path, &u.intro_path_lines);
            }
        }
        for m in &diff.mutated_in_place {
            inspect_node(&m.new_node, &m.intro_path, &m.intro_path_lines);
        }

        findings
    }

    /// Apply configured `[rules."LRD-XXX"]` enablement and severity overrides to `findings`.
    ///
    /// - Never disables or downgrades `non_suppressible` findings or `LRD-013`/`LRD-014`.
    /// - Refuses to disable (`enabled = false`) or downgrade any runtime `Severity::Critical`
    ///   finding unless `allow_disable_critical = true` is set for that rule.
    /// - Emits an audit warning whenever any rule uses `allow_disable_critical = true`.
    pub fn apply_rule_overrides(&self, findings: &mut Vec<Finding>, warnings: &mut Vec<String>) {
        if self.rules.is_empty() {
            return;
        }
        for (&rule_id, ov) in self.rules.iter() {
            if ov.allow_disable_critical {
                warnings.push(format!(
                    "policy override on {} has 'allow_disable_critical = true' (enabled={:?}, severity={:?})",
                    rule_id.code(),
                    ov.enabled,
                    ov.severity
                ));
            }
        }

        let mut kept = Vec::with_capacity(findings.len());
        for mut f in findings.drain(..) {
            let Some(ov) = self.rules.get(&f.rule_id) else {
                kept.push(f);
                continue;
            };
            let target_sev = ov
                .severity
                .as_deref()
                .and_then(|s| Severity::from_str(s).ok());
            let protected_governance =
                f.non_suppressible || matches!(f.rule_id, RuleId::Lrd013 | RuleId::Lrd014);

            if protected_governance {
                if let Some(sev) = target_sev {
                    if sev > f.severity {
                        f.severity = sev;
                        f.weight = synced_weight_for_severity(f.weight, sev);
                    }
                }
                kept.push(f);
                continue;
            }

            if ov.enabled == Some(false) {
                if f.severity == Severity::Critical && !ov.allow_disable_critical {
                    warnings.push(format!(
                        "policy override 'enabled = false' on {} did not drop runtime Critical finding on {}@{} because 'allow_disable_critical = true' is not set",
                        f.rule_id.code(),
                        f.package_name,
                        f.package_version
                    ));
                    kept.push(f);
                }
                continue;
            }

            if let Some(sev) = target_sev {
                if f.severity == Severity::Critical
                    && sev < Severity::Critical
                    && !ov.allow_disable_critical
                {
                    warnings.push(format!(
                        "policy override 'severity = \"{sev}\"' on {} did not downgrade runtime Critical finding on {}@{} because 'allow_disable_critical = true' is not set",
                        f.rule_id.code(),
                        f.package_name,
                        f.package_version
                    ));
                } else {
                    f.severity = sev;
                    f.weight = synced_weight_for_severity(f.weight, sev);
                }
            }

            kept.push(f);
        }
        *findings = kept;
    }

    /// Apply active allowlist entries to `findings` relative to `evaluated_at_unix`.
    /// Expired entries and entries exceeding `max_waiver_days` do not suppress and append warnings;
    /// `Critical` findings require `allow_critical = true`; `non_suppressible` / `LRD-013` /
    /// `LRD-014` findings are never suppressed.
    pub fn apply_allowlists(
        &self,
        findings: &mut [Finding],
        evaluated_at_unix: i64,
        warnings: &mut Vec<String>,
    ) {
        let _ = self.apply_allowlists_inner(
            findings,
            None,
            Ecosystem::Cargo,
            evaluated_at_unix,
            warnings,
        );
    }

    /// Full strict allowlist evaluation: applies valid waivers while appending non-suppressible
    /// `LRD-014` governance findings for expired waivers (when `fail_on_expired_waiver = true`)
    /// and waivers exceeding `max_waiver_days`.
    pub fn apply_allowlists_strict(
        &self,
        findings: &mut Vec<Finding>,
        lockfile_path: &Option<String>,
        ecosystem: Ecosystem,
        evaluated_at_unix: i64,
        warnings: &mut Vec<String>,
    ) {
        let gov = self.apply_allowlists_inner(
            findings.as_mut_slice(),
            lockfile_path.as_ref(),
            ecosystem,
            evaluated_at_unix,
            warnings,
        );
        findings.extend(gov);
    }

    fn apply_allowlists_inner(
        &self,
        findings: &mut [Finding],
        lockfile_path: Option<&String>,
        ecosystem: Ecosystem,
        evaluated_at_unix: i64,
        warnings: &mut Vec<String>,
    ) -> Vec<Finding> {
        let mut active: Vec<(&AllowlistEntry, Option<RuleId>, bool)> = Vec::new();
        let mut gov_findings: Vec<Finding> = Vec::new();

        let lrd014_sev = self
            .rules
            .get(&RuleId::Lrd014)
            .and_then(|ov| ov.severity.as_deref())
            .and_then(|s| Severity::from_str(s).ok())
            .map(|s| s.max(RuleId::Lrd014.default_severity()))
            .unwrap_or_else(|| RuleId::Lrd014.default_severity());
        let lrd014_weight = synced_weight_for_severity(RuleId::Lrd014.default_weight(), lrd014_sev);

        let max_horizon = self
            .max_waiver_days
            .map(|days| checked_horizon_unix(evaluated_at_unix, days));
        let soon_horizon = self
            .expiring_within_days
            .filter(|&days| days > 0)
            .map(|days| checked_horizon_unix(evaluated_at_unix, days));

        for entry in &self.allowlist {
            let exp_ts = match parse_rfc3339_utc(&entry.expires) {
                Ok(t) => t,
                Err(_) => continue,
            };
            // An entry expiring exactly at the evaluation instant is already expired.
            if exp_ts <= evaluated_at_unix {
                let msg = format!(
                    "allowlist entry for '{}' (rule {}) expired at {} and was not applied",
                    entry.package,
                    entry.rule.as_deref().unwrap_or("*"),
                    entry.expires
                );
                warnings.push(msg.clone());
                if self.fail_on_expired_waiver {
                    gov_findings.push(Finding {
                        rule_id: RuleId::Lrd014,
                        severity: lrd014_sev,
                        weight: lrd014_weight,
                        ecosystem,
                        package_name: entry.package.clone(),
                        package_version: entry.version.clone().unwrap_or_else(|| "*".to_string()),
                        summary: format!(
                            "Expired policy allowlist waiver for '{}' (expired {})",
                            entry.package, entry.expires
                        ),
                        evidence: vec![
                            msg,
                            format!("evaluated_at: {}", format_rfc3339_utc(evaluated_at_unix)),
                        ],
                        intro_path: Vec::new(),
                        intro_path_lines: Vec::new(),
                        line: None,
                        lockfile_path: lockfile_path.cloned(),
                        suppressed: false,
                        suppression_reason: None,
                        non_suppressible: true,
                    });
                }
                continue;
            }

            if let (Some(limit_days), Some(horizon_opt)) = (self.max_waiver_days, max_horizon) {
                let over_limit = match horizon_opt {
                    Some(horizon) => exp_ts > horizon,
                    None => true,
                };
                if over_limit {
                    let msg = format!(
                        "allowlist entry for '{}' expires at {}, exceeding max_waiver_days={limit_days} from {}",
                        entry.package,
                        entry.expires,
                        format_rfc3339_utc(evaluated_at_unix)
                    );
                    warnings.push(msg.clone());
                    gov_findings.push(Finding {
                        rule_id: RuleId::Lrd014,
                        severity: lrd014_sev,
                        weight: lrd014_weight,
                        ecosystem,
                        package_name: entry.package.clone(),
                        package_version: entry.version.clone().unwrap_or_else(|| "*".to_string()),
                        summary: format!(
                            "Policy allowlist waiver for '{}' exceeds max_waiver_days ({limit_days}d)",
                            entry.package
                        ),
                        evidence: vec![msg],
                        intro_path: Vec::new(),
                        intro_path_lines: Vec::new(),
                        line: None,
                        lockfile_path: lockfile_path.cloned(),
                        suppressed: false,
                        suppression_reason: None,
                        non_suppressible: true,
                    });
                    continue;
                }
            }

            if let (Some(days), Some(Some(horizon))) = (self.expiring_within_days, soon_horizon) {
                if exp_ts <= horizon {
                    warnings.push(format!(
                        "allowlist entry for '{}' (rule {}) expires at {} (within {days} day(s))",
                        entry.package,
                        entry.rule.as_deref().unwrap_or("*"),
                        entry.expires
                    ));
                }
            }

            let rule_id = entry.rule.as_deref().and_then(|r| RuleId::from_str(r).ok());
            if matches!(rule_id, Some(RuleId::Lrd013 | RuleId::Lrd014)) {
                continue;
            }
            active.push((entry, rule_id, false));
        }

        for f in findings.iter_mut() {
            if f.non_suppressible || matches!(f.rule_id, RuleId::Lrd013 | RuleId::Lrd014) {
                continue;
            }
            for (entry, rule_filter, matched) in &mut active {
                if !scope_matches(
                    f.ecosystem,
                    entry.ecosystem.as_deref(),
                    entry.lockfile_format.as_deref(),
                ) {
                    continue;
                }
                if !package_names_match(f.ecosystem, &entry.package, &f.package_name) {
                    continue;
                }
                if let Some(rf) = *rule_filter {
                    if rf != f.rule_id {
                        continue;
                    }
                }
                if let Some(ref vf) = entry.version {
                    if vf != &f.package_version {
                        continue;
                    }
                }
                if f.severity == Severity::Critical && !entry.allow_critical {
                    warnings.push(format!(
                        "allowlist entry for '{}' matched Critical finding {} but 'allow_critical = true' is not set",
                        entry.package,
                        f.rule_id.code()
                    ));
                    continue;
                }
                *matched = true;
                f.suppressed = true;
                f.suppression_reason = Some(format!(
                    "allowlisted until {}: {}",
                    entry.expires, entry.reason
                ));
                break;
            }
        }

        if self.warn_unused_allowlist {
            for (entry, _, matched) in active {
                if !matched {
                    warnings.push(format!(
                        "unused allowlist entry for '{}' (rule {}, expires {}) matched zero findings",
                        entry.package,
                        entry.rule.as_deref().unwrap_or("*"),
                        entry.expires
                    ));
                }
            }
        }

        gov_findings
    }

    /// Audit a validated `PolicyConfig` standalone at `evaluated_at_unix`.
    pub fn check_policy(&self, evaluated_at_unix: i64) -> PolicyCheckReport {
        let mut expired_waivers = Vec::new();
        let mut expiring_soon_waivers = Vec::new();
        let mut over_limit_waivers = Vec::new();
        let mut critical_overrides = Vec::new();
        let mut warnings = Vec::new();
        let mut errors = Vec::new();

        for (&rule_id, ov) in self.rules.iter() {
            if ov.allow_disable_critical {
                let desc = format!(
                    "{}: allow_disable_critical=true (enabled={:?}, severity={:?})",
                    rule_id.code(),
                    ov.enabled,
                    ov.severity
                );
                critical_overrides.push(desc.clone());
                warnings.push(format!("critical rule override active: {desc}"));
            }
        }

        let max_horizon = self
            .max_waiver_days
            .map(|days| checked_horizon_unix(evaluated_at_unix, days));
        let soon_horizon = self
            .expiring_within_days
            .filter(|&days| days > 0)
            .map(|days| checked_horizon_unix(evaluated_at_unix, days));

        for entry in &self.allowlist {
            let Ok(exp_ts) = parse_rfc3339_utc(&entry.expires) else {
                errors.push(format!(
                    "allowlist entry '{}' has invalid RFC 3339 expires '{}'",
                    entry.package, entry.expires
                ));
                continue;
            };
            let label = format!(
                "{} (rule={}, expires={})",
                entry.package,
                entry.rule.as_deref().unwrap_or("*"),
                entry.expires
            );
            if exp_ts <= evaluated_at_unix {
                expired_waivers.push(label.clone());
                if self.fail_on_expired_waiver {
                    errors.push(format!("expired waiver: {label}"));
                } else {
                    warnings.push(format!("expired waiver: {label}"));
                }
                continue;
            }
            if let (Some(limit_days), Some(horizon_opt)) = (self.max_waiver_days, max_horizon) {
                let over_limit = match horizon_opt {
                    Some(h) => exp_ts > h,
                    None => true,
                };
                if over_limit {
                    over_limit_waivers.push(label.clone());
                    errors.push(format!(
                        "waiver exceeds max_waiver_days={limit_days}: {label}"
                    ));
                    continue;
                }
            }
            if let (Some(days), Some(Some(horizon))) = (self.expiring_within_days, soon_horizon) {
                if exp_ts <= horizon {
                    expiring_soon_waivers.push(label.clone());
                    warnings.push(format!("waiver expires within {days}d: {label}"));
                }
            }
        }

        let passed = errors.is_empty();
        let strict_passed = passed
            && warnings.is_empty()
            && expired_waivers.is_empty()
            && expiring_soon_waivers.is_empty()
            && over_limit_waivers.is_empty()
            && critical_overrides.is_empty();

        PolicyCheckReport {
            valid: true,
            evaluated_at: format_rfc3339_utc(evaluated_at_unix),
            denylist_count: self.denylist.len(),
            allowlist_count: self.allowlist.len(),
            rule_override_count: self.rules.len(),
            expired_waivers,
            expiring_soon_waivers,
            over_limit_waivers,
            critical_overrides,
            warnings,
            errors,
            passed,
            strict_passed,
        }
    }
}

fn checked_horizon_unix(evaluated_at_unix: i64, days: u64) -> Option<i64> {
    i64::try_from(days)
        .ok()
        .and_then(|d| d.checked_mul(86_400))
        .and_then(|secs| evaluated_at_unix.checked_add(secs))
}

fn synced_weight_for_severity(current_weight: u8, severity: Severity) -> u8 {
    match severity {
        Severity::Critical => current_weight.max(45),
        Severity::High => current_weight.max(30),
        Severity::Medium => current_weight.clamp(15, 25),
        Severity::Low => current_weight.clamp(5, 10),
        Severity::Info => 0,
    }
}

fn validate_scope(
    context: &str,
    ecosystem: Option<&str>,
    lockfile_format: Option<&str>,
) -> Result<(), LrdError> {
    let fam = match ecosystem {
        Some(raw) => Some(
            RegistryFamily::from_str(raw)
                .map_err(|e| LrdError::Policy(format!("{context}: {e}")))?,
        ),
        None => None,
    };
    let fmt = match lockfile_format {
        Some(raw) => Some(
            Ecosystem::from_str(raw).map_err(|e| LrdError::Policy(format!("{context}: {e}")))?,
        ),
        None => None,
    };
    if let (Some(f), Some(e)) = (fam, fmt) {
        if e.registry_family() != f {
            return Err(LrdError::Policy(format!(
                "{context}: contradictory scope ecosystem='{f}' and lockfile_format='{}' (belongs to '{}')",
                e.as_str(),
                e.registry_family()
            )));
        }
    }
    Ok(())
}

fn scope_matches(
    node_eco: Ecosystem,
    ecosystem: Option<&str>,
    lockfile_format: Option<&str>,
) -> bool {
    if let Some(raw_fam) = ecosystem {
        let Ok(fam) = RegistryFamily::from_str(raw_fam) else {
            return false;
        };
        if node_eco.registry_family() != fam {
            return false;
        }
    }
    if let Some(raw_fmt) = lockfile_format {
        let Ok(fmt) = Ecosystem::from_str(raw_fmt) else {
            return false;
        };
        if node_eco != fmt {
            return false;
        }
    }
    true
}

fn source_kind_str(source: &PackageSource) -> Option<&'static str> {
    match source {
        PackageSource::TarballUrl { .. } => Some("tarball_url"),
        PackageSource::Git { .. } => Some("git"),
        PackageSource::CustomRegistry { .. } => Some("custom_registry"),
        PackageSource::Path { .. } => Some("path"),
        PackageSource::OfficialRegistry { .. } => Some("official_registry"),
        PackageSource::Workspace => None,
    }
}

fn deny_rule_matches(rule: &DenyRule, node: &PackageNode) -> bool {
    if !scope_matches(
        node.key.ecosystem,
        rule.ecosystem.as_deref(),
        rule.lockfile_format.as_deref(),
    ) {
        return false;
    }
    if let Some(ref pkg) = rule.package {
        if !package_names_match(node.key.ecosystem, pkg, &node.key.name) {
            return false;
        }
    }
    if let Some(ref pref) = rule.package_prefix {
        if !package_name_has_prefix(node.key.ecosystem, pref, &node.key.name) {
            return false;
        }
    }
    if let Some(ref ver) = rule.version {
        if ver.trim() != node.key.version {
            return false;
        }
    }
    if let Some(ref sk) = rule.source_kind {
        let want = sk.trim().to_ascii_lowercase();
        if source_kind_str(&node.source) != Some(want.as_str()) {
            return false;
        }
    }
    true
}

/// Compare an allowlist/denylist package name with a finding's package name using the identity rules
/// of the finding's registry family, so a waiver never covers a different package:
///
/// - **PyPI (`uv` / `poetry`):** PEP 503 normalisation (case-insensitive, runs of `-`, `_`, `.` equal).
/// - **Go:** exact, case-sensitive module paths.
/// - **npm (`pnpm` / `npm`):** exact, case-sensitive names.
/// - **Cargo:** exact, as recorded in `Cargo.lock`.
fn package_names_match(ecosystem: Ecosystem, entry: &str, finding: &str) -> bool {
    let entry = entry.trim();
    match ecosystem.registry_family() {
        RegistryFamily::Pypi => normalize_pep503(entry) == normalize_pep503(finding),
        RegistryFamily::Go | RegistryFamily::Npm | RegistryFamily::Cargo => entry == finding,
    }
}

fn package_name_has_prefix(ecosystem: Ecosystem, prefix: &str, finding: &str) -> bool {
    let prefix = prefix.trim();
    match ecosystem.registry_family() {
        RegistryFamily::Pypi => normalize_pep503(finding).starts_with(&normalize_pep503(prefix)),
        RegistryFamily::Go | RegistryFamily::Npm | RegistryFamily::Cargo => {
            finding.starts_with(prefix)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::diff_graphs;
    use crate::parsers::parse_lockfile;

    const EVAL_TS: i64 = 1_798_632_000; // 2026-12-30T12:00:00Z

    #[test]
    fn validates_and_rejects_missing_reason_or_bad_expiry() {
        let bad = r#"
[[allowlist]]
package = "foo"
reason = ""
expires = "2027-01-01T00:00:00Z"
"#;
        assert!(PolicyConfig::parse_toml(bad).is_err());

        let bad_exp = r#"
[[allowlist]]
package = "foo"
reason = "ok"
expires = "next-tuesday"
"#;
        assert!(PolicyConfig::parse_toml(bad_exp).is_err());
    }

    fn finding(eco: Ecosystem, name: &str, sev: Severity) -> Finding {
        finding_with_rule(eco, RuleId::Lrd005, name, sev)
    }

    fn finding_with_rule(eco: Ecosystem, rule_id: RuleId, name: &str, sev: Severity) -> Finding {
        Finding {
            rule_id,
            severity: sev,
            weight: rule_id.default_weight(),
            ecosystem: eco,
            package_name: name.to_string(),
            package_version: "1.0.0".to_string(),
            summary: "s".to_string(),
            evidence: Vec::new(),
            intro_path: Vec::new(),
            intro_path_lines: Vec::new(),
            line: None,
            lockfile_path: None,
            suppressed: false,
            suppression_reason: None,
            non_suppressible: false,
        }
    }

    #[test]
    fn policy_rejects_unknown_fields() {
        let typo_in_entry = r#"
[[allowlist]]
package = "foo"
rules = "LRD-008"
reason = "typo must not become a wildcard"
expires = "2027-01-01T00:00:00Z"
"#;
        let err = PolicyConfig::parse_toml(typo_in_entry).expect_err("unknown allowlist key");
        assert!(err.to_string().contains("unknown field"), "{err}");

        let typo_top = "fail_onn = \"low\"\n";
        assert!(PolicyConfig::parse_toml(typo_top).is_err());
    }

    #[test]
    fn allowlist_matches_pep503_normalized_uv_names() {
        let cfg = PolicyConfig::parse_toml(
            r#"
[[allowlist]]
package = "Foo_Bar.baz"
reason = "vetted"
expires = "2027-01-01T00:00:00Z"
"#,
        )
        .unwrap();
        let mut fs = vec![finding(Ecosystem::Uv, "foo-bar-baz", Severity::Medium)];
        let mut w = Vec::new();
        cfg.apply_allowlists(&mut fs, 1_798_000_000, &mut w);
        assert!(fs[0].suppressed, "PEP 503 equivalent names must match");
    }

    fn waiver(package: &str) -> PolicyConfig {
        PolicyConfig::parse_toml(&format!(
            "[[allowlist]]\npackage = \"{package}\"\nreason = \"vetted\"\nexpires = \"2027-01-01T00:00:00Z\"\n"
        ))
        .unwrap()
    }

    fn suppresses(cfg: &PolicyConfig, eco: Ecosystem, name: &str) -> bool {
        let mut fs = vec![finding(eco, name, Severity::Medium)];
        cfg.apply_allowlists(&mut fs, 1_798_000_000, &mut Vec::new());
        fs[0].suppressed
    }

    #[test]
    fn go_waiver_does_not_match_a_module_path_differing_in_case() {
        use Ecosystem::GoSum;
        let cfg = waiver("example.com/Example/Tool");
        assert!(suppresses(&cfg, GoSum, "example.com/Example/Tool"));
        assert!(
            !suppresses(&cfg, GoSum, "example.com/example/tool"),
            "Go module paths are case-sensitive: a different-case path is a different module"
        );
        assert!(!suppresses(
            &waiver("example.com/example/tool"),
            GoSum,
            "example.com/Example/Tool"
        ));
    }

    #[test]
    fn allowlist_identity_is_ecosystem_specific() {
        use Ecosystem::{Cargo, Npm, Pnpm, Poetry, Uv};
        // npm: names are case-sensitive in the registry.
        assert!(suppresses(&waiver("@scope/pkg"), Pnpm, "@scope/pkg"));
        assert!(suppresses(&waiver("@scope/pkg"), Npm, "@scope/pkg"));
        assert!(!suppresses(&waiver("jsonstream"), Pnpm, "JSONStream"));
        // Cargo: exact.
        assert!(suppresses(&waiver("serde_json"), Cargo, "serde_json"));
        assert!(!suppresses(&waiver("Serde_Json"), Cargo, "serde_json"));
        // PyPI (`uv` and `poetry`): PEP 503 normalisation.
        assert!(suppresses(
            &waiver("Typing_Extensions"),
            Uv,
            "typing-extensions"
        ));
        assert!(suppresses(
            &waiver("Typing_Extensions"),
            Poetry,
            "typing-extensions"
        ));
        assert!(!suppresses(
            &waiver("typing-extension"),
            Uv,
            "typing-extensions"
        ));
    }

    #[test]
    fn allowlist_expiring_exactly_now_is_expired() {
        let cfg = PolicyConfig::parse_toml(
            r#"
[[allowlist]]
package = "foo"
reason = "vetted"
expires = "2026-12-23T12:00:00Z"
"#,
        )
        .unwrap();
        let now = parse_rfc3339_utc("2026-12-23T12:00:00Z").unwrap();
        let mut fs = vec![finding(Ecosystem::Pnpm, "foo", Severity::Medium)];
        let mut w = Vec::new();
        cfg.apply_allowlists(&mut fs, now, &mut w);
        assert!(
            !fs[0].suppressed,
            "entry expiring at exactly now is expired"
        );
        assert!(w.iter().any(|x| x.contains("expired")));
    }

    #[test]
    fn json_and_toml_policy_parity_and_duplicate_alias_key_rejection() {
        let toml_cfg = PolicyConfig::parse_toml(
            r#"
fail_on = "high"
max_waiver_days = 90
fail_on_expired_waiver = true
expiring_within_days = 14
warn_unused_allowlist = true

[[denylist]]
package = "evil-pkg"
ecosystem = "npm"
reason = "banned package"

[rules."LRD-009"]
severity = "high"
"#,
        )
        .unwrap();

        let json_cfg = PolicyConfig::parse_json(
            r#"{
  "fail_on": "high",
  "max_waiver_days": 90,
  "fail_on_expired_waiver": true,
  "expiring_within_days": 14,
  "warn_unused_allowlist": true,
  "denylist": [
    {
      "package": "evil-pkg",
      "ecosystem": "npm",
      "reason": "banned package"
    }
  ],
  "rules": {
    "LRD-009": { "severity": "high" }
  }
}"#,
        )
        .unwrap();
        assert_eq!(toml_cfg.denylist.len(), json_cfg.denylist.len());
        assert_eq!(toml_cfg.rules.len(), json_cfg.rules.len());

        // Duplicate JSON keys (plain and unicode-escaped) must be rejected fail-closed.
        let dup_json = r#"{
  "rules": {
    "LRD-009": { "enabled": false },
    "LRD-009": { "enabled": true }
  }
}"#;
        assert!(PolicyConfig::parse_json(dup_json).is_err());

        let esc_dup_json = r#"{
  "rules": {
    "LRD-009": { "enabled": false },
    "\u004cRD-009": { "enabled": true }
  }
}"#;
        assert!(PolicyConfig::parse_json(esc_dup_json).is_err());

        // Case-alias rule keys must be rejected in BOTH JSON and TOML.
        let alias_json = r#"{
  "rules": {
    "LRD-009": { "enabled": false },
    "lrd-009": { "enabled": true }
  }
}"#;
        assert!(PolicyConfig::parse_json(alias_json).is_err());

        let alias_toml = r#"
[rules."LRD-009"]
enabled = false

[rules."lrd-009"]
enabled = true
"#;
        assert!(PolicyConfig::parse_toml(alias_toml).is_err());
    }

    #[test]
    fn deny_and_governance_are_unwaivable_and_non_downgradable() {
        // Explicit LRD-013 or LRD-014 allowlist entries are rejected during validation.
        for rule in ["LRD-013", "lrd-014"] {
            let pol = format!(
                "[[allowlist]]\npackage = \"foo\"\nrule = \"{rule}\"\nreason = \"try\"\nexpires = \"2027-01-15T00:00:00Z\"\nallow_critical = true\n"
            );
            assert!(
                PolicyConfig::parse_toml(&pol).is_err(),
                "{rule} must be rejected in allowlist"
            );
        }

        // Disabling or downgrading LRD-013 / LRD-014 is rejected even with allow_disable_critical=true.
        for bad in [
            "[rules.\"LRD-013\"]\nenabled = false\nallow_disable_critical = true\n",
            "[rules.\"LRD-013\"]\nseverity = \"high\"\nallow_disable_critical = true\n",
            "[rules.\"LRD-014\"]\nenabled = false\nallow_disable_critical = true\n",
            "[rules.\"LRD-014\"]\nseverity = \"medium\"\nallow_disable_critical = true\n",
        ] {
            assert!(PolicyConfig::parse_toml(bad).is_err(), "must reject: {bad}");
        }

        // Escalating LRD-014 from High to Critical IS allowed.
        assert!(PolicyConfig::parse_toml("[rules.\"LRD-014\"]\nseverity = \"critical\"\n").is_ok());

        // Wildcard allowlist with allow_critical=true still cannot suppress LRD-013 or LRD-014.
        let pol = PolicyConfig::parse_toml(
            r#"
[[allowlist]]
package = "evil-pkg"
reason = "wildcard attempt"
expires = "2027-01-15T00:00:00Z"
allow_critical = true
"#,
        )
        .unwrap();
        let mut fs = vec![
            Finding {
                non_suppressible: true,
                ..finding_with_rule(
                    Ecosystem::Npm,
                    RuleId::Lrd013,
                    "evil-pkg",
                    Severity::Critical,
                )
            },
            Finding {
                non_suppressible: true,
                ..finding_with_rule(Ecosystem::Npm, RuleId::Lrd014, "evil-pkg", Severity::High)
            },
        ];
        pol.apply_allowlists(&mut fs, EVAL_TS, &mut Vec::new());
        assert!(!fs[0].suppressed, "LRD-013 must never be suppressed");
        assert!(!fs[1].suppressed, "LRD-014 must never be suppressed");
    }

    #[test]
    fn critical_disable_and_downgrade_guards_cover_default_and_runtime_critical_findings() {
        for rule in ["LRD-001", "LRD-002", "LRD-004"] {
            let disable = format!("[rules.\"{rule}\"]\nenabled = false\n");
            let downgrade = format!("[rules.\"{rule}\"]\nseverity = \"high\"\n");
            assert!(PolicyConfig::parse_toml(&disable).is_err());
            assert!(PolicyConfig::parse_toml(&downgrade).is_err());

            let allowed =
                format!("[rules.\"{rule}\"]\nenabled = false\nallow_disable_critical = true\n");
            let cfg = PolicyConfig::parse_toml(&allowed).unwrap();
            let report = cfg.check_policy(EVAL_TS);
            assert_eq!(report.critical_overrides.len(), 1);
            assert!(!report.strict_passed);
        }

        // Runtime guard: disabling or downgrading LRD-003 (default High) without
        // allow_disable_critical must NOT drop or downgrade a runtime Critical LRD-003 finding.
        let disable_003 =
            PolicyConfig::parse_toml("[rules.\"LRD-003\"]\nenabled = false\n").unwrap();
        let mut fs = vec![
            finding_with_rule(
                Ecosystem::Npm,
                RuleId::Lrd003,
                "payload-pkg",
                Severity::Critical,
            ),
            finding_with_rule(Ecosystem::Npm, RuleId::Lrd003, "hook-pkg", Severity::High),
        ];
        let mut warnings = Vec::new();
        disable_003.apply_rule_overrides(&mut fs, &mut warnings);
        assert_eq!(fs.len(), 1, "only the High finding may be dropped");
        assert_eq!(fs[0].package_name, "payload-pkg");
        assert_eq!(fs[0].severity, Severity::Critical);
        assert!(warnings.iter().any(|w| w.contains("runtime Critical")));

        let downgrade_003 =
            PolicyConfig::parse_toml("[rules.\"LRD-003\"]\nseverity = \"medium\"\n").unwrap();
        let mut fs2 = vec![finding_with_rule(
            Ecosystem::Npm,
            RuleId::Lrd003,
            "payload-pkg",
            Severity::Critical,
        )];
        let mut warnings2 = Vec::new();
        downgrade_003.apply_rule_overrides(&mut fs2, &mut warnings2);
        assert_eq!(fs2[0].severity, Severity::Critical);
        assert!(warnings2.iter().any(|w| w.contains("did not downgrade")));
    }

    #[test]
    fn trusted_registries_never_exempt_denylist_and_scope_validation_rejects_contradictions() {
        let pol = PolicyConfig::parse_toml(
            r#"
trusted_registries = ["cargo.internal.example"]

[[denylist]]
source_kind = "custom_registry"
reason = "custom registries forbidden for this repo"
"#,
        )
        .unwrap();

        let base = parse_lockfile(
            Ecosystem::Cargo,
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
            None,
        )
        .unwrap();
        let head = parse_lockfile(
            Ecosystem::Cargo,
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"corp-lib\"]\n\n[[package]]\nname = \"corp-lib\"\nversion = \"1.0.0\"\nsource = \"sparse+https://cargo.internal.example/index/\"\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
            None,
        )
        .unwrap();
        let diff = diff_graphs(&base, &head);
        let denied = pol.evaluate_denylist(&diff, &Some("Cargo.lock".to_string()));
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].rule_id, RuleId::Lrd013);
        assert!(denied[0].non_suppressible);

        // Contradictory ecosystem + lockfile_format must fail validation.
        let contradictory = r#"
[[denylist]]
package = "foo"
ecosystem = "npm"
lockfile_format = "poetry"
reason = "contradictory"
"#;
        assert!(PolicyConfig::parse_toml(contradictory).is_err());

        // Valid narrower lockfile_format within matching ecosystem succeeds.
        let narrow = r#"
[[denylist]]
package = "foo"
ecosystem = "pypi"
lockfile_format = "poetry"
reason = "narrow scope"
"#;
        assert!(PolicyConfig::parse_toml(narrow).is_ok());
    }

    #[test]
    fn waiver_day_bounds_and_governance_lrd014_checked_arithmetic() {
        assert!(PolicyConfig::parse_toml("max_waiver_days = 0\n").is_err());
        assert!(PolicyConfig::parse_toml("max_waiver_days = 3651\n").is_err());
        assert!(PolicyConfig::parse_toml("max_waiver_days = 3650\n").is_ok());
        assert!(PolicyConfig::parse_toml("expiring_within_days = 0\n").is_ok());
        assert!(PolicyConfig::parse_toml("expiring_within_days = 3650\n").is_ok());
        assert!(PolicyConfig::parse_toml("expiring_within_days = 3651\n").is_err());

        // Waiver beyond max_waiver_days emits non-suppressible High LRD-014.
        let pol = PolicyConfig::parse_toml(
            r#"
max_waiver_days = 30
fail_on_expired_waiver = true
expiring_within_days = 0

[[allowlist]]
package = "too-long"
reason = "far future"
expires = "2027-06-01T00:00:00Z"

[[allowlist]]
package = "already-expired"
reason = "old"
expires = "2026-12-01T00:00:00Z"
"#,
        )
        .unwrap();

        let mut fs = vec![finding(Ecosystem::Cargo, "too-long", Severity::Medium)];
        let mut warnings = Vec::new();
        pol.apply_allowlists_strict(
            &mut fs,
            &Some("Cargo.lock".to_string()),
            Ecosystem::Cargo,
            EVAL_TS,
            &mut warnings,
        );
        assert!(!fs[0].suppressed, "over-limit waiver must not suppress");
        let lrd14: Vec<&Finding> = fs.iter().filter(|f| f.rule_id == RuleId::Lrd014).collect();
        assert_eq!(lrd14.len(), 2, "{lrd14:#?}");
        assert!(lrd14
            .iter()
            .all(|f| f.non_suppressible && f.severity == Severity::High));

        let check = pol.check_policy(EVAL_TS);
        assert!(!check.passed);
        assert_eq!(check.over_limit_waivers.len(), 1);
        assert_eq!(check.expired_waivers.len(), 1);
    }
}
