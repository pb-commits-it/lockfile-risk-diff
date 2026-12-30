use crate::error::LrdError;
use crate::model::{normalize_pep503, Ecosystem, Finding, RegistryFamily, RuleId, Severity};
use crate::time_util::parse_rfc3339_utc;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// Repository policy configuration loaded from `lockfile-risk-diff.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub freshness_days: Option<u64>,
    pub fanout_threshold: Option<usize>,
    pub fail_on: Option<String>,
    /// Custom registry hosts (or URLs) whose packages are not reported as source overrides.
    #[serde(default)]
    pub trusted_registries: Vec<String>,
    #[serde(default)]
    pub extra_corpus: Vec<String>,
    /// Additional trusted Go SumDB verifier keys (`name+hash+key`); the official
    /// `sum.golang.org` key is always trusted.
    #[serde(default)]
    pub sumdb_keys: Vec<String>,
    #[serde(default)]
    pub allowlist: Vec<AllowlistEntry>,
}

/// Time-bounded, justified allowlist entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntry {
    pub package: String,
    pub rule: Option<String>,
    pub version: Option<String>,
    pub reason: String,
    /// Mandatory RFC 3339 UTC expiration timestamp (expired entries stop suppressing and emit a warning).
    pub expires: String,
    /// Explicit opt-in required to suppress `Critical` findings.
    #[serde(default)]
    pub allow_critical: bool,
}

impl PolicyConfig {
    pub fn parse_toml(content: &str) -> Result<Self, LrdError> {
        let cfg: Self = toml::from_str(content)
            .map_err(|e| LrdError::Policy(format!("invalid policy TOML: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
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
        for (idx, key) in self.sumdb_keys.iter().enumerate() {
            crate::transparency::parse_c2sp_verifier_key(key)
                .map_err(|e| LrdError::Policy(format!("sumdb_keys[{idx}]: {e}")))?;
        }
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
                RuleId::from_str(r).map_err(|e| {
                    LrdError::Policy(format!("allowlist[{idx}] ('{}'): {e}", entry.package))
                })?;
            }
        }
        Ok(())
    }

    /// Apply active allowlist entries to `findings` relative to `evaluated_at_unix`.
    /// Expired entries do not suppress and append warnings; `Critical` findings require `allow_critical = true`.
    pub fn apply_allowlists(
        &self,
        findings: &mut [Finding],
        evaluated_at_unix: i64,
        warnings: &mut Vec<String>,
    ) {
        let mut active: Vec<(&AllowlistEntry, Option<RuleId>)> = Vec::new();
        for entry in &self.allowlist {
            let exp_ts = match parse_rfc3339_utc(&entry.expires) {
                Ok(t) => t,
                Err(_) => continue,
            };
            // An entry expiring exactly at the evaluation instant is already expired.
            if exp_ts <= evaluated_at_unix {
                warnings.push(format!(
                    "allowlist entry for '{}' (rule {}) expired at {} and was not applied",
                    entry.package,
                    entry.rule.as_deref().unwrap_or("*"),
                    entry.expires
                ));
                continue;
            }
            let rule_id = entry.rule.as_deref().and_then(|r| RuleId::from_str(r).ok());
            active.push((entry, rule_id));
        }

        for f in findings.iter_mut() {
            for &(entry, rule_filter) in &active {
                if !package_names_match(f.ecosystem, &entry.package, &f.package_name) {
                    continue;
                }
                if let Some(rf) = rule_filter {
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
                f.suppressed = true;
                f.suppression_reason = Some(format!(
                    "allowlisted until {}: {}",
                    entry.expires, entry.reason
                ));
                break;
            }
        }
    }
}

/// Compare an allowlist package name with a finding's package name using the identity rules
/// of the finding's ecosystem, so a waiver never covers a different package:
///
/// - **uv (Python):** PEP 503 normalisation (case-insensitive, runs of `-`, `_`, `.` equal),
///   which is how PyPI identifies projects.
/// - **Go:** exact, case-sensitive module paths (`example.com/A/x` and `example.com/a/x` are
///   distinct modules; the module cache escapes upper case precisely to keep them apart).
/// - **pnpm (npm):** exact. npm names are case-sensitive in the registry and legacy
///   mixed-case packages coexist with lower-case look-alikes.
/// - **Cargo:** exact, as recorded in `Cargo.lock`; Cargo resolves dependency names
///   case-sensitively.
fn package_names_match(ecosystem: Ecosystem, entry: &str, finding: &str) -> bool {
    let entry = entry.trim();
    match ecosystem.registry_family() {
        RegistryFamily::Pypi => normalize_pep503(entry) == normalize_pep503(finding),
        RegistryFamily::Go | RegistryFamily::Npm | RegistryFamily::Cargo => entry == finding,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn finding(eco: crate::model::Ecosystem, name: &str, sev: Severity) -> Finding {
        Finding {
            rule_id: RuleId::Lrd005,
            severity: sev,
            weight: 20,
            ecosystem: eco,
            package_name: name.to_string(),
            package_version: "1.0.0".to_string(),
            summary: "s".to_string(),
            evidence: Vec::new(),
            intro_path: Vec::new(),
            line: None,
            lockfile_path: None,
            suppressed: false,
            suppression_reason: None,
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
        let mut fs = vec![finding(
            crate::model::Ecosystem::Uv,
            "foo-bar-baz",
            Severity::Medium,
        )];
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

    fn suppresses(cfg: &PolicyConfig, eco: crate::model::Ecosystem, name: &str) -> bool {
        let mut fs = vec![finding(eco, name, Severity::Medium)];
        cfg.apply_allowlists(&mut fs, 1_798_000_000, &mut Vec::new());
        fs[0].suppressed
    }

    #[test]
    fn go_waiver_does_not_match_a_module_path_differing_in_case() {
        use crate::model::Ecosystem::GoSum;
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
        use crate::model::Ecosystem::{Cargo, Pnpm, Uv};
        // npm: names are case-sensitive in the registry (legacy mixed-case packages exist).
        assert!(suppresses(&waiver("@scope/pkg"), Pnpm, "@scope/pkg"));
        assert!(!suppresses(&waiver("jsonstream"), Pnpm, "JSONStream"));
        // Cargo: package names are compared exactly as Cargo.lock records them.
        assert!(suppresses(&waiver("serde_json"), Cargo, "serde_json"));
        assert!(!suppresses(&waiver("Serde_Json"), Cargo, "serde_json"));
        // uv: PEP 503 normalisation.
        assert!(suppresses(
            &waiver("Typing_Extensions"),
            Uv,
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
        let mut fs = vec![finding(
            crate::model::Ecosystem::Pnpm,
            "foo",
            Severity::Medium,
        )];
        let mut w = Vec::new();
        cfg.apply_allowlists(&mut fs, now, &mut w);
        assert!(
            !fs[0].suppressed,
            "entry expiring at exactly now is expired"
        );
        assert!(w.iter().any(|x| x.contains("expired")));
    }
}
