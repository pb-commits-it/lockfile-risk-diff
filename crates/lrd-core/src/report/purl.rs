//! Deterministic RFC-compliant Package URL (PURL) encoder across all supported ecosystems
//! and non-registry source origins.

use crate::model::{Ecosystem, PackageSource, RegistryFamily};
use std::collections::BTreeMap;

/// True if `s` is a syntactic URI with an RFC 3986 scheme and non-empty authority (`scheme://...`),
/// rejecting placeholder strings such as `"(missing poetry url)"`, `"go.mod replace ..."`, or
/// `"unknown-poetry-source:..."`.
pub(crate) fn is_valid_sbom_url(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    let mut scheme_bytes = scheme.bytes();
    let Some(first) = scheme_bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic()
        || !scheme_bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty() && !authority.starts_with('(')
}

fn is_valid_git_vcs_url(s: &str) -> bool {
    if is_valid_sbom_url(s) {
        return true;
    }
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    if let Some((user, after_at)) = trimmed.split_once('@') {
        if !user.is_empty() {
            if let Some((host, path)) = after_at.split_once(':') {
                return !host.is_empty()
                    && !path.is_empty()
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
            }
        }
    }
    false
}

/// Build an RFC-compliant Package URL (`pkg:...`) for a locked package and source.
///
/// - Official registry packages emit canonical registry PURLs (`cargo`, `npm`, `pypi`, `golang`).
/// - Custom registries, tarballs, and git origins include sorted, percent-encoded qualifiers
///   (`repository_url`, `download_url`, `vcs_url`) so SBOM consumers never mistake a non-official
///   artifact for an upstream registry release.
/// - Local `Path` dependencies emit `pkg:generic/...` with a `local_path` qualifier.
/// - `Workspace` nodes return `None` (omitted from external package URLs).
pub fn build_purl(
    eco: Ecosystem,
    name: &str,
    version: &str,
    source: &PackageSource,
) -> Option<String> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return None;
    }

    match source {
        PackageSource::Workspace => None,
        PackageSource::Path { path } => {
            let enc_name = percent_encode_component(trimmed_name);
            let ver_part = encode_version_suffix(version);
            let enc_path = percent_encode_qualifier_value(path);
            Some(format!(
                "pkg:generic/{enc_name}{ver_part}?local_path={enc_path}"
            ))
        }
        PackageSource::OfficialRegistry { .. }
        | PackageSource::CustomRegistry { .. }
        | PackageSource::TarballUrl { .. }
        | PackageSource::Git { .. } => {
            let family = eco.registry_family();
            let ptype = family.purl_type();
            let path_part = match family {
                RegistryFamily::Cargo => percent_encode_component(trimmed_name),
                RegistryFamily::Pypi => {
                    // Per purl-spec for `pypi`: lowercase and replace `_` with `-`, preserving `.`.
                    let norm: String = trimmed_name
                        .chars()
                        .map(|c| {
                            if c == '_' {
                                '-'
                            } else {
                                c.to_ascii_lowercase()
                            }
                        })
                        .collect();
                    percent_encode_component(&norm)
                }
                RegistryFamily::Npm => {
                    if let Some((scope, pkg)) = trimmed_name.split_once('/') {
                        format!(
                            "{}/{}",
                            percent_encode_component(scope),
                            percent_encode_component(pkg)
                        )
                    } else {
                        percent_encode_component(trimmed_name)
                    }
                }
                RegistryFamily::Go => {
                    let lower = trimmed_name.to_ascii_lowercase();
                    lower
                        .split('/')
                        .filter(|seg| !seg.is_empty())
                        .map(percent_encode_component)
                        .collect::<Vec<_>>()
                        .join("/")
                }
            };

            let ver_part = encode_version_suffix(version);
            let mut qualifiers: BTreeMap<&'static str, String> = BTreeMap::new();
            match source {
                PackageSource::CustomRegistry { url } => {
                    if is_valid_sbom_url(url) {
                        qualifiers.insert("repository_url", percent_encode_qualifier_value(url));
                    }
                }
                PackageSource::TarballUrl { url } => {
                    if is_valid_sbom_url(url) {
                        qualifiers.insert("download_url", percent_encode_qualifier_value(url));
                    }
                }
                PackageSource::Git { url, rev, .. } => {
                    if is_valid_git_vcs_url(url) {
                        let base = if url.starts_with("git+") {
                            url.to_string()
                        } else {
                            format!("git+{url}")
                        };
                        let raw_vcs = match rev.as_deref().filter(|r| !r.trim().is_empty()) {
                            Some(r) => format!("{base}@{r}"),
                            None => base,
                        };
                        qualifiers.insert("vcs_url", percent_encode_qualifier_value(&raw_vcs));
                    }
                }
                PackageSource::OfficialRegistry { .. }
                | PackageSource::Path { .. }
                | PackageSource::Workspace => {}
            }

            let mut out = format!("pkg:{ptype}/{path_part}{ver_part}");
            if !qualifiers.is_empty() {
                out.push('?');
                for (idx, (k, v)) in qualifiers.into_iter().enumerate() {
                    if idx > 0 {
                        out.push('&');
                    }
                    out.push_str(k);
                    out.push('=');
                    out.push_str(&v);
                }
            }
            Some(out)
        }
    }
}

fn encode_version_suffix(version: &str) -> String {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("@{}", percent_encode_component(trimmed))
    }
}

/// Percent-encode a PURL path or version component, escaping `+` (`%2B`), `%`, `@`, `?`, `#`,
/// `/`, spaces, and all bytes outside the RFC 3986 unreserved set (`A-Za-z0-9-._~`).
pub(crate) fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-encode a PURL qualifier value, keeping RFC 3986 unreserved characters and escaping
/// reserved delimiters (`+`, `@`, `&`, `=`, `?`, `#`, `:`, `/`, `%`, spaces).
pub(crate) fn percent_encode_qualifier_value(input: &str) -> String {
    percent_encode_component(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn official() -> PackageSource {
        PackageSource::OfficialRegistry {
            url: "https://registry.example".to_string(),
        }
    }

    #[test]
    fn encodes_cargo_npm_pypi_and_go_purls_per_spec() {
        assert_eq!(
            build_purl(Ecosystem::Cargo, "serde_json", "1.0.140", &official()).as_deref(),
            Some("pkg:cargo/serde_json@1.0.140")
        );
        assert_eq!(
            build_purl(Ecosystem::Npm, "@babel/core", "7.24.0", &official()).as_deref(),
            Some("pkg:npm/%40babel/core@7.24.0")
        );
        assert_eq!(
            build_purl(Ecosystem::Pnpm, "lodash", "4.17.21", &official()).as_deref(),
            Some("pkg:npm/lodash@4.17.21")
        );
        // PyPI preserves dots while lowercasing and converting underscores to dashes.
        assert_eq!(
            build_purl(Ecosystem::Uv, "zope.interface", "7.0", &official()).as_deref(),
            Some("pkg:pypi/zope.interface@7.0")
        );
        assert_eq!(
            build_purl(
                Ecosystem::Poetry,
                "Ruamel.YAML",
                "0.18.6+local.1",
                &official()
            )
            .as_deref(),
            Some("pkg:pypi/ruamel.yaml@0.18.6%2Blocal.1")
        );
        assert_eq!(
            build_purl(Ecosystem::Uv, "Typing_Extensions", "4.12.2", &official()).as_deref(),
            Some("pkg:pypi/typing-extensions@4.12.2")
        );
        assert_eq!(
            build_purl(
                Ecosystem::GoSum,
                "github.com/gorilla/mux",
                "v1.8.1+incompatible",
                &official()
            )
            .as_deref(),
            Some("pkg:golang/github.com/gorilla/mux@v1.8.1%2Bincompatible")
        );
    }

    #[test]
    fn encodes_non_registry_qualifiers_path_generic_and_workspace_none() {
        let custom = PackageSource::CustomRegistry {
            url: "https://npm.internal.example/".to_string(),
        };
        let p_custom = build_purl(Ecosystem::Npm, "corp-lib", "1.0.0", &custom).unwrap();
        assert!(p_custom.starts_with("pkg:npm/corp-lib@1.0.0?repository_url="));
        assert!(p_custom.contains("npm.internal.example"));

        let tarball = PackageSource::TarballUrl {
            url: "https://cdn.example/pkg-1.0.0.tgz".to_string(),
        };
        let p_tb = build_purl(Ecosystem::Pnpm, "pkg", "1.0.0", &tarball).unwrap();
        assert!(p_tb.starts_with("pkg:npm/pkg@1.0.0?download_url="));

        let git = PackageSource::Git {
            url: "https://code.example/org/repo.git".to_string(),
            rev: Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string()),
            pinned: true,
        };
        let p_git = build_purl(Ecosystem::Cargo, "repo", "0.1.0", &git).unwrap();
        assert!(p_git.starts_with("pkg:cargo/repo@0.1.0?vcs_url=git%2B"));
        assert!(p_git.contains("%40deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"));

        let local = PackageSource::Path {
            path: "../local-pkg".to_string(),
        };
        let p_local = build_purl(Ecosystem::Cargo, "local-pkg", "0.1.0", &local).unwrap();
        assert!(p_local.starts_with("pkg:generic/local-pkg@0.1.0?local_path="));

        assert_eq!(
            build_purl(Ecosystem::Cargo, "app", "0.1.0", &PackageSource::Workspace),
            None
        );
    }
}
