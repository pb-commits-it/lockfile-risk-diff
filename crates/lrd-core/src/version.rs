use crate::model::Ecosystem;
use std::cmp::Ordering;

/// Compare two package versions using ecosystem-appropriate semantics:
/// - `Cargo` / `Pnpm` / `Npm`: SemVer (`semver::Version`) with numeric fallback
/// - `Uv` / `Poetry`: PEP 440 (`[N!]N(.N)*[{a|b|rc}N][.postN][.devN]`)
/// - `GoSum`: leading-`v` SemVer (`+incompatible` stripped) + pseudo-version support
pub fn compare_versions(ecosystem: Ecosystem, old: &str, new: &str) -> Option<Ordering> {
    if old == new {
        return Some(Ordering::Equal);
    }
    match ecosystem {
        Ecosystem::Cargo | Ecosystem::Pnpm | Ecosystem::Npm => compare_semver_like(old, new),
        Ecosystem::Uv | Ecosystem::Poetry => compare_pep440(old, new),
        Ecosystem::GoSum => {
            let a = old.strip_prefix('v').unwrap_or(old);
            let b = new.strip_prefix('v').unwrap_or(new);
            let a = a.strip_suffix("+incompatible").unwrap_or(a);
            let b = b.strip_suffix("+incompatible").unwrap_or(b);
            compare_semver_like(a, b)
        }
    }
}

/// Returns `true` if the update from `old` to `new` is strictly a patch or minor bump
/// (same non-zero major version, or minor/patch move within 0.x).
pub fn is_patch_or_minor_bump(ecosystem: Ecosystem, old: &str, new: &str) -> bool {
    let a = old.strip_prefix('v').unwrap_or(old);
    let b = new.strip_prefix('v').unwrap_or(new);
    if let (Ok(va), Ok(vb)) = (semver::Version::parse(a), semver::Version::parse(b)) {
        return vb > va && va.major == vb.major;
    }
    if matches!(ecosystem, Ecosystem::Uv | Ecosystem::Poetry) {
        if let (Some(pa), Some(pb)) = (Pep440::parse(old), Pep440::parse(new)) {
            return pb > pa && pa.epoch == pb.epoch && pa.release.first() == pb.release.first();
        }
    }
    false
}

/// Detect Go pseudo-versions such as:
/// - `v0.0.0-20261223010203-abcdef123456`
/// - `v1.2.3-0.20261223010203-abcdef123456`
/// - `v1.2.3-pre.0.20261223010203-abcdef123456`
pub fn is_go_pseudo_version(version: &str) -> bool {
    let v = version.strip_suffix("+incompatible").unwrap_or(version);
    let Some((_base, rest)) = v.split_once('-') else {
        return false;
    };
    let Some((ts_part, commit)) = rest.rsplit_once('-') else {
        return false;
    };
    if commit.len() < 12 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let ts_digits = ts_part.rsplit('.').next().unwrap_or(ts_part);
    ts_digits.len() == 14 && ts_digits.bytes().all(|b| b.is_ascii_digit())
}

fn compare_semver_like(old: &str, new: &str) -> Option<Ordering> {
    if let (Ok(a), Ok(b)) = (semver::Version::parse(old), semver::Version::parse(new)) {
        return Some(a.cmp(&b));
    }
    compare_pep440(old, new)
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct Pep440 {
    epoch: u64,
    release: Vec<u64>,
    pre: Option<(u8, u64)>, // 0=a, 1=b, 2=rc
    post: Option<u64>,
    dev: Option<u64>,
}

impl Pep440 {
    fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().to_ascii_lowercase();
        let s = s.strip_prefix('v').unwrap_or(&s);
        // Drop local version label (+...) for public ordering
        let public = s.split('+').next().unwrap_or(s);

        let (epoch, mut rest) = if let Some((ep, r)) = public.split_once('!') {
            (ep.parse::<u64>().ok()?, r)
        } else {
            (0, public)
        };

        // Parse numeric release segments N(.N)*
        let mut release = Vec::new();
        let mut idx = 0;
        let bytes = rest.as_bytes();
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            let start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            release.push(rest[start..idx].parse::<u64>().ok()?);
            if idx < bytes.len()
                && bytes[idx] == b'.'
                && idx + 1 < bytes.len()
                && bytes[idx + 1].is_ascii_digit()
            {
                idx += 1;
            } else {
                break;
            }
        }
        if release.is_empty() {
            return None;
        }
        rest = &rest[idx..];

        let mut pre = None;
        let mut post = None;
        let mut dev = None;

        while !rest.is_empty() {
            rest = rest.trim_start_matches(['.', '-', '_']);
            if let Some(after) = strip_prefix_any(rest, &["alpha", "a"]) {
                let (n, next) = take_opt_num(after);
                pre = Some((0, n));
                rest = next;
            } else if let Some(after) = strip_prefix_any(rest, &["beta", "b"]) {
                let (n, next) = take_opt_num(after);
                pre = Some((1, n));
                rest = next;
            } else if let Some(after) = strip_prefix_any(rest, &["rc", "c", "preview", "pre"]) {
                let (n, next) = take_opt_num(after);
                pre = Some((2, n));
                rest = next;
            } else if let Some(after) = strip_prefix_any(rest, &["post", "rev", "r"]) {
                let (n, next) = take_opt_num(after);
                post = Some(n);
                rest = next;
            } else {
                let after = rest.strip_prefix("dev")?;
                let (n, next) = take_opt_num(after);
                dev = Some(n);
                rest = next;
            }
        }

        // Normalize trailing zeros in release per PEP 440
        while release.len() > 1 && release.last() == Some(&0) {
            release.pop();
        }

        Some(Self {
            epoch,
            release,
            pre,
            post,
            dev,
        })
    }

    fn sort_key(&self) -> (u64, &[u64], u8, u8, u64, u8, u64, u8, u64) {
        // PEP 440 ordering:
        // .devN (without pre/post) < pre-release (.devN < release) < final < .postN (.devN < post)
        let (stage_rank, pre_kind, pre_num) = match (self.pre, self.post, self.dev) {
            (None, None, Some(_)) => (0u8, 0u8, 0u64), // final dev
            (Some((pk, pn)), _, _) => (1u8, pk, pn),   // pre-release
            (None, None, None) => (2u8, 0u8, 0u64),    // final
            (None, Some(_), _) => (3u8, 0u8, 0u64),    // post-release
        };
        let (post_present, post_num) = match self.post {
            Some(p) => (1u8, p),
            None => (0u8, 0),
        };
        // No dev sorts AFTER dev on the same pre/post stage
        let (dev_absent, dev_num) = match self.dev {
            Some(d) => (0u8, d),
            None => (1u8, 0),
        };
        (
            self.epoch,
            &self.release,
            stage_rank,
            pre_kind,
            pre_num,
            post_present,
            post_num,
            dev_absent,
            dev_num,
        )
    }
}

impl Ord for Pep440 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for Pep440 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn strip_prefix_any<'a>(s: &'a str, prefixes: &[&str]) -> Option<&'a str> {
    for p in prefixes {
        if let Some(after) = s.strip_prefix(p) {
            return Some(after);
        }
    }
    None
}

fn take_opt_num(s: &str) -> (u64, &str) {
    let trimmed = s.trim_start_matches(['.', '-', '_']);
    let len = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 {
        (0, trimmed)
    } else {
        let n = trimmed[..len].parse::<u64>().unwrap_or(0);
        (n, &trimmed[len..])
    }
}

fn compare_pep440(old: &str, new: &str) -> Option<Ordering> {
    let a = Pep440::parse(old)?;
    let b = Pep440::parse(new)?;
    Some(a.cmp(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pep440_ordering_handles_calver_epochs_and_post() {
        assert_eq!(
            compare_versions(Ecosystem::Uv, "2024.1", "2024.2"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_versions(Ecosystem::Uv, "2024.1.2.3", "2024.1.2.2"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_versions(Ecosystem::Uv, "1.0.0.post1", "1.0.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_versions(Ecosystem::Uv, "1.0.0rc1", "1.0.0"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_versions(Ecosystem::Uv, "2!1.0.0", "9.9.9"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_versions(Ecosystem::Uv, "1.0.0.dev1", "1.0.0a1"),
            Some(Ordering::Less)
        );
    }

    #[test]
    fn go_pseudo_version_detection() {
        assert!(is_go_pseudo_version("v0.0.0-20261223010203-abcdef123456"));
        assert!(is_go_pseudo_version("v1.2.3-0.20261223010203-abcdef123456"));
        assert!(is_go_pseudo_version(
            "v1.2.3-beta.0.20261223010203-abcdef123456"
        ));
        assert!(!is_go_pseudo_version("v1.8.1"));
        assert!(!is_go_pseudo_version("v1.2.3-beta.1"));
    }
}
