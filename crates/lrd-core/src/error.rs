use crate::model::Ecosystem;
use thiserror::Error;

/// Unified error type for lockfile parsing, diffing, archive inspection, and transparency checks.
#[derive(Debug, Error)]
pub enum LrdError {
    #[error("input exceeds maximum allowed size of {limit} bytes (got {actual} bytes)")]
    InputTooLarge { limit: usize, actual: usize },

    #[error("unable to detect lockfile ecosystem for '{path}'")]
    UnsupportedFormat { path: String },

    #[error("failed to parse {ecosystem} lockfile: {message}")]
    Parse {
        ecosystem: Ecosystem,
        message: String,
    },

    #[error("YAML input rejected (anchor/alias expansion risk): {0}")]
    YamlBomb(String),

    #[error("invalid RFC 3339 timestamp '{0}'")]
    InvalidTimestamp(String),

    #[error("archive inspection error: {0}")]
    Archive(String),

    #[error("unsafe archive rejected: {0}")]
    ArchiveUnsafe(String),

    #[error("transparency verification error: {0}")]
    Transparency(String),

    #[error("policy configuration error: {0}")]
    Policy(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
