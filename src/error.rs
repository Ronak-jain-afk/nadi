use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Structured domain errors for Nadi.
#[derive(Debug, Error)]
pub enum NadiError {
    #[error("Permission denied: {path} is not writable by this user; re-run with sudo.")]
    PermissionDenied { path: PathBuf },

    #[error(
        "Ledger database not found at {path}. Run 'nadi sync-log' to initialize from pacman.log."
    )]
    DbNotFound { path: PathBuf },

    #[error("SQLite error at {path}: {source}")]
    Database {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },

    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("Invalid timestamp '{raw}': {message}")]
    InvalidTimestamp { raw: String, message: String },

    #[error("No transaction found with id {id}")]
    TransactionNotFound { id: i64 },

    #[error("No noise fingerprint matched '{prefix}'")]
    FingerprintNotFound { prefix: String },

    #[error("Ambiguous noise fingerprint prefix '{prefix}'; provide more hexadecimal characters")]
    AmbiguousFingerprint { prefix: String },

    #[error("Invalid noise fingerprint '{raw}': {message}")]
    InvalidFingerprint { raw: String, message: String },

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Package '{name}' not found in recorded transaction history")]
    PackageNotFound { name: String },

    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

impl NadiError {
    /// Convert a `rusqlite::Error` into a `NadiError`, mapping read-only and
    /// permission failures to an actionable `PermissionDenied` error.
    pub fn from_sqlite(path: impl Into<PathBuf>, err: rusqlite::Error) -> Self {
        let path = path.into();
        if let rusqlite::Error::SqliteFailure(ffi_err, _) = &err {
            if ffi_err.code == rusqlite::ErrorCode::ReadOnly {
                return Self::PermissionDenied { path };
            }
            if ffi_err.code == rusqlite::ErrorCode::CannotOpen {
                if let Ok(meta) = std::fs::metadata(&path) {
                    if meta.permissions().readonly() {
                        return Self::PermissionDenied { path };
                    }
                }
            }
        }
        Self::Database { path, source: err }
    }

    /// Convert a `std::io::Error` into a `NadiError`, mapping permission errors cleanly.
    pub fn from_io(path: impl Into<PathBuf>, err: io::Error) -> Self {
        let path = path.into();
        if err.kind() == io::ErrorKind::PermissionDenied {
            return Self::PermissionDenied { path };
        }
        Self::Io { path, source: err }
    }

    pub fn is_permission_denied(&self) -> bool {
        matches!(self, Self::PermissionDenied { .. })
    }
}

pub type Result<T> = std::result::Result<T, NadiError>;
