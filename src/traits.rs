use std::cmp::Ordering;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;

/// A single journald entry parsed from `journalctl -o json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    pub cursor: Option<String>,
    pub boot_id: String,
    pub priority: u8,
    pub message: String,
    pub syslog_identifier: Option<String>,
    pub transport: Option<String>,
    pub exe: Option<String>,
    pub systemd_unit: Option<String>,
    pub systemd_user_unit: Option<String>,
    pub realtime_timestamp: Option<u64>,
}

/// A failed systemd unit parsed from `systemctl --failed --output=json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailedUnit {
    pub unit: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
    pub is_user: bool,
}

/// Parsed subset of `/etc/pacman.conf`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PacmanConfig {
    pub cache_dirs: Vec<PathBuf>,
    pub ignore_pkg: Vec<String>,
    pub architecture: Vec<String>,
}

/// Metadata parsed from `/var/lib/pacman/local/<pkg>-<ver>/desc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPackageMeta {
    pub name: String,
    pub version: String,
    pub arch: Option<String>,
    pub depends: Vec<String>,
    pub provides: Vec<String>,
    pub replaces: Vec<String>,
}

/// A cached `.pkg.tar.*` archive discovered in a pacman `CacheDir`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedArchive {
    pub package_name: String,
    pub version: String,
    pub arch: String,
    pub path: PathBuf,
    pub has_sig: bool,
}

/// Supported snapshot backends.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotBackend {
    Snapper,
    Timeshift,
    None,
}

impl SnapshotBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Snapper => "snapper",
            Self::Timeshift => "timeshift",
            Self::None => "none",
        }
    }
}

/// A single Btrfs/system snapshot entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub id: String,
    pub snapshot_type: String,
    pub pre_number: Option<String>,
    pub date: String,
    pub description: String,
}

/// Structured prompt handed to an optional local LLM explainer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainerPrompt {
    pub system: String,
    pub user: String,
    pub max_tokens: u32,
}

/// Read-only system probe abstraction (mocked in tests).
#[allow(dead_code)]
pub trait SystemProbe {
    fn boot_id(&self) -> Result<String>;
    fn kernel_version(&self) -> Result<String>;
    fn journal_errors(&self, boot_selector: &str, min_priority: u8) -> Result<Vec<JournalEntry>>;
    fn failed_system_units(&self) -> Result<Vec<FailedUnit>>;
    fn failed_user_units(&self, uid: Option<u32>) -> Result<Vec<FailedUnit>>;
    fn root_fstype(&self) -> Result<String>;
}

/// Result of a version comparison, including whether a best-effort fallback was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionOrdering {
    pub ordering: Ordering,
    pub approximate: bool,
}

/// Read-only package manager abstraction (mocked in tests).
#[allow(dead_code)]
pub trait PackageManager {
    fn parse_pacman_conf(&self) -> Result<PacmanConfig>;
    fn query_owner(&self, path: &Path) -> Result<Option<String>>;
    fn unit_fragment_path(&self, unit: &str, is_user: bool) -> Result<Option<PathBuf>>;
    fn local_packages(&self) -> Result<Vec<LocalPackageMeta>>;
    fn reverse_deps(&self, pkg: &str, depth: usize) -> Result<Vec<String>>;
    fn vercmp(&self, a: &str, b: &str) -> Result<Ordering>;
    fn vercmp_with_source(&self, a: &str, b: &str) -> Result<VersionOrdering> {
        Ok(VersionOrdering {
            ordering: self.vercmp(a, b)?,
            approximate: false,
        })
    }
    fn scan_cache(&self, cache_dirs: &[PathBuf]) -> Result<Vec<CachedArchive>>;
}

/// Read-only snapshot provider abstraction (mocked in tests).
#[allow(dead_code)]
pub trait SnapshotProvider {
    fn backend_name(&self) -> SnapshotBackend;
    fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>>;
    fn rollback_command(&self, snapshot_id: &str) -> Vec<String>;
}

/// Optional local LLM client abstraction (mocked in tests).
#[allow(dead_code)]
pub trait LlmClient {
    fn explain(&self, prompt: &ExplainerPrompt) -> Result<String>;
}
