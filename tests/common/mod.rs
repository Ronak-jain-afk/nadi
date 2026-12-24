#![allow(dead_code)]

use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use nadi::error::{NadiError, Result};
use nadi::llm::{estimate_tokens, MAX_COMPLETION_TOKENS, MAX_CONTEXT_TOKENS};
use nadi::recovery::{snapper_rollback_command, timeshift_rollback_command};
use nadi::sys::vercmp_fallback;
use nadi::traits::{
    CachedArchive, ExplainerPrompt, FailedUnit, JournalEntry, LlmClient, LocalPackageMeta,
    PackageManager, PacmanConfig, SnapshotBackend, SnapshotInfo, SnapshotProvider, SystemProbe,
};

/// Shared configurable package-manager mock used across integration test targets.
#[derive(Debug, Clone, Default)]
pub struct StubPackageManager {
    pub conf: PacmanConfig,
    pub owners: HashMap<String, String>,
    pub fragments: HashMap<String, PathBuf>,
    pub local_pkgs: Vec<LocalPackageMeta>,
    pub archives: Vec<CachedArchive>,
}

impl PackageManager for StubPackageManager {
    fn parse_pacman_conf(&self) -> Result<PacmanConfig> {
        Ok(self.conf.clone())
    }

    fn query_owner(&self, path: &Path) -> Result<Option<String>> {
        Ok(self.owners.get(path.to_string_lossy().as_ref()).cloned())
    }

    fn unit_fragment_path(&self, unit: &str, _is_user: bool) -> Result<Option<PathBuf>> {
        Ok(self.fragments.get(unit).cloned())
    }

    fn local_packages(&self) -> Result<Vec<LocalPackageMeta>> {
        Ok(self.local_pkgs.clone())
    }

    fn vercmp(&self, a: &str, b: &str) -> Result<Ordering> {
        Ok(vercmp_fallback(a, b))
    }

    fn scan_cache(&self, _cache_dirs: &[PathBuf]) -> Result<Vec<CachedArchive>> {
        Ok(self.archives.clone())
    }
}

/// Shared configurable system-probe mock used across integration test targets.
#[derive(Debug, Clone, Default)]
pub struct StubSystemProbe {
    pub boot_id: String,
    pub kernel_version: String,
    pub journals: HashMap<String, Vec<JournalEntry>>,
    pub failed_sys: Vec<FailedUnit>,
    pub failed_user: Vec<FailedUnit>,
}

impl SystemProbe for StubSystemProbe {
    fn boot_id(&self) -> Result<String> {
        Ok(self.boot_id.clone())
    }

    fn kernel_version(&self) -> Result<String> {
        Ok(self.kernel_version.clone())
    }

    fn journal_errors(&self, boot_selector: &str, min_priority: u8) -> Result<Vec<JournalEntry>> {
        let Some(entries) = self.journals.get(boot_selector) else {
            return Ok(Vec::new());
        };
        Ok(entries
            .iter()
            .filter(|entry| entry.priority <= min_priority)
            .cloned()
            .collect())
    }

    fn failed_system_units(&self) -> Result<Vec<FailedUnit>> {
        Ok(self.failed_sys.clone())
    }

    fn failed_user_units(&self, _uid: Option<u32>) -> Result<Vec<FailedUnit>> {
        Ok(self.failed_user.clone())
    }
}

/// Shared snapshot-provider mock with optional list failure and shared command builders.
#[derive(Debug, Clone)]
pub struct StubSnapshotProvider {
    pub backend: SnapshotBackend,
    pub snaps: Vec<SnapshotInfo>,
    pub list_error: Option<String>,
}

impl Default for StubSnapshotProvider {
    fn default() -> Self {
        Self {
            backend: SnapshotBackend::Snapper,
            snaps: Vec::new(),
            list_error: None,
        }
    }
}

impl SnapshotProvider for StubSnapshotProvider {
    fn backend_name(&self) -> SnapshotBackend {
        self.backend
    }

    fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        match &self.list_error {
            Some(message) => Err(NadiError::Config(message.clone())),
            None => Ok(self.snaps.clone()),
        }
    }

    fn rollback_command(&self, snapshot_id: &str) -> Vec<String> {
        match self.backend {
            SnapshotBackend::Snapper => snapper_rollback_command("root", snapshot_id),
            SnapshotBackend::Timeshift => timeshift_rollback_command(snapshot_id),
            SnapshotBackend::None => Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum StubLlmResponse {
    Text(String),
    Error(String),
}

/// Shared LLM client mock that also checks prompt budget invariants for text responses.
#[derive(Debug, Clone)]
pub struct StubLlmClient {
    pub response: StubLlmResponse,
}

impl LlmClient for StubLlmClient {
    fn explain(&self, prompt: &ExplainerPrompt) -> Result<String> {
        match &self.response {
            StubLlmResponse::Text(text) => {
                assert_eq!(prompt.max_tokens, MAX_COMPLETION_TOKENS);
                assert!(estimate_tokens(&prompt.user) <= MAX_CONTEXT_TOKENS);
                Ok(text.clone())
            }
            StubLlmResponse::Error(message) => Err(NadiError::Config(message.clone())),
        }
    }
}

pub fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn fixture(rel: &str) -> String {
    let path = fixture_dir().join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}
