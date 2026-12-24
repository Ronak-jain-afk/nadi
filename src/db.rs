use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::error::{NadiError, Result};
use crate::traits::{FailedUnit, SnapshotBackend};

pub const SCHEMA_VERSION: i64 = 1;
const STALE_PENDING_SECS: i64 = 6 * 3600;
const TX_RETENTION_COUNT: usize = 100;
const TX_RETENTION_DAYS_SECS: i64 = 180 * 24 * 3600;
const BOOT_RETENTION_COUNT: usize = 50;
const BOOT_REGRESSED_DAYS_SECS: i64 = 90 * 24 * 3600;
const NOISE_MAX_ROWS: usize = 2000;
const VACUUM_MIN_DB_BYTES: i64 = 4 * 1024 * 1024;
const VACUUM_FREELIST_RATIO: f64 = 0.25;

const MIGRATION_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS transactions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    status            TEXT    NOT NULL CHECK (status IN ('pending', 'completed', 'aborted', 'recovered')),
    source            TEXT    NOT NULL CHECK (source IN ('hook', 'sync_log')),
    pacman_cmd        TEXT,
    started_at        TEXT    NOT NULL,
    completed_at      TEXT,
    log_path          TEXT    NOT NULL DEFAULT '/var/log/pacman.log',
    log_offset_start  INTEGER NOT NULL,
    log_offset_end    INTEGER,
    target_hint_json  TEXT    NOT NULL DEFAULT '[]',
    snapshot_backend  TEXT    CHECK (snapshot_backend IN ('snapper', 'timeshift', 'none')),
    pre_snapshot_id   TEXT,
    post_snapshot_id  TEXT,
    pkg_count         INTEGER NOT NULL DEFAULT 0,
    UNIQUE (log_path, log_offset_start, started_at)
);

CREATE TABLE IF NOT EXISTS package_deltas (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    transaction_id   INTEGER NOT NULL REFERENCES transactions(id) ON DELETE CASCADE,
    package_name     TEXT    NOT NULL,
    action           TEXT    NOT NULL CHECK (action IN ('installed', 'upgraded', 'downgraded', 'reinstalled', 'removed')),
    old_version      TEXT,
    new_version      TEXT,
    arch             TEXT,
    cached_old_path  TEXT,
    cached_new_path  TEXT,
    bump_class       TEXT    CHECK (bump_class IN ('epoch', 'major', 'minor', 'patch', 'pkgrel', 'none'))
);

CREATE TABLE IF NOT EXISTS boot_snapshots (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    boot_id                   TEXT    NOT NULL UNIQUE,
    prev_boot_id              TEXT,
    recorded_at               TEXT    NOT NULL,
    kernel_version            TEXT    NOT NULL,
    last_transaction_id       INTEGER REFERENCES transactions(id) ON DELETE SET NULL,
    failed_system_units_json  TEXT    NOT NULL DEFAULT '[]',
    failed_user_units_json    TEXT    NOT NULL DEFAULT '[]',
    total_error_count         INTEGER NOT NULL DEFAULT 0,
    new_error_count           INTEGER NOT NULL DEFAULT 0,
    health_status             TEXT    NOT NULL CHECK (health_status IN ('healthy', 'degraded', 'regressed')),
    baseline_source           TEXT    NOT NULL CHECK (baseline_source IN ('db_history', 'journal_prev_boots', 'none'))
);

CREATE TABLE IF NOT EXISTS noise_fingerprints (
    fingerprint        TEXT    PRIMARY KEY,
    scope              TEXT    NOT NULL CHECK (scope IN ('kernel', 'system_unit', 'user_unit', 'syslog')),
    unit_name          TEXT,
    exe_path           TEXT,
    syslog_identifier  TEXT,
    min_priority       INTEGER NOT NULL,
    sample_message     TEXT    NOT NULL,
    normalized_message TEXT    NOT NULL,
    first_boot_id      TEXT    NOT NULL,
    last_boot_id       TEXT    NOT NULL,
    seen_boot_count    INTEGER NOT NULL DEFAULT 1,
    total_occurrences  INTEGER NOT NULL DEFAULT 1,
    is_baseline_noise  INTEGER NOT NULL DEFAULT 0,
    muted_by_user      INTEGER NOT NULL DEFAULT 0,
    mute_reason        TEXT
);

CREATE TABLE IF NOT EXISTS boot_errors (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    boot_snapshot_id INTEGER NOT NULL REFERENCES boot_snapshots(id) ON DELETE CASCADE,
    fingerprint      TEXT    NOT NULL REFERENCES noise_fingerprints(fingerprint) ON DELETE CASCADE,
    occurrences      INTEGER NOT NULL DEFAULT 1,
    priority         INTEGER NOT NULL,
    is_new           INTEGER NOT NULL DEFAULT 0,
    raw_excerpt      TEXT    NOT NULL,
    UNIQUE (boot_snapshot_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS blame_results (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    boot_snapshot_id  INTEGER NOT NULL REFERENCES boot_snapshots(id) ON DELETE CASCADE,
    transaction_id    INTEGER REFERENCES transactions(id) ON DELETE SET NULL,
    package_name      TEXT    NOT NULL,
    score             INTEGER NOT NULL,
    confidence        TEXT    NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    old_version       TEXT,
    new_version       TEXT,
    reasons_json      TEXT    NOT NULL,
    rollback_status   TEXT    CHECK (rollback_status IN ('safe', 'co_downgrade_required', 'cache_missing', 'unsafe_blocked')),
    computed_at       TEXT    NOT NULL,
    UNIQUE (boot_snapshot_id, package_name)
);

CREATE TABLE IF NOT EXISTS pinned_packages (
    package_name           TEXT PRIMARY KEY,
    pinned_version         TEXT,
    reason                 TEXT NOT NULL,
    related_boot_id        TEXT,
    applied_to_pacman_conf INTEGER NOT NULL DEFAULT 0,
    active                 INTEGER NOT NULL DEFAULT 1,
    created_at             TEXT NOT NULL,
    unpinned_at            TEXT
);

CREATE INDEX IF NOT EXISTS idx_tx_started_at        ON transactions(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_tx_status            ON transactions(status);
CREATE INDEX IF NOT EXISTS idx_deltas_tx_id         ON package_deltas(transaction_id);
CREATE INDEX IF NOT EXISTS idx_deltas_pkg_name      ON package_deltas(package_name, transaction_id DESC);
CREATE INDEX IF NOT EXISTS idx_boot_recorded_at     ON boot_snapshots(recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_boot_errors_boot_new ON boot_errors(boot_snapshot_id, is_new);
CREATE INDEX IF NOT EXISTS idx_noise_last_boot      ON noise_fingerprints(seen_boot_count, is_baseline_noise);
CREATE INDEX IF NOT EXISTS idx_blame_boot_score     ON blame_results(boot_snapshot_id, score DESC);
CREATE INDEX IF NOT EXISTS idx_pinned_active        ON pinned_packages(active);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransactionStatus {
    Pending,
    Completed,
    Aborted,
    Recovered,
}

impl TransactionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
            Self::Recovered => "recovered",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "pending" => Self::Pending,
            "completed" => Self::Completed,
            "aborted" => Self::Aborted,
            "recovered" => Self::Recovered,
            _ => Self::Aborted,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionSource {
    Hook,
    SyncLog,
}

impl TransactionSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::SyncLog => "sync_log",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "hook" => Self::Hook,
            _ => Self::SyncLog,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageAction {
    Installed,
    Upgraded,
    Downgraded,
    Reinstalled,
    Removed,
}

impl PackageAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Upgraded => "upgraded",
            Self::Downgraded => "downgraded",
            Self::Reinstalled => "reinstalled",
            Self::Removed => "removed",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "installed" => Self::Installed,
            "upgraded" => Self::Upgraded,
            "downgraded" => Self::Downgraded,
            "reinstalled" => Self::Reinstalled,
            "removed" => Self::Removed,
            _ => Self::Upgraded,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BumpClass {
    Epoch,
    Major,
    Minor,
    Patch,
    Pkgrel,
    None,
}

impl BumpClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Epoch => "epoch",
            Self::Major => "major",
            Self::Minor => "minor",
            Self::Patch => "patch",
            Self::Pkgrel => "pkgrel",
            Self::None => "none",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "epoch" => Self::Epoch,
            "major" => Self::Major,
            "minor" => Self::Minor,
            "patch" => Self::Patch,
            "pkgrel" => Self::Pkgrel,
            _ => Self::None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewPackageDelta {
    pub package_name: String,
    pub action: PackageAction,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub arch: Option<String>,
    pub cached_old_path: Option<String>,
    pub cached_new_path: Option<String>,
    pub bump_class: BumpClass,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageDeltaRecord {
    pub id: i64,
    pub transaction_id: i64,
    pub package_name: String,
    pub action: PackageAction,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub arch: Option<String>,
    pub cached_old_path: Option<String>,
    pub cached_new_path: Option<String>,
    pub bump_class: BumpClass,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionRecord {
    pub id: i64,
    pub status: TransactionStatus,
    pub source: TransactionSource,
    pub pacman_cmd: Option<String>,
    pub started_at: String,
    pub completed_at: Option<String>,
    pub log_path: String,
    pub log_offset_start: i64,
    pub log_offset_end: Option<i64>,
    pub target_hint_json: String,
    pub snapshot_backend: Option<SnapshotBackend>,
    pub pre_snapshot_id: Option<String>,
    pub post_snapshot_id: Option<String>,
    pub pkg_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionWithDeltas {
    pub transaction: TransactionRecord,
    pub deltas: Vec<PackageDeltaRecord>,
}

#[derive(Debug, Clone)]
pub struct NewPendingTransaction {
    pub pacman_cmd: Option<String>,
    pub started_at: String,
    pub log_path: String,
    pub log_offset_start: i64,
    pub target_hints: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CompleteTransactionUpdate {
    pub id: i64,
    pub status: TransactionStatus,
    pub completed_at: Option<String>,
    pub log_offset_end: Option<i64>,
    pub snapshot_backend: Option<SnapshotBackend>,
    pub pre_snapshot_id: Option<String>,
    pub post_snapshot_id: Option<String>,
    pub deltas: Vec<NewPackageDelta>,
}

#[derive(Debug, Clone)]
pub struct SyncLogTransaction {
    pub status: TransactionStatus,
    pub pacman_cmd: Option<String>,
    pub started_at: String,
    pub completed_at: Option<String>,
    pub log_path: String,
    pub log_offset_start: i64,
    pub log_offset_end: Option<i64>,
    pub snapshot_backend: Option<SnapshotBackend>,
    pub pre_snapshot_id: Option<String>,
    pub post_snapshot_id: Option<String>,
    pub deltas: Vec<NewPackageDelta>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PruneReport {
    pub dry_run: bool,
    pub aborted_stale_pending: usize,
    pub pruned_transactions: usize,
    pub pruned_boot_snapshots: usize,
    pub pruned_noise_fingerprints: usize,
    pub vacuumed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Regressed,
}

impl HealthStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Regressed => "regressed",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "healthy" => Self::Healthy,
            "degraded" => Self::Degraded,
            _ => Self::Regressed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineSource {
    DbHistory,
    JournalPrevBoots,
    None,
}

impl BaselineSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DbHistory => "db_history",
            Self::JournalPrevBoots => "journal_prev_boots",
            Self::None => "none",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "db_history" => Self::DbHistory,
            "journal_prev_boots" => Self::JournalPrevBoots,
            _ => Self::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoiseScope {
    Kernel,
    SystemUnit,
    UserUnit,
    Syslog,
}

impl NoiseScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::SystemUnit => "system_unit",
            Self::UserUnit => "user_unit",
            Self::Syslog => "syslog",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "kernel" => Self::Kernel,
            "system_unit" => Self::SystemUnit,
            "user_unit" => Self::UserUnit,
            _ => Self::Syslog,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "high" => Self::High,
            "medium" => Self::Medium,
            _ => Self::Low,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackStatus {
    Safe,
    CoDowngradeRequired,
    CacheMissing,
    UnsafeBlocked,
}

impl RollbackStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::CoDowngradeRequired => "co_downgrade_required",
            Self::CacheMissing => "cache_missing",
            Self::UnsafeBlocked => "unsafe_blocked",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "safe" => Self::Safe,
            "co_downgrade_required" => Self::CoDowngradeRequired,
            "cache_missing" => Self::CacheMissing,
            _ => Self::UnsafeBlocked,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewBootSnapshot {
    pub boot_id: String,
    pub prev_boot_id: Option<String>,
    pub recorded_at: String,
    pub kernel_version: String,
    pub last_transaction_id: Option<i64>,
    pub failed_system_units: Vec<FailedUnit>,
    pub failed_user_units: Vec<FailedUnit>,
    pub total_error_count: i64,
    pub new_error_count: i64,
    pub health_status: HealthStatus,
    pub baseline_source: BaselineSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootSnapshotRecord {
    pub id: i64,
    pub boot_id: String,
    pub prev_boot_id: Option<String>,
    pub recorded_at: String,
    pub kernel_version: String,
    pub last_transaction_id: Option<i64>,
    pub failed_system_units: Vec<FailedUnit>,
    pub failed_user_units: Vec<FailedUnit>,
    pub total_error_count: i64,
    pub new_error_count: i64,
    pub health_status: HealthStatus,
    pub baseline_source: BaselineSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoiseFingerprintRecord {
    pub fingerprint: String,
    pub scope: NoiseScope,
    pub unit_name: Option<String>,
    pub exe_path: Option<String>,
    pub syslog_identifier: Option<String>,
    pub min_priority: u8,
    pub sample_message: String,
    pub normalized_message: String,
    pub first_boot_id: String,
    pub last_boot_id: String,
    pub seen_boot_count: i64,
    pub total_occurrences: i64,
    pub is_baseline_noise: bool,
    pub muted_by_user: bool,
    pub mute_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NoiseObservation {
    pub fingerprint: String,
    pub scope: NoiseScope,
    pub unit_name: Option<String>,
    pub exe_path: Option<String>,
    pub syslog_identifier: Option<String>,
    pub min_priority: u8,
    pub sample_message: String,
    pub normalized_message: String,
    pub boot_id: String,
    pub occurrences: i64,
    pub mark_baseline_noise: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewBootError {
    pub fingerprint: String,
    pub occurrences: i64,
    pub priority: u8,
    pub is_new: bool,
    pub raw_excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootErrorRecord {
    pub id: i64,
    pub boot_snapshot_id: i64,
    pub fingerprint: String,
    pub occurrences: i64,
    pub priority: u8,
    pub is_new: bool,
    pub raw_excerpt: String,
    pub scope: NoiseScope,
    pub unit_name: Option<String>,
    pub exe_path: Option<String>,
    pub syslog_identifier: Option<String>,
    pub normalized_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameReason {
    pub code: String,
    pub points: i32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewBlameResult {
    pub transaction_id: Option<i64>,
    pub package_name: String,
    pub score: i32,
    pub confidence: Confidence,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub reasons: Vec<BlameReason>,
    pub rollback_status: Option<RollbackStatus>,
    pub computed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlameResultRecord {
    pub id: i64,
    pub boot_snapshot_id: i64,
    pub transaction_id: Option<i64>,
    pub package_name: String,
    pub score: i32,
    pub confidence: Confidence,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub reasons: Vec<BlameReason>,
    pub rollback_status: Option<RollbackStatus>,
    pub computed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedPackageRecord {
    pub package_name: String,
    pub pinned_version: Option<String>,
    pub reason: String,
    pub related_boot_id: Option<String>,
    pub applied_to_pacman_conf: bool,
    pub active: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewPinnedPackage {
    pub package_name: String,
    pub pinned_version: Option<String>,
    pub reason: String,
    pub related_boot_id: Option<String>,
    pub applied_to_pacman_conf: bool,
    pub created_at: String,
}

/// SQLite-backed transaction and diagnostic ledger.
pub struct LedgerDb {
    conn: Connection,
    path: PathBuf,
    read_only: bool,
}

impl LedgerDb {
    /// Open an existing ledger strictly read-only.
    ///
    /// Never creates the database, runs migrations, or touches journal files.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(NadiError::DbNotFound { path });
        }

        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| map_open_error(&path, e))?;

        conn.pragma_update(None, "query_only", "ON")
            .map_err(|e| NadiError::from_sqlite(&path, e))?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(|e| NadiError::from_sqlite(&path, e))?;

        Ok(Self {
            conn,
            path,
            read_only: true,
        })
    }

    /// Open (or create) the ledger read-write, configure `DELETE` journal mode,
    /// create new directories/files with owner-only (`0700`/`0600`) permissions
    /// on Unix, strip world-accessible bits from an existing ledger file, and
    /// apply migrations.
    pub fn open_read_write(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                create_private_dir_all(parent).map_err(|e| NadiError::from_io(parent, e))?;
                set_mode_best_effort(parent, 0o700);
            }
        }

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
        let db_existed = path.exists();
        if db_existed {
            // SQLite silently falls back to read-only when opening an existing
            // non-writable file with SQLITE_OPEN_READ_WRITE. Probe writability
            // up front so mutating commands fail immediately with a clear error.
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .map_err(|e| NadiError::from_io(&path, e))?;
        } else {
            create_private_file(&path).map_err(|e| NadiError::from_io(&path, e))?;
        }
        let conn =
            Connection::open_with_flags(&path, flags).map_err(|e| map_open_error(&path, e))?;

        let db = Self {
            conn,
            path,
            read_only: false,
        };
        db.configure_read_write()?;
        db.migrate()?;
        if db_existed {
            strip_world_permissions_best_effort(&db.path);
        } else {
            set_mode_best_effort(&db.path, 0o600);
        }
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn configure_read_write(&self) -> Result<()> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        debug_assert_eq!(mode.to_ascii_lowercase(), "delete");

        self.conn
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        self.conn
            .pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        self.conn
            .pragma_update(None, "busy_timeout", 5000)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(())
    }

    fn migrate(&self) -> Result<()> {
        let version = self.current_schema_version()?;
        if version < SCHEMA_VERSION {
            let tx = self
                .conn
                .unchecked_transaction()
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            tx.execute_batch(MIGRATION_V1_SQL)
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            let now = Timestamp::now().to_string();
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![SCHEMA_VERSION, now],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            tx.commit()
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        self.current_schema_version()
    }

    fn current_schema_version(&self) -> Result<i64> {
        let exists: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
                [],
                |row| row.get(0),
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        if exists == 0 {
            return Ok(0);
        }
        let version: Option<i64> = self
            .conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(version.unwrap_or(0))
    }

    pub fn journal_mode(&self) -> Result<String> {
        self.conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))
    }

    /// Insert a new `pending` transaction captured by `01-nadi-pre.hook`.
    pub fn insert_pending_transaction(&self, tx: &NewPendingTransaction) -> Result<i64> {
        let target_hint_json = serde_json::to_string(&tx.target_hints)?;
        self.conn
            .execute(
                r#"
                INSERT INTO transactions (
                    status, source, pacman_cmd, started_at, log_path,
                    log_offset_start, target_hint_json, pkg_count
                ) VALUES ('pending', 'hook', ?1, ?2, ?3, ?4, ?5, 0)
                "#,
                params![
                    tx.pacman_cmd,
                    tx.started_at,
                    tx.log_path,
                    tx.log_offset_start,
                    target_hint_json
                ],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Return the most recent `pending` transaction (if any).
    pub fn latest_pending_transaction(&self) -> Result<Option<TransactionRecord>> {
        self.conn
            .query_row(
                r#"
                SELECT id, status, source, pacman_cmd, started_at, completed_at,
                       log_path, log_offset_start, log_offset_end, target_hint_json,
                       snapshot_backend, pre_snapshot_id, post_snapshot_id, pkg_count
                FROM transactions
                WHERE status = 'pending'
                ORDER BY id DESC
                LIMIT 1
                "#,
                [],
                row_to_transaction,
            )
            .optional()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))
    }

    /// Finalize a transaction and persist its package deltas atomically.
    pub fn complete_transaction(&self, update: &CompleteTransactionUpdate) -> Result<()> {
        let sql_tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let pkg_count = update.deltas.len() as i64;
        let backend_str = update.snapshot_backend.map(|b| b.as_str());

        let updated = sql_tx
            .execute(
                r#"
                UPDATE transactions
                SET status = ?1,
                    completed_at = ?2,
                    log_offset_end = ?3,
                    snapshot_backend = COALESCE(?4, snapshot_backend),
                    pre_snapshot_id = COALESCE(?5, pre_snapshot_id),
                    post_snapshot_id = COALESCE(?6, post_snapshot_id),
                    pkg_count = ?7
                WHERE id = ?8
                "#,
                params![
                    update.status.as_str(),
                    update.completed_at,
                    update.log_offset_end,
                    backend_str,
                    update.pre_snapshot_id,
                    update.post_snapshot_id,
                    pkg_count,
                    update.id,
                ],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        if updated == 0 {
            return Err(NadiError::TransactionNotFound { id: update.id });
        }

        sql_tx
            .execute(
                "DELETE FROM package_deltas WHERE transaction_id = ?1",
                params![update.id],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        insert_deltas_tx(&sql_tx, &self.path, update.id, &update.deltas)?;

        sql_tx
            .commit()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(())
    }

    /// Check whether a `sync-log` transaction already exists in the ledger.
    ///
    /// Matches either the exact `UNIQUE (log_path, log_offset_start, started_at)` key
    /// or an existing hook-recorded transaction covering the same byte range.
    pub fn find_existing_transaction(
        &self,
        log_path: &str,
        log_offset_start: i64,
        log_offset_end: Option<i64>,
        started_at: &str,
    ) -> Result<Option<i64>> {
        let exact: Option<i64> = self
            .conn
            .query_row(
                r#"
                SELECT id FROM transactions
                WHERE log_path = ?1 AND log_offset_start = ?2 AND started_at = ?3
                LIMIT 1
                "#,
                params![log_path, log_offset_start, started_at],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        if exact.is_some() {
            return Ok(exact);
        }

        // Deduplicate against hook-recorded transactions whose pre-offset lies
        // just before `05-snap-pac-pre.hook` while `sync-log` starts at
        // `[ALPM] transaction started`.
        let end_probe = log_offset_end.unwrap_or(log_offset_start);
        let overlap: Option<i64> = self
            .conn
            .query_row(
                r#"
                SELECT id FROM transactions
                WHERE log_path = ?1
                  AND status IN ('completed', 'aborted', 'recovered')
                  AND log_offset_end IS NOT NULL
                  AND log_offset_start <= ?2
                  AND log_offset_end >= ?3
                ORDER BY id DESC
                LIMIT 1
                "#,
                params![log_path, log_offset_start, end_probe],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(overlap)
    }

    /// Insert a transaction parsed by `sync-log` if not already present.
    ///
    /// Returns `Ok(Some(id))` if inserted, or `Ok(None)` if skipped as a duplicate.
    pub fn insert_sync_log_transaction(&self, tx: &SyncLogTransaction) -> Result<Option<i64>> {
        if self
            .find_existing_transaction(
                &tx.log_path,
                tx.log_offset_start,
                tx.log_offset_end,
                &tx.started_at,
            )?
            .is_some()
        {
            return Ok(None);
        }

        let sql_tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let pkg_count = tx.deltas.len() as i64;
        let backend_str = tx.snapshot_backend.map(|b| b.as_str());

        let inserted = sql_tx
            .execute(
                r#"
                INSERT OR IGNORE INTO transactions (
                    status, source, pacman_cmd, started_at, completed_at,
                    log_path, log_offset_start, log_offset_end, target_hint_json,
                    snapshot_backend, pre_snapshot_id, post_snapshot_id, pkg_count
                ) VALUES (?1, 'sync_log', ?2, ?3, ?4, ?5, ?6, ?7, '[]', ?8, ?9, ?10, ?11)
                "#,
                params![
                    tx.status.as_str(),
                    tx.pacman_cmd,
                    tx.started_at,
                    tx.completed_at,
                    tx.log_path,
                    tx.log_offset_start,
                    tx.log_offset_end,
                    backend_str,
                    tx.pre_snapshot_id,
                    tx.post_snapshot_id,
                    pkg_count,
                ],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        if inserted == 0 {
            sql_tx
                .commit()
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            return Ok(None);
        }

        let tx_id = sql_tx.last_insert_rowid();
        insert_deltas_tx(&sql_tx, &self.path, tx_id, &tx.deltas)?;

        sql_tx
            .commit()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(Some(tx_id))
    }

    /// List recent transactions ordered newest first.
    pub fn list_transactions(&self, limit: usize) -> Result<Vec<TransactionRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT id, status, source, pacman_cmd, started_at, completed_at,
                       log_path, log_offset_start, log_offset_end, target_hint_json,
                       snapshot_backend, pre_snapshot_id, post_snapshot_id, pkg_count
                FROM transactions
                ORDER BY started_at DESC, id DESC
                LIMIT ?1
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let rows = stmt
            .query_map(params![limit as i64], row_to_transaction)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| NadiError::from_sqlite(&self.path, e))?);
        }
        Ok(out)
    }

    /// List recent transactions with their package deltas attached.
    pub fn list_transactions_with_deltas(
        &self,
        limit: usize,
    ) -> Result<Vec<TransactionWithDeltas>> {
        let txs = self.list_transactions(limit)?;
        let mut result = Vec::with_capacity(txs.len());
        for transaction in txs {
            let deltas = self.get_deltas(transaction.id)?;
            result.push(TransactionWithDeltas {
                transaction,
                deltas,
            });
        }
        Ok(result)
    }

    /// Fetch a single transaction by id along with all of its package deltas.
    pub fn get_transaction_with_deltas(&self, id: i64) -> Result<Option<TransactionWithDeltas>> {
        let tx = self
            .conn
            .query_row(
                r#"
                SELECT id, status, source, pacman_cmd, started_at, completed_at,
                       log_path, log_offset_start, log_offset_end, target_hint_json,
                       snapshot_backend, pre_snapshot_id, post_snapshot_id, pkg_count
                FROM transactions
                WHERE id = ?1
                "#,
                params![id],
                row_to_transaction,
            )
            .optional()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let Some(transaction) = tx else {
            return Ok(None);
        };
        let deltas = self.get_deltas(id)?;
        Ok(Some(TransactionWithDeltas {
            transaction,
            deltas,
        }))
    }

    pub fn latest_completed_transaction_id(&self) -> Result<Option<i64>> {
        self.conn
            .query_row(
                "SELECT id FROM transactions WHERE status = 'completed' ORDER BY started_at DESC, id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))
    }

    /// Return completed transactions for the blame lookback window.
    ///
    /// If `after_tx_id` is supplied, restricts to transactions newer than that ID
    /// (typically the last healthy boot's transaction). Always capped to `max_count`
    /// transactions and `min_started_at_sec` (when timestamps parse as ISO-8601).
    pub fn transactions_for_blame_window(
        &self,
        after_tx_id: Option<i64>,
        max_count: usize,
        min_started_at_sec: i64,
    ) -> Result<Vec<TransactionWithDeltas>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT id, status, source, pacman_cmd, started_at, completed_at,
                       log_path, log_offset_start, log_offset_end, target_hint_json,
                       snapshot_backend, pre_snapshot_id, post_snapshot_id, pkg_count
                FROM transactions
                WHERE status = 'completed'
                ORDER BY started_at DESC, id DESC
                LIMIT ?1
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let rows = stmt
            .query_map(params![(max_count * 4).max(20) as i64], row_to_transaction)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let mut selected = Vec::new();
        for row in rows {
            let tx = row.map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            if let Some(after_id) = after_tx_id {
                if tx.id <= after_id {
                    continue;
                }
            }
            if let Some(sec) = parse_timestamp_sec(&tx.started_at) {
                if sec < min_started_at_sec {
                    continue;
                }
            }
            let deltas = self.get_deltas(tx.id)?;
            selected.push(TransactionWithDeltas {
                transaction: tx,
                deltas,
            });
            if selected.len() >= max_count {
                break;
            }
        }
        Ok(selected)
    }

    pub fn upsert_boot_snapshot(&self, snap: &NewBootSnapshot) -> Result<i64> {
        let sys_json = serde_json::to_string(&snap.failed_system_units)?;
        let user_json = serde_json::to_string(&snap.failed_user_units)?;

        self.conn
            .execute(
                r#"
                INSERT INTO boot_snapshots (
                    boot_id, prev_boot_id, recorded_at, kernel_version,
                    last_transaction_id, failed_system_units_json, failed_user_units_json,
                    total_error_count, new_error_count, health_status, baseline_source
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                ON CONFLICT(boot_id) DO UPDATE SET
                    prev_boot_id = excluded.prev_boot_id,
                    recorded_at = excluded.recorded_at,
                    kernel_version = excluded.kernel_version,
                    last_transaction_id = excluded.last_transaction_id,
                    failed_system_units_json = excluded.failed_system_units_json,
                    failed_user_units_json = excluded.failed_user_units_json,
                    total_error_count = excluded.total_error_count,
                    new_error_count = excluded.new_error_count,
                    health_status = excluded.health_status,
                    baseline_source = excluded.baseline_source
                "#,
                params![
                    snap.boot_id,
                    snap.prev_boot_id,
                    snap.recorded_at,
                    snap.kernel_version,
                    snap.last_transaction_id,
                    sys_json,
                    user_json,
                    snap.total_error_count,
                    snap.new_error_count,
                    snap.health_status.as_str(),
                    snap.baseline_source.as_str(),
                ],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        self.conn
            .query_row(
                "SELECT id FROM boot_snapshots WHERE boot_id = ?1",
                params![snap.boot_id],
                |row| row.get(0),
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))
    }

    pub fn get_boot_snapshot_by_boot_id(
        &self,
        boot_id: &str,
    ) -> Result<Option<BootSnapshotRecord>> {
        self.conn
            .query_row(
                r#"
                SELECT id, boot_id, prev_boot_id, recorded_at, kernel_version,
                       last_transaction_id, failed_system_units_json, failed_user_units_json,
                       total_error_count, new_error_count, health_status, baseline_source
                FROM boot_snapshots
                WHERE boot_id = ?1
                "#,
                params![boot_id],
                row_to_boot_snapshot,
            )
            .optional()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))
    }

    pub fn latest_boot_snapshot(&self) -> Result<Option<BootSnapshotRecord>> {
        self.conn
            .query_row(
                r#"
                SELECT id, boot_id, prev_boot_id, recorded_at, kernel_version,
                       last_transaction_id, failed_system_units_json, failed_user_units_json,
                       total_error_count, new_error_count, health_status, baseline_source
                FROM boot_snapshots
                ORDER BY recorded_at DESC, id DESC
                LIMIT 1
                "#,
                [],
                row_to_boot_snapshot,
            )
            .optional()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))
    }

    pub fn latest_healthy_boot_snapshot(
        &self,
        exclude_boot_id: &str,
    ) -> Result<Option<BootSnapshotRecord>> {
        self.conn
            .query_row(
                r#"
                SELECT id, boot_id, prev_boot_id, recorded_at, kernel_version,
                       last_transaction_id, failed_system_units_json, failed_user_units_json,
                       total_error_count, new_error_count, health_status, baseline_source
                FROM boot_snapshots
                WHERE health_status = 'healthy' AND boot_id != ?1
                ORDER BY recorded_at DESC, id DESC
                LIMIT 1
                "#,
                params![exclude_boot_id],
                row_to_boot_snapshot,
            )
            .optional()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))
    }

    pub fn count_prior_baseline_boots(&self, exclude_boot_id: &str) -> Result<i64> {
        self.conn
            .query_row(
                r#"
                SELECT COUNT(*)
                FROM boot_snapshots
                WHERE boot_id != ?1 AND health_status IN ('healthy', 'degraded')
                "#,
                params![exclude_boot_id],
                |row| row.get(0),
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))
    }

    pub fn known_noise_fingerprints(&self) -> Result<HashSet<String>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT fingerprint FROM noise_fingerprints WHERE muted_by_user = 1 OR is_baseline_noise = 1",
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let mut set = HashSet::new();
        for r in rows {
            set.insert(r.map_err(|e| NadiError::from_sqlite(&self.path, e))?);
        }
        Ok(set)
    }

    pub fn list_noise_fingerprints(&self, only_muted: bool) -> Result<Vec<NoiseFingerprintRecord>> {
        let sql = if only_muted {
            r#"
            SELECT fingerprint, scope, unit_name, exe_path, syslog_identifier, min_priority,
                   sample_message, normalized_message, first_boot_id, last_boot_id,
                   seen_boot_count, total_occurrences, is_baseline_noise, muted_by_user, mute_reason
            FROM noise_fingerprints
            WHERE muted_by_user = 1
            ORDER BY seen_boot_count DESC, total_occurrences DESC, fingerprint ASC
            "#
        } else {
            r#"
            SELECT fingerprint, scope, unit_name, exe_path, syslog_identifier, min_priority,
                   sample_message, normalized_message, first_boot_id, last_boot_id,
                   seen_boot_count, total_occurrences, is_baseline_noise, muted_by_user, mute_reason
            FROM noise_fingerprints
            ORDER BY muted_by_user DESC, is_baseline_noise DESC, seen_boot_count DESC, total_occurrences DESC
            "#
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let rows = stmt
            .query_map([], row_to_noise_fingerprint)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NadiError::from_sqlite(&self.path, e))?);
        }
        Ok(out)
    }

    pub fn upsert_noise_and_boot_errors(
        &self,
        boot_snapshot_id: i64,
        observations: &[NoiseObservation],
        errors: &[NewBootError],
    ) -> Result<()> {
        let sql_tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        for obs in observations {
            let existing: Option<(i64, i64, String, u8, i64)> = sql_tx
                .query_row(
                    r#"
                    SELECT seen_boot_count, total_occurrences, last_boot_id, min_priority, is_baseline_noise
                    FROM noise_fingerprints
                    WHERE fingerprint = ?1
                    "#,
                    params![obs.fingerprint],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? as u8, r.get(4)?)),
                )
                .optional()
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

            if let Some((seen_boots, total_occ, last_boot, min_prio, is_baseline)) = existing {
                let already_in_boot = last_boot == obs.boot_id;
                let new_seen = if already_in_boot {
                    seen_boots
                } else {
                    seen_boots + 1
                };
                let new_total = if already_in_boot {
                    total_occ
                } else {
                    total_occ + obs.occurrences
                };
                let new_min_prio = min_prio.min(obs.min_priority);
                let new_baseline = if is_baseline != 0 || obs.mark_baseline_noise {
                    1
                } else {
                    0
                };
                sql_tx
                    .execute(
                        r#"
                        UPDATE noise_fingerprints
                        SET seen_boot_count = ?1,
                            total_occurrences = ?2,
                            last_boot_id = ?3,
                            min_priority = ?4,
                            is_baseline_noise = ?5,
                            exe_path = COALESCE(exe_path, ?6),
                            unit_name = COALESCE(unit_name, ?7)
                        WHERE fingerprint = ?8
                        "#,
                        params![
                            new_seen,
                            new_total,
                            obs.boot_id,
                            new_min_prio as i64,
                            new_baseline,
                            obs.exe_path,
                            obs.unit_name,
                            obs.fingerprint,
                        ],
                    )
                    .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            } else {
                sql_tx
                    .execute(
                        r#"
                        INSERT INTO noise_fingerprints (
                            fingerprint, scope, unit_name, exe_path, syslog_identifier,
                            min_priority, sample_message, normalized_message,
                            first_boot_id, last_boot_id, seen_boot_count, total_occurrences,
                            is_baseline_noise, muted_by_user, mute_reason
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, 1, ?10, ?11, 0, NULL)
                        "#,
                        params![
                            obs.fingerprint,
                            obs.scope.as_str(),
                            obs.unit_name,
                            obs.exe_path,
                            obs.syslog_identifier,
                            obs.min_priority as i64,
                            obs.sample_message,
                            obs.normalized_message,
                            obs.boot_id,
                            obs.occurrences,
                            if obs.mark_baseline_noise { 1 } else { 0 },
                        ],
                    )
                    .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            }
        }

        sql_tx
            .execute(
                "DELETE FROM boot_errors WHERE boot_snapshot_id = ?1",
                params![boot_snapshot_id],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let mut stmt = sql_tx
            .prepare(
                r#"
                INSERT INTO boot_errors (
                    boot_snapshot_id, fingerprint, occurrences, priority, is_new, raw_excerpt
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        for err in errors {
            stmt.execute(params![
                boot_snapshot_id,
                err.fingerprint,
                err.occurrences,
                err.priority as i64,
                if err.is_new { 1 } else { 0 },
                err.raw_excerpt,
            ])
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        }
        drop(stmt);

        // Promote fingerprints seen in >= 2 healthy/degraded boots to baseline noise.
        for obs in observations {
            let clean_boots: i64 = sql_tx
                .query_row(
                    r#"
                    SELECT COUNT(DISTINCT b.boot_id)
                    FROM boot_errors be
                    JOIN boot_snapshots b ON b.id = be.boot_snapshot_id
                    WHERE be.fingerprint = ?1 AND b.health_status IN ('healthy', 'degraded')
                    "#,
                    params![obs.fingerprint],
                    |r| r.get(0),
                )
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            if clean_boots >= 2 {
                sql_tx
                    .execute(
                        "UPDATE noise_fingerprints SET is_baseline_noise = 1 WHERE fingerprint = ?1",
                        params![obs.fingerprint],
                    )
                    .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            }
        }

        sql_tx
            .commit()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(())
    }

    pub fn get_boot_errors(
        &self,
        boot_snapshot_id: i64,
        only_new: bool,
    ) -> Result<Vec<BootErrorRecord>> {
        let sql = if only_new {
            r#"
            SELECT be.id, be.boot_snapshot_id, be.fingerprint, be.occurrences,
                   be.priority, be.is_new, be.raw_excerpt,
                   nf.scope, nf.unit_name, nf.exe_path, nf.syslog_identifier, nf.normalized_message
            FROM boot_errors be
            JOIN noise_fingerprints nf ON nf.fingerprint = be.fingerprint
            WHERE be.boot_snapshot_id = ?1 AND be.is_new = 1
            ORDER BY be.priority ASC, be.occurrences DESC, be.id ASC
            "#
        } else {
            r#"
            SELECT be.id, be.boot_snapshot_id, be.fingerprint, be.occurrences,
                   be.priority, be.is_new, be.raw_excerpt,
                   nf.scope, nf.unit_name, nf.exe_path, nf.syslog_identifier, nf.normalized_message
            FROM boot_errors be
            JOIN noise_fingerprints nf ON nf.fingerprint = be.fingerprint
            WHERE be.boot_snapshot_id = ?1
            ORDER BY be.is_new DESC, be.priority ASC, be.occurrences DESC, be.id ASC
            "#
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let rows = stmt
            .query_map(params![boot_snapshot_id], row_to_boot_error)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NadiError::from_sqlite(&self.path, e))?);
        }
        Ok(out)
    }

    /// Mute or unmute a noise fingerprint by full SHA-256 hex or unique prefix.
    ///
    /// Returns the resolved full fingerprint hex string.
    pub fn set_noise_muted(
        &self,
        fingerprint_or_prefix: &str,
        muted: bool,
        reason: Option<&str>,
    ) -> Result<String> {
        let trimmed = fingerprint_or_prefix.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(NadiError::InvalidFingerprint {
                raw: fingerprint_or_prefix.to_string(),
                message: "expected 1-64 hexadecimal characters (SHA-256 hex or prefix)".into(),
            });
        }
        // Fingerprints are stored lowercase; hex-only validation ensures GLOB
        // metacharacters cannot be supplied.
        let normalized = trimmed.to_ascii_lowercase();
        let pattern = format!("{normalized}*");
        let mut stmt = self
            .conn
            .prepare("SELECT fingerprint FROM noise_fingerprints WHERE fingerprint GLOB ?1 LIMIT 2")
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let matches: Vec<String> = stmt
            .query_map(params![pattern], |r| r.get(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        drop(stmt);

        if matches.is_empty() {
            return Err(NadiError::FingerprintNotFound {
                prefix: fingerprint_or_prefix.to_string(),
            });
        }
        if matches.len() > 1 {
            return Err(NadiError::AmbiguousFingerprint {
                prefix: fingerprint_or_prefix.to_string(),
            });
        }

        let full = matches[0].clone();
        self.conn
            .execute(
                r#"
                UPDATE noise_fingerprints
                SET muted_by_user = ?1,
                    mute_reason = CASE WHEN ?1 = 1 THEN ?2 ELSE NULL END
                WHERE fingerprint = ?3
                "#,
                params![if muted { 1 } else { 0 }, reason, full],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(full)
    }

    pub fn replace_blame_results(
        &self,
        boot_snapshot_id: i64,
        results: &[NewBlameResult],
    ) -> Result<()> {
        let sql_tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        sql_tx
            .execute(
                "DELETE FROM blame_results WHERE boot_snapshot_id = ?1",
                params![boot_snapshot_id],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let mut stmt = sql_tx
            .prepare(
                r#"
                INSERT INTO blame_results (
                    boot_snapshot_id, transaction_id, package_name, score, confidence,
                    old_version, new_version, reasons_json, rollback_status, computed_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        for r in results {
            let reasons_json = serde_json::to_string(&r.reasons)?;
            stmt.execute(params![
                boot_snapshot_id,
                r.transaction_id,
                r.package_name,
                r.score,
                r.confidence.as_str(),
                r.old_version,
                r.new_version,
                reasons_json,
                r.rollback_status.map(|s| s.as_str()),
                r.computed_at,
            ])
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        }
        drop(stmt);
        sql_tx
            .commit()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(())
    }

    pub fn get_blame_results(&self, boot_snapshot_id: i64) -> Result<Vec<BlameResultRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT id, boot_snapshot_id, transaction_id, package_name, score, confidence,
                       old_version, new_version, reasons_json, rollback_status, computed_at
                FROM blame_results
                WHERE boot_snapshot_id = ?1
                ORDER BY score DESC, package_name ASC
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let rows = stmt
            .query_map(params![boot_snapshot_id], row_to_blame_result)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NadiError::from_sqlite(&self.path, e))?);
        }
        Ok(out)
    }

    pub fn list_active_pinned_packages(&self) -> Result<Vec<PinnedPackageRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT package_name, pinned_version, reason, related_boot_id,
                       applied_to_pacman_conf, active, created_at
                FROM pinned_packages
                WHERE active = 1
                ORDER BY package_name ASC
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PinnedPackageRecord {
                    package_name: row.get(0)?,
                    pinned_version: row.get(1)?,
                    reason: row.get(2)?,
                    related_boot_id: row.get(3)?,
                    applied_to_pacman_conf: row.get::<_, i64>(4)? != 0,
                    active: row.get::<_, i64>(5)? != 0,
                    created_at: row.get(6)?,
                })
            })
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| NadiError::from_sqlite(&self.path, e))?);
        }
        Ok(out)
    }

    pub fn upsert_pinned_package(&self, pin: &NewPinnedPackage) -> Result<()> {
        self.conn
            .execute(
                r#"
                INSERT INTO pinned_packages (
                    package_name, pinned_version, reason, related_boot_id,
                    applied_to_pacman_conf, active, created_at, unpinned_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, NULL)
                ON CONFLICT(package_name) DO UPDATE SET
                    pinned_version = excluded.pinned_version,
                    reason = excluded.reason,
                    related_boot_id = excluded.related_boot_id,
                    applied_to_pacman_conf = excluded.applied_to_pacman_conf,
                    active = 1,
                    created_at = excluded.created_at,
                    unpinned_at = NULL
                "#,
                params![
                    pin.package_name,
                    pin.pinned_version,
                    pin.reason,
                    pin.related_boot_id,
                    if pin.applied_to_pacman_conf { 1 } else { 0 },
                    pin.created_at,
                ],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(())
    }

    pub fn deactivate_pinned_package(&self, package_name: &str, unpinned_at: &str) -> Result<bool> {
        let updated = self
            .conn
            .execute(
                r#"
                UPDATE pinned_packages
                SET active = 0, unpinned_at = ?1, applied_to_pacman_conf = 0
                WHERE package_name = ?2 AND active = 1
                "#,
                params![unpinned_at, package_name],
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(updated > 0)
    }

    pub fn find_latest_delta_for_package(
        &self,
        package_name: &str,
    ) -> Result<Option<(TransactionRecord, PackageDeltaRecord)>> {
        let tx_id: Option<i64> = self
            .conn
            .query_row(
                r#"
                SELECT t.id
                FROM package_deltas d
                JOIN transactions t ON t.id = d.transaction_id
                WHERE d.package_name = ?1 AND t.status = 'completed'
                ORDER BY t.started_at DESC, t.id DESC
                LIMIT 1
                "#,
                params![package_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let Some(id) = tx_id else {
            return Ok(None);
        };
        let Some(txw) = self.get_transaction_with_deltas(id)? else {
            return Ok(None);
        };
        let delta = txw
            .deltas
            .into_iter()
            .find(|d| d.package_name == package_name);
        Ok(delta.map(|d| (txw.transaction, d)))
    }

    pub fn get_deltas(&self, transaction_id: i64) -> Result<Vec<PackageDeltaRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT id, transaction_id, package_name, action, old_version,
                       new_version, arch, cached_old_path, cached_new_path, bump_class
                FROM package_deltas
                WHERE transaction_id = ?1
                ORDER BY package_name ASC, id ASC
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let rows = stmt
            .query_map(params![transaction_id], row_to_delta)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| NadiError::from_sqlite(&self.path, e))?);
        }
        Ok(out)
    }

    /// Apply retention rules defined in `PLAN.md` Section 2.
    pub fn prune(&self, now: Timestamp, dry_run: bool) -> Result<PruneReport> {
        let mut report = PruneReport {
            dry_run,
            ..PruneReport::default()
        };

        // 1. Mark stale pending transactions (> 6 hours old) as aborted.
        let pending_rows = self.query_id_timestamp(
            "SELECT id, started_at FROM transactions WHERE status = 'pending'",
        )?;
        let stale_cutoff = now.as_second() - STALE_PENDING_SECS;
        let stale_ids: Vec<i64> = pending_rows
            .into_iter()
            .filter(|(_, ts)| parse_timestamp_sec(ts).is_some_and(|s| s < stale_cutoff))
            .map(|(id, _)| id)
            .collect();
        report.aborted_stale_pending = stale_ids.len();

        // 2. Determine protected transaction IDs (active pins + last 5 regressed boots).
        let protected_tx_ids = self.protected_transaction_ids()?;

        // 3. Transactions retention: keep most recent 100 completed OR anything within 180 days.
        let tx_cutoff = now.as_second() - TX_RETENTION_DAYS_SECS;
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT id, status, started_at
                FROM transactions
                WHERE status != 'pending'
                ORDER BY started_at DESC, id DESC
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let tx_rows: Vec<(i64, String, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        drop(stmt);

        let mut completed_seen = 0usize;
        let mut prune_tx_ids = Vec::new();
        for (id, status, started_at) in tx_rows {
            if protected_tx_ids.contains(&id) {
                if status == "completed" {
                    completed_seen += 1;
                }
                continue;
            }
            let within_count = if status == "completed" {
                let keep = completed_seen < TX_RETENTION_COUNT;
                completed_seen += 1;
                keep
            } else {
                completed_seen < TX_RETENTION_COUNT
            };
            let within_age = parse_timestamp_sec(&started_at).is_some_and(|s| s >= tx_cutoff);
            if !within_count && !within_age {
                prune_tx_ids.push(id);
            }
        }
        report.pruned_transactions = prune_tx_ids.len();

        // 4. Boot snapshots retention: keep most recent 50 plus regressed boots within 90 days.
        let boot_cutoff = now.as_second() - BOOT_REGRESSED_DAYS_SECS;
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT id, health_status, recorded_at
                FROM boot_snapshots
                ORDER BY recorded_at DESC, id DESC
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let boot_rows: Vec<(i64, String, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        drop(stmt);

        let mut prune_boot_ids = Vec::new();
        for (idx, (id, health_status, recorded_at)) in boot_rows.into_iter().enumerate() {
            let keep_count = idx < BOOT_RETENTION_COUNT;
            let keep_regressed = health_status == "regressed"
                && parse_timestamp_sec(&recorded_at).is_some_and(|s| s >= boot_cutoff);
            if !keep_count && !keep_regressed {
                prune_boot_ids.push(id);
            }
        }
        report.pruned_boot_snapshots = prune_boot_ids.len();

        // 5. Noise fingerprints cleanup (stale one-off crashes + LRU cap at 2,000).
        let stale_noise_ids = self.query_stale_noise_fingerprints(&prune_boot_ids)?;
        let cap_noise_ids = self.query_overflow_noise_fingerprints(&stale_noise_ids)?;
        let mut prune_noise: Vec<String> = stale_noise_ids;
        prune_noise.extend(cap_noise_ids);
        report.pruned_noise_fingerprints = prune_noise.len();

        if dry_run {
            return Ok(report);
        }

        let sql_tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        for id in &stale_ids {
            sql_tx
                .execute(
                    "UPDATE transactions SET status = 'aborted' WHERE id = ?1",
                    params![id],
                )
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        }
        for id in &prune_boot_ids {
            sql_tx
                .execute("DELETE FROM boot_snapshots WHERE id = ?1", params![id])
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        }
        for id in &prune_tx_ids {
            sql_tx
                .execute("DELETE FROM transactions WHERE id = ?1", params![id])
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        }
        for fp in &prune_noise {
            sql_tx
                .execute(
                    "DELETE FROM noise_fingerprints WHERE fingerprint = ?1",
                    params![fp],
                )
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        }

        sql_tx
            .commit()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        if self.should_vacuum()? {
            self.conn
                .execute_batch("VACUUM")
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            report.vacuumed = true;
        }

        Ok(report)
    }

    /// Execute a raw SQL statement for testing fixtures (e.g., seeding pins/boots).
    #[doc(hidden)]
    pub fn execute_raw(&self, sql: &str) -> Result<()> {
        self.conn
            .execute_batch(sql)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))
    }

    fn query_id_timestamp(&self, sql: &str) -> Result<Vec<(i64, String)>> {
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        Ok(rows)
    }

    fn protected_transaction_ids(&self) -> Result<HashSet<i64>> {
        let mut protected = HashSet::new();

        // Last 5 regressed boots.
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT last_transaction_id
                FROM boot_snapshots
                WHERE health_status = 'regressed' AND last_transaction_id IS NOT NULL
                ORDER BY recorded_at DESC, id DESC
                LIMIT 5
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, i64>(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        for r in rows {
            protected.insert(r.map_err(|e| NadiError::from_sqlite(&self.path, e))?);
        }

        // Transactions linked to active pinned packages via related_boot_id.
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT b.last_transaction_id
                FROM pinned_packages p
                JOIN boot_snapshots b ON b.boot_id = p.related_boot_id
                WHERE p.active = 1 AND b.last_transaction_id IS NOT NULL
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, i64>(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        for r in rows {
            protected.insert(r.map_err(|e| NadiError::from_sqlite(&self.path, e))?);
        }

        Ok(protected)
    }

    fn query_stale_noise_fingerprints(&self, pruned_boot_ids: &[i64]) -> Result<Vec<String>> {
        let pruned_set: HashSet<i64> = pruned_boot_ids.iter().copied().collect();
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT nf.fingerprint
                FROM noise_fingerprints nf
                WHERE nf.muted_by_user = 0 AND nf.is_baseline_noise = 0
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let candidates: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        drop(stmt);

        let mut stale = Vec::new();
        for fp in candidates {
            let mut ref_stmt = self
                .conn
                .prepare("SELECT boot_snapshot_id FROM boot_errors WHERE fingerprint = ?1")
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            let refs: Vec<i64> = ref_stmt
                .query_map(params![fp], |row| row.get(0))
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
            let has_surviving_ref = refs.into_iter().any(|id| !pruned_set.contains(&id));
            if !has_surviving_ref {
                stale.push(fp);
            }
        }
        Ok(stale)
    }

    fn query_overflow_noise_fingerprints(&self, already_pruned: &[String]) -> Result<Vec<String>> {
        let skip: HashSet<&str> = already_pruned.iter().map(String::as_str).collect();
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT nf.fingerprint, COALESCE(b.recorded_at, '')
                FROM noise_fingerprints nf
                LEFT JOIN boot_snapshots b ON b.boot_id = nf.last_boot_id
                ORDER BY COALESCE(b.recorded_at, '') DESC, nf.rowid DESC
                "#,
            )
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let rows: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        let surviving: Vec<String> = rows
            .into_iter()
            .filter(|fp| !skip.contains(fp.as_str()))
            .collect();
        if surviving.len() <= NOISE_MAX_ROWS {
            return Ok(Vec::new());
        }
        Ok(surviving.into_iter().skip(NOISE_MAX_ROWS).collect())
    }

    fn should_vacuum(&self) -> Result<bool> {
        let page_count: i64 = self
            .conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let freelist_count: i64 = self
            .conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;
        let page_size: i64 = self
            .conn
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .map_err(|e| NadiError::from_sqlite(&self.path, e))?;

        if page_count <= 0 {
            return Ok(false);
        }
        let db_bytes = page_count.saturating_mul(page_size);
        let ratio = freelist_count as f64 / page_count as f64;
        Ok(db_bytes > VACUUM_MIN_DB_BYTES && ratio > VACUUM_FREELIST_RATIO)
    }
}

fn insert_deltas_tx(
    sql_tx: &rusqlite::Transaction<'_>,
    path: &Path,
    tx_id: i64,
    deltas: &[NewPackageDelta],
) -> Result<()> {
    let mut stmt = sql_tx
        .prepare(
            r#"
            INSERT INTO package_deltas (
                transaction_id, package_name, action, old_version, new_version,
                arch, cached_old_path, cached_new_path, bump_class
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
        )
        .map_err(|e| NadiError::from_sqlite(path, e))?;

    for d in deltas {
        stmt.execute(params![
            tx_id,
            d.package_name,
            d.action.as_str(),
            d.old_version,
            d.new_version,
            d.arch,
            d.cached_old_path,
            d.cached_new_path,
            d.bump_class.as_str(),
        ])
        .map_err(|e| NadiError::from_sqlite(path, e))?;
    }
    Ok(())
}

fn row_to_transaction(row: &rusqlite::Row<'_>) -> rusqlite::Result<TransactionRecord> {
    let status_raw: String = row.get(1)?;
    let source_raw: String = row.get(2)?;
    let backend_raw: Option<String> = row.get(10)?;
    Ok(TransactionRecord {
        id: row.get(0)?,
        status: TransactionStatus::parse(&status_raw),
        source: TransactionSource::parse(&source_raw),
        pacman_cmd: row.get(3)?,
        started_at: row.get(4)?,
        completed_at: row.get(5)?,
        log_path: row.get(6)?,
        log_offset_start: row.get(7)?,
        log_offset_end: row.get(8)?,
        target_hint_json: row.get(9)?,
        snapshot_backend: backend_raw.as_deref().map(parse_snapshot_backend),
        pre_snapshot_id: row.get(11)?,
        post_snapshot_id: row.get(12)?,
        pkg_count: row.get(13)?,
    })
}

fn row_to_delta(row: &rusqlite::Row<'_>) -> rusqlite::Result<PackageDeltaRecord> {
    let action_raw: String = row.get(3)?;
    let bump_raw: Option<String> = row.get(9)?;
    Ok(PackageDeltaRecord {
        id: row.get(0)?,
        transaction_id: row.get(1)?,
        package_name: row.get(2)?,
        action: PackageAction::parse(&action_raw),
        old_version: row.get(4)?,
        new_version: row.get(5)?,
        arch: row.get(6)?,
        cached_old_path: row.get(7)?,
        cached_new_path: row.get(8)?,
        bump_class: bump_raw
            .as_deref()
            .map_or(BumpClass::None, BumpClass::parse),
    })
}

fn json_column_error(
    column_index: usize,
    column_name: &'static str,
    err: serde_json::Error,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        column_index,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("corrupt JSON in {column_name}: {err}"),
        )),
    )
}

fn row_to_boot_snapshot(row: &rusqlite::Row<'_>) -> rusqlite::Result<BootSnapshotRecord> {
    let sys_json: String = row.get(6)?;
    let user_json: String = row.get(7)?;
    let health_raw: String = row.get(10)?;
    let baseline_raw: String = row.get(11)?;
    let failed_system_units = serde_json::from_str(&sys_json)
        .map_err(|e| json_column_error(6, "failed_system_units_json", e))?;
    let failed_user_units = serde_json::from_str(&user_json)
        .map_err(|e| json_column_error(7, "failed_user_units_json", e))?;
    Ok(BootSnapshotRecord {
        id: row.get(0)?,
        boot_id: row.get(1)?,
        prev_boot_id: row.get(2)?,
        recorded_at: row.get(3)?,
        kernel_version: row.get(4)?,
        last_transaction_id: row.get(5)?,
        failed_system_units,
        failed_user_units,
        total_error_count: row.get(8)?,
        new_error_count: row.get(9)?,
        health_status: HealthStatus::parse(&health_raw),
        baseline_source: BaselineSource::parse(&baseline_raw),
    })
}

fn row_to_noise_fingerprint(row: &rusqlite::Row<'_>) -> rusqlite::Result<NoiseFingerprintRecord> {
    let scope_raw: String = row.get(1)?;
    Ok(NoiseFingerprintRecord {
        fingerprint: row.get(0)?,
        scope: NoiseScope::parse(&scope_raw),
        unit_name: row.get(2)?,
        exe_path: row.get(3)?,
        syslog_identifier: row.get(4)?,
        min_priority: row.get::<_, i64>(5)? as u8,
        sample_message: row.get(6)?,
        normalized_message: row.get(7)?,
        first_boot_id: row.get(8)?,
        last_boot_id: row.get(9)?,
        seen_boot_count: row.get(10)?,
        total_occurrences: row.get(11)?,
        is_baseline_noise: row.get::<_, i64>(12)? != 0,
        muted_by_user: row.get::<_, i64>(13)? != 0,
        mute_reason: row.get(14)?,
    })
}

fn row_to_boot_error(row: &rusqlite::Row<'_>) -> rusqlite::Result<BootErrorRecord> {
    let scope_raw: String = row.get(7)?;
    Ok(BootErrorRecord {
        id: row.get(0)?,
        boot_snapshot_id: row.get(1)?,
        fingerprint: row.get(2)?,
        occurrences: row.get(3)?,
        priority: row.get::<_, i64>(4)? as u8,
        is_new: row.get::<_, i64>(5)? != 0,
        raw_excerpt: row.get(6)?,
        scope: NoiseScope::parse(&scope_raw),
        unit_name: row.get(8)?,
        exe_path: row.get(9)?,
        syslog_identifier: row.get(10)?,
        normalized_message: row.get(11)?,
    })
}

fn row_to_blame_result(row: &rusqlite::Row<'_>) -> rusqlite::Result<BlameResultRecord> {
    let conf_raw: String = row.get(5)?;
    let reasons_json: String = row.get(8)?;
    let rollback_raw: Option<String> = row.get(9)?;
    let reasons =
        serde_json::from_str(&reasons_json).map_err(|e| json_column_error(8, "reasons_json", e))?;
    Ok(BlameResultRecord {
        id: row.get(0)?,
        boot_snapshot_id: row.get(1)?,
        transaction_id: row.get(2)?,
        package_name: row.get(3)?,
        score: row.get(4)?,
        confidence: Confidence::parse(&conf_raw),
        old_version: row.get(6)?,
        new_version: row.get(7)?,
        reasons,
        rollback_status: rollback_raw.as_deref().map(RollbackStatus::parse),
        computed_at: row.get(10)?,
    })
}

fn parse_snapshot_backend(raw: &str) -> SnapshotBackend {
    match raw {
        "snapper" => SnapshotBackend::Snapper,
        "timeshift" => SnapshotBackend::Timeshift,
        _ => SnapshotBackend::None,
    }
}

fn parse_timestamp_sec(raw: &str) -> Option<i64> {
    raw.parse::<Timestamp>().ok().map(|t| t.as_second())
}

fn map_open_error(path: &Path, err: rusqlite::Error) -> NadiError {
    if let rusqlite::Error::SqliteFailure(ffi_err, _) = &err {
        if ffi_err.code == rusqlite::ErrorCode::CannotOpen && !path.exists() {
            return NadiError::DbNotFound {
                path: path.to_path_buf(),
            };
        }
        if matches!(
            ffi_err.code,
            rusqlite::ErrorCode::CannotOpen | rusqlite::ErrorCode::ReadOnly
        ) {
            return NadiError::PermissionDenied {
                path: path.to_path_buf(),
            };
        }
    }
    NadiError::from_sqlite(path, err)
}

#[cfg(unix)]
fn create_private_dir_all(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(not(unix))]
fn create_private_dir_all(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

#[cfg(unix)]
fn strip_world_permissions_best_effort(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            let mut perms = meta.permissions();
            perms.set_mode(mode & !0o007);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

#[cfg(not(unix))]
fn strip_world_permissions_best_effort(_path: &Path) {}

#[cfg(unix)]
fn set_mode_best_effort(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.mode() & 0o777 != mode {
            perms.set_mode(mode);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

#[cfg(not(unix))]
fn set_mode_best_effort(_path: &Path, _mode: u32) {}
