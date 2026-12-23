use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::db::{
    BumpClass, CompleteTransactionUpdate, LedgerDb, NewPackageDelta, NewPendingTransaction,
    PackageAction, SyncLogTransaction, TransactionRecord, TransactionStatus,
};
use crate::error::{NadiError, Result};
use crate::traits::SnapshotBackend;

pub const MAX_TARGET_HINTS: usize = 4096;
const PACMAN_CMD_LOOKBACK_BYTES: u64 = 16 * 1024;
const ARCHIVE_SUFFIXES: &[&str] = &[".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz", ".pkg.tar.bz2"];
const ROTATED_PENDING_CLOCK_SKEW_SECS: i64 = 5;
const ROTATED_PENDING_CLOSE_WINDOW_SECS: i64 = 10 * 60;
const ROTATED_PENDING_MAX_LAG_SECS: i64 = 6 * 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLogLine<'a> {
    pub timestamp: &'a str,
    pub tag: &'a str,
    pub message: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedArchiveName {
    pub package_name: String,
    pub version: String,
    pub arch: String,
}

#[derive(Debug, Clone, Default)]
pub struct SliceParseResult {
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub completed: bool,
    pub pre_snapshot_id: Option<String>,
    pub post_snapshot_id: Option<String>,
    pub snapshot_backend: Option<SnapshotBackend>,
    pub deltas: Vec<NewPackageDelta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordPostOutcome {
    pub transaction_id: i64,
    pub delta_count: usize,
    pub status: TransactionStatus,
    pub log_rotated_fallback: bool,
    pub created_fallback_tx: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncLogReport {
    pub parsed: usize,
    pub inserted: usize,
    pub skipped_duplicates: usize,
}

/// Lightweight `(package_name, version) -> (path, arch)` index for cache enrichment.
#[derive(Debug, Default)]
pub struct CacheIndex {
    entries: HashMap<(String, String), (PathBuf, String)>,
}

impl CacheIndex {
    pub fn from_dirs(cache_dirs: &[PathBuf]) -> Self {
        let mut entries = HashMap::new();
        for dir in cache_dirs {
            let Ok(read_dir) = fs::read_dir(dir) else {
                continue;
            };
            for item in read_dir.flatten() {
                let path = item.path();
                let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some(parsed) = parse_archive_filename(fname) else {
                    continue;
                };
                entries
                    .entry((parsed.package_name, parsed.version))
                    .or_insert((path, parsed.arch));
            }
        }
        Self { entries }
    }

    pub fn enrich(&self, delta: &mut NewPackageDelta) {
        if let Some(old_ver) = delta.old_version.as_deref() {
            if let Some((path, arch)) = self
                .entries
                .get(&(delta.package_name.clone(), old_ver.to_string()))
            {
                delta.cached_old_path = Some(path.to_string_lossy().into_owned());
                if delta.arch.is_none() {
                    delta.arch = Some(arch.clone());
                }
            }
        }
        if let Some(new_ver) = delta.new_version.as_deref() {
            if let Some((path, arch)) = self
                .entries
                .get(&(delta.package_name.clone(), new_ver.to_string()))
            {
                delta.cached_new_path = Some(path.to_string_lossy().into_owned());
                if delta.arch.is_none() {
                    delta.arch = Some(arch.clone());
                }
            }
        }
    }
}

/// Record pre-transaction state for `01-nadi-pre.hook`.
pub fn record_pre(db: &LedgerDb, log_path: &Path, stdin: impl BufRead) -> Result<i64> {
    let target_hints = read_stdin_targets(stdin, MAX_TARGET_HINTS);
    let log_offset_start = match fs::metadata(log_path) {
        Ok(meta) => meta.len() as i64,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
        Err(err) => return Err(NadiError::from_io(log_path, err)),
    };
    let pacman_cmd = find_last_pacman_cmd(log_path).ok().flatten();
    let started_at = Timestamp::now().to_string();

    db.insert_pending_transaction(&NewPendingTransaction {
        pacman_cmd,
        started_at,
        log_path: log_path.to_string_lossy().into_owned(),
        log_offset_start,
        target_hints,
    })
}

/// Record post-transaction deltas for `zzz-nadi-post.hook`.
pub fn record_post(
    db: &LedgerDb,
    log_path: &Path,
    cache_dirs: &[PathBuf],
) -> Result<RecordPostOutcome> {
    let cache = CacheIndex::from_dirs(cache_dirs);
    let current_len = fs::metadata(log_path)
        .map_err(|e| NadiError::from_io(log_path, e))?
        .len();
    let log_path_str = log_path.to_string_lossy().into_owned();

    let Some(pending) = db.latest_pending_transaction()? else {
        // Fallback when DB was reset or hook was installed mid-transaction:
        // ingest the most recent transaction block from pacman.log without
        // loading the entire log into memory.
        let mut parser = FullLogParser::new(&log_path_str);
        let mut last: Option<SyncLogTransaction> = None;
        stream_log_lines(log_path, 0, |line, line_start, line_end| {
            if let Some(tx) = parser.push_line(line, line_start, line_end) {
                last = Some(tx);
            }
            Ok(())
        })?;
        if let Some(tx) = parser.finish() {
            last = Some(tx);
        }
        let Some(mut last) = last else {
            return Err(NadiError::InvalidTimestamp {
                raw: log_path_str,
                message: "no pending transaction in DB and no transaction block in pacman.log"
                    .into(),
            });
        };
        for delta in &mut last.deltas {
            cache.enrich(delta);
        }
        let delta_count = last.deltas.len();
        let status = last.status;
        let tx_id = match db.insert_sync_log_transaction(&last)? {
            Some(id) => id,
            None => db
                .find_existing_transaction(
                    &last.log_path,
                    last.log_offset_start,
                    last.log_offset_end,
                    &last.started_at,
                )?
                .unwrap_or(0),
        };
        return Ok(RecordPostOutcome {
            transaction_id: tx_id,
            delta_count,
            status,
            log_rotated_fallback: false,
            created_fallback_tx: true,
        });
    };

    let start_offset = pending.log_offset_start.max(0) as u64;
    let log_rotated = current_len < start_offset;

    if log_rotated {
        eprintln!(
            "[nadi] warning: {} shrank from {} to {} bytes (log rotation/truncation); scanning from offset 0",
            log_path_str, start_offset, current_len
        );
        let matched = find_rotated_pending_tx(log_path, &pending)?;
        if let Some(mut tx) = matched {
            for delta in &mut tx.deltas {
                cache.enrich(delta);
            }
            let delta_count = tx.deltas.len();
            let status = tx.status;
            db.complete_transaction(&CompleteTransactionUpdate {
                id: pending.id,
                status,
                completed_at: tx.completed_at,
                log_offset_end: Some(current_len as i64),
                snapshot_backend: tx.snapshot_backend,
                pre_snapshot_id: tx.pre_snapshot_id,
                post_snapshot_id: tx.post_snapshot_id,
                deltas: tx.deltas,
            })?;
            return Ok(RecordPostOutcome {
                transaction_id: pending.id,
                delta_count,
                status,
                log_rotated_fallback: true,
                created_fallback_tx: false,
            });
        }

        eprintln!(
            "[nadi] warning: could not identify the rotated transaction for pending tx {}; marking it aborted instead of attributing an unrelated log block",
            pending.id
        );
        let update = CompleteTransactionUpdate {
            id: pending.id,
            status: TransactionStatus::Aborted,
            completed_at: None,
            log_offset_end: Some(current_len as i64),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: Vec::new(),
        };
        db.complete_transaction(&update)?;
        return Ok(RecordPostOutcome {
            transaction_id: pending.id,
            delta_count: 0,
            status: TransactionStatus::Aborted,
            log_rotated_fallback: true,
            created_fallback_tx: false,
        });
    }

    let mut slice_parser = SliceParser::new();
    stream_log_lines(log_path, start_offset, |line, _, _| {
        slice_parser.push_line(line);
        Ok(())
    })?;
    let mut parsed = slice_parser.finish();
    for delta in &mut parsed.deltas {
        cache.enrich(delta);
    }

    let status = if parsed.completed {
        TransactionStatus::Completed
    } else {
        TransactionStatus::Aborted
    };
    let delta_count = parsed.deltas.len();

    db.complete_transaction(&CompleteTransactionUpdate {
        id: pending.id,
        status,
        completed_at: parsed.completed_at,
        log_offset_end: Some(current_len as i64),
        snapshot_backend: parsed.snapshot_backend,
        pre_snapshot_id: parsed.pre_snapshot_id,
        post_snapshot_id: parsed.post_snapshot_id,
        deltas: parsed.deltas,
    })?;

    Ok(RecordPostOutcome {
        transaction_id: pending.id,
        delta_count,
        status,
        log_rotated_fallback: false,
        created_fallback_tx: false,
    })
}

/// Idempotently parse and ingest all transactions from `pacman.log` into the ledger.
pub fn sync_log(db: &LedgerDb, log_path: &Path, cache_dirs: &[PathBuf]) -> Result<SyncLogReport> {
    let log_path_str = log_path.to_string_lossy().into_owned();
    let cache = CacheIndex::from_dirs(cache_dirs);
    let mut parser = FullLogParser::new(&log_path_str);
    let mut report = SyncLogReport::default();

    stream_log_lines(log_path, 0, |line, line_start, line_end| {
        if let Some(tx) = parser.push_line(line, line_start, line_end) {
            ingest_sync_transaction(db, &cache, &mut report, tx)?;
        }
        Ok(())
    })?;
    if let Some(tx) = parser.finish() {
        ingest_sync_transaction(db, &cache, &mut report, tx)?;
    }

    Ok(report)
}

fn ingest_sync_transaction(
    db: &LedgerDb,
    cache: &CacheIndex,
    report: &mut SyncLogReport,
    mut tx: SyncLogTransaction,
) -> Result<()> {
    for delta in &mut tx.deltas {
        cache.enrich(delta);
    }
    report.parsed += 1;
    match db.insert_sync_log_transaction(&tx)? {
        Some(_) => report.inserted += 1,
        None => report.skipped_duplicates += 1,
    }
    Ok(())
}

/// Match a rotated log's transaction block against the pending hook transaction.
fn find_rotated_pending_tx(
    log_path: &Path,
    pending: &TransactionRecord,
) -> Result<Option<SyncLogTransaction>> {
    let log_path_str = log_path.to_string_lossy();
    let mut parser = FullLogParser::new(&log_path_str);
    let mut best: Option<(u8, SyncLogTransaction)> = None;
    let mut saw_full_transaction = false;

    stream_log_lines(log_path, 0, |line, line_start, line_end| {
        if let Some(tx) = parser.push_line(line, line_start, line_end) {
            saw_full_transaction = true;
            consider_rotated_candidate(pending, tx, &mut best);
        }
        Ok(())
    })?;
    if let Some(tx) = parser.finish() {
        saw_full_transaction = true;
        consider_rotated_candidate(pending, tx, &mut best);
    }

    if let Some((_, tx)) = best {
        return Ok(Some(tx));
    }
    if saw_full_transaction {
        return Ok(None);
    }

    // The rotated log may begin mid-transaction (only ALPM actions/completed
    // remain, without a `transaction started` line).
    let mut slice_parser = SliceParser::new();
    stream_log_lines(log_path, 0, |line, _, _| {
        slice_parser.push_line(line);
        Ok(())
    })?;
    let parsed = slice_parser.finish();
    if !pending_matches_slice_remnant(pending, &parsed) {
        return Ok(None);
    }
    let status = if parsed.completed {
        TransactionStatus::Completed
    } else {
        TransactionStatus::Aborted
    };
    Ok(Some(SyncLogTransaction {
        status,
        pacman_cmd: pending.pacman_cmd.clone(),
        started_at: pending.started_at.clone(),
        completed_at: parsed.completed_at,
        log_path: log_path_str.into_owned(),
        log_offset_start: 0,
        log_offset_end: None,
        snapshot_backend: parsed.snapshot_backend,
        pre_snapshot_id: parsed.pre_snapshot_id,
        post_snapshot_id: parsed.post_snapshot_id,
        deltas: parsed.deltas,
    }))
}

fn consider_rotated_candidate(
    pending: &TransactionRecord,
    tx: SyncLogTransaction,
    best: &mut Option<(u8, SyncLogTransaction)>,
) {
    let Some(score) = pending_tx_match_score(pending, &tx) else {
        return;
    };
    let replace = match best {
        Some((best_score, _)) => score >= *best_score,
        None => true,
    };
    if replace {
        *best = Some((score, tx));
    }
}

fn pending_target_hints(pending: &TransactionRecord) -> Vec<String> {
    serde_json::from_str(&pending.target_hint_json).unwrap_or_default()
}

fn pending_tx_match_score(pending: &TransactionRecord, tx: &SyncLogTransaction) -> Option<u8> {
    let hints = pending_target_hints(pending);
    let mut marker_score = 0u8;

    if let (Some(pending_cmd), Some(tx_cmd)) = (&pending.pacman_cmd, &tx.pacman_cmd) {
        if pending_cmd != tx_cmd {
            return None;
        }
        marker_score += 4;
    }
    if !hints.is_empty() && !tx.deltas.is_empty() {
        let matches_hint = tx
            .deltas
            .iter()
            .any(|d| hints.iter().any(|h| h == &d.package_name));
        if !matches_hint {
            return None;
        }
        marker_score += 3;
    }

    let time_score = match (
        parse_log_timestamp(&pending.started_at),
        parse_log_timestamp(&tx.started_at),
    ) {
        (Some(pending_started), Some(tx_started)) => {
            let lag = tx_started.as_second() - pending_started.as_second();
            if !(-ROTATED_PENDING_CLOCK_SKEW_SECS..=ROTATED_PENDING_MAX_LAG_SECS).contains(&lag) {
                return None;
            }
            if marker_score == 0 && lag > ROTATED_PENDING_CLOSE_WINDOW_SECS {
                return None;
            }
            1
        }
        _ => 0,
    };

    let score = marker_score + time_score;
    if score == 0 {
        None
    } else {
        Some(score)
    }
}

fn pending_matches_slice_remnant(pending: &TransactionRecord, parsed: &SliceParseResult) -> bool {
    if parsed.deltas.is_empty()
        && !parsed.completed
        && parsed.pre_snapshot_id.is_none()
        && parsed.post_snapshot_id.is_none()
    {
        return false;
    }
    let hints = pending_target_hints(pending);
    if !hints.is_empty() && !parsed.deltas.is_empty() {
        return parsed
            .deltas
            .iter()
            .any(|d| hints.iter().any(|h| h == &d.package_name));
    }
    true
}

fn parse_log_timestamp(raw: &str) -> Option<Timestamp> {
    if let Ok(ts) = raw.parse::<Timestamp>() {
        return Some(ts);
    }
    let bytes = raw.as_bytes();
    if bytes.len() > 5 {
        let sign_idx = bytes.len() - 5;
        let sign = bytes[sign_idx];
        if (sign == b'+' || sign == b'-') && bytes[sign_idx + 1..].iter().all(u8::is_ascii_digit) {
            let normalized = format!("{}:{}", &raw[..raw.len() - 2], &raw[raw.len() - 2..]);
            return normalized.parse::<Timestamp>().ok();
        }
    }
    None
}

/// Read up to `max_entries` trimmed, non-empty package names from hook `stdin`.
pub fn read_stdin_targets(stdin: impl BufRead, max_entries: usize) -> Vec<String> {
    let mut targets = Vec::new();
    for line in stdin.lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        targets.push(trimmed.to_string());
        if targets.len() >= max_entries {
            break;
        }
    }
    targets
}

/// Find the most recent `[PACMAN] Running '...'` command within the last 16 KB of `log_path`.
pub fn find_last_pacman_cmd(log_path: &Path) -> Result<Option<String>> {
    let mut file = File::open(log_path).map_err(|e| NadiError::from_io(log_path, e))?;
    let len = file
        .metadata()
        .map_err(|e| NadiError::from_io(log_path, e))?
        .len();
    let start = len.saturating_sub(PACMAN_CMD_LOOKBACK_BYTES);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| NadiError::from_io(log_path, e))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| NadiError::from_io(log_path, e))?;
    Ok(find_last_pacman_cmd_in_bytes(&buf))
}

/// Pure helper extracting the last `[PACMAN] Running '...'` line from raw bytes.
pub fn find_last_pacman_cmd_in_bytes(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut last_cmd = None;
    for line in text.lines() {
        if let Some(parsed) = parse_log_line(line) {
            if parsed.tag == "PACMAN" {
                if let Some(cmd) = parse_pacman_running(parsed.message) {
                    last_cmd = Some(cmd);
                }
            }
        }
    }
    last_cmd
}

/// Parse a single `[timestamp] [TAG] message` line from `pacman.log`.
pub fn parse_log_line(line: &str) -> Option<ParsedLogLine<'_>> {
    let rest = line.strip_prefix('[')?;
    let (timestamp, rest) = rest.split_once("] [")?;
    let (tag, message) = rest.split_once("] ")?;
    Some(ParsedLogLine {
        timestamp,
        tag,
        message,
    })
}

/// Parse `Running 'pacman -Syu'` from a `[PACMAN]` log message.
pub fn parse_pacman_running(message: &str) -> Option<String> {
    let inner = message.strip_prefix("Running '")?.strip_suffix('\'')?;
    Some(inner.to_string())
}

/// Parse `[ALPM-SCRIPTLET] ==> <config>: <id>` emitted by `snap-pac`.
pub fn parse_snap_pac_line(message: &str) -> Option<(String, String)> {
    let rest = message.trim().strip_prefix("==> ")?;
    let (config, id) = rest.split_once(": ")?;
    let config = config.trim();
    let id = id.trim();
    if config.is_empty() || id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((config.to_string(), id.to_string()))
}

/// Parse an ALPM package action line (installed, upgraded, downgraded, reinstalled, removed).
pub fn parse_alpm_action(message: &str) -> Option<NewPackageDelta> {
    let (action, rest) = if let Some(r) = message.strip_prefix("installed ") {
        (PackageAction::Installed, r)
    } else if let Some(r) = message.strip_prefix("upgraded ") {
        (PackageAction::Upgraded, r)
    } else if let Some(r) = message.strip_prefix("downgraded ") {
        (PackageAction::Downgraded, r)
    } else if let Some(r) = message.strip_prefix("reinstalled ") {
        (PackageAction::Reinstalled, r)
    } else {
        let r = message.strip_prefix("removed ")?;
        (PackageAction::Removed, r)
    };

    let rest = rest.strip_suffix(')')?;
    let (pkg, ver_spec) = rest.rsplit_once(" (")?;
    let pkg = pkg.trim();
    if pkg.is_empty() || ver_spec.is_empty() {
        return None;
    }

    let (old_version, new_version, bump_class) = match action {
        PackageAction::Installed => (None, Some(ver_spec.to_string()), BumpClass::None),
        PackageAction::Removed => (Some(ver_spec.to_string()), None, BumpClass::None),
        PackageAction::Reinstalled => (
            Some(ver_spec.to_string()),
            Some(ver_spec.to_string()),
            BumpClass::None,
        ),
        PackageAction::Upgraded | PackageAction::Downgraded => {
            let (old_v, new_v) = ver_spec.split_once(" -> ")?;
            let bump = classify_bump(old_v, new_v);
            (Some(old_v.to_string()), Some(new_v.to_string()), bump)
        }
    };

    Some(NewPackageDelta {
        package_name: pkg.to_string(),
        action,
        old_version,
        new_version,
        arch: None,
        cached_old_path: None,
        cached_new_path: None,
        bump_class,
    })
}

/// Incrementally parse a `pacman.log` slice between `log_offset_start` and EOF.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum SnapPhase {
    #[default]
    Unknown,
    Pre,
    Post,
}

#[derive(Debug, Default)]
struct SliceParser {
    out: SliceParseResult,
    seen_started: bool,
    phase: SnapPhase,
    pre_snaps: Vec<(String, String)>,
    post_snaps: Vec<(String, String)>,
    ambiguous_snaps: Vec<(String, String)>,
}

impl SliceParser {
    fn new() -> Self {
        Self::default()
    }

    fn push_line(&mut self, line: &str) {
        let Some(parsed) = parse_log_line(line) else {
            return;
        };
        match parsed.tag {
            "ALPM" => {
                if parsed.message.contains("snap-pac-pre.hook") {
                    self.phase = SnapPhase::Pre;
                } else if parsed.message.contains("snap-pac-post.hook") {
                    self.phase = SnapPhase::Post;
                } else if parsed.message == "transaction started" {
                    self.seen_started = true;
                    self.out.started_at = Some(parsed.timestamp.to_string());
                    if self.phase == SnapPhase::Pre {
                        self.phase = SnapPhase::Unknown;
                    }
                } else if parsed.message == "transaction completed" {
                    self.out.completed = true;
                    self.out.completed_at = Some(parsed.timestamp.to_string());
                    if self.phase == SnapPhase::Pre {
                        self.phase = SnapPhase::Unknown;
                    }
                } else if let Some(delta) = parse_alpm_action(parsed.message) {
                    self.out.deltas.push(delta);
                }
            }
            "ALPM-SCRIPTLET" => {
                if let Some(snap) = parse_snap_pac_line(parsed.message) {
                    match self.phase {
                        SnapPhase::Pre => self.pre_snaps.push(snap),
                        SnapPhase::Post => self.post_snaps.push(snap),
                        SnapPhase::Unknown => {
                            if self.out.completed {
                                self.post_snaps.push(snap);
                            } else if !self.seen_started {
                                self.pre_snaps.push(snap);
                            } else {
                                self.ambiguous_snaps.push(snap);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn finish(mut self) -> SliceParseResult {
        if !self.ambiguous_snaps.is_empty() {
            if self.out.completed && self.post_snaps.is_empty() {
                self.post_snaps.extend(self.ambiguous_snaps);
            } else if self.pre_snaps.is_empty() {
                self.pre_snaps.extend(self.ambiguous_snaps);
            } else {
                self.post_snaps.extend(self.ambiguous_snaps);
            }
        }
        self.out.pre_snapshot_id = pick_preferred_snapshot(&self.pre_snaps);
        self.out.post_snapshot_id = pick_preferred_snapshot(&self.post_snaps);
        if self.out.pre_snapshot_id.is_some() || self.out.post_snapshot_id.is_some() {
            self.out.snapshot_backend = Some(SnapshotBackend::Snapper);
        }
        self.out
    }
}

/// Parse a `pacman.log` slice between `log_offset_start` (from pre-hook) and EOF.
pub fn parse_log_slice(slice: &str) -> SliceParseResult {
    let mut parser = SliceParser::new();
    for line in slice.lines() {
        parser.push_line(line);
    }
    parser.finish()
}

/// Stream-parse a complete `pacman.log` from a byte offset into ordered transactions.
///
/// Byte offsets are computed from the raw file bytes before lossy UTF-8 conversion,
/// so malformed byte sequences cannot shift stored offsets.
#[derive(Debug)]
struct FullLogParser<'a> {
    log_path: &'a str,
    current_pacman_cmd: Option<String>,
    pending_pre_snaps: Vec<(String, String)>,
    current_tx: Option<InProgressTx>,
    in_post_hook_window: bool,
}

impl<'a> FullLogParser<'a> {
    fn new(log_path: &'a str) -> Self {
        Self {
            log_path,
            current_pacman_cmd: None,
            pending_pre_snaps: Vec::new(),
            current_tx: None,
            in_post_hook_window: false,
        }
    }

    fn take_current(&mut self) -> Option<SyncLogTransaction> {
        self.current_tx
            .take()
            .map(|tx| tx.into_sync_log(self.log_path))
    }

    fn push_line(
        &mut self,
        line: &str,
        line_start: i64,
        line_end: i64,
    ) -> Option<SyncLogTransaction> {
        let parsed = parse_log_line(line)?;
        let mut emitted = None;

        match parsed.tag {
            "PACMAN" => {
                if self.in_post_hook_window {
                    emitted = self.take_current();
                    self.in_post_hook_window = false;
                }
                if let Some(cmd) = parse_pacman_running(parsed.message) {
                    self.current_pacman_cmd = Some(cmd);
                    self.pending_pre_snaps.clear();
                }
            }
            "ALPM" => {
                if parsed.message.contains("snap-pac-pre.hook") {
                    if self.in_post_hook_window {
                        emitted = self.take_current();
                        self.in_post_hook_window = false;
                    }
                    self.pending_pre_snaps.clear();
                } else if parsed.message.contains("snap-pac-post.hook") {
                    if let Some(tx) = self.current_tx.as_mut() {
                        self.in_post_hook_window = true;
                        tx.log_offset_end = line_end;
                    }
                } else if parsed.message == "transaction started" {
                    emitted = self.take_current();
                    self.in_post_hook_window = false;
                    self.current_tx = Some(InProgressTx {
                        pacman_cmd: self.current_pacman_cmd.clone(),
                        started_at: parsed.timestamp.to_string(),
                        completed_at: None,
                        completed: false,
                        log_offset_start: line_start,
                        log_offset_end: line_end,
                        pre_snaps: std::mem::take(&mut self.pending_pre_snaps),
                        post_snaps: Vec::new(),
                        deltas: Vec::new(),
                    });
                } else if parsed.message == "transaction completed" {
                    if let Some(tx) = self.current_tx.as_mut() {
                        tx.completed = true;
                        tx.completed_at = Some(parsed.timestamp.to_string());
                        tx.log_offset_end = line_end;
                        self.in_post_hook_window = true;
                    }
                } else if parsed.message == "transaction failed"
                    || parsed.message == "transaction interrupted"
                {
                    if let Some(mut tx) = self.current_tx.take() {
                        tx.completed = false;
                        tx.log_offset_end = line_end;
                        emitted = Some(tx.into_sync_log(self.log_path));
                    }
                    self.in_post_hook_window = false;
                } else if let Some(delta) = parse_alpm_action(parsed.message) {
                    if let Some(tx) = self.current_tx.as_mut() {
                        tx.deltas.push(delta);
                        tx.log_offset_end = line_end;
                    }
                } else if self.in_post_hook_window {
                    if let Some(tx) = self.current_tx.as_mut() {
                        tx.log_offset_end = line_end;
                    }
                }
            }
            "ALPM-SCRIPTLET" => {
                if let Some(snap) = parse_snap_pac_line(parsed.message) {
                    if self.in_post_hook_window {
                        if let Some(tx) = self.current_tx.as_mut() {
                            tx.post_snaps.push(snap);
                            tx.log_offset_end = line_end;
                        }
                    } else if self.current_tx.is_none() {
                        self.pending_pre_snaps.push(snap);
                    }
                }
            }
            _ => {}
        }

        emitted
    }

    fn finish(&mut self) -> Option<SyncLogTransaction> {
        self.take_current()
    }
}

/// Parse an entire `pacman.log` into ordered transaction records with exact byte offsets.
pub fn parse_full_log(content: &str, log_path: &str) -> Vec<SyncLogTransaction> {
    let mut parser = FullLogParser::new(log_path);
    let mut transactions = Vec::new();
    let mut byte_offset: i64 = 0;
    for chunk in content.split_inclusive('\n') {
        let line_start = byte_offset;
        let line_end = byte_offset + chunk.len() as i64;
        byte_offset = line_end;
        let line = chunk.trim_end_matches(['\r', '\n']);
        if let Some(tx) = parser.push_line(line, line_start, line_end) {
            transactions.push(tx);
        }
    }
    if let Some(tx) = parser.finish() {
        transactions.push(tx);
    }
    transactions
}

/// Parse a pacman archive filename from the right to support epochs, hyphens, and multi-arch suffixes.
pub fn parse_archive_filename(filename: &str) -> Option<ParsedArchiveName> {
    if filename.ends_with(".sig") || filename.ends_with(".part") {
        return None;
    }
    let stem = ARCHIVE_SUFFIXES
        .iter()
        .find_map(|suffix| filename.strip_suffix(suffix))?;

    let (rest, arch) = stem.rsplit_once('-')?;
    let (rest, pkgrel) = rest.rsplit_once('-')?;
    let (package_name, pkgver) = rest.rsplit_once('-')?;

    if package_name.is_empty() || pkgver.is_empty() || pkgrel.is_empty() || arch.is_empty() {
        return None;
    }

    Some(ParsedArchiveName {
        package_name: package_name.to_string(),
        version: format!("{pkgver}-{pkgrel}"),
        arch: arch.to_string(),
    })
}

/// Classify an Arch version change (`[epoch:]pkgver-pkgrel`).
pub fn classify_bump(old_ver: &str, new_ver: &str) -> BumpClass {
    if old_ver == new_ver {
        return BumpClass::None;
    }

    let (old_epoch, old_pkgver, old_pkgrel) = split_evr(old_ver);
    let (new_epoch, new_pkgver, new_pkgrel) = split_evr(new_ver);

    if old_epoch != new_epoch {
        return BumpClass::Epoch;
    }

    if old_pkgver != new_pkgver {
        let old_parts: Vec<&str> = old_pkgver.split('.').collect();
        let new_parts: Vec<&str> = new_pkgver.split('.').collect();
        let max_len = old_parts.len().max(new_parts.len());
        for idx in 0..max_len {
            let a = old_parts.get(idx).copied().unwrap_or("0");
            let b = new_parts.get(idx).copied().unwrap_or("0");
            if a != b {
                return match idx {
                    0 => BumpClass::Major,
                    1 => BumpClass::Minor,
                    _ => BumpClass::Patch,
                };
            }
        }
        return BumpClass::Patch;
    }

    if old_pkgrel != new_pkgrel {
        return BumpClass::Pkgrel;
    }

    BumpClass::None
}

#[derive(Debug)]
struct InProgressTx {
    pacman_cmd: Option<String>,
    started_at: String,
    completed_at: Option<String>,
    completed: bool,
    log_offset_start: i64,
    log_offset_end: i64,
    pre_snaps: Vec<(String, String)>,
    post_snaps: Vec<(String, String)>,
    deltas: Vec<NewPackageDelta>,
}

impl InProgressTx {
    fn into_sync_log(self, log_path: &str) -> SyncLogTransaction {
        let pre_snapshot_id = pick_preferred_snapshot(&self.pre_snaps);
        let post_snapshot_id = pick_preferred_snapshot(&self.post_snaps);
        let snapshot_backend = if pre_snapshot_id.is_some() || post_snapshot_id.is_some() {
            Some(SnapshotBackend::Snapper)
        } else {
            None
        };
        SyncLogTransaction {
            status: if self.completed {
                TransactionStatus::Completed
            } else {
                TransactionStatus::Aborted
            },
            pacman_cmd: self.pacman_cmd,
            started_at: self.started_at,
            completed_at: self.completed_at,
            log_path: log_path.to_string(),
            log_offset_start: self.log_offset_start,
            log_offset_end: Some(self.log_offset_end),
            snapshot_backend,
            pre_snapshot_id,
            post_snapshot_id,
            deltas: self.deltas,
        }
    }
}

fn pick_preferred_snapshot(snaps: &[(String, String)]) -> Option<String> {
    snaps
        .iter()
        .find(|(cfg, _)| cfg == "root")
        .or_else(|| snaps.first())
        .map(|(_, id)| id.clone())
}

fn split_evr(ver: &str) -> (&str, &str, &str) {
    let (epoch, rest) = match ver.split_once(':') {
        Some((e, r)) => (e, r),
        None => ("0", ver),
    };
    let (pkgver, pkgrel) = match rest.rsplit_once('-') {
        Some((v, r)) => (v, r),
        None => (rest, "0"),
    };
    (epoch, pkgver, pkgrel)
}

fn stream_log_lines(
    path: &Path,
    start_offset: u64,
    mut on_line: impl FnMut(&str, i64, i64) -> Result<()>,
) -> Result<()> {
    let mut file = File::open(path).map_err(|e| NadiError::from_io(path, e))?;
    file.seek(SeekFrom::Start(start_offset))
        .map_err(|e| NadiError::from_io(path, e))?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut offset = start_offset as i64;
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| NadiError::from_io(path, e))?;
        if n == 0 {
            break;
        }
        let line_start = offset;
        let line_end = offset + n as i64;
        offset = line_end;
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim_end_matches(['\r', '\n']);
        on_line(line, line_start, line_end)?;
    }
    Ok(())
}
