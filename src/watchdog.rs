use std::collections::{HashMap, HashSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::db::{
    BaselineSource, BootErrorRecord, HealthStatus, LedgerDb, NewBootError, NewBootSnapshot,
    NoiseObservation, NoiseScope,
};
use crate::error::Result;
use crate::traits::{FailedUnit, JournalEntry, PackageManager, SystemProbe};

pub const MAX_NORMALIZED_CHARS: usize = 300;
pub const MAX_EXCERPT_CHARS: usize = 512;
pub const DEFAULT_MIN_PRIORITY: u8 = 3; // err..emerg (0..=3)

#[derive(Debug, Clone)]
pub struct FingerprintedEntry {
    pub fingerprint: String,
    pub scope: NoiseScope,
    pub unit_name: Option<String>,
    pub exe_path: Option<String>,
    pub syslog_identifier: Option<String>,
    pub normalized_message: String,
    pub sample_message: String,
    pub priority: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogReport {
    pub boot_snapshot_id: i64,
    pub boot_id: String,
    pub kernel_version: String,
    pub health_status: HealthStatus,
    pub baseline_source: BaselineSource,
    pub total_error_count: usize,
    pub new_error_count: usize,
    pub failed_system_unit_count: usize,
    pub failed_user_unit_count: usize,
    pub new_failed_unit_count: usize,
}

/// Pure-ish boot evaluation shared by `watchdog check` and live `blame` fallback.
///
/// Performs only read queries against the ledger and system probes; persistence is
/// left to [`run_check`]. Keeping one implementation guarantees live blame and the
/// watchdog classify baselines, failed units, and correlated errors identically.
#[derive(Debug, Clone)]
pub struct BootEvaluation {
    pub boot_id: String,
    pub kernel_version: String,
    pub prev_boot_id: Option<String>,
    pub last_transaction_id: Option<i64>,
    pub baseline_source: BaselineSource,
    pub health_status: HealthStatus,
    pub failed_system_units: Vec<FailedUnit>,
    pub failed_user_units: Vec<FailedUnit>,
    pub total_error_count: usize,
    pub new_error_count: usize,
    pub new_failed_unit_count: usize,
    pub observations: Vec<NoiseObservation>,
    pub boot_errors: Vec<NewBootError>,
    pub new_errors: Vec<BootErrorRecord>,
}

/// Evaluate current boot health against the warm DB or cold-start journal baseline.
pub fn evaluate_boot(
    db: &LedgerDb,
    probe: &dyn SystemProbe,
    pkg_mgr: &dyn PackageManager,
    now: Timestamp,
) -> Result<BootEvaluation> {
    let boot_id = probe.boot_id()?;
    let kernel_version = probe.kernel_version()?;
    let current_entries = probe.journal_errors("0", DEFAULT_MIN_PRIORITY)?;
    let failed_system_units = probe.failed_system_units()?;
    let mut failed_user_units = probe.failed_user_units(None)?;
    let journal_user_failures = extract_user_unit_failures_from_journal(&current_entries);
    merge_failed_units(&mut failed_user_units, journal_user_failures);

    let last_healthy = db.latest_healthy_boot_snapshot(&boot_id)?;
    let latest_other_boot = db
        .latest_boot_snapshot()?
        .filter(|b| b.boot_id != boot_id)
        .map(|b| b.boot_id);
    let prior_clean_boots = db.count_prior_baseline_boots(&boot_id)?;
    let need_prev1 = latest_other_boot.is_none() || prior_clean_boots < 2;
    let prev1 = if need_prev1 {
        probe.journal_errors("-1", DEFAULT_MIN_PRIORITY)?
    } else {
        Vec::new()
    };
    let prev2 = if prior_clean_boots < 2 {
        probe.journal_errors("-2", DEFAULT_MIN_PRIORITY)?
    } else {
        Vec::new()
    };
    let prev_boot_id = latest_other_boot.or_else(|| prev1.first().map(|e| e.boot_id.clone()));
    let last_transaction_id = db.latest_completed_transaction_id()?;

    let mut known_noise = db.known_noise_fingerprints()?;
    let baseline_source = if prior_clean_boots >= 2 {
        BaselineSource::DbHistory
    } else if !prev1.is_empty() && !prev2.is_empty() {
        known_noise.extend(build_cold_start_noise(&prev1, &prev2));
        BaselineSource::JournalPrevBoots
    } else {
        BaselineSource::None
    };

    // Aggregate current boot journal entries by normalized fingerprint.
    let aggregated = aggregate_entries(&current_entries);
    let mut new_entries_info: Vec<&AggregatedEntry> = Vec::new();
    let mut observations = Vec::with_capacity(aggregated.len());
    let mut boot_errors = Vec::with_capacity(aggregated.len());
    let mut new_errors = Vec::new();
    let mut new_error_count = 0usize;
    let mut has_new_crit = false;

    for agg in &aggregated {
        let is_new = !known_noise.contains(&agg.fp.fingerprint);
        if is_new {
            new_error_count += 1;
            if agg.fp.priority <= 2 {
                has_new_crit = true;
            }
            new_entries_info.push(agg);
            new_errors.push(BootErrorRecord {
                id: 0,
                boot_snapshot_id: 0,
                fingerprint: agg.fp.fingerprint.clone(),
                occurrences: agg.occurrences,
                priority: agg.fp.priority,
                is_new: true,
                raw_excerpt: agg.fp.sample_message.clone(),
                scope: agg.fp.scope,
                unit_name: agg.fp.unit_name.clone(),
                exe_path: agg.fp.exe_path.clone(),
                syslog_identifier: agg.fp.syslog_identifier.clone(),
                normalized_message: agg.fp.normalized_message.clone(),
            });
        }

        observations.push(NoiseObservation {
            fingerprint: agg.fp.fingerprint.clone(),
            scope: agg.fp.scope,
            unit_name: agg.fp.unit_name.clone(),
            exe_path: agg.fp.exe_path.clone(),
            syslog_identifier: agg.fp.syslog_identifier.clone(),
            min_priority: agg.fp.priority,
            sample_message: agg.fp.sample_message.clone(),
            normalized_message: agg.fp.normalized_message.clone(),
            boot_id: boot_id.clone(),
            occurrences: agg.occurrences,
            mark_baseline_noise: false,
        });

        boot_errors.push(NewBootError {
            fingerprint: agg.fp.fingerprint.clone(),
            occurrences: agg.occurrences,
            priority: agg.fp.priority,
            is_new,
            raw_excerpt: agg.fp.sample_message.clone(),
        });
    }

    // Identify newly failed units compared to last healthy boot (if available).
    let prev_failed_names: HashSet<String> = last_healthy
        .as_ref()
        .map(|b| {
            b.failed_system_units
                .iter()
                .chain(b.failed_user_units.iter())
                .map(|u| u.unit.clone())
                .collect()
        })
        .unwrap_or_default();
    let new_failed_unit_count = failed_system_units
        .iter()
        .chain(failed_user_units.iter())
        .filter(|u| !prev_failed_names.contains(&u.unit))
        .count();

    // Check if >= 3 new err entries correlate to packages modified in the recent window.
    let correlated_err_count =
        if new_error_count >= 3 && !has_new_crit && new_failed_unit_count == 0 {
            count_correlated_new_errors(
                db,
                pkg_mgr,
                last_healthy.as_ref().and_then(|b| b.last_transaction_id),
                now,
                &new_entries_info,
            )?
        } else {
            0
        };

    let health_status = classify_health_status(
        new_failed_unit_count,
        has_new_crit,
        new_error_count,
        correlated_err_count,
        failed_system_units.len() + failed_user_units.len(),
    );

    Ok(BootEvaluation {
        boot_id,
        kernel_version,
        prev_boot_id,
        last_transaction_id,
        baseline_source,
        health_status,
        failed_system_units,
        failed_user_units,
        total_error_count: current_entries.len(),
        new_error_count,
        new_failed_unit_count,
        observations,
        boot_errors,
        new_errors,
    })
}

/// Run a full post-boot watchdog check and persist the snapshot and error fingerprints.
pub fn run_check(
    db: &LedgerDb,
    probe: &dyn SystemProbe,
    pkg_mgr: &dyn PackageManager,
    now: Timestamp,
) -> Result<WatchdogReport> {
    let eval = evaluate_boot(db, probe, pkg_mgr, now)?;

    let boot_snapshot_id = db.upsert_boot_snapshot(&NewBootSnapshot {
        boot_id: eval.boot_id.clone(),
        prev_boot_id: eval.prev_boot_id.clone(),
        recorded_at: now.to_string(),
        kernel_version: eval.kernel_version.clone(),
        last_transaction_id: eval.last_transaction_id,
        failed_system_units: eval.failed_system_units.clone(),
        failed_user_units: eval.failed_user_units.clone(),
        total_error_count: eval.total_error_count as i64,
        new_error_count: eval.new_error_count as i64,
        health_status: eval.health_status,
        baseline_source: eval.baseline_source,
    })?;

    db.upsert_noise_and_boot_errors(boot_snapshot_id, &eval.observations, &eval.boot_errors)?;

    Ok(WatchdogReport {
        boot_snapshot_id,
        boot_id: eval.boot_id,
        kernel_version: eval.kernel_version,
        health_status: eval.health_status,
        baseline_source: eval.baseline_source,
        total_error_count: eval.total_error_count,
        new_error_count: eval.new_error_count,
        failed_system_unit_count: eval.failed_system_units.len(),
        failed_user_unit_count: eval.failed_user_units.len(),
        new_failed_unit_count: eval.new_failed_unit_count,
    })
}

/// Classify boot health per `PLAN.md` Section 4.1.
pub fn classify_health_status(
    new_failed_units: usize,
    has_new_crit: bool,
    new_error_count: usize,
    correlated_new_err_count: usize,
    _total_failed_units: usize,
) -> HealthStatus {
    if new_failed_units >= 1 || has_new_crit || correlated_new_err_count >= 3 {
        HealthStatus::Regressed
    } else if new_error_count > 0 {
        HealthStatus::Degraded
    } else {
        HealthStatus::Healthy
    }
}

/// Compute cold-start provisional noise: fingerprints present in BOTH `-1` and `-2` boots.
pub fn build_cold_start_noise(prev1: &[JournalEntry], prev2: &[JournalEntry]) -> HashSet<String> {
    let set1: HashSet<String> = prev1
        .iter()
        .map(|e| compute_fingerprint(e).fingerprint)
        .collect();
    let set2: HashSet<String> = prev2
        .iter()
        .map(|e| compute_fingerprint(e).fingerprint)
        .collect();
    set1.intersection(&set2).cloned().collect()
}

/// Compute deterministic SHA-256 fingerprint for a journal entry.
pub fn compute_fingerprint(entry: &JournalEntry) -> FingerprintedEntry {
    let (scope, unit_name) = classify_scope(entry);
    let unit_or_ident = unit_name
        .as_deref()
        .or(entry.syslog_identifier.as_deref())
        .unwrap_or("unknown");
    let normalized_message = normalize_message(&entry.message);
    let sample_message = sanitize_excerpt(&entry.message, MAX_EXCERPT_CHARS);

    let key = format!("{}|{unit_or_ident}|{normalized_message}", scope.as_str());
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let fingerprint = hex_lower(&digest);

    FingerprintedEntry {
        fingerprint,
        scope,
        unit_name,
        exe_path: entry.exe.clone(),
        syslog_identifier: entry.syslog_identifier.clone(),
        normalized_message,
        sample_message,
        priority: entry.priority,
    }
}

/// Determine source scope and unit/identifier key per `PLAN.md` Section 4.1.
pub fn classify_scope(entry: &JournalEntry) -> (NoiseScope, Option<String>) {
    if entry.transport.as_deref() == Some("kernel") {
        let name = entry
            .syslog_identifier
            .clone()
            .unwrap_or_else(|| "kernel".to_string());
        return (NoiseScope::Kernel, Some(name));
    }
    if let Some(ref user_unit) = entry.systemd_user_unit {
        return (NoiseScope::UserUnit, Some(user_unit.clone()));
    }
    if let Some(ref sys_unit) = entry.systemd_unit {
        if !is_user_manager_unit(sys_unit) {
            return (NoiseScope::SystemUnit, Some(sys_unit.clone()));
        }
    }
    (NoiseScope::Syslog, entry.syslog_identifier.clone())
}

/// Normalize volatile tokens in a journal message deterministically.
pub fn normalize_message(message: &str) -> String {
    let mut s = strip_leading_bracket_prefix(message);
    s = replace_hex_tokens(&s);
    s = replace_uuids(&s);
    s = replace_prefixed_digits(&s, "/dev/i2c-", "/dev/i2c-<N>");
    s = replace_prefixed_digits(&s, "tty", "tty<N>");
    s = replace_prefixed_digits(&s, "session-", "session-<N>");
    s = replace_xauth_tokens(&s);
    s = replace_pid_tid(&s);

    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, MAX_NORMALIZED_CHARS)
}

/// Extract user-unit failure hints directly from journald entries when D-Bus is unavailable.
pub fn extract_user_unit_failures_from_journal(entries: &[JournalEntry]) -> Vec<FailedUnit> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in entries {
        let Some(ref unit) = entry.systemd_user_unit else {
            continue;
        };
        let msg_lower = entry.message.to_ascii_lowercase();
        let failure_text = msg_lower.contains("failed with result")
            || msg_lower.contains("failed to start")
            || (msg_lower.contains("main process exited")
                && msg_lower.contains("status=")
                && !msg_lower.contains("status=0/"));
        // Priority is only a sanity gate on actual failure text; an err/crit log
        // line alone must not fabricate a failed unit.
        let looks_failed = failure_text && entry.priority <= DEFAULT_MIN_PRIORITY;
        if looks_failed && seen.insert(unit.clone()) {
            out.push(FailedUnit {
                unit: unit.clone(),
                load: "loaded".to_string(),
                active: "failed".to_string(),
                sub: "failed".to_string(),
                description: sanitize_excerpt(&entry.message, 120),
                is_user: true,
            });
        }
    }
    out
}

pub fn sanitize_excerpt(message: &str, max_chars: usize) -> String {
    let cleaned: String = message
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else if c.is_control() {
                '?'
            } else {
                c
            }
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, max_chars)
}

struct AggregatedEntry {
    fp: FingerprintedEntry,
    occurrences: i64,
}

fn aggregate_entries(entries: &[JournalEntry]) -> Vec<AggregatedEntry> {
    let mut map: HashMap<String, AggregatedEntry> = HashMap::new();
    let mut order = Vec::new();
    for entry in entries {
        let fp = compute_fingerprint(entry);
        if let Some(existing) = map.get_mut(&fp.fingerprint) {
            existing.occurrences += 1;
            if fp.priority < existing.fp.priority {
                existing.fp.priority = fp.priority;
            }
        } else {
            order.push(fp.fingerprint.clone());
            map.insert(
                fp.fingerprint.clone(),
                AggregatedEntry { fp, occurrences: 1 },
            );
        }
    }
    order.into_iter().filter_map(|k| map.remove(&k)).collect()
}

fn count_correlated_new_errors(
    db: &LedgerDb,
    pkg_mgr: &dyn PackageManager,
    after_tx_id: Option<i64>,
    now: Timestamp,
    new_entries: &[&AggregatedEntry],
) -> Result<usize> {
    let min_sec = now.as_second() - 7 * 24 * 3600;
    let txs = db.transactions_for_blame_window(after_tx_id, 5, min_sec)?;
    let changed_pkgs: HashSet<&str> = txs
        .iter()
        .flat_map(|t| t.deltas.iter().map(|d| d.package_name.as_str()))
        .collect();
    if changed_pkgs.is_empty() {
        return Ok(0);
    }

    let mut owner_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut count = 0usize;
    for agg in new_entries {
        if let Some(ref exe) = agg.fp.exe_path {
            let owner = if let Some(cached) = owner_cache.get(exe) {
                cached.clone()
            } else {
                let resolved = pkg_mgr
                    .query_owner(std::path::Path::new(exe))
                    .ok()
                    .flatten();
                owner_cache.insert(exe.clone(), resolved.clone());
                resolved
            };
            if owner.as_deref().is_some_and(|p| changed_pkgs.contains(p)) {
                count += 1;
                continue;
            }
        }
        let prefixes = crate::correlator::match_subsystem_prefixes(&agg.fp.normalized_message);
        if prefixes
            .iter()
            .any(|pref| changed_pkgs.iter().any(|pkg| pkg.starts_with(pref)))
        {
            count += 1;
        }
    }
    Ok(count)
}

fn merge_failed_units(base: &mut Vec<FailedUnit>, extra: Vec<FailedUnit>) {
    let mut existing: HashSet<String> = base.iter().map(|u| u.unit.clone()).collect();
    for u in extra {
        if existing.insert(u.unit.clone()) {
            base.push(u);
        }
    }
}

fn is_user_manager_unit(unit: &str) -> bool {
    unit.starts_with("user@") && unit.ends_with(".service")
}

/// Strip leading `^\s*\[\s*\d+\]\[\d+\.\d+\]\s*` (e.g. `org_kde_powerdevil`).
fn strip_leading_bracket_prefix(input: &str) -> String {
    let trimmed = input.trim_start();
    let Some(rest) = trimmed.strip_prefix('[') else {
        return input.to_string();
    };
    let Some((first, rest)) = rest.split_once("][") else {
        return input.to_string();
    };
    let Some((second, tail)) = rest.split_once(']') else {
        return input.to_string();
    };
    let first_ok = {
        let f = first.trim();
        !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit())
    };
    let second_ok = {
        let sec = second.trim();
        if let Some((a, b)) = sec.split_once('.') {
            !a.is_empty()
                && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
        } else {
            false
        }
    };
    if first_ok && second_ok {
        tail.trim_start().to_string()
    } else {
        input.to_string()
    }
}

fn replace_hex_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len()
            && bytes[i] == b'0'
            && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let prev_is_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
            if !prev_is_alnum {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                out.push_str("<HEX>");
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 36 <= bytes.len() && is_uuid(&bytes[i..i + 36]) {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let next_ok = i + 36 == bytes.len() || !bytes[i + 36].is_ascii_alphanumeric();
            if prev_ok && next_ok {
                out.push_str("<UUID>");
                i += 36;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_uuid(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    for (idx, &c) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn replace_prefixed_digits(input: &str, prefix: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + prefix.len()..];
        let digit_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digit_len > 0 {
            out.push_str(replacement);
            rest = &after[digit_len..];
        } else {
            out.push_str(prefix);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn replace_xauth_tokens(input: &str) -> String {
    let prefix = "xauth_";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + prefix.len()..];
        let tok_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric())
            .count();
        if tok_len > 0 {
            out.push_str("xauth_<TOK>");
            rest = &after[tok_len..];
        } else {
            out.push_str(prefix);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn replace_pid_tid(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let mut matched = false;
        for kw in ["pid", "PID", "tid", "TID"] {
            let klen = kw.len();
            if i + klen + 2 <= bytes.len()
                && &bytes[i..i + klen] == kw.as_bytes()
                && (bytes[i + klen] == b'=' || bytes[i + klen] == b' ')
                && bytes[i + klen + 1].is_ascii_digit()
            {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                if prev_ok {
                    out.push_str(kw);
                    out.push_str("=<N>");
                    i += klen + 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    matched = true;
                    break;
                }
            }
        }
        if matched {
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}
