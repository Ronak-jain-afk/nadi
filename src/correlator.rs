use std::collections::{HashMap, HashSet};
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::db::{
    BaselineSource, BlameReason, BootErrorRecord, BootSnapshotRecord, Confidence, HealthStatus,
    LedgerDb, NewBlameResult, NoiseScope, PackageAction, PackageDeltaRecord, TransactionWithDeltas,
};
use crate::error::Result;
use crate::sys::strip_dep_name;
use crate::traits::{FailedUnit, LocalPackageMeta, PackageManager, SystemProbe};
use crate::watchdog;

pub const DEFAULT_LOOKBACK_TX_COUNT: usize = 5;
pub const DEFAULT_LOOKBACK_DAYS_SECS: i64 = 7 * 24 * 3600;
pub const DEFAULT_MIN_SCORE: i32 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspectResult {
    pub transaction_id: Option<i64>,
    pub tx_completed_at: String,
    pub package_name: String,
    pub action: PackageAction,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub score: i32,
    pub confidence: Confidence,
    pub critical_class: bool,
    pub reasons: Vec<BlameReason>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlameReport {
    pub boot_id: String,
    pub kernel_version: String,
    pub health_status: HealthStatus,
    pub baseline_source: BaselineSource,
    pub failed_units: Vec<FailedUnit>,
    pub new_errors: Vec<BootErrorRecord>,
    pub suspects: Vec<SuspectResult>,
    pub persisted: bool,
    pub window_tx_count: usize,
}

/// Return true if a kernel journal line is oops register/code/stack boilerplate
/// that adds noise ahead of actionable errors.
pub fn is_kernel_oops_boilerplate(message: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "Modules linked in:",
        "Code:",
        "RSP:",
        "RAX:",
        "RBX:",
        "RCX:",
        "RDX:",
        "RSI:",
        "RDI:",
        "RBP:",
        "R08:",
        "R09:",
        "R10:",
        "R11:",
        "R12:",
        "R13:",
        "R14:",
        "R15:",
        "FS:",
        "GS:",
        "CS:",
        "DS:",
        "ES:",
        "CR0:",
        "CR2:",
        "CR3:",
        "CR4:",
        "DR0:",
        "DR1:",
        "DR2:",
        "DR3:",
        "DR6:",
        "DR7:",
        "Call Trace:",
        "<TASK>",
        "</TASK>",
        "---[ end trace",
    ];

    let trimmed = message.trim_start();
    if PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    if trimmed.contains("Modules linked in:") {
        return true;
    }
    // Raw kernel stack frame lines like `? __x64_sys_ioctl+0x94/0xd0`
    if trimmed.starts_with("? ") && trimmed.contains("+0x") {
        return true;
    }
    false
}

/// Filter out kernel `Modules linked in:` wrapped dumps and oops register/stack
/// boilerplate for display, returning `(actionable_errors, hidden_count)`.
pub fn filter_actionable_errors(errors: &[BootErrorRecord]) -> (Vec<&BootErrorRecord>, usize) {
    let dump_mask = kernel_module_dump_mask(errors);
    let mut visible = Vec::with_capacity(errors.len());
    let mut hidden = 0usize;

    for (err, is_dump_line) in errors.iter().zip(dump_mask) {
        let is_boilerplate = err.scope == NoiseScope::Kernel
            && (is_dump_line
                || is_kernel_oops_boilerplate(&err.raw_excerpt)
                || is_kernel_oops_boilerplate(&err.normalized_message));
        if is_boilerplate {
            hidden += 1;
        } else {
            visible.push(err);
        }
    }

    (visible, hidden)
}

/// Return true if a suspect has at least one direct error, unit, subsystem,
/// or dependency signal match (excluding recency/bump-only noise).
pub fn has_signal_match(suspect: &SuspectResult) -> bool {
    suspect.reasons.iter().any(|r| {
        matches!(
            r.code.as_str(),
            "DIRECT_EXE_OWNER" | "FAILED_UNIT_OWNER" | "KERNEL_SUBSYSTEM_MATCH" | "DEPENDENCY_LINK"
        )
    })
}

/// Identify kernel `Modules linked in:` lines and their wrapped continuation lines
/// up to the next `CPU:` / `Call Trace:` / `end trace` marker so loaded module lists
/// do not cause false-positive subsystem blame.
pub fn kernel_module_dump_mask(errors: &[BootErrorRecord]) -> Vec<bool> {
    let mut in_dump = false;
    let mut mask = Vec::with_capacity(errors.len());

    for err in errors {
        if err.scope != NoiseScope::Kernel {
            mask.push(false);
            continue;
        }
        let msg = err.normalized_message.trim_start();
        if msg.contains("Modules linked in:") {
            in_dump = true;
            mask.push(true);
            continue;
        }
        if in_dump {
            if msg.starts_with("CPU:") || msg.contains("Call Trace:") || msg.contains("end trace") {
                in_dump = false;
                mask.push(false);
            } else {
                mask.push(true);
            }
        } else {
            mask.push(false);
        }
    }

    mask
}

/// Deterministic subsystem keyword -> package prefix map (`PLAN.md` Section 4.2).
pub fn match_subsystem_prefixes(message: &str) -> Vec<&'static str> {
    // Exclude kernel stack-trace module dumps (e.g. `Modules linked in: ... snd_sof ...`)
    // so unrelated loaded modules don't trigger false-positive subsystem blame.
    if message.contains("Modules linked in:") {
        return Vec::new();
    }

    const RULES: &[(&[&str], &[&str])] = &[
        (
            &["NVRM:", "nvidia-drm", "nvidia_modeset", "nvidia_uvm"],
            &["nvidia", "linux-cachyos-nvidia", "lib32-nvidia"],
        ),
        (
            &["amdgpu", "i915", "xe ", "drm:"],
            &[
                "linux",
                "mesa",
                "vulkan-radeon",
                "vulkan-intel",
                "linux-firmware",
            ],
        ),
        (
            &["snd_", "pipewire", "wireplumber", "alsa"],
            &["pipewire", "libpipewire", "wireplumber", "alsa-"],
        ),
        (
            &["kwin", "plasmashell", "sddm", "wayland"],
            &[
                "kwin",
                "plasma-workspace",
                "sddm",
                "wayland",
                "qt6-base",
                "mesa",
            ],
        ),
        (
            &["bluetooth", "btusb", "bluez"],
            &["bluez", "linux-firmware", "linux"],
        ),
        (
            &[
                "iwlwifi",
                "mt7921",
                "r8169",
                "NetworkManager",
                "wpa_supplicant",
            ],
            &[
                "networkmanager",
                "wpa_supplicant",
                "linux-firmware",
                "linux",
            ],
        ),
        (
            &["btrfs", "ext4", "nvme", "suspend", "PM: ", "ACPI"],
            &["linux", "systemd"],
        ),
    ];

    let mut prefixes = Vec::new();
    for (keywords, pkgs) in RULES {
        if keywords.iter().any(|kw| message.contains(kw)) {
            for p in *pkgs {
                if !prefixes.contains(p) {
                    prefixes.push(*p);
                }
            }
        }
    }
    prefixes
}

/// High-impact package classes (`PLAN.md` Section 4.2).
pub fn is_critical_class(pkg_name: &str) -> bool {
    pkg_name.starts_with("linux")
        || pkg_name.starts_with("nvidia")
        || pkg_name.starts_with("lib32-nvidia")
        || pkg_name.starts_with("vulkan-")
        || pkg_name.starts_with("pipewire")
        || pkg_name == "libpipewire"
        || matches!(
            pkg_name,
            "mesa"
                | "kwin"
                | "hyprland"
                | "sway"
                | "mutter"
                | "wireplumber"
                | "systemd"
                | "mkinitcpio"
                | "glibc"
        )
}

/// Map score to deterministic confidence band (`PLAN.md` Section 4.2 Step 4).
pub fn score_to_confidence(score: i32) -> Confidence {
    if score >= 75 {
        Confidence::High
    } else if score >= 40 {
        Confidence::Medium
    } else {
        Confidence::Low
    }
}

/// Run deterministic blame analysis for a recorded boot (or live current boot).
///
/// If `db` is opened read-only, results are computed purely in-memory with `persisted = false`.
pub fn run_blame(
    db: &LedgerDb,
    probe: &dyn SystemProbe,
    pkg_mgr: &dyn PackageManager,
    boot_id_filter: Option<&str>,
    include_all: bool,
    now: Timestamp,
) -> Result<BlameReport> {
    let snapshot_opt: Option<BootSnapshotRecord> = if let Some(bid) = boot_id_filter {
        db.get_boot_snapshot_by_boot_id(bid)?
    } else {
        db.latest_boot_snapshot()?
    };

    let (
        boot_id,
        kernel_version,
        health_status,
        baseline_source,
        failed_units,
        new_errors,
        snapshot_id,
    ) = if let Some(snap) = snapshot_opt {
        let mut units = snap.failed_system_units.clone();
        units.extend(snap.failed_user_units.clone());
        let errors = db.get_boot_errors(snap.id, true)?;
        (
            snap.boot_id,
            snap.kernel_version,
            snap.health_status,
            snap.baseline_source,
            units,
            errors,
            Some(snap.id),
        )
    } else {
        // Live in-memory fallback when no watchdog snapshot exists yet.
        let boot_id = probe.boot_id()?;
        let kernel_version = probe.kernel_version()?;
        let entries = probe.journal_errors("0", watchdog::DEFAULT_MIN_PRIORITY)?;
        let mut units = probe.failed_system_units()?;
        let user_units = probe.failed_user_units(None)?;
        units.extend(user_units);
        let j_user = watchdog::extract_user_unit_failures_from_journal(&entries);
        for ju in j_user {
            if !units.iter().any(|u| u.unit == ju.unit) {
                units.push(ju);
            }
        }
        let mut known_noise = db.known_noise_fingerprints().unwrap_or_default();
        let prior_clean_boots = db.count_prior_baseline_boots(&boot_id).unwrap_or(0);
        let baseline_source = if prior_clean_boots >= 2 {
            BaselineSource::DbHistory
        } else {
            let prev1 = probe
                .journal_errors("-1", watchdog::DEFAULT_MIN_PRIORITY)
                .unwrap_or_default();
            let prev2 = probe
                .journal_errors("-2", watchdog::DEFAULT_MIN_PRIORITY)
                .unwrap_or_default();
            if !prev1.is_empty() && !prev2.is_empty() {
                let cold = watchdog::build_cold_start_noise(&prev1, &prev2);
                known_noise.extend(cold);
                BaselineSource::JournalPrevBoots
            } else {
                BaselineSource::None
            }
        };
        let mut seen_fp = HashSet::new();
        let mut errors = Vec::new();
        let mut has_crit = false;
        for entry in &entries {
            let fp = watchdog::compute_fingerprint(entry);
            if known_noise.contains(&fp.fingerprint) || !seen_fp.insert(fp.fingerprint.clone()) {
                continue;
            }
            if fp.priority <= 2 {
                has_crit = true;
            }
            errors.push(BootErrorRecord {
                id: 0,
                boot_snapshot_id: 0,
                fingerprint: fp.fingerprint,
                occurrences: 1,
                priority: fp.priority,
                is_new: true,
                raw_excerpt: fp.sample_message,
                scope: fp.scope,
                unit_name: fp.unit_name,
                exe_path: fp.exe_path,
                syslog_identifier: fp.syslog_identifier,
                normalized_message: fp.normalized_message,
            });
        }
        let health =
            watchdog::classify_health_status(units.len(), has_crit, errors.len(), 0, units.len());
        (
            boot_id,
            kernel_version,
            health,
            baseline_source,
            units,
            errors,
            None,
        )
    };

    let last_healthy_tx_id = db
        .latest_healthy_boot_snapshot(&boot_id)?
        .and_then(|b| b.last_transaction_id);
    let min_started_sec = now.as_second() - DEFAULT_LOOKBACK_DAYS_SECS;
    let window_txs = db.transactions_for_blame_window(
        last_healthy_tx_id,
        DEFAULT_LOOKBACK_TX_COUNT,
        min_started_sec,
    )?;

    let local_pkgs = pkg_mgr.local_packages().unwrap_or_default();
    let all_suspects = score_candidates(
        &window_txs,
        &failed_units,
        &new_errors,
        pkg_mgr,
        &local_pkgs,
    );

    let persisted = if !db.is_read_only() {
        if let Some(bid) = snapshot_id {
            let computed_at = now.to_string();
            let db_rows: Vec<NewBlameResult> = all_suspects
                .iter()
                .filter(|s| s.score >= DEFAULT_MIN_SCORE && has_signal_match(s))
                .map(|s| NewBlameResult {
                    transaction_id: s.transaction_id,
                    package_name: s.package_name.clone(),
                    score: s.score,
                    confidence: s.confidence,
                    old_version: s.old_version.clone(),
                    new_version: s.new_version.clone(),
                    reasons: s.reasons.clone(),
                    rollback_status: None,
                    computed_at: computed_at.clone(),
                })
                .collect();
            db.replace_blame_results(bid, &db_rows).is_ok()
        } else {
            false
        }
    } else {
        false
    };

    let suspects = if include_all {
        all_suspects
    } else {
        all_suspects
            .into_iter()
            .filter(|s| s.score >= DEFAULT_MIN_SCORE && has_signal_match(s))
            .collect()
    };

    Ok(BlameReport {
        boot_id,
        kernel_version,
        health_status,
        baseline_source,
        failed_units,
        new_errors,
        suspects,
        persisted,
        window_tx_count: window_txs.len(),
    })
}

/// Pure deterministic suspect scoring engine over transaction deltas and regression signals.
pub fn score_candidates(
    window_txs: &[TransactionWithDeltas],
    failed_units: &[FailedUnit],
    new_errors: &[BootErrorRecord],
    pkg_mgr: &dyn PackageManager,
    local_pkgs: &[LocalPackageMeta],
) -> Vec<SuspectResult> {
    if window_txs.is_empty() {
        return Vec::new();
    }

    // Build candidate map keyed by package name (keeping newest delta per package).
    let mut candidates: HashMap<String, CandidateState> = HashMap::new();
    for (tx_rank, txw) in window_txs.iter().enumerate() {
        let tx = &txw.transaction;
        let completed_at = tx
            .completed_at
            .clone()
            .unwrap_or_else(|| tx.started_at.clone());
        for delta in &txw.deltas {
            candidates
                .entry(delta.package_name.clone())
                .or_insert_with(|| {
                    CandidateState::new(tx.id, tx_rank, completed_at.clone(), delta)
                });
        }
    }

    let mut owner_cache: HashMap<String, Option<String>> = HashMap::new();
    let resolve_owner =
        |path: &str, cache: &mut HashMap<String, Option<String>>| -> Option<String> {
            if let Some(hit) = cache.get(path) {
                return hit.clone();
            }
            let owner = pkg_mgr.query_owner(Path::new(path)).ok().flatten();
            cache.insert(path.to_string(), owner.clone());
            owner
        };

    // 1. Failed systemd units -> unit fragment path -> owning package.
    let mut directly_implicated: HashSet<String> = HashSet::new();
    for unit in failed_units {
        if let Ok(Some(fragment)) = pkg_mgr.unit_fragment_path(&unit.unit, unit.is_user) {
            if let Some(owner) = resolve_owner(&fragment.to_string_lossy(), &mut owner_cache) {
                if let Some(state) = candidates.get_mut(&owner) {
                    state.record_failed_unit(&unit.unit);
                    directly_implicated.insert(owner);
                }
            }
        }
    }

    // 2. New journal errors -> `_EXE` ownership, unit fragment, or subsystem keyword rules.
    let module_dump_mask = kernel_module_dump_mask(new_errors);
    for (err, is_module_dump) in new_errors.iter().zip(module_dump_mask) {
        let mut matched_direct = false;
        if let Some(ref exe) = err.exe_path {
            if let Some(owner) = resolve_owner(exe, &mut owner_cache) {
                if let Some(state) = candidates.get_mut(&owner) {
                    state.record_direct_exe(exe, &err.fingerprint, err.priority);
                    directly_implicated.insert(owner);
                    matched_direct = true;
                }
            }
        }

        if !matched_direct {
            if let Some(ref unit) = err.unit_name {
                if matches!(err.scope, NoiseScope::SystemUnit | NoiseScope::UserUnit) {
                    let is_user = err.scope == NoiseScope::UserUnit;
                    if let Ok(Some(fragment)) = pkg_mgr.unit_fragment_path(unit, is_user) {
                        if let Some(owner) =
                            resolve_owner(&fragment.to_string_lossy(), &mut owner_cache)
                        {
                            if let Some(state) = candidates.get_mut(&owner) {
                                state.record_direct_exe(
                                    &fragment.to_string_lossy(),
                                    &err.fingerprint,
                                    err.priority,
                                );
                                directly_implicated.insert(owner);
                                matched_direct = true;
                            }
                        }
                    }
                }
            }
        }

        if !matched_direct && !is_module_dump {
            let prefixes = match_subsystem_prefixes(&err.normalized_message);
            if !prefixes.is_empty() {
                let matched_pkgs: Vec<String> = candidates
                    .keys()
                    .filter(|pkg| prefixes.iter().any(|pref| pkg.starts_with(pref)))
                    .cloned()
                    .collect();
                for pkg in matched_pkgs {
                    if let Some(state) = candidates.get_mut(&pkg) {
                        state.record_subsystem_match(
                            &err.fingerprint,
                            err.priority,
                            &err.normalized_message,
                        );
                    }
                }
            }
        }
    }

    // 3. 1-hop dependency expansion from directly implicated packages within the same tx.
    let mut providers: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut local_by_name: HashMap<&str, &LocalPackageMeta> = HashMap::new();
    for meta in local_pkgs {
        local_by_name.insert(&meta.name, meta);
        providers.entry(&meta.name).or_default().push(&meta.name);
        for prov in &meta.provides {
            providers
                .entry(strip_dep_name(prov))
                .or_default()
                .push(&meta.name);
        }
    }

    let mut dep_links: Vec<(String, String)> = Vec::new();
    for pkg in &directly_implicated {
        let Some(src_state) = candidates.get(pkg) else {
            continue;
        };
        let src_tx_id = src_state.transaction_id;
        let Some(meta) = local_by_name.get(pkg.as_str()) else {
            continue;
        };
        for dep_spec in &meta.depends {
            let dep_name = strip_dep_name(dep_spec);
            if let Some(owners) = providers.get(dep_name) {
                for owner in owners {
                    if *owner == pkg.as_str() {
                        continue;
                    }
                    if let Some(dep_state) = candidates.get(*owner) {
                        if dep_state.transaction_id == src_tx_id {
                            dep_links.push(((*owner).to_string(), pkg.clone()));
                        }
                    }
                }
            }
        }
    }

    for (dep_pkg, parent_pkg) in dep_links {
        if let Some(state) = candidates.get_mut(&dep_pkg) {
            state.record_dependency_link(&parent_pkg);
        }
    }

    // 4. Finalize scores, reasons, and deterministic sort.
    let mut results: Vec<SuspectResult> = candidates.into_values().map(|s| s.finalize()).collect();
    results.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.tx_completed_at.cmp(&a.tx_completed_at))
            .then_with(|| b.critical_class.cmp(&a.critical_class))
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
    results
}

struct CandidateState {
    transaction_id: i64,
    tx_rank: usize,
    tx_completed_at: String,
    package_name: String,
    action: PackageAction,
    old_version: Option<String>,
    new_version: Option<String>,
    bump_class: crate::db::BumpClass,
    critical_class: bool,

    failed_units: Vec<String>,
    direct_exes: Vec<String>,
    subsystem_match_sample: Option<String>,
    dep_link_from: Option<String>,
    implicated_fingerprints: HashSet<String>,
    min_priority: Option<u8>,
}

impl CandidateState {
    fn new(
        transaction_id: i64,
        tx_rank: usize,
        tx_completed_at: String,
        delta: &PackageDeltaRecord,
    ) -> Self {
        Self {
            transaction_id,
            tx_rank,
            tx_completed_at,
            package_name: delta.package_name.clone(),
            action: delta.action,
            old_version: delta.old_version.clone(),
            new_version: delta.new_version.clone(),
            bump_class: delta.bump_class,
            critical_class: is_critical_class(&delta.package_name),
            failed_units: Vec::new(),
            direct_exes: Vec::new(),
            subsystem_match_sample: None,
            dep_link_from: None,
            implicated_fingerprints: HashSet::new(),
            min_priority: None,
        }
    }

    fn record_failed_unit(&mut self, unit: &str) {
        if !self.failed_units.iter().any(|u| u == unit) {
            self.failed_units.push(unit.to_string());
        }
        // Failed units imply at least err-level severity.
        self.update_priority(3);
    }

    fn record_direct_exe(&mut self, exe: &str, fingerprint: &str, priority: u8) {
        if !self.direct_exes.iter().any(|e| e == exe) {
            self.direct_exes.push(exe.to_string());
        }
        self.implicated_fingerprints.insert(fingerprint.to_string());
        self.update_priority(priority);
    }

    fn record_subsystem_match(&mut self, fingerprint: &str, priority: u8, sample: &str) {
        if self.subsystem_match_sample.is_none() {
            self.subsystem_match_sample = Some(watchdog::sanitize_excerpt(sample, 80));
        }
        self.implicated_fingerprints.insert(fingerprint.to_string());
        self.update_priority(priority);
    }

    fn record_dependency_link(&mut self, parent_pkg: &str) {
        if self.dep_link_from.is_none() {
            self.dep_link_from = Some(parent_pkg.to_string());
        }
    }

    fn update_priority(&mut self, priority: u8) {
        self.min_priority = Some(self.min_priority.map_or(priority, |cur| cur.min(priority)));
    }

    fn finalize(self) -> SuspectResult {
        let mut score = 0i32;
        let mut reasons = Vec::new();

        if !self.direct_exes.is_empty() {
            score += 45;
            reasons.push(BlameReason {
                code: "DIRECT_EXE_OWNER".to_string(),
                points: 45,
                detail: format!("owns failing executable {}", self.direct_exes[0]),
            });
            let extra = (self.direct_exes.len() - 1).min(2) as i32;
            if extra > 0 {
                let pts = extra * 10;
                score += pts;
                reasons.push(BlameReason {
                    code: "DIRECT_EXE_OWNER".to_string(),
                    points: pts,
                    detail: format!("{extra} additional failing executable(s)"),
                });
            }
        }

        if !self.failed_units.is_empty() {
            score += 50;
            reasons.push(BlameReason {
                code: "FAILED_UNIT_OWNER".to_string(),
                points: 50,
                detail: format!("owns failed unit {}", self.failed_units[0]),
            });
        }

        if let Some(sample) = self.subsystem_match_sample {
            score += 30;
            reasons.push(BlameReason {
                code: "KERNEL_SUBSYSTEM_MATCH".to_string(),
                points: 30,
                detail: format!("matches subsystem error: {sample}"),
            });
        }

        if let Some(parent) = self.dep_link_from {
            score += 25;
            reasons.push(BlameReason {
                code: "DEPENDENCY_LINK".to_string(),
                points: 25,
                detail: format!("direct dependency of implicated package {parent}"),
            });
        }

        if let Some(prio) = self.min_priority {
            if prio <= 2 {
                score += 20;
                reasons.push(BlameReason {
                    code: "SEVERITY_CRIT".to_string(),
                    points: 20,
                    detail: format!("critical/alert/emerg journal priority ({prio})"),
                });
            } else if prio == 3 {
                score += 8;
                reasons.push(BlameReason {
                    code: "SEVERITY_ERR".to_string(),
                    points: 8,
                    detail: "error-level journal priority (3)".to_string(),
                });
            }
        }

        match self.tx_rank {
            0 => {
                score += 15;
                reasons.push(BlameReason {
                    code: "TX_MOST_RECENT".to_string(),
                    points: 15,
                    detail: format!("modified in most recent TX #{}", self.transaction_id),
                });
            }
            1 => {
                score += 10;
                reasons.push(BlameReason {
                    code: "TX_MOST_RECENT".to_string(),
                    points: 10,
                    detail: format!("modified in 2nd most recent TX #{}", self.transaction_id),
                });
            }
            2 => {
                score += 5;
                reasons.push(BlameReason {
                    code: "TX_MOST_RECENT".to_string(),
                    points: 5,
                    detail: format!("modified in 3rd most recent TX #{}", self.transaction_id),
                });
            }
            _ => {}
        }

        match self.bump_class {
            crate::db::BumpClass::Epoch | crate::db::BumpClass::Major => {
                score += 12;
                reasons.push(BlameReason {
                    code: "BUMP_EPOCH_OR_MAJOR".to_string(),
                    points: 12,
                    detail: format!("{} version bump", self.bump_class.as_str()),
                });
            }
            crate::db::BumpClass::Minor => {
                score += 6;
                reasons.push(BlameReason {
                    code: "BUMP_MINOR".to_string(),
                    points: 6,
                    detail: "minor version bump".to_string(),
                });
            }
            crate::db::BumpClass::Patch | crate::db::BumpClass::Pkgrel => {
                score += 2;
                reasons.push(BlameReason {
                    code: "BUMP_PATCH_OR_PKGREL".to_string(),
                    points: 2,
                    detail: format!("{} version bump", self.bump_class.as_str()),
                });
            }
            crate::db::BumpClass::None => {}
        }

        if self.critical_class {
            score += 10;
            reasons.push(BlameReason {
                code: "CRITICAL_CLASS".to_string(),
                points: 10,
                detail: "high-impact system package class".to_string(),
            });
        }

        if self.action == PackageAction::Removed {
            score += 15;
            reasons.push(BlameReason {
                code: "ACTION_REMOVED".to_string(),
                points: 15,
                detail: "package was removed".to_string(),
            });
        }

        if self.implicated_fingerprints.len() > 1 {
            let extra = (self.implicated_fingerprints.len() - 1) as i32;
            let pts = (extra * 3).min(15);
            score += pts;
            reasons.push(BlameReason {
                code: "RECURRING_SIGNAL_CAP".to_string(),
                points: pts,
                detail: format!("{extra} additional distinct new error fingerprint(s)"),
            });
        }

        let confidence = score_to_confidence(score);
        SuspectResult {
            transaction_id: Some(self.transaction_id),
            tx_completed_at: self.tx_completed_at,
            package_name: self.package_name,
            action: self.action,
            old_version: self.old_version,
            new_version: self.new_version,
            score,
            confidence,
            critical_class: self.critical_class,
            reasons,
        }
    }
}
