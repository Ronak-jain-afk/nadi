use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::{PackageAction, PackageDeltaRecord, TransactionWithDeltas};
use crate::error::{NadiError, Result};
use crate::traits::{
    CachedArchive, LocalPackageMeta, PackageManager, SnapshotBackend, SnapshotInfo,
    SnapshotProvider,
};

pub const DEFAULT_SNAPPER_CONFIG: &str = "root";
pub const DEFAULT_TIMESHIFT_CONF: &str = "/etc/timeshift/timeshift.json";
const SNAPPER_BIN: &str = "/usr/bin/snapper";
const TIMESHIFT_BIN: &str = "/usr/bin/timeshift";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyStatus {
    Safe,
    SafeWithCoDowngrade,
    PartialCacheMissing,
    UnsafeBlocked,
}

impl SafetyStatus {
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Safe => "[SAFE]",
            Self::SafeWithCoDowngrade => "[CO-DOWNGRADE]",
            Self::PartialCacheMissing => "[CACHE-MISS]",
            Self::UnsafeBlocked => "[BLOCKED]",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepOp {
    Eq,
    Ge,
    Gt,
    Le,
    Lt,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepSpec<'a> {
    pub name: &'a str,
    pub op: DepOp,
    pub version: Option<&'a str>,
    pub is_soname: bool,
}

/// Parse a pacman dependency specification like `libpipewire=1:1.6.12-1`,
/// `glibc>=2.41`, or `libpipewire-0.3.so=0-64`.
///
/// Only the leading constraint of a multi-constraint string is parsed; the
/// version ends at the next operator or whitespace.
pub fn parse_dep_spec(spec: &str) -> DepSpec<'_> {
    let trimmed = spec.trim();
    let Some(op_idx) = trimmed.find(['<', '>', '=']) else {
        return DepSpec {
            name: trimmed,
            op: DepOp::Any,
            version: None,
            is_soname: is_soname_name(trimmed),
        };
    };
    let name = trimmed[..op_idx].trim();
    let rest = &trimmed[op_idx..];
    let (op, after) = if let Some(r) = rest.strip_prefix(">=") {
        (DepOp::Ge, r)
    } else if let Some(r) = rest.strip_prefix("<=") {
        (DepOp::Le, r)
    } else if let Some(r) = rest.strip_prefix('=') {
        (DepOp::Eq, r)
    } else if let Some(r) = rest.strip_prefix('>') {
        (DepOp::Gt, r)
    } else if let Some(r) = rest.strip_prefix('<') {
        (DepOp::Lt, r)
    } else {
        (DepOp::Any, rest)
    };
    let after_trimmed = after.trim_start();
    let ver_end = after_trimmed
        .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '='))
        .unwrap_or(after_trimmed.len());
    let ver = &after_trimmed[..ver_end];
    let version = if ver.is_empty() { None } else { Some(ver) };
    DepSpec {
        name,
        op,
        version,
        is_soname: is_soname_name(name),
    }
}

fn is_soname_name(name: &str) -> bool {
    if let Some(base) = name.strip_suffix(".so") {
        return !base.is_empty();
    }
    let Some((base, suffix)) = name.rsplit_once(".so.") else {
        return false;
    };
    !base.is_empty()
        && !suffix.is_empty()
        && suffix
            .split('.')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackTarget {
    pub package_name: String,
    pub target_version: String,
    pub current_version: Option<String>,
    pub transaction_id: Option<i64>,
    pub added_as_co_downgrade: bool,
    pub reason: String,
    pub archive_path: Option<PathBuf>,
    pub arch: Option<String>,
    pub has_sig: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingArchive {
    pub package_name: String,
    pub target_version: String,
    pub expected_pattern: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnresolvedConflict {
    pub blocker_package: String,
    pub dependency_spec: String,
    pub target_package: String,
    pub target_version: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFallback {
    pub backend: SnapshotBackend,
    pub snapshot_id: Option<String>,
    pub command: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackPlan {
    pub status: SafetyStatus,
    pub targets: Vec<RollbackTarget>,
    pub newly_installed_to_remove: Vec<String>,
    pub removed_to_reinstall: Vec<(String, String)>,
    pub missing_archives: Vec<MissingArchive>,
    pub unresolved_conflicts: Vec<UnresolvedConflict>,
    pub warnings: Vec<String>,
    pub pacman_command: Option<Vec<String>>,
    pub remove_command: Option<Vec<String>>,
    pub snapshot_fallback: Option<SnapshotFallback>,
}

/// Find the best matching cached archive for `(pkg_name, target_version)`,
/// respecting `preferred_arches` order (e.g. `x86_64_v3` before `x86_64` before `any`)
/// and preferring signed archives (`.sig`) on ties.
pub fn find_cached_archive<'a>(
    archives: &'a [CachedArchive],
    pkg_name: &str,
    target_version: &str,
    preferred_arches: &[String],
) -> Option<&'a CachedArchive> {
    let mut matches: Vec<&'a CachedArchive> = archives
        .iter()
        .filter(|a| a.package_name == pkg_name && a.version == target_version)
        .collect();
    if matches.is_empty() {
        return None;
    }

    let arch_rank = |arch: &str| -> usize {
        if arch == "any" {
            return preferred_arches.len() + 1;
        }
        preferred_arches
            .iter()
            .position(|a| a == arch)
            .unwrap_or(preferred_arches.len())
    };

    matches.sort_by(|a, b| {
        b.has_sig
            .cmp(&a.has_sig)
            .then_with(|| arch_rank(&a.arch).cmp(&arch_rank(&b.arch)))
            .then_with(|| a.path.cmp(&b.path))
    });
    matches.into_iter().next()
}

/// Build a safe, deterministic rollback plan for a single package using its
/// most recent transaction delta and sibling packages from that transaction.
pub fn plan_package_rollback(
    delta: &PackageDeltaRecord,
    tx: &TransactionWithDeltas,
    pkg_mgr: &dyn PackageManager,
    snapshot_provider: Option<&dyn SnapshotProvider>,
) -> Result<RollbackPlan> {
    let target_version = match delta.action {
        PackageAction::Upgraded | PackageAction::Downgraded | PackageAction::Removed => {
            delta.old_version.clone().ok_or_else(|| {
                NadiError::Config(format!(
                    "No old version recorded for {}",
                    delta.package_name
                ))
            })?
        }
        PackageAction::Reinstalled => delta
            .new_version
            .clone()
            .or_else(|| delta.old_version.clone())
            .ok_or_else(|| {
                NadiError::Config(format!("No version recorded for {}", delta.package_name))
            })?,
        PackageAction::Installed => {
            return Ok(RollbackPlan {
                status: SafetyStatus::Safe,
                targets: Vec::new(),
                newly_installed_to_remove: vec![delta.package_name.clone()],
                removed_to_reinstall: Vec::new(),
                missing_archives: Vec::new(),
                unresolved_conflicts: Vec::new(),
                warnings: vec![format!(
                    "{} was newly installed in TX #{}; rollback removes it instead of downgrading.",
                    delta.package_name, tx.transaction.id
                )],
                pacman_command: None,
                remove_command: Some(vec![
                    "sudo".to_string(),
                    "pacman".to_string(),
                    "-Rns".to_string(),
                    delta.package_name.clone(),
                ]),
                snapshot_fallback: build_snapshot_fallback(
                    tx.transaction.pre_snapshot_id.as_deref(),
                    tx.transaction.snapshot_backend,
                    snapshot_provider,
                )?,
            });
        }
    };

    let initial = vec![RollbackTarget {
        package_name: delta.package_name.clone(),
        target_version,
        current_version: delta.new_version.clone(),
        transaction_id: Some(tx.transaction.id),
        added_as_co_downgrade: false,
        reason: "requested target".to_string(),
        archive_path: None,
        arch: delta.arch.clone(),
        has_sig: false,
    }];

    evaluate_rollback_plan(
        initial,
        tx,
        Vec::new(),
        Vec::new(),
        pkg_mgr,
        snapshot_provider,
    )
}

/// Build a safe, deterministic rollback plan for an entire transaction.
pub fn plan_transaction_rollback(
    tx: &TransactionWithDeltas,
    pkg_mgr: &dyn PackageManager,
    snapshot_provider: Option<&dyn SnapshotProvider>,
) -> Result<RollbackPlan> {
    let mut initial = Vec::new();
    let mut newly_installed = Vec::new();
    let mut removed_to_reinstall = Vec::new();

    for d in &tx.deltas {
        match d.action {
            PackageAction::Upgraded | PackageAction::Downgraded => {
                if let Some(ref old_ver) = d.old_version {
                    initial.push(RollbackTarget {
                        package_name: d.package_name.clone(),
                        target_version: old_ver.clone(),
                        current_version: d.new_version.clone(),
                        transaction_id: Some(tx.transaction.id),
                        added_as_co_downgrade: false,
                        reason: format!("TX #{} ({})", tx.transaction.id, d.action.as_str()),
                        archive_path: None,
                        arch: d.arch.clone(),
                        has_sig: false,
                    });
                }
            }
            PackageAction::Removed => {
                if let Some(ref old_ver) = d.old_version {
                    removed_to_reinstall.push((d.package_name.clone(), old_ver.clone()));
                    initial.push(RollbackTarget {
                        package_name: d.package_name.clone(),
                        target_version: old_ver.clone(),
                        current_version: None,
                        transaction_id: Some(tx.transaction.id),
                        added_as_co_downgrade: false,
                        reason: format!("removed in TX #{}", tx.transaction.id),
                        archive_path: None,
                        arch: d.arch.clone(),
                        has_sig: false,
                    });
                }
            }
            PackageAction::Installed => {
                newly_installed.push(d.package_name.clone());
            }
            PackageAction::Reinstalled => {}
        }
    }

    evaluate_rollback_plan(
        initial,
        tx,
        newly_installed,
        removed_to_reinstall,
        pkg_mgr,
        snapshot_provider,
    )
}

fn sibling_co_downgrade_target(
    sibling: &PackageDeltaRecord,
    tx_id: i64,
    reason: String,
) -> Option<RollbackTarget> {
    let old_version = sibling.old_version.clone()?;
    Some(RollbackTarget {
        package_name: sibling.package_name.clone(),
        target_version: old_version,
        current_version: sibling.new_version.clone(),
        transaction_id: Some(tx_id),
        added_as_co_downgrade: true,
        reason,
        archive_path: None,
        arch: sibling.arch.clone(),
        has_sig: false,
    })
}

fn evaluate_rollback_plan(
    initial_targets: Vec<RollbackTarget>,
    tx: &TransactionWithDeltas,
    mut newly_installed: Vec<String>,
    removed_to_reinstall: Vec<(String, String)>,
    pkg_mgr: &dyn PackageManager,
    snapshot_provider: Option<&dyn SnapshotProvider>,
) -> Result<RollbackPlan> {
    let conf = pkg_mgr.parse_pacman_conf()?;
    let cache_dirs = if conf.cache_dirs.is_empty() {
        vec![PathBuf::from(crate::config::DEFAULT_CACHE_DIR)]
    } else {
        conf.cache_dirs.clone()
    };
    let archives = pkg_mgr.scan_cache(&cache_dirs)?;
    let local_pkgs = pkg_mgr.local_packages()?;
    let preferred_arches = expand_preferred_arches(&conf.architecture);

    let sibling_old_versions: HashMap<&str, &PackageDeltaRecord> = tx
        .deltas
        .iter()
        .filter(|d| {
            matches!(
                d.action,
                PackageAction::Upgraded | PackageAction::Downgraded | PackageAction::Removed
            ) && d.old_version.is_some()
        })
        .map(|d| (d.package_name.as_str(), d))
        .collect();

    let mut targets: HashMap<String, RollbackTarget> = initial_targets
        .into_iter()
        .map(|t| (t.package_name.clone(), t))
        .collect();

    let mut unresolved_conflicts: Vec<UnresolvedConflict> = Vec::new();
    let mut unresolved_seen: HashSet<(String, String, String)> = HashSet::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut warned_sonames: HashSet<(String, String)> = HashSet::new();
    let mut approximate_vercmp = false;
    let mut warned_approximate: HashSet<(String, String, String)> = HashSet::new();

    let local_by_name: HashMap<&str, &LocalPackageMeta> =
        local_pkgs.iter().map(|m| (m.name.as_str(), m)).collect();

    // Fixed-point dependency & co-downgrade closure loop.
    loop {
        let providers = build_providers_map(&local_pkgs);
        let mut additions: Vec<RollbackTarget> = Vec::new();

        // (a) Check reverse dependents of every package currently in target set.
        for pkg in &local_pkgs {
            if targets.contains_key(&pkg.name) {
                continue;
            }
            for raw_dep in &pkg.depends {
                let dep = parse_dep_spec(raw_dep);
                let Some(matching_targets) = matching_target_names(dep.name, &providers, &targets)
                else {
                    continue;
                };
                for entry in matching_targets {
                    let target_name = entry.owner;
                    let target = &targets[target_name];
                    if dep.is_soname {
                        let key = (pkg.name.clone(), dep.name.to_string());
                        if warned_sonames.insert(key) {
                            warnings.push(format!(
                                "SONAME_CHECK_RECOMMENDED: {} depends on {} (provided by {})",
                                pkg.name, raw_dep, target_name
                            ));
                        }
                        continue;
                    }

                    if entry.is_alias {
                        if dep.version.is_none() {
                            continue;
                        }
                        // Local metadata only records the currently installed
                        // provide version. The old archive's provide version is
                        // not available, so versioned virtual provides fail closed.
                        let key = (pkg.name.clone(), raw_dep.clone(), target_name.to_string());
                        if unresolved_seen.insert(key) {
                            let local_provide = entry
                                .provided_version
                                .map(|v| format!("{}=v", v))
                                .unwrap_or_else(|| "an unversioned provide".to_string());
                            unresolved_conflicts.push(UnresolvedConflict {
                                blocker_package: pkg.name.clone(),
                                dependency_spec: raw_dep.clone(),
                                target_package: target_name.to_string(),
                                target_version: target.target_version.clone(),
                                detail: format!(
                                    "installed package '{}' requires versioned provide '{}', locally satisfied by {} from '{}'; the downgraded provide version for target {} {} cannot be verified from local metadata, so rollback is blocked for manual verification",
                                    pkg.name, raw_dep, local_provide, target_name, target_name, target.target_version
                                ),
                            });
                        }
                        continue;
                    }

                    let (conflict, approximate) =
                        check_dep_conflict(&dep, &target.target_version, pkg_mgr)?;
                    if approximate {
                        approximate_vercmp = true;
                        let key = (pkg.name.clone(), raw_dep.clone(), target_name.to_string());
                        if warned_approximate.insert(key) {
                            warnings.push(format!(
                                "APPROXIMATE_VERCMP: compared {} {} against {} {} without /usr/bin/vercmp; verify dependency safety manually",
                                pkg.name, raw_dep, target_name, target.target_version
                            ));
                        }
                    }
                    if !conflict {
                        continue;
                    }

                    if let Some(sibling) = sibling_old_versions.get(pkg.name.as_str()) {
                        if !targets.contains_key(&pkg.name)
                            && !additions.iter().any(|a| a.package_name == pkg.name)
                        {
                            if let Some(target) = sibling_co_downgrade_target(
                                sibling,
                                tx.transaction.id,
                                format!(
                                    "co-downgrade required by {} (depends on {})",
                                    target_name, raw_dep
                                ),
                            ) {
                                additions.push(target);
                            }
                        }
                    } else {
                        let key = (pkg.name.clone(), raw_dep.clone(), target_name.to_string());
                        if unresolved_seen.insert(key) {
                            unresolved_conflicts.push(UnresolvedConflict {
                                blocker_package: pkg.name.clone(),
                                dependency_spec: raw_dep.clone(),
                                target_package: target_name.to_string(),
                                target_version: target.target_version.clone(),
                                detail: format!(
                                    "installed package '{}' requires '{}', but rollback targets {} {}",
                                    pkg.name, raw_dep, target_name, target.target_version
                                ),
                            });
                        }
                    }
                }
            }
        }

        // (b) Check forward exact `=` pins of packages in target set toward siblings in the same tx.
        // Example: pipewire (1:1.6.12-1) depends on libpipewire=1:1.6.12-1; when rolling back
        // pipewire, libpipewire must also be rolled back atomically.
        for (target_name, target) in &targets {
            let Some(meta) = local_by_name.get(target_name.as_str()) else {
                continue;
            };
            for raw_dep in &meta.depends {
                let dep = parse_dep_spec(raw_dep);
                if dep.op != DepOp::Eq || dep.is_soname {
                    continue;
                }
                let Some(req_ver) = dep.version else {
                    continue;
                };
                if let Some(sibling) = sibling_old_versions.get(dep.name) {
                    if sibling.new_version.as_deref() == Some(req_ver)
                        && !targets.contains_key(dep.name)
                        && !additions.iter().any(|a| a.package_name == dep.name)
                    {
                        if let Some(added) = sibling_co_downgrade_target(
                            sibling,
                            tx.transaction.id,
                            format!(
                                "exact sibling pin {}={} from {}",
                                dep.name, req_ver, target.package_name
                            ),
                        ) {
                            additions.push(added);
                        }
                    }
                }
            }
        }

        if additions.is_empty() {
            break;
        }
        for add in additions {
            targets.insert(add.package_name.clone(), add);
        }
    }

    // Resolve cached archives and `.sig` status for every target.
    let mut target_list: Vec<RollbackTarget> = targets.into_values().collect();
    target_list.sort_by(|a, b| a.package_name.cmp(&b.package_name));

    let mut missing_archives = Vec::new();
    let mut any_co_downgrade = false;
    let mut touches_kernel_or_gpu = false;

    for t in &mut target_list {
        if t.added_as_co_downgrade {
            any_co_downgrade = true;
        }
        if t.package_name.starts_with("linux") || t.package_name.starts_with("nvidia") {
            touches_kernel_or_gpu = true;
        }

        if let Some(arch) = find_cached_archive(
            &archives,
            &t.package_name,
            &t.target_version,
            &preferred_arches,
        ) {
            t.archive_path = Some(arch.path.clone());
            t.arch = Some(arch.arch.clone());
            t.has_sig = arch.has_sig;
            if !arch.has_sig {
                warnings.push(format!("Missing signature (.sig): {}", arch.path.display()));
            }
        } else {
            missing_archives.push(MissingArchive {
                package_name: t.package_name.clone(),
                target_version: t.target_version.clone(),
                expected_pattern: format!("{}-{}-*.pkg.tar.zst", t.package_name, t.target_version),
                reason: t.reason.clone(),
            });
        }
    }

    if touches_kernel_or_gpu {
        warnings.push(
            "Kernel/GPU package rollback: verify mkinitcpio hook completes and check bootloader entry before rebooting."
                .to_string(),
        );
    }

    if !removed_to_reinstall.is_empty() {
        let names: Vec<&str> = removed_to_reinstall
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        warnings.push(format!(
            "Transaction removed package(s) that must be reinstalled from cache: {}",
            names.join(", ")
        ));
    }

    newly_installed.sort();
    let remove_command = if !newly_installed.is_empty() {
        let mut cmd = vec!["sudo".to_string(), "pacman".to_string(), "-Rns".to_string()];
        cmd.extend(newly_installed.clone());
        Some(cmd)
    } else {
        None
    };

    let status = if !unresolved_conflicts.is_empty() || approximate_vercmp {
        SafetyStatus::UnsafeBlocked
    } else if !missing_archives.is_empty() {
        SafetyStatus::PartialCacheMissing
    } else if any_co_downgrade {
        SafetyStatus::SafeWithCoDowngrade
    } else {
        SafetyStatus::Safe
    };

    // Always generate a SINGLE atomic `pacman -U` invocation when all archives exist.
    let pacman_command = if missing_archives.is_empty() && !target_list.is_empty() {
        let mut cmd = vec!["sudo".to_string(), "pacman".to_string(), "-U".to_string()];
        for t in &target_list {
            if let Some(ref p) = t.archive_path {
                cmd.push(p.display().to_string());
            }
        }
        Some(cmd)
    } else {
        None
    };

    let snapshot_fallback = build_snapshot_fallback(
        tx.transaction.pre_snapshot_id.as_deref(),
        tx.transaction.snapshot_backend,
        snapshot_provider,
    )?;

    Ok(RollbackPlan {
        status,
        targets: target_list,
        newly_installed_to_remove: newly_installed,
        removed_to_reinstall,
        missing_archives,
        unresolved_conflicts,
        warnings,
        pacman_command,
        remove_command,
        snapshot_fallback,
    })
}

fn expand_preferred_arches(configured: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for arch in configured {
        if arch == "auto" {
            for fallback in ["x86_64_v3", "x86_64_v4", "x86_64"] {
                if !out.iter().any(|x| x == fallback) {
                    out.push(fallback.to_string());
                }
            }
        } else if !out.iter().any(|x| x == arch) {
            out.push(arch.clone());
        }
    }
    if out.is_empty() {
        out.extend(["x86_64_v3".to_string(), "x86_64".to_string()]);
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct ProviderEntry<'a> {
    owner: &'a str,
    is_alias: bool,
    provided_version: Option<&'a str>,
}

fn build_providers_map<'a>(
    local_pkgs: &'a [LocalPackageMeta],
) -> HashMap<&'a str, Vec<ProviderEntry<'a>>> {
    let mut map: HashMap<&'a str, Vec<ProviderEntry<'a>>> = HashMap::new();
    for pkg in local_pkgs {
        map.entry(&pkg.name).or_default().push(ProviderEntry {
            owner: &pkg.name,
            is_alias: false,
            provided_version: None,
        });
        for prov in &pkg.provides {
            let spec = parse_dep_spec(prov);
            if spec.name.is_empty() || spec.name == pkg.name {
                continue;
            }
            let owners = map.entry(spec.name).or_default();
            if !owners
                .iter()
                .any(|e| e.owner == pkg.name.as_str() && e.is_alias)
            {
                owners.push(ProviderEntry {
                    owner: &pkg.name,
                    is_alias: true,
                    provided_version: spec.version,
                });
            }
        }
    }
    map
}

fn matching_target_names<'a>(
    dep_name: &str,
    providers: &HashMap<&str, Vec<ProviderEntry<'a>>>,
    targets: &HashMap<String, RollbackTarget>,
) -> Option<Vec<ProviderEntry<'a>>> {
    let owners = providers.get(dep_name)?;
    let mut matched = Vec::new();
    for entry in owners {
        if targets.contains_key(entry.owner)
            && !matched
                .iter()
                .any(|m: &ProviderEntry<'_>| m.owner == entry.owner && m.is_alias == entry.is_alias)
        {
            matched.push(*entry);
        }
    }
    if matched.is_empty() {
        None
    } else {
        Some(matched)
    }
}

/// Check whether an installed dependency constraint is satisfied by `target_version`.
///
/// Returns `(conflict, approximate)`. `approximate` is true when the comparison
/// came from the best-effort pure-Rust fallback rather than ALPM's `vercmp`.
fn check_dep_conflict(
    dep: &DepSpec<'_>,
    target_version: &str,
    pkg_mgr: &dyn PackageManager,
) -> Result<(bool, bool)> {
    let Some(req_ver) = dep.version else {
        return Ok((false, false));
    };
    let comparison = pkg_mgr.vercmp_with_source(target_version, req_ver)?;
    let conflict = match dep.op {
        DepOp::Eq => comparison.ordering != Ordering::Equal,
        DepOp::Ge => comparison.ordering == Ordering::Less,
        DepOp::Gt => comparison.ordering != Ordering::Greater,
        DepOp::Le => comparison.ordering == Ordering::Greater,
        DepOp::Lt => comparison.ordering != Ordering::Less,
        DepOp::Any => false,
    };
    Ok((conflict, comparison.approximate))
}

fn snapshot_sort_key(s: &SnapshotInfo) -> (u8, u64, &str, &str) {
    match s.id.parse::<u64>() {
        Ok(n) => (1, n, s.date.as_str(), s.id.as_str()),
        Err(_) => (0, 0, s.date.as_str(), s.id.as_str()),
    }
}

fn select_provider_snapshot_id(
    pre_snapshot_id: Option<&str>,
    provider: &dyn SnapshotProvider,
) -> Result<Option<String>> {
    if let Some(id) = pre_snapshot_id {
        return Ok(Some(id.to_string()));
    }
    let list = provider.list_snapshots()?;
    // Do not assume provider ordering. Prefer the numerically newest numeric
    // ID; non-numeric IDs (and mixed sets) use a consistent total-order key.
    Ok(list
        .into_iter()
        .max_by(|a, b| snapshot_sort_key(a).cmp(&snapshot_sort_key(b)))
        .map(|s| s.id))
}

/// Build the preview command for restoring a Snapper snapshot.
pub fn snapper_rollback_command(config: &str, snapshot_id: &str) -> Vec<String> {
    vec![
        "sudo".to_string(),
        "snapper".to_string(),
        "-c".to_string(),
        config.to_string(),
        "undochange".to_string(),
        format!("{snapshot_id}..0"),
    ]
}

/// Build the preview command for restoring a Timeshift snapshot.
pub fn timeshift_rollback_command(snapshot_id: &str) -> Vec<String> {
    vec![
        "sudo".to_string(),
        "timeshift".to_string(),
        "--restore".to_string(),
        "--snapshot".to_string(),
        snapshot_id.to_string(),
    ]
}

fn build_snapshot_fallback(
    pre_snapshot_id: Option<&str>,
    recorded_backend: Option<SnapshotBackend>,
    provider: Option<&dyn SnapshotProvider>,
) -> Result<Option<SnapshotFallback>> {
    if let Some(prov) = provider {
        let backend = prov.backend_name();
        let snap_id = select_provider_snapshot_id(pre_snapshot_id, prov)?;
        let note = match backend {
            SnapshotBackend::Snapper => {
                if snap_id.is_some() {
                    "Note: /var/lib/nadi/ledger.db lives on /@; run 'nadi sync-log' after rebooting from a snapshot restore.".to_string()
                } else {
                    "No concrete Snapper snapshot ID recorded. List snapshots with 'nadi snapshots' (or 'snapper list') and run the restore command manually after choosing one.".to_string()
                }
            }
            SnapshotBackend::Timeshift => {
                if snap_id.is_some() {
                    "Note: Timeshift restores root subvolume; run 'nadi sync-log' after rebooting."
                        .to_string()
                } else {
                    "No concrete Timeshift snapshot ID recorded. List snapshots with 'nadi snapshots' (or 'timeshift --list') and run the restore command manually after choosing one.".to_string()
                }
            }
            SnapshotBackend::None => "No snapshot provider detected.".to_string(),
        };
        let command = match snap_id.as_deref() {
            Some(id) => prov.rollback_command(id),
            None => Vec::new(),
        };
        return Ok(Some(SnapshotFallback {
            backend,
            snapshot_id: snap_id,
            command,
            note,
        }));
    }

    if let (Some(SnapshotBackend::Snapper), Some(pre)) = (recorded_backend, pre_snapshot_id) {
        return Ok(Some(SnapshotFallback {
            backend: SnapshotBackend::Snapper,
            snapshot_id: Some(pre.to_string()),
            command: snapper_rollback_command(DEFAULT_SNAPPER_CONFIG, pre),
            note: "Snapper pre-snapshot recorded in ledger; run 'nadi sync-log' after restore."
                .to_string(),
        }));
    }

    Ok(None)
}

/// Return the rollback commands that `--apply` must execute, in deterministic order.
///
/// Newly installed packages are removed first so their dependency constraints on
/// upgraded packages cannot block the subsequent atomic `pacman -U` rollback.
pub fn apply_commands(plan: &RollbackPlan) -> Vec<&[String]> {
    let mut commands = Vec::new();
    if let Some(ref remove) = plan.remove_command {
        commands.push(remove.as_slice());
    }
    if let Some(ref pacman) = plan.pacman_command {
        commands.push(pacman.as_slice());
    }
    commands
}

/// Quote a single argument for safe POSIX shell copy-paste.
pub fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// Format a shell command preview cleanly and safely for TTY output.
///
/// Every argument is single-quoted so shell metacharacters cannot be interpreted
/// when a user copies and pastes the command.
pub fn format_command(cmd: &[String]) -> String {
    cmd.iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Interactive `[y/N]` confirmation prompt (defaults to NO).
pub fn confirm_interactive(prompt: &str) -> Result<bool> {
    print!("{prompt} [y/N]: ");
    io::stdout()
        .flush()
        .map_err(|e| NadiError::from_io("stdout", e))?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| NadiError::from_io("stdin", e))?;
    let ans = input.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}

/// Planned section-aware edit to `/etc/pacman.conf` `[options]` `IgnorePkg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacmanConfEdit {
    pub changed: bool,
    pub previous_ignore_pkg: Vec<String>,
    pub new_ignore_pkg: Vec<String>,
    pub updated_content: String,
    pub diff: String,
}

/// Strictly section-aware `[options]` `IgnorePkg` editor (`PLAN.md` Section 5.3).
///
/// - Never inspects or modifies lines outside `[options]`.
/// - Never appends `IgnorePkg` at EOF under a repo section.
/// - Preserves existing user-defined `IgnorePkg` entries across repeated lines.
/// - Returns an error cleanly if no `[options]` section exists.
pub fn plan_ignore_pkg_edit(
    content: &str,
    add: &[String],
    remove: &[String],
) -> Result<PacmanConfEdit> {
    let lines: Vec<&str> = content.lines().collect();
    let had_trailing_newline = content.ends_with('\n');

    let mut options_start: Option<usize> = None;
    let mut options_end: usize = lines.len();
    let mut in_options = false;

    let mut existing_pkgs: Vec<String> = Vec::new();
    let mut active_ignore_indices: Vec<usize> = Vec::new();
    let mut commented_ignore_idx: Option<usize> = None;

    for (idx, &raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        let code_part = raw.split('#').next().unwrap_or("").trim();

        if code_part.starts_with('[') && code_part.ends_with(']') {
            if in_options {
                options_end = idx;
                in_options = false;
            } else if code_part.eq_ignore_ascii_case("[options]") && options_start.is_none() {
                options_start = Some(idx);
                in_options = true;
            }
            continue;
        }

        if !in_options {
            continue;
        }

        if let Some((key, val)) = code_part.split_once('=') {
            if key.trim() == "IgnorePkg" {
                active_ignore_indices.push(idx);
                for pkg in val.split_whitespace() {
                    if !existing_pkgs.iter().any(|p| p == pkg) {
                        existing_pkgs.push(pkg.to_string());
                    }
                }
                continue;
            }
        }

        if commented_ignore_idx.is_none() && trimmed.starts_with('#') {
            let uncommented = trimmed.trim_start_matches('#').trim();
            if let Some((key, _)) = uncommented.split_once('=') {
                if key.trim() == "IgnorePkg" {
                    commented_ignore_idx = Some(idx);
                }
            }
        }
    }

    if options_start.is_none() {
        return Err(NadiError::Config(
            "Missing [options] section in pacman.conf; refusing to modify file.".to_string(),
        ));
    }

    let remove_set: HashSet<&str> = remove.iter().map(String::as_str).collect();
    let mut new_pkgs: Vec<String> = existing_pkgs
        .iter()
        .filter(|p| !remove_set.contains(p.as_str()))
        .cloned()
        .collect();
    for pkg in add {
        let trimmed = pkg.trim();
        if !trimmed.is_empty() && !new_pkgs.iter().any(|p| p == trimmed) {
            new_pkgs.push(trimmed.to_string());
        }
    }

    if new_pkgs == existing_pkgs {
        return Ok(PacmanConfEdit {
            changed: false,
            previous_ignore_pkg: existing_pkgs,
            new_ignore_pkg: new_pkgs,
            updated_content: content.to_string(),
            diff: String::new(),
        });
    }

    let replacement_line = if new_pkgs.is_empty() {
        "#IgnorePkg   =".to_string()
    } else {
        format!("IgnorePkg = {}", new_pkgs.join(" "))
    };

    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len() + 1);
    let mut diff_lines: Vec<String> = Vec::new();
    let mut inserted = false;

    // Insert point when no existing active/commented IgnorePkg exists inside [options]:
    // right before trailing blank lines preceding the next section header (or EOF).
    let mut insert_at = options_end;
    if active_ignore_indices.is_empty() && commented_ignore_idx.is_none() {
        while insert_at > options_start.unwrap() + 1 && lines[insert_at - 1].trim().is_empty() {
            insert_at -= 1;
        }
    }

    for (idx, &raw) in lines.iter().enumerate() {
        if !active_ignore_indices.is_empty() {
            if idx == active_ignore_indices[0] {
                diff_lines.push(format!("- {raw}"));
                diff_lines.push(format!("+ {replacement_line}"));
                out_lines.push(replacement_line.clone());
                inserted = true;
                continue;
            }
            if active_ignore_indices.contains(&idx) {
                diff_lines.push(format!("- {raw}"));
                continue;
            }
        } else if Some(idx) == commented_ignore_idx {
            diff_lines.push(format!("- {raw}"));
            diff_lines.push(format!("+ {replacement_line}"));
            out_lines.push(replacement_line.clone());
            inserted = true;
            continue;
        } else if idx == insert_at && !inserted {
            diff_lines.push(format!("+ {replacement_line}"));
            out_lines.push(replacement_line.clone());
            inserted = true;
        }

        out_lines.push(raw.to_string());
    }

    if !inserted {
        diff_lines.push(format!("+ {replacement_line}"));
        out_lines.push(replacement_line);
    }

    let mut updated_content = out_lines.join("\n");
    if had_trailing_newline {
        updated_content.push('\n');
    }

    Ok(PacmanConfEdit {
        changed: true,
        previous_ignore_pkg: existing_pkgs,
        new_ignore_pkg: new_pkgs,
        updated_content,
        diff: diff_lines.join("\n"),
    })
}

/// Apply a planned edit atomically with `O_EXCL`/`O_NOFOLLOW`, preserving the
/// original file mode, syncing before rename, and never overwriting prior backups.
pub fn apply_pacman_conf_edit(path: &Path, edit: &PacmanConfEdit) -> Result<PathBuf> {
    if !edit.changed {
        return Ok(backup_path_for(path));
    }

    let mut original = open_original_secure(path).map_err(|e| NadiError::from_io(path, e))?;
    let original_meta = original
        .metadata()
        .map_err(|e| NadiError::from_io(path, e))?;
    if !original_meta.file_type().is_file() {
        return Err(NadiError::Config(format!(
            "Refusing to edit non-regular pacman config path: {}",
            path.display()
        )));
    }
    let original_perms = original_meta.permissions();

    let backup_path = create_backup(path, &mut original, original_perms.clone())?;
    drop(original);

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pacman.conf");

    let mut tmp_path = None;
    let mut tmp_file = None;
    for _ in 0..16 {
        let candidate = parent.join(format!(".{fname}.nadi.tmp.{}", random_suffix()));
        match create_new_secure(&candidate, 0o600) {
            Ok(file) => {
                tmp_path = Some(candidate);
                tmp_file = Some(file);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(NadiError::from_io(candidate, err)),
        }
    }
    let (Some(tmp_path), Some(mut file)) = (tmp_path, tmp_file) else {
        return Err(NadiError::Config(format!(
            "Could not allocate a unique temporary file beside {}",
            path.display()
        )));
    };

    let write_result = (|| -> Result<()> {
        file.write_all(edit.updated_content.as_bytes())
            .map_err(|e| NadiError::from_io(&tmp_path, e))?;
        file.set_permissions(original_perms)
            .map_err(|e| NadiError::from_io(&tmp_path, e))?;
        file.sync_all()
            .map_err(|e| NadiError::from_io(&tmp_path, e))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        NadiError::from_io(path, e)
    })?;
    let _ = sync_directory(parent);

    Ok(backup_path)
}

fn create_backup(path: &Path, original: &mut fs::File, perms: fs::Permissions) -> Result<PathBuf> {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pacman.conf");
    let stamp = jiff::Timestamp::now().as_second();
    let mut candidates = vec![path.with_file_name(format!("{fname}.nadi.bak"))];
    for idx in 1..=100 {
        candidates.push(path.with_file_name(format!("{fname}.nadi.bak.{stamp}.{idx}")));
    }

    for candidate in candidates {
        match create_new_secure(&candidate, 0o600) {
            Ok(mut backup_file) => {
                let copy_result = io::copy(original, &mut backup_file)
                    .map_err(|e| NadiError::from_io(&candidate, e))
                    .and_then(|_| {
                        backup_file
                            .set_permissions(perms.clone())
                            .map_err(|e| NadiError::from_io(&candidate, e))
                    })
                    .and_then(|_| {
                        backup_file
                            .sync_all()
                            .map_err(|e| NadiError::from_io(&candidate, e))
                    });
                if let Err(err) = copy_result {
                    let _ = fs::remove_file(&candidate);
                    return Err(err);
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(NadiError::from_io(candidate, err)),
        }
    }

    Err(NadiError::Config(format!(
        "Could not allocate a unique backup path beside {}",
        path.display()
    )))
}

fn backup_path_for(path: &Path) -> PathBuf {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pacman.conf");
    path.with_file_name(format!("{fname}.nadi.bak"))
}

fn random_suffix() -> String {
    let mut bytes = [0u8; 16];
    let random_ok = fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if random_ok {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{:x}{:x}", std::process::id(), nanos)
    }
}

#[cfg(unix)]
fn open_original_secure(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn open_original_secure(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new().read(true).write(true).open(path)
}

#[cfg(unix)]
fn create_new_secure(path: &Path, mode: u32) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn create_new_secure(path: &Path, _mode: u32) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Read-only Snapper snapshot provider (`snapper --jsonout --iso`).
#[derive(Debug, Clone)]
pub struct RealSnapperProvider {
    config: String,
}

impl RealSnapperProvider {
    pub fn new(config: impl Into<String>) -> Self {
        Self {
            config: config.into(),
        }
    }

    pub fn is_available(config: &str) -> bool {
        let conf_path = PathBuf::from(format!("/etc/snapper/configs/{config}"));
        conf_path.exists() && fixed_binary_exists(SNAPPER_BIN)
    }
}

impl SnapshotProvider for RealSnapperProvider {
    fn backend_name(&self) -> SnapshotBackend {
        SnapshotBackend::Snapper
    }

    fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        let args = [
            "--jsonout",
            "--iso",
            "-c",
            &self.config,
            "list",
            "--columns",
            "number,type,pre-number,date,description",
        ];

        let output = crate::sys::sanitized_command(SNAPPER_BIN)
            .args(args)
            .output();
        let out = match output {
            Ok(o) if o.status.success() => o,
            Ok(_) => {
                // Retry with --no-dbus for raw TTY / chroot environments without D-Bus.
                match crate::sys::sanitized_command(SNAPPER_BIN)
                    .arg("--no-dbus")
                    .args(args)
                    .output()
                {
                    Ok(o) if o.status.success() => o,
                    Ok(o) => {
                        let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        return Err(NadiError::Config(format!("snapper list failed: {stderr}")));
                    }
                    Err(e) => return Err(NadiError::from_io(SNAPPER_BIN, e)),
                }
            }
            Err(e) => return Err(NadiError::from_io(SNAPPER_BIN, e)),
        };

        let text = String::from_utf8_lossy(&out.stdout);
        parse_snapper_json(&text)
    }

    fn rollback_command(&self, snapshot_id: &str) -> Vec<String> {
        snapper_rollback_command(&self.config, snapshot_id)
    }
}

/// Read-only Timeshift Btrfs snapshot provider.
#[derive(Debug, Default, Clone)]
pub struct RealTimeshiftProvider;

impl RealTimeshiftProvider {
    pub fn is_available(config_path: &Path) -> bool {
        if !fixed_binary_exists(TIMESHIFT_BIN) {
            return false;
        }
        let Ok(content) = fs::read_to_string(config_path) else {
            return false;
        };
        parse_timeshift_config_enabled(&content)
    }
}

impl SnapshotProvider for RealTimeshiftProvider {
    fn backend_name(&self) -> SnapshotBackend {
        SnapshotBackend::Timeshift
    }

    fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        let output = crate::sys::sanitized_command(TIMESHIFT_BIN)
            .arg("--list")
            .output()
            .map_err(|e| NadiError::from_io(TIMESHIFT_BIN, e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(NadiError::Config(format!(
                "timeshift --list failed: {stderr}"
            )));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        parse_timeshift_list(&text)
    }

    fn rollback_command(&self, snapshot_id: &str) -> Vec<String> {
        timeshift_rollback_command(snapshot_id)
    }
}

/// Detect the first available read-only snapshot provider on the host (never panics).
pub fn detect_snapshot_provider() -> Option<Box<dyn SnapshotProvider>> {
    if RealSnapperProvider::is_available(DEFAULT_SNAPPER_CONFIG) {
        return Some(Box::new(RealSnapperProvider::new(DEFAULT_SNAPPER_CONFIG)));
    }
    let ts_conf = Path::new(DEFAULT_TIMESHIFT_CONF);
    if RealTimeshiftProvider::is_available(ts_conf) {
        return Some(Box::new(RealTimeshiftProvider));
    }
    None
}

/// Parse `snapper --jsonout --iso list` JSON output (supports object-keyed or array form).
pub fn parse_snapper_json(input: &str) -> Result<Vec<SnapshotInfo>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(NadiError::Config(
            "snapper list returned no JSON data".to_string(),
        ));
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| NadiError::Config(format!("malformed snapper JSON output: {e}")))?;
    let arr = match val {
        Value::Array(arr) => arr,
        Value::Object(map) => map
            .values()
            .find_map(|v| v.as_array().cloned())
            .ok_or_else(|| {
                NadiError::Config(
                    "malformed snapper JSON output: expected an array or an object containing one"
                        .to_string(),
                )
            })?,
        _ => {
            return Err(NadiError::Config(
                "malformed snapper JSON output: expected an array or object".to_string(),
            ))
        }
    };

    let mut out = Vec::new();
    for item in arr {
        let obj = item.as_object().ok_or_else(|| {
            NadiError::Config(
                "malformed snapper JSON output: expected snapshot objects".to_string(),
            )
        })?;
        let num = match obj.get("number") {
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
            _ => {
                return Err(NadiError::Config(
                    "malformed snapper JSON output: snapshot entry missing 'number'".to_string(),
                ))
            }
        };
        let pre_number = obj.get("pre-number").and_then(|v| match v {
            Value::Number(n) => Some(n.to_string()),
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        });
        // Optional descriptive fields may legitimately be absent.
        let get_optional_str = |k: &str| match obj.get(k).and_then(Value::as_str) {
            Some(value) => value.to_string(),
            None => String::new(),
        };
        out.push(SnapshotInfo {
            id: num,
            snapshot_type: get_optional_str("type"),
            pre_number,
            date: get_optional_str("date"),
            description: get_optional_str("description"),
        });
    }
    Ok(out)
}

/// Parse `/etc/timeshift/timeshift.json` to check if Btrfs mode is configured.
pub fn parse_timeshift_config_enabled(input: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(input) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    let has_uuid = obj
        .get("backup_device_uuid")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let is_btrfs = obj
        .get("default_type")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("btrfs"))
        || obj
            .get("btrfs_mode")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("true"));
    has_uuid && is_btrfs
}

/// Parse tabular `timeshift --list` output into [`SnapshotInfo`] entries.
pub fn parse_timeshift_list(input: &str) -> Result<Vec<SnapshotInfo>> {
    let mut out = Vec::new();
    for (line_idx, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.contains('>') {
            continue;
        }
        let Some((_, rest)) = trimmed.split_once('>') else {
            return Err(NadiError::Config(format!(
                "malformed timeshift --list output on line {}: missing snapshot marker",
                line_idx + 1
            )));
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 2 {
            return Err(NadiError::Config(format!(
                "malformed timeshift --list output on line {}: snapshot name and tag required",
                line_idx + 1
            )));
        }
        let name = parts[0];
        let tag = parts[1];
        let description = if parts.len() > 2 {
            parts[2..].join(" ")
        } else {
            String::new()
        };
        out.push(SnapshotInfo {
            id: name.to_string(),
            snapshot_type: tag.to_string(),
            pre_number: None,
            date: name.to_string(),
            description,
        });
    }
    Ok(out)
}

fn fixed_binary_exists(path: &str) -> bool {
    Path::new(path).is_file()
}
