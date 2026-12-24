use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use nadi::correlator::{run_blame, score_candidates};
use nadi::db::{
    BaselineSource, BumpClass, Confidence, HealthStatus, LedgerDb, NewBootError, NewBootSnapshot,
    NewPackageDelta, NoiseObservation, NoiseScope, PackageAction, SyncLogTransaction,
    TransactionStatus,
};
use nadi::error::Result;
use nadi::sys::{compute_reverse_deps, parse_failed_units_json, read_local_db, vercmp_fallback};
use nadi::traits::{
    CachedArchive, FailedUnit, JournalEntry, LocalPackageMeta, PackageManager, PacmanConfig,
    SystemProbe,
};
use tempfile::TempDir;

struct MockPkgMgr {
    owners: HashMap<String, String>,
    fragments: HashMap<String, PathBuf>,
    local_pkgs: Vec<LocalPackageMeta>,
}

impl PackageManager for MockPkgMgr {
    fn parse_pacman_conf(&self) -> Result<PacmanConfig> {
        Ok(PacmanConfig::default())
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
    fn reverse_deps(&self, pkg: &str, depth: usize) -> Result<Vec<String>> {
        Ok(compute_reverse_deps(&self.local_pkgs, pkg, depth))
    }
    fn vercmp(&self, a: &str, b: &str) -> Result<Ordering> {
        Ok(vercmp_fallback(a, b))
    }
    fn scan_cache(&self, _cache_dirs: &[PathBuf]) -> Result<Vec<CachedArchive>> {
        Ok(Vec::new())
    }
}

struct EmptyProbe;

impl SystemProbe for EmptyProbe {
    fn boot_id(&self) -> Result<String> {
        Ok("boot-empty".into())
    }
    fn kernel_version(&self) -> Result<String> {
        Ok("6.18.1".into())
    }
    fn journal_errors(&self, _b: &str, _p: u8) -> Result<Vec<JournalEntry>> {
        Ok(Vec::new())
    }
    fn failed_system_units(&self) -> Result<Vec<FailedUnit>> {
        Ok(Vec::new())
    }
    fn failed_user_units(&self, _uid: Option<u32>) -> Result<Vec<FailedUnit>> {
        Ok(Vec::new())
    }
    fn root_fstype(&self) -> Result<String> {
        Ok("btrfs".into())
    }
}

fn local_db_fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pacman/local_db")
}

#[test]
fn local_db_reader_parses_pins_and_reverse_deps() {
    let pkgs = read_local_db(&local_db_fixture_path()).unwrap();
    assert_eq!(pkgs.len(), 4);

    let rdeps = compute_reverse_deps(&pkgs, "libpipewire", 1);
    assert!(rdeps.contains(&"pipewire".to_string()));
    assert!(rdeps.contains(&"pipewire-pulse".to_string()));
    assert!(rdeps.contains(&"pipewire-audio".to_string()));
}

#[test]
fn vercmp_fallback_handles_epochs_and_pkgrel() {
    assert_eq!(vercmp_fallback("1:1.6.11-1", "1:1.6.12-1"), Ordering::Less);
    assert_eq!(vercmp_fallback("2:1.0-1", "1:99.0-1"), Ordering::Greater);
    assert_eq!(vercmp_fallback("6.18.1-1", "6.18.1-2"), Ordering::Less);
    assert_eq!(vercmp_fallback("1.2.3-1", "1.2.3-1"), Ordering::Equal);
}

#[test]
fn pipewire_worked_example_matches_plan_scores_and_confidence() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();

    db.insert_sync_log_transaction(&SyncLogTransaction {
        status: TransactionStatus::Completed,
        pacman_cmd: Some("pacman -Syu".into()),
        started_at: "2026-12-23T10:00:00Z".into(),
        completed_at: Some("2026-12-23T10:01:00Z".into()),
        log_path: "/var/log/pacman.log".into(),
        log_offset_start: 100,
        log_offset_end: Some(500),
        snapshot_backend: None,
        pre_snapshot_id: None,
        post_snapshot_id: None,
        deltas: vec![
            NewPackageDelta {
                package_name: "pipewire".into(),
                action: PackageAction::Upgraded,
                old_version: Some("1:1.6.11-1".into()),
                new_version: Some("1:1.6.12-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            },
            NewPackageDelta {
                package_name: "libpipewire".into(),
                action: PackageAction::Upgraded,
                old_version: Some("1:1.6.11-1".into()),
                new_version: Some("1:1.6.12-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            },
            NewPackageDelta {
                package_name: "pipewire-pulse".into(),
                action: PackageAction::Upgraded,
                old_version: Some("1:1.6.11-1".into()),
                new_version: Some("1:1.6.12-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            },
            NewPackageDelta {
                package_name: "firefox".into(),
                action: PackageAction::Upgraded,
                old_version: Some("145.0.1-1".into()),
                new_version: Some("145.0.2-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Patch,
            },
        ],
    })
    .unwrap();

    let failed_raw = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/systemctl/failed_pipewire.json"),
    )
    .unwrap();
    let failed_units = parse_failed_units_json(&failed_raw, true);

    let boot_id = db
        .upsert_boot_snapshot(&NewBootSnapshot {
            boot_id: "boot-pw".into(),
            prev_boot_id: None,
            recorded_at: "2026-12-23T11:00:00Z".into(),
            kernel_version: "6.18.1".into(),
            last_transaction_id: Some(1),
            failed_system_units: vec![],
            failed_user_units: failed_units,
            total_error_count: 1,
            new_error_count: 1,
            health_status: HealthStatus::Regressed,
            baseline_source: BaselineSource::DbHistory,
        })
        .unwrap();

    db.upsert_noise_and_boot_errors(
        boot_id,
        &[NoiseObservation {
            fingerprint: "fp-pw-1".into(),
            scope: NoiseScope::UserUnit,
            unit_name: Some("pipewire.service".into()),
            exe_path: Some("/usr/bin/pipewire".into()),
            syslog_identifier: Some("pipewire".into()),
            min_priority: 3,
            sample_message: "failed to load module".into(),
            normalized_message: "failed to load module".into(),
            boot_id: "boot-pw".into(),
            occurrences: 1,
            mark_baseline_noise: false,
        }],
        &[NewBootError {
            fingerprint: "fp-pw-1".into(),
            occurrences: 1,
            priority: 3,
            is_new: true,
            raw_excerpt: "failed to load module".into(),
        }],
    )
    .unwrap();

    let mut owners = HashMap::new();
    owners.insert("/usr/bin/pipewire".into(), "pipewire".into());
    owners.insert(
        "/usr/lib/systemd/user/pipewire-pulse.service".into(),
        "pipewire-pulse".into(),
    );
    let mut fragments = HashMap::new();
    fragments.insert(
        "pipewire-pulse.service".into(),
        PathBuf::from("/usr/lib/systemd/user/pipewire-pulse.service"),
    );
    let pkg_mgr = MockPkgMgr {
        owners,
        fragments,
        local_pkgs: read_local_db(&local_db_fixture_path()).unwrap(),
    };

    let now: Timestamp = "2026-12-23T12:00:00Z".parse().unwrap();
    let report = run_blame(&db, &EmptyProbe, &pkg_mgr, Some("boot-pw"), false, now).unwrap();
    assert!(report.persisted);
    // `firefox` has zero signal matches (only TX_MOST_RECENT + patch bump) so it is
    // excluded from the default suspect list.
    assert_eq!(report.suspects.len(), 3);

    assert_eq!(report.suspects[0].package_name, "pipewire");
    assert_eq!(report.suspects[0].score, 109);
    assert_eq!(report.suspects[0].confidence, Confidence::High);

    assert_eq!(report.suspects[1].package_name, "pipewire-pulse");
    assert_eq!(report.suspects[1].score, 89);
    assert_eq!(report.suspects[1].confidence, Confidence::High);

    assert_eq!(report.suspects[2].package_name, "libpipewire");
    assert_eq!(report.suspects[2].score, 56);
    assert_eq!(report.suspects[2].confidence, Confidence::Medium);

    // With --all (include_all = true), firefox is still surfaced with its score.
    let all_report = run_blame(&db, &EmptyProbe, &pkg_mgr, Some("boot-pw"), true, now).unwrap();
    assert_eq!(all_report.suspects.len(), 4);
    assert_eq!(all_report.suspects[3].package_name, "firefox");
    assert_eq!(all_report.suspects[3].score, 17);
    assert_eq!(all_report.suspects[3].confidence, Confidence::Low);

    // Read-only DB computes blame in-memory without writing blame_results.
    let ro = LedgerDb::open_read_only(dir.path().join("ledger.db")).unwrap();
    let ro_report = run_blame(&ro, &EmptyProbe, &pkg_mgr, Some("boot-pw"), false, now).unwrap();
    assert!(!ro_report.persisted);
    assert_eq!(ro_report.suspects[0].score, 109);
}

#[test]
fn filter_actionable_errors_hides_kernel_oops_registers_and_stack_frames() {
    use nadi::correlator::{filter_actionable_errors, is_kernel_oops_boilerplate};
    use nadi::db::BootErrorRecord;

    let mk_err = |scope: NoiseScope, unit: &str, msg: &str| BootErrorRecord {
        id: 0,
        boot_snapshot_id: 0,
        fingerprint: format!("fp-{msg}"),
        occurrences: 1,
        priority: 3,
        is_new: true,
        raw_excerpt: msg.into(),
        scope,
        unit_name: Some(unit.into()),
        exe_path: None,
        syslog_identifier: Some(unit.into()),
        normalized_message: msg.into(),
    };

    assert!(is_kernel_oops_boilerplate("Code: d8 49 8b 0f"));
    assert!(is_kernel_oops_boilerplate("RSP: 0018:ffffd1b480cb2f70"));
    assert!(is_kernel_oops_boilerplate("RAX: ffffffffc1c47dc8"));
    assert!(is_kernel_oops_boilerplate("RDX: ffff8d27424bbeb0"));
    assert!(is_kernel_oops_boilerplate("RBP: 00000000000c7204"));
    assert!(is_kernel_oops_boilerplate("R10: 00000000000ff408"));
    assert!(is_kernel_oops_boilerplate("R13: 0000000000000001"));
    assert!(is_kernel_oops_boilerplate("FS: 00007f98357b2cc0"));
    assert!(is_kernel_oops_boilerplate("CR2: 0000000000000010"));
    assert!(is_kernel_oops_boilerplate("? __x64_sys_ioctl+0x94/0xd0"));
    assert!(!is_kernel_oops_boilerplate(
        "NVRM: GPU has fallen off the bus"
    ));

    let errors = vec![
        mk_err(
            NoiseScope::Kernel,
            "kernel",
            "Modules linked in: overlay snd_sof",
        ),
        mk_err(NoiseScope::Kernel, "kernel", "phy_package bluetooth nvme"),
        mk_err(NoiseScope::Kernel, "kernel", "CPU: 8 UID: 0 PID: 519"),
        mk_err(NoiseScope::Kernel, "kernel", "Code: d8 49 8b 0f"),
        mk_err(NoiseScope::Kernel, "kernel", "RSP: 0018:ffffd1b480cb2f70"),
        mk_err(NoiseScope::Kernel, "kernel", "RAX: ffffffffc1c47dc8"),
        mk_err(NoiseScope::Kernel, "kernel", "CR2: 0000000000000010"),
        mk_err(NoiseScope::Kernel, "kernel", "? __x64_sys_ioctl+0x94/0xd0"),
        mk_err(
            NoiseScope::UserUnit,
            "plasma-kwin_wayland.service",
            "Applying output configuration failed: EACCESS",
        ),
    ];

    let (visible, hidden) = filter_actionable_errors(&errors);
    assert_eq!(hidden, 7);
    assert_eq!(visible.len(), 2);
    assert!(visible[0].raw_excerpt.starts_with("CPU:"));
    assert!(visible[1]
        .raw_excerpt
        .contains("Applying output configuration"));
}

#[test]
fn default_suspects_exclude_packages_without_signal_matches() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();

    db.insert_sync_log_transaction(&SyncLogTransaction {
        status: TransactionStatus::Completed,
        pacman_cmd: Some("pacman -Syu".into()),
        started_at: "2026-12-23T10:00:00Z".into(),
        completed_at: Some("2026-12-23T10:01:00Z".into()),
        log_path: "/var/log/pacman.log".into(),
        log_offset_start: 0,
        log_offset_end: Some(100),
        snapshot_backend: None,
        pre_snapshot_id: None,
        post_snapshot_id: None,
        deltas: vec![NewPackageDelta {
            package_name: "bc".into(),
            action: PackageAction::Upgraded,
            old_version: Some("1.07.1-5".into()),
            new_version: Some("1.08.1-1".into()),
            arch: Some("x86_64".into()),
            cached_old_path: None,
            cached_new_path: None,
            bump_class: BumpClass::None,
        }],
    })
    .unwrap();

    let pkg_mgr = MockPkgMgr {
        owners: HashMap::new(),
        fragments: HashMap::new(),
        local_pkgs: Vec::new(),
    };
    let now: Timestamp = "2026-12-23T12:00:00Z".parse().unwrap();

    // Default blame hides `bc` even though TX_MOST_RECENT gives it score=15.
    let report = run_blame(&db, &EmptyProbe, &pkg_mgr, None, false, now).unwrap();
    assert!(report.suspects.is_empty());

    // `--all` still shows `bc` with score=15.
    let all_report = run_blame(&db, &EmptyProbe, &pkg_mgr, None, true, now).unwrap();
    assert_eq!(all_report.suspects.len(), 1);
    assert_eq!(all_report.suspects[0].package_name, "bc");
    assert_eq!(all_report.suspects[0].score, 15);
}

#[test]
fn nvidia_kernel_regression_ranks_nvidia_high_confidence() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();

    db.insert_sync_log_transaction(&SyncLogTransaction {
        status: TransactionStatus::Completed,
        pacman_cmd: Some("pacman -Syu".into()),
        started_at: "2026-12-23T10:00:00Z".into(),
        completed_at: Some("2026-12-23T10:01:00Z".into()),
        log_path: "/var/log/pacman.log".into(),
        log_offset_start: 10,
        log_offset_end: Some(200),
        snapshot_backend: None,
        pre_snapshot_id: None,
        post_snapshot_id: None,
        deltas: vec![
            NewPackageDelta {
                package_name: "nvidia-utils".into(),
                action: PackageAction::Upgraded,
                old_version: Some("565.0-1".into()),
                new_version: Some("570.0-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Major,
            },
            NewPackageDelta {
                package_name: "nano".into(),
                action: PackageAction::Upgraded,
                old_version: Some("8.1-1".into()),
                new_version: Some("8.2-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            },
        ],
    })
    .unwrap();

    let failed_raw = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/systemctl/failed_nvidia.json"),
    )
    .unwrap();
    let failed_sys = parse_failed_units_json(&failed_raw, false);

    let boot_id = db
        .upsert_boot_snapshot(&NewBootSnapshot {
            boot_id: "boot-nv".into(),
            prev_boot_id: None,
            recorded_at: "2026-12-23T11:00:00Z".into(),
            kernel_version: "6.18.1".into(),
            last_transaction_id: Some(1),
            failed_system_units: failed_sys,
            failed_user_units: vec![],
            total_error_count: 1,
            new_error_count: 1,
            health_status: HealthStatus::Regressed,
            baseline_source: BaselineSource::JournalPrevBoots,
        })
        .unwrap();

    db.upsert_noise_and_boot_errors(
        boot_id,
        &[NoiseObservation {
            fingerprint: "fp-nv-1".into(),
            scope: NoiseScope::Kernel,
            unit_name: Some("kernel".into()),
            exe_path: None,
            syslog_identifier: Some("kernel".into()),
            min_priority: 2,
            sample_message: "NVRM: GPU failed to initialize".into(),
            normalized_message: "NVRM: GPU failed to initialize".into(),
            boot_id: "boot-nv".into(),
            occurrences: 1,
            mark_baseline_noise: false,
        }],
        &[NewBootError {
            fingerprint: "fp-nv-1".into(),
            occurrences: 1,
            priority: 2,
            is_new: true,
            raw_excerpt: "NVRM: GPU failed to initialize".into(),
        }],
    )
    .unwrap();

    let mut owners = HashMap::new();
    owners.insert(
        "/usr/lib/systemd/system/nvidia-persistenced.service".into(),
        "nvidia-utils".into(),
    );
    let mut fragments = HashMap::new();
    fragments.insert(
        "nvidia-persistenced.service".into(),
        PathBuf::from("/usr/lib/systemd/system/nvidia-persistenced.service"),
    );
    let pkg_mgr = MockPkgMgr {
        owners,
        fragments,
        local_pkgs: Vec::new(),
    };

    let now: Timestamp = "2026-12-23T12:00:00Z".parse().unwrap();
    let report = run_blame(&db, &EmptyProbe, &pkg_mgr, Some("boot-nv"), false, now).unwrap();
    assert_eq!(report.suspects[0].package_name, "nvidia-utils");
    assert_eq!(report.suspects[0].confidence, Confidence::High);
    assert!(report.suspects[0]
        .reasons
        .iter()
        .any(|r| r.code == "KERNEL_SUBSYSTEM_MATCH"));
    assert!(report.suspects[0]
        .reasons
        .iter()
        .any(|r| r.code == "SEVERITY_CRIT"));
}

#[test]
fn score_candidates_tie_breaks_deterministically_by_name() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();
    db.insert_sync_log_transaction(&SyncLogTransaction {
        status: TransactionStatus::Completed,
        pacman_cmd: None,
        started_at: "2026-12-23T10:00:00Z".into(),
        completed_at: Some("2026-12-23T10:01:00Z".into()),
        log_path: "/var/log/pacman.log".into(),
        log_offset_start: 0,
        log_offset_end: Some(10),
        snapshot_backend: None,
        pre_snapshot_id: None,
        post_snapshot_id: None,
        deltas: vec![
            NewPackageDelta {
                package_name: "zeta".into(),
                action: PackageAction::Upgraded,
                old_version: Some("1.0-1".into()),
                new_version: Some("1.1-1".into()),
                arch: None,
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            },
            NewPackageDelta {
                package_name: "alpha".into(),
                action: PackageAction::Upgraded,
                old_version: Some("1.0-1".into()),
                new_version: Some("1.1-1".into()),
                arch: None,
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            },
        ],
    })
    .unwrap();

    let txs = db.list_transactions_with_deltas(5).unwrap();
    let pkg_mgr = MockPkgMgr {
        owners: HashMap::new(),
        fragments: HashMap::new(),
        local_pkgs: Vec::new(),
    };
    let scored = score_candidates(&txs, &[], &[], &pkg_mgr, &[]).unwrap();
    assert_eq!(scored[0].score, scored[1].score);
    assert_eq!(scored[0].package_name, "alpha");
    assert_eq!(scored[1].package_name, "zeta");
}

#[test]
fn modules_linked_in_lines_are_excluded_from_subsystem_blame() {
    use nadi::correlator::match_subsystem_prefixes;

    let stack_line =
        "Modules linked in: snd_sof_pci_intel_tgl snd_sof nvidia_drm btrfs iwlwifi btusb";
    assert!(
        match_subsystem_prefixes(stack_line).is_empty(),
        "kernel stack-trace module list must not trigger false-positive subsystem blame"
    );

    // Real subsystem error lines still match as expected.
    assert!(match_subsystem_prefixes("NVRM: GPU has fallen off the bus").contains(&"nvidia"));
    assert!(match_subsystem_prefixes("pipewire: failed to create node").contains(&"pipewire"));
}

#[test]
fn wrapped_kernel_module_dump_lines_are_skipped_until_cpu_marker() {
    use nadi::correlator::kernel_module_dump_mask;
    use nadi::db::BootErrorRecord;

    let mk_err = |scope: NoiseScope, msg: &str| BootErrorRecord {
        id: 0,
        boot_snapshot_id: 0,
        fingerprint: format!("fp-{msg}"),
        occurrences: 1,
        priority: 3,
        is_new: true,
        raw_excerpt: msg.into(),
        scope,
        unit_name: Some("kernel".into()),
        exe_path: None,
        syslog_identifier: Some("kernel".into()),
        normalized_message: msg.into(),
    };

    let errors = vec![
        mk_err(NoiseScope::Kernel, "Modules linked in: overlay snd_sof_pci"),
        mk_err(
            NoiseScope::Kernel,
            "phy_package bluetooth snd_hda_core drm_ttm_helper",
        ),
        mk_err(NoiseScope::Kernel, "int340x_thermal_zone nvme nvme_core"),
        mk_err(NoiseScope::Kernel, "CPU: 8 UID: 0 PID: 519 Comm: udev"),
        mk_err(NoiseScope::Kernel, "NVRM: GPU has fallen off the bus"),
    ];

    let mask = kernel_module_dump_mask(&errors);
    assert_eq!(mask, vec![true, true, true, false, false]);

    // End-to-end check: pipewire must NOT score KERNEL_SUBSYSTEM_MATCH from wrapped dump lines.
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();
    db.insert_sync_log_transaction(&SyncLogTransaction {
        status: TransactionStatus::Completed,
        pacman_cmd: None,
        started_at: "2026-12-23T10:00:00Z".into(),
        completed_at: Some("2026-12-23T10:01:00Z".into()),
        log_path: "/var/log/pacman.log".into(),
        log_offset_start: 0,
        log_offset_end: Some(10),
        snapshot_backend: None,
        pre_snapshot_id: None,
        post_snapshot_id: None,
        deltas: vec![
            NewPackageDelta {
                package_name: "pipewire".into(),
                action: PackageAction::Upgraded,
                old_version: Some("1:1.6.11-1".into()),
                new_version: Some("1:1.6.12-1".into()),
                arch: None,
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            },
            NewPackageDelta {
                package_name: "nvidia-utils".into(),
                action: PackageAction::Upgraded,
                old_version: Some("565.0-1".into()),
                new_version: Some("570.0-1".into()),
                arch: None,
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Major,
            },
        ],
    })
    .unwrap();

    let txs = db.list_transactions_with_deltas(5).unwrap();
    let pkg_mgr = MockPkgMgr {
        owners: HashMap::new(),
        fragments: HashMap::new(),
        local_pkgs: Vec::new(),
    };
    let scored = score_candidates(&txs, &[], &errors, &pkg_mgr, &[]).unwrap();
    let pw = scored
        .iter()
        .find(|s| s.package_name == "pipewire")
        .unwrap();
    assert!(!pw
        .reasons
        .iter()
        .any(|r| r.code == "KERNEL_SUBSYSTEM_MATCH"));
    let nv = scored
        .iter()
        .find(|s| s.package_name == "nvidia-utils")
        .unwrap();
    assert!(nv
        .reasons
        .iter()
        .any(|r| r.code == "KERNEL_SUBSYSTEM_MATCH"));
}

struct ColdStartProbe {
    current: Vec<JournalEntry>,
    prev1: Vec<JournalEntry>,
    prev2: Vec<JournalEntry>,
}

impl SystemProbe for ColdStartProbe {
    fn boot_id(&self) -> Result<String> {
        Ok("boot-live-0".into())
    }
    fn kernel_version(&self) -> Result<String> {
        Ok("6.18.1".into())
    }
    fn journal_errors(&self, selector: &str, _p: u8) -> Result<Vec<JournalEntry>> {
        Ok(match selector {
            "0" => self.current.clone(),
            "-1" => self.prev1.clone(),
            "-2" => self.prev2.clone(),
            _ => Vec::new(),
        })
    }
    fn failed_system_units(&self) -> Result<Vec<FailedUnit>> {
        Ok(Vec::new())
    }
    fn failed_user_units(&self, _uid: Option<u32>) -> Result<Vec<FailedUnit>> {
        Ok(Vec::new())
    }
    fn root_fstype(&self) -> Result<String> {
        Ok("btrfs".into())
    }
}

#[test]
fn live_blame_computes_cold_start_baseline_in_memory() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ledger.db");
    let _rw = LedgerDb::open_read_write(&db_path).unwrap();
    let ro = LedgerDb::open_read_only(&db_path).unwrap();

    let noise_entry = |boot: &str, msg: &str| JournalEntry {
        cursor: None,
        boot_id: boot.into(),
        priority: 3,
        message: msg.into(),
        syslog_identifier: Some("org_kde_powerdevil".into()),
        transport: Some("journal".into()),
        exe: Some("/usr/lib/org_kde_powerdevil".into()),
        systemd_unit: None,
        systemd_user_unit: Some("plasma-powerdevil.service".into()),
        realtime_timestamp: None,
    };

    let new_err = JournalEntry {
        cursor: None,
        boot_id: "boot-live-0".into(),
        priority: 3,
        message: "NVRM: Xid error 79".into(),
        syslog_identifier: Some("kernel".into()),
        transport: Some("kernel".into()),
        exe: None,
        systemd_unit: None,
        systemd_user_unit: None,
        realtime_timestamp: None,
    };

    let probe = ColdStartProbe {
        current: vec![
            noise_entry("boot-live-0", "[  100][10.1] Error opening /dev/i2c-12"),
            new_err,
        ],
        prev1: vec![noise_entry(
            "boot-prev-1",
            "[  200][20.2] Error opening /dev/i2c-13",
        )],
        prev2: vec![noise_entry(
            "boot-prev-2",
            "[  300][30.3] Error opening /dev/i2c-14",
        )],
    };
    let pkg_mgr = MockPkgMgr {
        owners: HashMap::new(),
        fragments: HashMap::new(),
        local_pkgs: Vec::new(),
    };
    let now: Timestamp = "2026-12-23T12:00:00Z".parse().unwrap();

    let report = run_blame(&ro, &probe, &pkg_mgr, None, false, now).unwrap();
    assert!(!report.persisted);
    assert_eq!(report.baseline_source, BaselineSource::JournalPrevBoots);
    // Repeated /dev/i2c noise is suppressed; only NVRM remains.
    assert_eq!(report.new_errors.len(), 1);
    assert!(report.new_errors[0].raw_excerpt.contains("NVRM"));
}

struct LiveSignalProbe {
    boot_id: String,
    journal: Vec<JournalEntry>,
    failed_user: Vec<FailedUnit>,
}

impl SystemProbe for LiveSignalProbe {
    fn boot_id(&self) -> Result<String> {
        Ok(self.boot_id.clone())
    }
    fn kernel_version(&self) -> Result<String> {
        Ok("6.18.1".into())
    }
    fn journal_errors(&self, selector: &str, _p: u8) -> Result<Vec<JournalEntry>> {
        Ok(if selector == "0" {
            self.journal.clone()
        } else {
            Vec::new()
        })
    }
    fn failed_system_units(&self) -> Result<Vec<FailedUnit>> {
        Ok(Vec::new())
    }
    fn failed_user_units(&self, _uid: Option<u32>) -> Result<Vec<FailedUnit>> {
        Ok(self.failed_user.clone())
    }
    fn root_fstype(&self) -> Result<String> {
        Ok("btrfs".into())
    }
}

#[test]
fn live_blame_compares_failed_units_against_last_healthy_baseline() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();
    let preexisting = FailedUnit {
        unit: "pipewire-pulse.service".into(),
        load: "loaded".into(),
        active: "failed".into(),
        sub: "failed".into(),
        description: "PipeWire PulseAudio".into(),
        is_user: true,
    };
    db.upsert_boot_snapshot(&NewBootSnapshot {
        boot_id: "boot-prev".into(),
        prev_boot_id: None,
        recorded_at: "2026-12-22T10:00:00Z".into(),
        kernel_version: "6.18.1".into(),
        last_transaction_id: None,
        failed_system_units: vec![],
        failed_user_units: vec![preexisting.clone()],
        total_error_count: 0,
        new_error_count: 0,
        health_status: HealthStatus::Healthy,
        baseline_source: BaselineSource::DbHistory,
    })
    .unwrap();
    let probe = LiveSignalProbe {
        boot_id: "boot-live".into(),
        journal: vec![],
        failed_user: vec![preexisting],
    };
    let pkg_mgr = MockPkgMgr {
        owners: HashMap::new(),
        fragments: HashMap::new(),
        local_pkgs: Vec::new(),
    };
    let now: Timestamp = "2026-12-23T12:00:00Z".parse().unwrap();

    // Force the live fallback path instead of replaying the stored snapshot.
    let report = run_blame(&db, &probe, &pkg_mgr, Some("boot-live"), false, now).unwrap();
    assert_eq!(report.health_status, HealthStatus::Healthy);
    assert!(!report.persisted);
}

#[test]
fn live_blame_detects_correlated_new_errors_in_fallback_path() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();
    db.insert_sync_log_transaction(&SyncLogTransaction {
        status: TransactionStatus::Completed,
        pacman_cmd: Some("pacman -Syu".into()),
        started_at: "2026-12-23T10:00:00Z".into(),
        completed_at: Some("2026-12-23T10:00:01Z".into()),
        log_path: "/var/log/pacman.log".into(),
        log_offset_start: 0,
        log_offset_end: Some(1),
        snapshot_backend: None,
        pre_snapshot_id: None,
        post_snapshot_id: None,
        deltas: vec![NewPackageDelta {
            package_name: "pipewire".into(),
            action: PackageAction::Upgraded,
            old_version: Some("1:1.6.11-1".into()),
            new_version: Some("1:1.6.12-1".into()),
            arch: Some("x86_64".into()),
            cached_old_path: None,
            cached_new_path: None,
            bump_class: BumpClass::Minor,
        }],
    })
    .unwrap();

    let make_error = |n: usize| JournalEntry {
        cursor: None,
        boot_id: "boot-live".into(),
        priority: 3,
        message: format!("pw.context: failed to open device #{n}"),
        syslog_identifier: Some("pipewire".into()),
        transport: Some("journal".into()),
        exe: Some("/usr/bin/pipewire".into()),
        systemd_unit: None,
        systemd_user_unit: Some("pipewire.service".into()),
        realtime_timestamp: None,
    };
    let probe = LiveSignalProbe {
        boot_id: "boot-live".into(),
        journal: (1..=3).map(make_error).collect(),
        failed_user: vec![],
    };
    let mut owners = HashMap::new();
    owners.insert("/usr/bin/pipewire".into(), "pipewire".into());
    let pkg_mgr = MockPkgMgr {
        owners,
        fragments: HashMap::new(),
        local_pkgs: Vec::new(),
    };
    let now: Timestamp = "2026-12-23T12:00:00Z".parse().unwrap();

    let report = run_blame(&db, &probe, &pkg_mgr, Some("boot-live"), false, now).unwrap();
    assert_eq!(report.new_errors.len(), 3);
    assert_eq!(report.health_status, HealthStatus::Regressed);
}

#[test]
fn vercmp_fallback_matches_alpm_fixture_cases() {
    let raw = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/vercmp/cases.tsv"),
    )
    .unwrap();
    let mut checked = 0;
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        assert_eq!(parts.len(), 3, "bad vercmp fixture line: {line}");
        let expected = match parts[2] {
            "<" => Ordering::Less,
            "=" => Ordering::Equal,
            ">" => Ordering::Greater,
            other => panic!("unexpected expected ordering: {other}"),
        };
        assert_eq!(
            vercmp_fallback(parts[0], parts[1]),
            expected,
            "vercmp_fallback({:?}, {:?})",
            parts[0],
            parts[1]
        );
        let reversed = match expected {
            Ordering::Less => Ordering::Greater,
            Ordering::Equal => Ordering::Equal,
            Ordering::Greater => Ordering::Less,
        };
        assert_eq!(vercmp_fallback(parts[1], parts[0]), reversed);
        checked += 1;
    }
    assert!(checked >= 20);
}
