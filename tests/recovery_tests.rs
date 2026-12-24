use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};

use nadi::correlator::BlameReport;
use nadi::db::{
    BaselineSource, BumpClass, HealthStatus, LedgerDb, NewPackageDelta, PackageAction,
    SyncLogTransaction, TransactionStatus,
};
use nadi::error::Result;
use nadi::recovery::{
    apply_pacman_conf_edit, find_cached_archive, parse_dep_spec, parse_snapper_json,
    parse_timeshift_config_enabled, parse_timeshift_list, plan_ignore_pkg_edit,
    plan_package_rollback, DepOp, SafetyStatus,
};
use nadi::sys::{parse_pacman_conf_str, read_local_db, vercmp_fallback, RealPackageManager};
use nadi::traits::{
    CachedArchive, LocalPackageMeta, PackageManager, PacmanConfig, SnapshotBackend, SnapshotInfo,
    SnapshotProvider,
};
use nadi::tui::render_app;
use nadi::tui::state::{AppState, Tab};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use tempfile::TempDir;

struct MockRecoveryPkgMgr {
    conf: PacmanConfig,
    local_pkgs: Vec<LocalPackageMeta>,
    archives: Vec<CachedArchive>,
}

impl PackageManager for MockRecoveryPkgMgr {
    fn parse_pacman_conf(&self) -> Result<PacmanConfig> {
        Ok(self.conf.clone())
    }
    fn query_owner(&self, _path: &Path) -> Result<Option<String>> {
        Ok(None)
    }
    fn unit_fragment_path(&self, _unit: &str, _is_user: bool) -> Result<Option<PathBuf>> {
        Ok(None)
    }
    fn local_packages(&self) -> Result<Vec<LocalPackageMeta>> {
        Ok(self.local_pkgs.clone())
    }
    fn reverse_deps(&self, pkg: &str, depth: usize) -> Result<Vec<String>> {
        Ok(nadi::sys::compute_reverse_deps(
            &self.local_pkgs,
            pkg,
            depth,
        ))
    }
    fn vercmp(&self, a: &str, b: &str) -> Result<Ordering> {
        Ok(vercmp_fallback(a, b))
    }
    fn scan_cache(&self, _cache_dirs: &[PathBuf]) -> Result<Vec<CachedArchive>> {
        Ok(self.archives.clone())
    }
}

struct MockSnapshotProvider {
    backend: SnapshotBackend,
    snaps: Vec<SnapshotInfo>,
}

impl SnapshotProvider for MockSnapshotProvider {
    fn backend_name(&self) -> SnapshotBackend {
        self.backend
    }
    fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        Ok(self.snaps.clone())
    }
    fn rollback_command(&self, id: &str) -> Vec<String> {
        vec![
            "sudo".into(),
            "snapper".into(),
            "-c".into(),
            "root".into(),
            "undochange".into(),
            format!("{id}..0"),
        ]
    }
}

struct FailingSnapshotProvider;

impl SnapshotProvider for FailingSnapshotProvider {
    fn backend_name(&self) -> SnapshotBackend {
        SnapshotBackend::Snapper
    }
    fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>> {
        Err(nadi::error::NadiError::Config(
            "snapper list failed: permission denied".into(),
        ))
    }
    fn rollback_command(&self, id: &str) -> Vec<String> {
        vec![
            "sudo".into(),
            "snapper".into(),
            "undochange".into(),
            format!("{id}..0"),
        ]
    }
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn seed_pipewire_tx(dir: &TempDir) -> (LedgerDb, i64) {
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -Syu".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:08Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(500),
            snapshot_backend: Some(SnapshotBackend::Snapper),
            pre_snapshot_id: Some("71".into()),
            post_snapshot_id: Some("72".into()),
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
                    package_name: "pipewire-audio".into(),
                    action: PackageAction::Upgraded,
                    old_version: Some("1:1.6.11-1".into()),
                    new_version: Some("1:1.6.12-1".into()),
                    arch: Some("x86_64".into()),
                    cached_old_path: None,
                    cached_new_path: None,
                    bump_class: BumpClass::Minor,
                },
            ],
        })
        .unwrap()
        .expect("tx inserted");
    (db, tx_id)
}

#[test]
fn cache_scanner_parses_multi_arch_and_sig_flags() {
    let cache_dir = fixture_dir().join("pacman/cache");
    let mgr = RealPackageManager::default();
    let archives = mgr.scan_cache(std::slice::from_ref(&cache_dir)).unwrap();

    // Expect 4 archives (.sig ignored as archive itself).
    assert_eq!(archives.len(), 4);

    let pw = find_cached_archive(
        &archives,
        "pipewire",
        "1:1.6.11-1",
        &["x86_64_v3".into(), "x86_64".into()],
    )
    .unwrap();
    assert!(pw.has_sig);
    assert_eq!(pw.arch, "x86_64");

    let alsa = find_cached_archive(
        &archives,
        "alsa-card-profiles",
        "1:1.6.11-1",
        &["x86_64_v3".into(), "x86_64".into()],
    )
    .unwrap();
    assert!(!alsa.has_sig);
    assert_eq!(alsa.arch, "x86_64_v3");
}

#[test]
fn parse_dep_spec_handles_exact_min_and_soname() {
    let eq = parse_dep_spec("libpipewire=1:1.6.12-1");
    assert_eq!(eq.name, "libpipewire");
    assert_eq!(eq.op, DepOp::Eq);
    assert_eq!(eq.version, Some("1:1.6.12-1"));
    assert!(!eq.is_soname);

    let ge = parse_dep_spec("glibc>=2.41");
    assert_eq!(ge.name, "glibc");
    assert_eq!(ge.op, DepOp::Ge);
    assert_eq!(ge.version, Some("2.41"));

    let so = parse_dep_spec("libpipewire-0.3.so=0-64");
    assert!(so.is_soname);
    assert_eq!(so.name, "libpipewire-0.3.so");
}

#[test]
fn pipewire_co_downgrade_closure_is_safe_when_all_archives_cached() {
    let dir = TempDir::new().unwrap();
    let (db, tx_id) = seed_pipewire_tx(&dir);
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let pw_delta = txw
        .deltas
        .iter()
        .find(|d| d.package_name == "pipewire")
        .unwrap();

    let local_pkgs = read_local_db(&fixture_dir().join("pacman/local_db")).unwrap();
    let mut archives = RealPackageManager::default()
        .scan_cache(&[fixture_dir().join("pacman/cache")])
        .unwrap();
    // Add the 4th sibling archive in-memory so the full closure is present.
    archives.push(CachedArchive {
        package_name: "pipewire-audio".into(),
        version: "1:1.6.11-1".into(),
        arch: "x86_64".into(),
        path: PathBuf::from("/var/cache/pacman/pkg/pipewire-audio-1:1.6.11-1-x86_64.pkg.tar.zst"),
        has_sig: true,
    });

    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig {
            cache_dirs: vec![PathBuf::from("/var/cache/pacman/pkg")],
            ignore_pkg: Vec::new(),
            architecture: vec!["x86_64_v3".into(), "x86_64".into()],
        },
        local_pkgs,
        archives,
    };

    let plan = plan_package_rollback(pw_delta, &txw, &mgr, None).unwrap();
    assert_eq!(plan.status, SafetyStatus::SafeWithCoDowngrade);
    assert_eq!(plan.targets.len(), 4);
    assert!(plan.missing_archives.is_empty());
    assert!(plan.unresolved_conflicts.is_empty());
    assert!(
        plan.warnings.iter().any(|w| {
            w.starts_with("SONAME_CHECK_RECOMMENDED:") && w.contains("libpipewire-0.3.so")
        }),
        "warnings={:?}",
        plan.warnings
    );

    // Single atomic pacman -U command containing all 4 archives.
    let cmd = plan.pacman_command.expect("atomic command present");
    assert_eq!(&cmd[..3], &["sudo", "pacman", "-U"]);
    assert_eq!(cmd.len(), 7);
}

#[test]
fn pipewire_missing_sibling_archive_reports_partial_cache_missing_with_snapshot_fallback() {
    let dir = TempDir::new().unwrap();
    let (db, tx_id) = seed_pipewire_tx(&dir);
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let pw_delta = txw
        .deltas
        .iter()
        .find(|d| d.package_name == "pipewire")
        .unwrap();

    // Fixture cache intentionally lacks pipewire-audio-1:1.6.11-1.
    let local_pkgs = read_local_db(&fixture_dir().join("pacman/local_db")).unwrap();
    let archives = RealPackageManager::default()
        .scan_cache(&[fixture_dir().join("pacman/cache")])
        .unwrap();
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs,
        archives,
    };
    let snap = MockSnapshotProvider {
        backend: SnapshotBackend::Snapper,
        snaps: vec![],
    };

    let plan = plan_package_rollback(pw_delta, &txw, &mgr, Some(&snap)).unwrap();
    assert_eq!(plan.status, SafetyStatus::PartialCacheMissing);
    assert!(plan.pacman_command.is_none());
    assert_eq!(plan.missing_archives.len(), 1);
    assert_eq!(plan.missing_archives[0].package_name, "pipewire-audio");

    let fb = plan.snapshot_fallback.expect("snapshot fallback present");
    assert_eq!(fb.backend, SnapshotBackend::Snapper);
    assert_eq!(fb.snapshot_id.as_deref(), Some("71"));
    assert!(fb.command.contains(&"71..0".to_string()));
}

#[test]
fn unresolved_external_dep_marks_rollback_unsafe_blocked() {
    let dir = TempDir::new().unwrap();
    let (db, tx_id) = seed_pipewire_tx(&dir);
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let pw_delta = txw
        .deltas
        .iter()
        .find(|d| d.package_name == "pipewire")
        .unwrap();

    let mut local_pkgs = read_local_db(&fixture_dir().join("pacman/local_db")).unwrap();
    // External package NOT in the transaction pins pipewire>=1:1.6.12-1.
    local_pkgs.push(LocalPackageMeta {
        name: "external-audio-app".into(),
        version: "2.0.0-1".into(),
        arch: Some("x86_64".into()),
        depends: vec!["pipewire>=1:1.6.12-1".into()],
        provides: vec![],
        replaces: vec![],
    });

    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs,
        archives: vec![],
    };

    let plan = plan_package_rollback(pw_delta, &txw, &mgr, None).unwrap();
    assert_eq!(plan.status, SafetyStatus::UnsafeBlocked);
    assert!(!plan.unresolved_conflicts.is_empty());
    assert_eq!(
        plan.unresolved_conflicts[0].blocker_package,
        "external-audio-app"
    );
}

#[test]
fn pacman_conf_ignore_pkg_edit_is_section_aware_and_preserves_user_pins() {
    let fixture = fs::read_to_string(fixture_dir().join("pacman/pacman.conf")).unwrap();
    let parsed = parse_pacman_conf_str(&fixture);
    assert_eq!(parsed.ignore_pkg, vec!["linux-lts"]);
    assert_eq!(parsed.architecture, vec!["x86_64_v3", "x86_64"]);

    // 1. Add pipewire & libpipewire while preserving existing linux-lts.
    let edit =
        plan_ignore_pkg_edit(&fixture, &["pipewire".into(), "libpipewire".into()], &[]).unwrap();
    assert!(edit.changed);
    assert_eq!(
        edit.new_ignore_pkg,
        vec!["linux-lts", "pipewire", "libpipewire"]
    );
    assert!(edit.diff.contains("- IgnorePkg   = linux-lts"));
    assert!(edit
        .diff
        .contains("+ IgnorePkg = linux-lts pipewire libpipewire"));

    // Verify edit stayed inside [options] before [cachyos-v3].
    let opt_pos = edit.updated_content.find("[options]").unwrap();
    let repo_pos = edit.updated_content.find("[cachyos-v3]").unwrap();
    let ignore_pos = edit.updated_content.find("IgnorePkg = linux-lts").unwrap();
    assert!(opt_pos < ignore_pos && ignore_pos < repo_pos);

    // 2. Unpin only pipewire; linux-lts and libpipewire remain intact.
    let unpin = plan_ignore_pkg_edit(&edit.updated_content, &[], &["pipewire".into()]).unwrap();
    assert_eq!(unpin.new_ignore_pkg, vec!["linux-lts", "libpipewire"]);

    // 3. No active or commented IgnorePkg line: insert inside [options], never at EOF under [multilib].
    let minimal = "[options]\nHoldPkg = pacman\n\n[core]\nInclude = x\n\n[multilib]\nInclude = y\n";
    let inserted = plan_ignore_pkg_edit(minimal, &["mesa".into()], &[]).unwrap();
    let ins_pos = inserted.updated_content.find("IgnorePkg = mesa").unwrap();
    let core_pos = inserted.updated_content.find("[core]").unwrap();
    assert!(ins_pos < core_pos);

    // 4. Repeated IgnorePkg lines + commented fallback.
    let repeated = "[options]\nIgnorePkg = foo\nIgnorePkg = bar baz\n[core]\nInclude = x\n";
    let merged = plan_ignore_pkg_edit(repeated, &["qux".into()], &["bar".into()]).unwrap();
    assert_eq!(merged.new_ignore_pkg, vec!["foo", "baz", "qux"]);
    assert_eq!(merged.updated_content.matches("IgnorePkg =").count(), 1);

    // 5. Missing [options] section errors cleanly.
    let broken = "[core]\nInclude = /etc/pacman.d/mirrorlist\n";
    assert!(plan_ignore_pkg_edit(broken, &["mesa".into()], &[]).is_err());

    // 6. Atomic apply creates .nadi.bak and preserves content.
    let dir = TempDir::new().unwrap();
    let conf_path = dir.path().join("pacman.conf");
    fs::write(&conf_path, &fixture).unwrap();
    let bak = apply_pacman_conf_edit(&conf_path, &edit).unwrap();
    assert!(bak.exists());
    assert_eq!(fs::read_to_string(&bak).unwrap(), fixture);
    assert_eq!(
        fs::read_to_string(&conf_path).unwrap(),
        edit.updated_content
    );
}

#[test]
fn snapshot_fixture_parsers_handle_snapper_and_timeshift() {
    let snapper_raw =
        fs::read_to_string(fixture_dir().join("snapshots/snapper_list.json")).unwrap();
    let snaps = parse_snapper_json(&snapper_raw);
    assert_eq!(snaps.len(), 3);
    assert_eq!(snaps[1].id, "71");
    assert_eq!(snaps[2].pre_number.as_deref(), Some("71"));

    let ts_conf = fs::read_to_string(fixture_dir().join("snapshots/timeshift.json")).unwrap();
    assert!(parse_timeshift_config_enabled(&ts_conf));
    assert!(!parse_timeshift_config_enabled(
        "{\"default_type\": \"rsync\"}"
    ));

    let ts_list = fs::read_to_string(fixture_dir().join("snapshots/timeshift_list.txt")).unwrap();
    let ts_snaps = parse_timeshift_list(&ts_list);
    assert_eq!(ts_snaps.len(), 2);
    assert_eq!(ts_snaps[0].id, "2026-12-20_10-00-00");
    assert_eq!(ts_snaps[0].snapshot_type, "O");
}

#[test]
fn tui_renders_all_tabs_and_modal_cleanly_at_80x24_ascii_only() {
    let dir = TempDir::new().unwrap();
    let (db, _tx_id) = seed_pipewire_tx(&dir);
    let txs = db.list_transactions_with_deltas(10).unwrap();

    let blame = BlameReport {
        boot_id: "boot-1234567890".into(),
        kernel_version: "6.18.1-cachyos".into(),
        health_status: HealthStatus::Regressed,
        baseline_source: BaselineSource::DbHistory,
        failed_units: vec![],
        new_errors: vec![],
        suspects: vec![],
        persisted: false,
        window_tx_count: 1,
    };

    let mut state = AppState::new(
        dir.path().join("ledger.db"),
        PathBuf::from("/etc/pacman.conf"),
        txs,
        blame,
        vec![],
        true,
    );

    let buffer_to_string = |st: &AppState| -> String {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| render_app(frame, st)).unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    };

    // Blame tab.
    state.tab = Tab::Blame;
    let blame_view = buffer_to_string(&state);
    assert!(blame_view.contains("[REGRESSED]"));
    assert!(blame_view.contains("6.18.1-cachyos"));
    assert!(blame_view.contains("e explain"));

    // History tab.
    state.tab = Tab::History;
    let history_view = buffer_to_string(&state);
    assert!(history_view.contains("pipewire"));
    assert!(history_view.contains("#71->#72"));

    // Rollback tab always stays preview-only; no modal pretends to be a prompt.
    state.tab = Tab::Rollback;
    let rollback_view = buffer_to_string(&state);
    assert!(rollback_view.contains("No mutating commands are executed automatically."));
    assert!(!rollback_view.contains("Confirm [y/N]"));

    // 'p' produces a dry-run IgnorePkg preview and directs apply to the CLI.
    state.pacman_conf_path = fixture_dir().join("pacman/pacman.conf");
    state.tab = Tab::History;
    nadi::tui::handle_key(
        &mut state,
        crossterm::event::KeyCode::Char('p'),
        &RealPackageManager::default(),
    );
    assert!(state.ignore_pkg_preview.is_some());
    let pin_notice = state.status_message.as_deref().unwrap_or("");
    assert!(
        pin_notice.contains("Dry-run IgnorePkg")
            && pin_notice.contains("no changes applied")
            && pin_notice.contains("--apply"),
        "notice={pin_notice}"
    );
    let pin_preview_view = buffer_to_string(&state);
    assert!(pin_preview_view.contains("IgnorePkg diff"));
    assert!(pin_preview_view.contains("pipewire"));

    // 'y' must never claim or perform an apply.
    nadi::tui::handle_key(
        &mut state,
        crossterm::event::KeyCode::Char('y'),
        &RealPackageManager::default(),
    );
    let y_notice = state.status_message.as_deref().unwrap_or("");
    assert!(
        y_notice.contains("preview-only") && y_notice.contains("--apply"),
        "notice={y_notice}"
    );

    // 'e' must not perform blocking HTTP in the event loop; it directs to CLI.
    nadi::tui::handle_key(
        &mut state,
        crossterm::event::KeyCode::Char('e'),
        &RealPackageManager::default(),
    );
    let notice = state.status_message.as_deref().unwrap_or("");
    assert!(notice.contains("nadi blame --explain"), "notice={notice}");

    // Ensure no Nerd Font / emoji / exotic Unicode (only ASCII + standard box-drawing).
    for view in [&blame_view, &history_view, &rollback_view] {
        for ch in view.chars() {
            let allowed_box = matches!(ch, '┌' | '┐' | '└' | '┘' | '─' | '│');
            assert!(
                ch.is_ascii() || allowed_box,
                "unexpected non-TTY-safe character U+{:04X} ({ch}) in TUI output",
                ch as u32
            );
        }
    }
}

#[test]
fn newly_installed_package_rollback_produces_applyable_remove_command() {
    use nadi::db::{NewPackageDelta, SyncLogTransaction, TransactionStatus};
    use nadi::recovery::apply_commands;

    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("installed.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -S htop".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:01Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(1),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![NewPackageDelta {
                package_name: "htop".into(),
                action: PackageAction::Installed,
                old_version: None,
                new_version: Some("3.4.0-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::None,
            }],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs: vec![],
        archives: vec![],
    };
    let plan = plan_package_rollback(&txw.deltas[0], &txw, &mgr, None).unwrap();
    assert_eq!(plan.status, SafetyStatus::Safe);
    assert!(plan.pacman_command.is_none());
    assert_eq!(
        plan.remove_command.as_deref(),
        Some(
            ["sudo", "pacman", "-Rns", "htop"]
                .map(String::from)
                .as_slice()
        )
    );
    let commands = apply_commands(&plan);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0], plan.remove_command.as_deref().unwrap());
}

#[test]
fn mixed_transaction_rollback_sequences_remove_before_atomic_upgrade() {
    use nadi::db::{NewPackageDelta, SyncLogTransaction, TransactionStatus};
    use nadi::recovery::{apply_commands, plan_transaction_rollback};

    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("mixed.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -Syu".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:01Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(1),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![
                NewPackageDelta {
                    package_name: "foo".into(),
                    action: PackageAction::Upgraded,
                    old_version: Some("1.0-1".into()),
                    new_version: Some("2.0-1".into()),
                    arch: Some("x86_64".into()),
                    cached_old_path: None,
                    cached_new_path: None,
                    bump_class: BumpClass::Major,
                },
                NewPackageDelta {
                    package_name: "bar".into(),
                    action: PackageAction::Installed,
                    old_version: None,
                    new_version: Some("1.0-1".into()),
                    arch: Some("x86_64".into()),
                    cached_old_path: None,
                    cached_new_path: None,
                    bump_class: BumpClass::None,
                },
            ],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs: vec![],
        archives: vec![CachedArchive {
            package_name: "foo".into(),
            version: "1.0-1".into(),
            arch: "x86_64".into(),
            path: PathBuf::from("/var/cache/pacman/pkg/foo-1.0-1-x86_64.pkg.tar.zst"),
            has_sig: true,
        }],
    };

    let plan = plan_transaction_rollback(&txw, &mgr, None).unwrap();
    assert_eq!(plan.status, SafetyStatus::Safe);
    let commands = apply_commands(&plan);
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0][0..4], ["sudo", "pacman", "-Rns", "bar"]);
    assert!(commands[1].contains(&"/var/cache/pacman/pkg/foo-1.0-1-x86_64.pkg.tar.zst".to_string()));
}

struct FailingRecoveryPkgMgr {
    fail_conf: bool,
    fail_cache: bool,
    fail_local: bool,
}

impl PackageManager for FailingRecoveryPkgMgr {
    fn parse_pacman_conf(&self) -> Result<PacmanConfig> {
        if self.fail_conf {
            Err(nadi::error::NadiError::Config(
                "pacman.conf unreadable".into(),
            ))
        } else {
            Ok(PacmanConfig::default())
        }
    }
    fn query_owner(&self, _path: &Path) -> Result<Option<String>> {
        Ok(None)
    }
    fn unit_fragment_path(&self, _unit: &str, _is_user: bool) -> Result<Option<PathBuf>> {
        Ok(None)
    }
    fn local_packages(&self) -> Result<Vec<LocalPackageMeta>> {
        if self.fail_local {
            Err(nadi::error::NadiError::Config(
                "local package db unreadable".into(),
            ))
        } else {
            Ok(Vec::new())
        }
    }
    fn reverse_deps(&self, _pkg: &str, _depth: usize) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn vercmp(&self, a: &str, b: &str) -> Result<Ordering> {
        Ok(vercmp_fallback(a, b))
    }
    fn scan_cache(&self, _cache_dirs: &[PathBuf]) -> Result<Vec<CachedArchive>> {
        if self.fail_cache {
            Err(nadi::error::NadiError::Config(
                "package cache unreadable".into(),
            ))
        } else {
            Ok(Vec::new())
        }
    }
}

#[test]
fn rollback_plan_propagates_metadata_and_cache_errors_instead_of_marking_safe() {
    use nadi::db::{NewPackageDelta, SyncLogTransaction, TransactionStatus};

    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("errors.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -Syu".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:01Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(1),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![NewPackageDelta {
                package_name: "mesa".into(),
                action: PackageAction::Upgraded,
                old_version: Some("25.1-1".into()),
                new_version: Some("25.2-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            }],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();

    for mgr in [
        FailingRecoveryPkgMgr {
            fail_conf: true,
            fail_cache: false,
            fail_local: false,
        },
        FailingRecoveryPkgMgr {
            fail_conf: false,
            fail_cache: true,
            fail_local: false,
        },
        FailingRecoveryPkgMgr {
            fail_conf: false,
            fail_cache: false,
            fail_local: true,
        },
    ] {
        let err = plan_package_rollback(&txw.deltas[0], &txw, &mgr, None).unwrap_err();
        assert!(
            err.to_string().contains("unreadable"),
            "unexpected error: {err}"
        );
    }
}

#[test]
fn sys_metadata_readers_fail_closed_on_non_directory_paths() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("not-a-dir");
    fs::write(&file_path, b"x").unwrap();
    assert!(nadi::sys::read_local_db(&file_path).is_err());
    let mgr = RealPackageManager::default();
    assert!(mgr.scan_cache(std::slice::from_ref(&file_path)).is_err());
    // A genuinely absent cache dir still contributes zero archives.
    let missing = dir.path().join("missing-cache");
    assert!(mgr
        .scan_cache(std::slice::from_ref(&missing))
        .unwrap()
        .is_empty());
}

#[cfg(unix)]
#[test]
fn apply_pacman_conf_edit_preserves_mode_rotates_backups_and_avoids_predictable_temp() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = TempDir::new().unwrap();
    let fixture = "[options]\nIgnorePkg = old\n\n[core]\nInclude = /etc/pacman.d/mirrorlist\n";
    let conf_path = dir.path().join("pacman.conf");
    fs::write(&conf_path, fixture).unwrap();
    fs::set_permissions(&conf_path, fs::Permissions::from_mode(0o600)).unwrap();

    let victim = dir.path().join("victim");
    fs::write(&victim, "victim\n").unwrap();
    let predictable_tmp = dir
        .path()
        .join(format!(".pacman.conf.nadi.tmp.{}", std::process::id()));
    symlink(&victim, &predictable_tmp).unwrap();

    let edit1 = plan_ignore_pkg_edit(fixture, &["newpkg".into()], &[]).unwrap();
    let bak1 = apply_pacman_conf_edit(&conf_path, &edit1).unwrap();
    assert_eq!(bak1.file_name().unwrap(), "pacman.conf.nadi.bak");
    assert_eq!(fs::read_to_string(&bak1).unwrap(), fixture);
    assert_eq!(
        fs::read_to_string(&conf_path).unwrap(),
        edit1.updated_content
    );
    assert_eq!(
        fs::metadata(&conf_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&bak1).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "victim\n");

    // A second edit must not overwrite the first backup.
    let edit2 = plan_ignore_pkg_edit(&edit1.updated_content, &["another".into()], &[]).unwrap();
    let bak2 = apply_pacman_conf_edit(&conf_path, &edit2).unwrap();
    assert_ne!(bak2, bak1);
    assert_eq!(fs::read_to_string(&bak1).unwrap(), fixture);
    assert_eq!(fs::read_to_string(&bak2).unwrap(), edit1.updated_content);
    assert_eq!(
        fs::read_to_string(&conf_path).unwrap(),
        edit2.updated_content
    );
}

#[cfg(unix)]
#[test]
fn apply_pacman_conf_edit_does_not_follow_backup_or_target_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let fixture = "[options]\nIgnorePkg = old\n";
    let edit = plan_ignore_pkg_edit(fixture, &["newpkg".into()], &[]).unwrap();

    // Preexisting backup symlink must not be followed or overwritten.
    let victim = dir.path().join("victim");
    fs::write(&victim, "keep\n").unwrap();
    let conf_path = dir.path().join("pacman.conf");
    fs::write(&conf_path, fixture).unwrap();
    let base_backup = dir.path().join("pacman.conf.nadi.bak");
    symlink(&victim, &base_backup).unwrap();

    let bak = apply_pacman_conf_edit(&conf_path, &edit).unwrap();
    assert_ne!(bak, base_backup);
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep\n");
    assert_eq!(fs::read_to_string(&bak).unwrap(), fixture);

    // A symlinked target config itself must be rejected without touching its target.
    let dir2 = TempDir::new().unwrap();
    let target = dir2.path().join("real.conf");
    fs::write(&target, fixture).unwrap();
    let linked_conf = dir2.path().join("pacman.conf");
    symlink(&target, &linked_conf).unwrap();
    assert!(apply_pacman_conf_edit(&linked_conf, &edit).is_err());
    assert_eq!(fs::read_to_string(&target).unwrap(), fixture);
}

#[test]
fn tui_renders_non_ascii_boot_id_and_fingerprint_without_panicking() {
    use nadi::db::{BootErrorRecord, NoiseScope};

    let dir = TempDir::new().unwrap();
    let (db, _tx_id) = seed_pipewire_tx(&dir);
    let txs = db.list_transactions_with_deltas(10).unwrap();
    let blame = BlameReport {
        boot_id: "abcdefghij🚀very-long-boot-id".into(),
        kernel_version: "6.18.1-cachyos".into(),
        health_status: HealthStatus::Regressed,
        baseline_source: BaselineSource::DbHistory,
        failed_units: vec![],
        new_errors: vec![BootErrorRecord {
            id: 1,
            boot_snapshot_id: 1,
            fingerprint: "abcdefg🚀very-long-fingerprint".into(),
            occurrences: 1,
            priority: 3,
            is_new: true,
            raw_excerpt: "sample failure".into(),
            scope: NoiseScope::Syslog,
            unit_name: None,
            exe_path: None,
            syslog_identifier: Some("kernel".into()),
            normalized_message: "sample failure".into(),
        }],
        suspects: vec![],
        persisted: false,
        window_tx_count: 1,
    };

    let mut state = AppState::new(
        dir.path().join("ledger.db"),
        PathBuf::from("/etc/pacman.conf"),
        txs,
        blame,
        vec![],
        true,
    );
    state.tab = Tab::Blame;

    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| render_app(frame, &state))
        .expect("non-ASCII identifiers must render safely");
}

#[test]
fn format_command_quotes_every_argument_and_escapes_metacharacters() {
    use nadi::recovery::format_command;

    let cmd = vec![
        "sudo".to_string(),
        "pacman".to_string(),
        "-U".to_string(),
        "/tmp/cache/$(touch pwned);`id`&\"x\" 'quoted file'.pkg.tar.zst".to_string(),
        "line1\nline2".to_string(),
        String::new(),
    ];
    let rendered = format_command(&cmd);
    assert_eq!(
        rendered,
        "'sudo' 'pacman' '-U' '/tmp/cache/$(touch pwned);`id`&\"x\" '\\''quoted file'\\''.pkg.tar.zst' 'line1\nline2' ''"
    );
    // No unquoted shell metacharacter: every argument boundary is single-quoted.
    assert!(rendered.starts_with("'sudo' 'pacman' '-U' "));
    for arg in &cmd {
        assert!(rendered.contains(&nadi::recovery::shell_quote(arg)));
    }
}

struct ApproximateRecoveryPkgMgr<'a>(&'a MockRecoveryPkgMgr);

impl PackageManager for ApproximateRecoveryPkgMgr<'_> {
    fn parse_pacman_conf(&self) -> Result<PacmanConfig> {
        self.0.parse_pacman_conf()
    }
    fn query_owner(&self, path: &Path) -> Result<Option<String>> {
        self.0.query_owner(path)
    }
    fn unit_fragment_path(&self, unit: &str, is_user: bool) -> Result<Option<PathBuf>> {
        self.0.unit_fragment_path(unit, is_user)
    }
    fn local_packages(&self) -> Result<Vec<LocalPackageMeta>> {
        self.0.local_packages()
    }
    fn reverse_deps(&self, pkg: &str, depth: usize) -> Result<Vec<String>> {
        self.0.reverse_deps(pkg, depth)
    }
    fn vercmp(&self, a: &str, b: &str) -> Result<Ordering> {
        self.0.vercmp(a, b)
    }
    fn vercmp_with_source(&self, a: &str, b: &str) -> Result<nadi::traits::VersionOrdering> {
        Ok(nadi::traits::VersionOrdering {
            ordering: self.0.vercmp(a, b)?,
            approximate: true,
        })
    }
    fn scan_cache(&self, cache_dirs: &[PathBuf]) -> Result<Vec<CachedArchive>> {
        self.0.scan_cache(cache_dirs)
    }
}

#[test]
fn approximate_vercmp_blocks_rollback_with_prominent_warning() {
    let dir = TempDir::new().unwrap();
    let (db, tx_id) = seed_pipewire_tx(&dir);
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let pw_delta = txw
        .deltas
        .iter()
        .find(|d| d.package_name == "pipewire")
        .unwrap();

    let local_pkgs = read_local_db(&fixture_dir().join("pacman/local_db")).unwrap();
    let archives = RealPackageManager::default()
        .scan_cache(&[fixture_dir().join("pacman/cache")])
        .unwrap();
    let inner = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs,
        archives,
    };
    let mgr = ApproximateRecoveryPkgMgr(&inner);
    let plan = plan_package_rollback(pw_delta, &txw, &mgr, None).unwrap();
    assert_eq!(plan.status, SafetyStatus::UnsafeBlocked);
    assert!(plan
        .warnings
        .iter()
        .any(|w| w.starts_with("APPROXIMATE_VERCMP:")));
}

#[test]
fn missing_snapshot_id_never_emits_placeholder_command() {
    use nadi::db::{NewPackageDelta, SyncLogTransaction, TransactionStatus};

    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -S htop".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:01Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(1),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![NewPackageDelta {
                package_name: "htop".into(),
                action: PackageAction::Installed,
                old_version: None,
                new_version: Some("3.4.0-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::None,
            }],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs: vec![],
        archives: vec![],
    };
    let snap = MockSnapshotProvider {
        backend: SnapshotBackend::Snapper,
        snaps: vec![],
    };
    let plan = plan_package_rollback(&txw.deltas[0], &txw, &mgr, Some(&snap)).unwrap();
    let fb = plan.snapshot_fallback.expect("guidance fallback present");
    assert_eq!(fb.snapshot_id, None);
    assert!(fb.command.is_empty());
    assert!(fb.note.contains("nadi snapshots"));
}

#[test]
fn snapshot_selection_is_deterministic_without_provider_ordering() {
    use nadi::db::{NewPackageDelta, SyncLogTransaction, TransactionStatus};

    fn snapshot(id: &str, date: &str) -> SnapshotInfo {
        SnapshotInfo {
            id: id.into(),
            snapshot_type: "single".into(),
            pre_number: None,
            date: date.into(),
            description: String::new(),
        }
    }

    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -S htop".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:01Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(1),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![NewPackageDelta {
                package_name: "htop".into(),
                action: PackageAction::Installed,
                old_version: None,
                new_version: Some("3.4.0-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::None,
            }],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs: vec![],
        archives: vec![],
    };
    let snap_unsorted = MockSnapshotProvider {
        backend: SnapshotBackend::Snapper,
        snaps: vec![
            snapshot("9", "2026-12-10T00:00:00Z"),
            snapshot("nightly-2026-12-24", "2026-12-24T00:00:00Z"),
            snapshot("100", "2026-12-01T00:00:00Z"),
            snapshot("20", "2026-12-20T00:00:00Z"),
        ],
    };
    let snap_reversed = MockSnapshotProvider {
        backend: SnapshotBackend::Snapper,
        snaps: vec![
            snapshot("20", "2026-12-20T00:00:00Z"),
            snapshot("100", "2026-12-01T00:00:00Z"),
            snapshot("nightly-2026-12-24", "2026-12-24T00:00:00Z"),
            snapshot("9", "2026-12-10T00:00:00Z"),
        ],
    };
    let fb1 = plan_package_rollback(&txw.deltas[0], &txw, &mgr, Some(&snap_unsorted))
        .unwrap()
        .snapshot_fallback
        .unwrap();
    let fb2 = plan_package_rollback(&txw.deltas[0], &txw, &mgr, Some(&snap_reversed))
        .unwrap()
        .snapshot_fallback
        .unwrap();
    assert_eq!(fb1.snapshot_id.as_deref(), Some("100"));
    assert_eq!(fb1.snapshot_id, fb2.snapshot_id);
    assert_eq!(fb1.command, fb2.command);
    assert!(fb1.command.contains(&"100..0".to_string()));
}

#[test]
fn parse_dep_spec_covers_all_operators_sonames_and_multi_constraints() {
    let cases = [
        ("foo=1:2.3.4-5", "foo", DepOp::Eq, Some("1:2.3.4-5"), false),
        ("foo>=1:2.3.4-5", "foo", DepOp::Ge, Some("1:2.3.4-5"), false),
        ("foo<=2.0-1", "foo", DepOp::Le, Some("2.0-1"), false),
        ("foo>1.0-1", "foo", DepOp::Gt, Some("1.0-1"), false),
        ("foo<1.0-1", "foo", DepOp::Lt, Some("1.0-1"), false),
        ("foo", "foo", DepOp::Any, None, false),
        (
            "foo >= 1:2.3.4-5",
            "foo",
            DepOp::Ge,
            Some("1:2.3.4-5"),
            false,
        ),
        ("foo>=1.0-1 <2.0-1", "foo", DepOp::Ge, Some("1.0-1"), false),
        ("foo>=1.0<2.0", "foo", DepOp::Ge, Some("1.0"), false),
        (
            "libpipewire-0.3.so=0-64",
            "libpipewire-0.3.so",
            DepOp::Eq,
            Some("0-64"),
            true,
        ),
        (
            "libfoo.so.1=2-1",
            "libfoo.so.1",
            DepOp::Eq,
            Some("2-1"),
            true,
        ),
        ("libfoo.so", "libfoo.so", DepOp::Any, None, true),
        ("foo.so.bar", "foo.so.bar", DepOp::Any, None, false),
        (
            "foo-not-a-soname",
            "foo-not-a-soname",
            DepOp::Any,
            None,
            false,
        ),
        (
            "virtual-api=1:2.3-1",
            "virtual-api",
            DepOp::Eq,
            Some("1:2.3-1"),
            false,
        ),
        ("oldpkg>=1.0-1", "oldpkg", DepOp::Ge, Some("1.0-1"), false),
    ];
    for (raw, name, op, version, is_soname) in cases {
        let parsed = parse_dep_spec(raw);
        assert_eq!(parsed.name, name, "raw={raw}");
        assert_eq!(parsed.op, op, "raw={raw}");
        assert_eq!(parsed.version, version, "raw={raw}");
        assert_eq!(parsed.is_soname, is_soname, "raw={raw}");
    }
}

#[test]
fn desc_parser_keeps_versioned_provides_and_replaces() {
    let desc = "%NAME%\napp\n\n%VERSION%\n1:2.3-1\n\n%ARCH%\nx86_64\n\n%DEPENDS%\nlibfoo>=1:2.0-1\n\n%PROVIDES%\nvirtual-api=1:2.3-1\nlibapp.so.1=2-1\n\n%REPLACES%\noldpkg>=1.0-1\n";
    let meta = nadi::sys::parse_local_desc(desc).unwrap();
    assert_eq!(meta.provides.len(), 2);
    assert_eq!(meta.replaces, vec!["oldpkg>=1.0-1"]);
    let prov = parse_dep_spec(&meta.provides[0]);
    assert_eq!(prov.name, "virtual-api");
    assert_eq!(prov.version, Some("1:2.3-1"));
    let so = parse_dep_spec(&meta.provides[1]);
    assert!(so.is_soname);
    assert_eq!(so.version, Some("2-1"));
}

fn plan_rollback_with_external_dep(dep_spec: &str) -> nadi::recovery::RollbackPlan {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("deps.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -Syu".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:08Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(10),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![NewPackageDelta {
                package_name: "foo".into(),
                action: PackageAction::Upgraded,
                old_version: Some("1:1.6.11-1".into()),
                new_version: Some("1:1.6.12-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            }],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let local_pkgs = vec![
        LocalPackageMeta {
            name: "foo".into(),
            version: "1:1.6.12-1".into(),
            arch: Some("x86_64".into()),
            depends: vec![],
            provides: vec![],
            replaces: vec![],
        },
        LocalPackageMeta {
            name: "blocker".into(),
            version: "1.0-1".into(),
            arch: Some("x86_64".into()),
            depends: vec![dep_spec.into()],
            provides: vec![],
            replaces: vec![],
        },
    ];
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs,
        archives: vec![],
    };
    plan_package_rollback(&txw.deltas[0], &txw, &mgr, None).unwrap()
}

#[test]
fn check_dep_conflict_handles_every_operator_and_epoch_versions() {
    let no_conflict = [
        "foo=1:1.6.11-1",
        "foo>=1:1.6.11-1",
        "foo>1:1.6.10-1",
        "foo<=1:1.6.11-1",
        "foo<1:1.6.12-1",
        "foo",
        "foo>=1.0-1 <2.0-1",
    ];
    for spec in no_conflict {
        let plan = plan_rollback_with_external_dep(spec);
        assert!(
            plan.unresolved_conflicts.is_empty(),
            "expected no conflict for {spec}, got {:?}",
            plan.unresolved_conflicts
        );
    }

    let conflict = [
        "foo=1:1.6.12-1",
        "foo>=1:1.6.12-1",
        "foo>1:1.6.11-1",
        "foo<=1:1.6.10-1",
        "foo<1:1.6.11-1",
    ];
    for spec in conflict {
        let plan = plan_rollback_with_external_dep(spec);
        assert!(
            !plan.unresolved_conflicts.is_empty(),
            "expected conflict for {spec}"
        );
        assert_eq!(plan.status, SafetyStatus::UnsafeBlocked);
        assert_eq!(plan.unresolved_conflicts[0].blocker_package, "blocker");
    }
}

#[test]
fn versioned_provides_participate_in_rollback_conflict_checks() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("provides.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -Syu".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:08Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(10),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![NewPackageDelta {
                package_name: "provider-pkg".into(),
                action: PackageAction::Upgraded,
                old_version: Some("1:2.0-1".into()),
                new_version: Some("1:2.1-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            }],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let local_pkgs = vec![
        LocalPackageMeta {
            name: "provider-pkg".into(),
            version: "1:2.1-1".into(),
            arch: Some("x86_64".into()),
            depends: vec![],
            provides: vec!["virtual-api=1:2.1-1".into()],
            replaces: vec!["legacy-api>=1:2.0-1".into()],
        },
        LocalPackageMeta {
            name: "consumer".into(),
            version: "1.0-1".into(),
            arch: Some("x86_64".into()),
            depends: vec!["virtual-api>=1:2.1-1".into()],
            provides: vec![],
            replaces: vec![],
        },
    ];
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs,
        archives: vec![],
    };
    let plan = plan_package_rollback(&txw.deltas[0], &txw, &mgr, None).unwrap();
    assert_eq!(plan.status, SafetyStatus::UnsafeBlocked);
    assert_eq!(plan.unresolved_conflicts.len(), 1);
    assert_eq!(plan.unresolved_conflicts[0].blocker_package, "consumer");
    assert_eq!(
        plan.unresolved_conflicts[0].dependency_spec,
        "virtual-api>=1:2.1-1"
    );
    assert!(
        plan.unresolved_conflicts[0]
            .detail
            .contains("versioned provide")
            && plan.unresolved_conflicts[0]
                .detail
                .contains("cannot be verified from local metadata"),
        "detail={}",
        plan.unresolved_conflicts[0].detail
    );
}

#[test]
fn snapshot_listing_failure_is_propagated_instead_of_reported_as_missing_id() {
    use nadi::db::{NewPackageDelta, SyncLogTransaction, TransactionStatus};

    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("snap-fail.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -S htop".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:01Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(1),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![NewPackageDelta {
                package_name: "htop".into(),
                action: PackageAction::Installed,
                old_version: None,
                new_version: Some("3.4.0-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::None,
            }],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs: vec![],
        archives: vec![],
    };
    let err = plan_package_rollback(&txw.deltas[0], &txw, &mgr, Some(&FailingSnapshotProvider))
        .expect_err("listing failure must propagate");
    assert!(err.to_string().contains("snapper list failed"), "err={err}");
}

#[test]
fn non_numeric_snapshot_ids_use_date_then_id_ordering() {
    use nadi::db::{NewPackageDelta, SyncLogTransaction, TransactionStatus};

    fn snapshot(id: &str, date: &str) -> SnapshotInfo {
        SnapshotInfo {
            id: id.into(),
            snapshot_type: "single".into(),
            pre_number: None,
            date: date.into(),
            description: String::new(),
        }
    }

    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("snap-text.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -S htop".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:01Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(1),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![NewPackageDelta {
                package_name: "htop".into(),
                action: PackageAction::Installed,
                old_version: None,
                new_version: Some("3.4.0-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::None,
            }],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs: vec![],
        archives: vec![],
    };

    let provider = MockSnapshotProvider {
        backend: SnapshotBackend::Snapper,
        snaps: vec![
            snapshot("beta", "2026-12-20T00:00:00Z"),
            snapshot("alpha", "2026-12-20T00:00:00Z"),
            snapshot("older", "2026-12-01T00:00:00Z"),
        ],
    };
    let fb = plan_package_rollback(&txw.deltas[0], &txw, &mgr, Some(&provider))
        .unwrap()
        .snapshot_fallback
        .unwrap();
    assert_eq!(fb.snapshot_id.as_deref(), Some("beta"));

    let provider_reversed = MockSnapshotProvider {
        backend: SnapshotBackend::Snapper,
        snaps: vec![
            snapshot("older", "2026-12-01T00:00:00Z"),
            snapshot("alpha", "2026-12-20T00:00:00Z"),
            snapshot("beta", "2026-12-20T00:00:00Z"),
        ],
    };
    let fb2 = plan_package_rollback(&txw.deltas[0], &txw, &mgr, Some(&provider_reversed))
        .unwrap()
        .snapshot_fallback
        .unwrap();
    assert_eq!(fb2.snapshot_id.as_deref(), Some("beta"));
}

#[test]
fn unversioned_dependency_on_versioned_provide_does_not_false_block() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("provides-unversioned.db")).unwrap();
    let tx_id = db
        .insert_sync_log_transaction(&SyncLogTransaction {
            status: TransactionStatus::Completed,
            pacman_cmd: Some("pacman -Syu".into()),
            started_at: "2026-12-20T10:00:00Z".into(),
            completed_at: Some("2026-12-20T10:00:08Z".into()),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            log_offset_end: Some(10),
            snapshot_backend: None,
            pre_snapshot_id: None,
            post_snapshot_id: None,
            deltas: vec![NewPackageDelta {
                package_name: "provider-pkg".into(),
                action: PackageAction::Upgraded,
                old_version: Some("1:2.0-1".into()),
                new_version: Some("1:2.1-1".into()),
                arch: Some("x86_64".into()),
                cached_old_path: None,
                cached_new_path: None,
                bump_class: BumpClass::Minor,
            }],
        })
        .unwrap()
        .unwrap();
    let txw = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    let local_pkgs = vec![
        LocalPackageMeta {
            name: "provider-pkg".into(),
            version: "1:2.1-1".into(),
            arch: Some("x86_64".into()),
            depends: vec![],
            provides: vec!["virtual-api=1:2.1-1".into()],
            replaces: vec![],
        },
        LocalPackageMeta {
            name: "consumer".into(),
            version: "1.0-1".into(),
            arch: Some("x86_64".into()),
            depends: vec!["virtual-api".into()],
            provides: vec![],
            replaces: vec![],
        },
    ];
    let mgr = MockRecoveryPkgMgr {
        conf: PacmanConfig::default(),
        local_pkgs,
        archives: vec![],
    };
    let plan = plan_package_rollback(&txw.deltas[0], &txw, &mgr, None).unwrap();
    assert!(plan.unresolved_conflicts.is_empty());
}
