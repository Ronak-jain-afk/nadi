use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::path::PathBuf;

use jiff::Timestamp;
use nadi::db::{
    BumpClass, LedgerDb, NewPendingTransaction, PackageAction, TransactionSource,
    TransactionStatus, SCHEMA_VERSION,
};
use nadi::error::NadiError;
use nadi::recorder::{
    classify_bump, find_last_pacman_cmd_in_bytes, parse_archive_filename, parse_full_log,
    parse_log_slice, read_stdin_targets, record_post, record_pre, sync_log, MAX_TARGET_HINTS,
};
use nadi::traits::SnapshotBackend;
use tempfile::TempDir;

fn fixture_log_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pacman/pacman.log")
}

#[test]
fn parse_archive_filename_supports_epochs_hyphens_and_multiarch() {
    let p = parse_archive_filename("alsa-card-profiles-1:1.6.11-1-x86_64_v3.pkg.tar.zst").unwrap();
    assert_eq!(p.package_name, "alsa-card-profiles");
    assert_eq!(p.version, "1:1.6.11-1");
    assert_eq!(p.arch, "x86_64_v3");

    let p =
        parse_archive_filename("qemu-hw-display-virtio-gpu-pci-9.1.2-3-x86_64.pkg.tar.xz").unwrap();
    assert_eq!(p.package_name, "qemu-hw-display-virtio-gpu-pci");
    assert_eq!(p.version, "9.1.2-3");
    assert_eq!(p.arch, "x86_64");

    let p = parse_archive_filename("iana-etc-20250101-1-any.pkg.tar.zst").unwrap();
    assert_eq!(p.package_name, "iana-etc");
    assert_eq!(p.version, "20250101-1");
    assert_eq!(p.arch, "any");

    assert!(parse_archive_filename("pipewire-1:1.6.11-1-x86_64.pkg.tar.zst.sig").is_none());
    assert!(parse_archive_filename("pipewire-1:1.6.11-1-x86_64.pkg.tar.zst.part").is_none());
}

#[test]
fn classify_bump_levels() {
    assert_eq!(classify_bump("1:1.6.11-1", "2:1.6.11-1"), BumpClass::Epoch);
    assert_eq!(classify_bump("2:25.2.0-1", "1:25.1.0-1"), BumpClass::Epoch);
    assert_eq!(classify_bump("261.1-1", "262.0-1"), BumpClass::Major);
    assert_eq!(classify_bump("1:1.6.11-1", "1:1.7.0-1"), BumpClass::Minor);
    assert_eq!(classify_bump("145.0.1-1", "145.0.2-1"), BumpClass::Patch);
    assert_eq!(classify_bump("6.18.1-1", "6.18.1-2"), BumpClass::Pkgrel);
    assert_eq!(classify_bump("2.41-2", "2.41-2"), BumpClass::None);
}

#[test]
fn read_stdin_targets_trims_and_caps() {
    let mut input = String::new();
    for i in 0..(MAX_TARGET_HINTS + 100) {
        input.push_str(&format!("pkg-{i}\n\n"));
    }
    let targets = read_stdin_targets(Cursor::new(input), MAX_TARGET_HINTS);
    assert_eq!(targets.len(), MAX_TARGET_HINTS);
    assert_eq!(targets[0], "pkg-0");
}

#[test]
fn find_last_pacman_cmd_extracts_latest() {
    let sample = br#"[2026-12-20T10:00:00+0530] [PACMAN] Running 'pacman -Syu'
[2026-12-20T10:01:00+0530] [ALPM] transaction completed
[2026-12-21T09:15:00+0530] [PACMAN] Running 'pacman -S htop'
"#;
    assert_eq!(
        find_last_pacman_cmd_in_bytes(sample).as_deref(),
        Some("pacman -S htop")
    );
}

#[test]
fn parse_log_slice_captures_deltas_and_snap_pac_root() {
    let slice = r#"[2026-12-20T10:00:01+0530] [ALPM] running '05-snap-pac-pre.hook'...
[2026-12-20T10:00:02+0530] [ALPM-SCRIPTLET] ==> home: 10
[2026-12-20T10:00:02+0530] [ALPM-SCRIPTLET] ==> root: 71
[2026-12-20T10:00:03+0530] [ALPM] transaction started
[2026-12-20T10:00:04+0530] [ALPM] upgraded pipewire (1:1.6.11-1 -> 1:1.6.12-1)
[2026-12-20T10:00:05+0530] [ALPM] transaction completed
[2026-12-20T10:00:07+0530] [ALPM] running 'zz-snap-pac-post.hook'...
[2026-12-20T10:00:08+0530] [ALPM-SCRIPTLET] ==> home: 11
[2026-12-20T10:00:08+0530] [ALPM-SCRIPTLET] ==> root: 72
"#;
    let parsed = parse_log_slice(slice);
    assert!(parsed.completed);
    assert_eq!(parsed.snapshot_backend, Some(SnapshotBackend::Snapper));
    assert_eq!(parsed.pre_snapshot_id.as_deref(), Some("71"));
    assert_eq!(parsed.post_snapshot_id.as_deref(), Some("72"));
    assert_eq!(parsed.deltas.len(), 1);
    assert_eq!(parsed.deltas[0].package_name, "pipewire");
    assert_eq!(parsed.deltas[0].action, PackageAction::Upgraded);
    assert_eq!(parsed.deltas[0].old_version.as_deref(), Some("1:1.6.11-1"));
    assert_eq!(parsed.deltas[0].new_version.as_deref(), Some("1:1.6.12-1"));
    assert_eq!(parsed.deltas[0].bump_class, BumpClass::Patch);
}

#[test]
fn parse_full_log_handles_all_fixture_transactions() {
    let content = fs::read_to_string(fixture_log_path()).unwrap();
    let txs = parse_full_log(&content, "/var/log/pacman.log");
    assert_eq!(txs.len(), 4);

    // TX 1: Syu with snap-pac 71 -> 72
    assert_eq!(txs[0].status, TransactionStatus::Completed);
    assert_eq!(txs[0].pacman_cmd.as_deref(), Some("pacman -Syu"));
    assert_eq!(txs[0].pre_snapshot_id.as_deref(), Some("71"));
    assert_eq!(txs[0].post_snapshot_id.as_deref(), Some("72"));
    assert_eq!(txs[0].deltas.len(), 5);

    // TX 2: installed / reinstalled / removed
    assert_eq!(txs[1].status, TransactionStatus::Completed);
    assert_eq!(txs[1].deltas.len(), 3);
    assert_eq!(txs[1].deltas[0].action, PackageAction::Installed);
    assert_eq!(txs[1].deltas[1].action, PackageAction::Reinstalled);
    assert_eq!(txs[1].deltas[2].action, PackageAction::Removed);

    // TX 3: downgraded epoch, preferring root snapshot over home
    assert_eq!(txs[2].status, TransactionStatus::Completed);
    assert_eq!(txs[2].pre_snapshot_id.as_deref(), Some("73"));
    assert_eq!(txs[2].post_snapshot_id.as_deref(), Some("74"));
    assert_eq!(txs[2].deltas[0].action, PackageAction::Downgraded);
    assert_eq!(txs[2].deltas[0].bump_class, BumpClass::Epoch);

    // TX 4: aborted (no transaction completed)
    assert_eq!(txs[3].status, TransactionStatus::Aborted);
    assert_eq!(txs[3].deltas.len(), 1);
    assert_eq!(txs[3].deltas[0].package_name, "systemd");
}

#[test]
fn sync_log_is_idempotent() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("nadi").join("ledger.db");
    let db = LedgerDb::open_read_write(&db_path).unwrap();
    assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
    assert_eq!(db.journal_mode().unwrap().to_ascii_lowercase(), "delete");

    let log_path = fixture_log_path();
    let first = sync_log(&db, &log_path, &[]).unwrap();
    assert_eq!(first.parsed, 4);
    assert_eq!(first.inserted, 4);
    assert_eq!(first.skipped_duplicates, 0);

    let second = sync_log(&db, &log_path, &[]).unwrap();
    assert_eq!(second.parsed, 4);
    assert_eq!(second.inserted, 0);
    assert_eq!(second.skipped_duplicates, 4);

    let list = db.list_transactions_with_deltas(10).unwrap();
    assert_eq!(list.len(), 4);
    let total_deltas: usize = list.iter().map(|t| t.deltas.len()).sum();
    assert_eq!(total_deltas, 10);
}

#[test]
fn hook_pre_and_post_roundtrip_with_cache_and_sync_dedup() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ledger.db");
    let log_path = dir.path().join("pacman.log");
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // Seed cached old archive with epoch and multi-arch name.
    let cached_old = cache_dir.join("pipewire-1:1.6.11-1-x86_64_v3.pkg.tar.zst");
    fs::write(&cached_old, b"").unwrap();

    // Initial log state before transaction.
    fs::write(
        &log_path,
        "[2026-12-20T09:59:59+0530] [PACMAN] Running 'pacman -Syu'\n",
    )
    .unwrap();

    let db = LedgerDb::open_read_write(&db_path).unwrap();
    let tx_id = record_pre(&db, &log_path, Cursor::new("pipewire\nlibpipewire\n")).unwrap();

    // Simulate snap-pac pre, transaction, and snap-pac post.
    let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
    write!(
        f,
        "[2026-12-20T10:00:01+0530] [ALPM] running '05-snap-pac-pre.hook'...\n\
         [2026-12-20T10:00:02+0530] [ALPM-SCRIPTLET] ==> root: 80\n\
         [2026-12-20T10:00:03+0530] [ALPM] transaction started\n\
         [2026-12-20T10:00:04+0530] [ALPM] upgraded pipewire (1:1.6.11-1 -> 1:1.6.12-1)\n\
         [2026-12-20T10:00:05+0530] [ALPM] transaction completed\n\
         [2026-12-20T10:00:06+0530] [ALPM] running 'zz-snap-pac-post.hook'...\n\
         [2026-12-20T10:00:07+0530] [ALPM-SCRIPTLET] ==> root: 81\n"
    )
    .unwrap();
    drop(f);

    let outcome = record_post(&db, &log_path, std::slice::from_ref(&cache_dir)).unwrap();
    assert_eq!(outcome.transaction_id, tx_id);
    assert_eq!(outcome.delta_count, 1);
    assert_eq!(outcome.status, TransactionStatus::Completed);
    assert!(!outcome.log_rotated_fallback);
    assert!(!outcome.created_fallback_tx);

    let saved = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    assert_eq!(saved.transaction.source, TransactionSource::Hook);
    assert_eq!(saved.transaction.pacman_cmd.as_deref(), Some("pacman -Syu"));
    assert_eq!(saved.transaction.pre_snapshot_id.as_deref(), Some("80"));
    assert_eq!(saved.transaction.post_snapshot_id.as_deref(), Some("81"));
    assert_eq!(
        saved.deltas[0].cached_old_path.as_deref(),
        Some(cached_old.to_string_lossy().as_ref())
    );
    assert_eq!(saved.deltas[0].arch.as_deref(), Some("x86_64_v3"));

    // Running sync-log on the same log must not duplicate the hook-recorded transaction.
    let sync = sync_log(&db, &log_path, &[cache_dir]).unwrap();
    assert_eq!(sync.parsed, 1);
    assert_eq!(sync.inserted, 0);
    assert_eq!(sync.skipped_duplicates, 1);
    assert_eq!(db.list_transactions(10).unwrap().len(), 1);
}

#[test]
fn record_post_recovers_from_log_rotation() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ledger.db");
    let log_path = dir.path().join("pacman.log");

    // Large initial log before rotation.
    let padding = "[2026-12-01T00:00:00+0530] [ALPM] running 'old.hook'...\n".repeat(40);
    fs::write(&log_path, padding).unwrap();

    let db = LedgerDb::open_read_write(&db_path).unwrap();
    let tx_id = record_pre(&db, &log_path, Cursor::new("mesa\n")).unwrap();

    // Rotate/truncate log with a shorter post-rotation transaction block.
    let ts = Timestamp::now().to_string();
    fs::write(
        &log_path,
        format!(
            "[{ts}] [PACMAN] Running 'pacman -S mesa'\n\
             [{ts}] [ALPM] transaction started\n\
             [{ts}] [ALPM] upgraded mesa (1:25.1.0-1 -> 1:25.1.1-1)\n\
             [{ts}] [ALPM] transaction completed\n"
        ),
    )
    .unwrap();

    let outcome = record_post(&db, &log_path, &[]).unwrap();
    assert_eq!(outcome.transaction_id, tx_id);
    assert!(outcome.log_rotated_fallback);
    assert_eq!(outcome.status, TransactionStatus::Completed);
    assert_eq!(outcome.delta_count, 1);
}

#[test]
fn open_read_only_never_creates_wal_or_shm_and_checks_permissions() {
    let dir = TempDir::new().unwrap();
    let db_dir = dir.path().join("nadi");
    let db_path = db_dir.join("ledger.db");

    // Missing DB returns DbNotFound.
    let err = LedgerDb::open_read_only(&db_path).err().unwrap();
    assert!(matches!(err, NadiError::DbNotFound { .. }));

    // Create DB and ingest fixture.
    {
        let db = LedgerDb::open_read_write(&db_path).unwrap();
        sync_log(&db, &fixture_log_path(), &[]).unwrap();
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&db_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let ro = LedgerDb::open_read_only(&db_path).unwrap();
    assert!(ro.is_read_only());
    assert_eq!(ro.list_transactions(10).unwrap().len(), 4);
    assert!(!db_dir.join("ledger.db-wal").exists());
    assert!(!db_dir.join("ledger.db-shm").exists());

    // Writes on read-only connection map cleanly to PermissionDenied.
    let write_err = ro
        .insert_pending_transaction(&NewPendingTransaction {
            pacman_cmd: None,
            started_at: "2026-12-23T10:00:00Z".into(),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 0,
            target_hints: vec![],
        })
        .unwrap_err();
    assert!(write_err.is_permission_denied());
}

#[test]
fn prune_aborts_stale_pending_and_respects_protected_transactions() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ledger.db");
    let db = LedgerDb::open_read_write(&db_path).unwrap();

    // Seed one stale pending (>6h) and one fresh pending (<6h).
    let stale_id = db
        .insert_pending_transaction(&NewPendingTransaction {
            pacman_cmd: Some("pacman -S old".into()),
            started_at: "2026-12-22T00:00:00Z".into(),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 1,
            target_hints: vec![],
        })
        .unwrap();
    let fresh_id = db
        .insert_pending_transaction(&NewPendingTransaction {
            pacman_cmd: Some("pacman -S fresh".into()),
            started_at: "2026-12-23T11:30:00Z".into(),
            log_path: "/var/log/pacman.log".into(),
            log_offset_start: 2,
            target_hints: vec![],
        })
        .unwrap();

    // Seed an old (>180d) completed tx protected by an active pin via boot_snapshots.
    db.execute_raw(
        r#"
        INSERT INTO transactions (id, status, source, started_at, completed_at, log_path, log_offset_start, log_offset_end, pkg_count)
        VALUES (100, 'completed', 'sync_log', '2025-01-01T00:00:00Z', '2025-01-01T00:01:00Z', '/var/log/pacman.log', 100, 200, 1);
        INSERT INTO boot_snapshots (id, boot_id, recorded_at, kernel_version, last_transaction_id, health_status, baseline_source)
        VALUES (1, 'boot-old-pinned', '2025-01-02T00:00:00Z', '6.12.0', 100, 'healthy', 'none');
        INSERT INTO pinned_packages (package_name, reason, related_boot_id, active, created_at)
        VALUES ('mesa', 'regression', 'boot-old-pinned', 1, '2025-01-02T00:00:00Z');
        "#,
    )
    .unwrap();

    let now: Timestamp = "2026-12-23T12:00:00Z".parse().unwrap();
    let dry = db.prune(now, true).unwrap();
    assert_eq!(dry.aborted_stale_pending, 1);
    assert_eq!(dry.pruned_transactions, 0);

    // Dry-run must not mutate stale_id.
    assert_eq!(
        db.get_transaction_with_deltas(stale_id)
            .unwrap()
            .unwrap()
            .transaction
            .status,
        TransactionStatus::Pending
    );

    let applied = db.prune(now, false).unwrap();
    assert_eq!(applied.aborted_stale_pending, 1);
    assert_eq!(
        db.get_transaction_with_deltas(stale_id)
            .unwrap()
            .unwrap()
            .transaction
            .status,
        TransactionStatus::Aborted
    );
    assert_eq!(
        db.get_transaction_with_deltas(fresh_id)
            .unwrap()
            .unwrap()
            .transaction
            .status,
        TransactionStatus::Pending
    );
    assert!(db.get_transaction_with_deltas(100).unwrap().is_some());
}

#[test]
fn record_post_rotation_does_not_attach_unrelated_transaction() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ledger.db");
    let log_path = dir.path().join("pacman.log");

    let padding = "[2026-12-01T00:00:00+0530] [ALPM] running 'old.hook'...\n".repeat(40);
    fs::write(&log_path, padding).unwrap();

    let db = LedgerDb::open_read_write(&db_path).unwrap();
    let tx_id = record_pre(&db, &log_path, Cursor::new("mesa\n")).unwrap();

    let ts = Timestamp::now().to_string();
    fs::write(
        &log_path,
        format!(
            "[{ts}] [PACMAN] Running 'pacman -S firefox'\n\
             [{ts}] [ALPM] transaction started\n\
             [{ts}] [ALPM] upgraded firefox (145.0.1-1 -> 145.0.2-1)\n\
             [{ts}] [ALPM] transaction completed\n"
        ),
    )
    .unwrap();

    let outcome = record_post(&db, &log_path, &[]).unwrap();
    assert_eq!(outcome.transaction_id, tx_id);
    assert!(outcome.log_rotated_fallback);
    assert_eq!(outcome.status, TransactionStatus::Aborted);
    assert_eq!(outcome.delta_count, 0);

    let saved = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    assert_eq!(saved.transaction.status, TransactionStatus::Aborted);
    assert!(saved.deltas.is_empty());
}

#[test]
fn record_post_rotation_handles_partial_transaction_remainder() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ledger.db");
    let log_path = dir.path().join("pacman.log");

    let padding = "[2026-12-01T00:00:00+0530] [ALPM] running 'old.hook'...\n".repeat(40);
    fs::write(&log_path, padding).unwrap();

    let db = LedgerDb::open_read_write(&db_path).unwrap();
    let tx_id = record_pre(&db, &log_path, Cursor::new("mesa\n")).unwrap();

    // Rotation happened after `transaction started`, so the new log only has
    // the transaction tail.
    let ts = Timestamp::now().to_string();
    fs::write(
        &log_path,
        format!(
            "[{ts}] [ALPM] upgraded mesa (1:25.1.0-1 -> 1:25.1.1-1)\n\
             [{ts}] [ALPM] transaction completed\n"
        ),
    )
    .unwrap();

    let outcome = record_post(&db, &log_path, &[]).unwrap();
    assert_eq!(outcome.transaction_id, tx_id);
    assert!(outcome.log_rotated_fallback);
    assert_eq!(outcome.status, TransactionStatus::Completed);
    assert_eq!(outcome.delta_count, 1);

    let saved = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    assert_eq!(saved.transaction.status, TransactionStatus::Completed);
    assert_eq!(saved.deltas.len(), 1);
    assert_eq!(saved.deltas[0].package_name, "mesa");
}

#[test]
fn record_post_captures_post_snapshot_logged_before_transaction_completed() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ledger.db");
    let log_path = dir.path().join("pacman.log");

    fs::write(
        &log_path,
        "[2026-12-20T10:00:00+0530] [PACMAN] Running 'pacman -Syu'\n",
    )
    .unwrap();

    let db = LedgerDb::open_read_write(&db_path).unwrap();
    let tx_id = record_pre(&db, &log_path, Cursor::new("pipewire\n")).unwrap();

    let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
    write!(
        f,
        "[2026-12-20T10:00:01+0530] [ALPM] running '05-snap-pac-pre.hook'...\n\
         [2026-12-20T10:00:02+0530] [ALPM-SCRIPTLET] ==> root: 80\n\
         [2026-12-20T10:00:03+0530] [ALPM] transaction started\n\
         [2026-12-20T10:00:04+0530] [ALPM] upgraded pipewire (1:1.6.11-1 -> 1:1.6.12-1)\n\
         [2026-12-20T10:00:05+0530] [ALPM] running 'zz-snap-pac-post.hook'...\n\
         [2026-12-20T10:00:06+0530] [ALPM-SCRIPTLET] ==> root: 81\n\
         [2026-12-20T10:00:07+0530] [ALPM] transaction completed\n"
    )
    .unwrap();
    drop(f);

    let outcome = record_post(&db, &log_path, &[]).unwrap();
    assert_eq!(outcome.status, TransactionStatus::Completed);
    assert_eq!(outcome.delta_count, 1);

    let saved = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    assert_eq!(saved.transaction.pre_snapshot_id.as_deref(), Some("80"));
    assert_eq!(saved.transaction.post_snapshot_id.as_deref(), Some("81"));
    assert_eq!(
        saved.transaction.snapshot_backend,
        Some(SnapshotBackend::Snapper)
    );
}

#[test]
fn sync_log_offsets_are_raw_bytes_with_invalid_utf8() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();
    let log_path = dir.path().join("pacman.log");

    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"[2026-12-20T09:59:58+0530] [ALPM] running 'old.hook'...\n");
    bytes.extend_from_slice(b"[2026-12-20T09:59:59+0530] [ALPM] malformed \xff\xfe bytes\n");
    bytes.extend_from_slice(b"[2026-12-20T10:00:00+0530] [PACMAN] Running 'pacman -S mesa'\n");
    let tx_start = bytes.len() as i64;
    bytes.extend_from_slice(b"[2026-12-20T10:00:01+0530] [ALPM] transaction started\n");
    bytes.extend_from_slice(
        b"[2026-12-20T10:00:02+0530] [ALPM] upgraded mesa (1:25.1.0-1 -> 1:25.1.1-1)\n",
    );
    bytes.extend_from_slice(b"[2026-12-20T10:00:03+0530] [ALPM] transaction completed\n");
    let tx_end = bytes.len() as i64;
    fs::write(&log_path, &bytes).unwrap();

    let report = sync_log(&db, &log_path, &[]).unwrap();
    assert_eq!(report.parsed, 1);
    assert_eq!(report.inserted, 1);
    assert_eq!(report.skipped_duplicates, 0);

    let txs = db.list_transactions_with_deltas(10).unwrap();
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].transaction.log_offset_start, tx_start);
    assert_eq!(txs[0].transaction.log_offset_end, Some(tx_end));
    assert_eq!(txs[0].deltas.len(), 1);
    assert_eq!(txs[0].deltas[0].package_name, "mesa");
    let raw_slice = &bytes[tx_start as usize..tx_end as usize];
    assert!(String::from_utf8_lossy(raw_slice).ends_with("transaction completed\n"));
}

#[test]
fn record_post_streams_slice_after_raw_byte_offset_with_invalid_utf8() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();
    let log_path = dir.path().join("pacman.log");

    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"[2026-12-20T09:59:59+0530] [ALPM] malformed \xff\xfe bytes\n");
    fs::write(&log_path, &bytes).unwrap();

    let tx_id = record_pre(&db, &log_path, Cursor::new("mesa\n")).unwrap();

    bytes.extend_from_slice(b"[2026-12-20T10:00:01+0530] [ALPM] transaction started\n");
    bytes.extend_from_slice(
        b"[2026-12-20T10:00:02+0530] [ALPM] upgraded mesa (1:25.1.0-1 -> 1:25.1.1-1)\n",
    );
    bytes.extend_from_slice(b"[2026-12-20T10:00:03+0530] [ALPM] transaction completed\n");
    fs::write(&log_path, &bytes).unwrap();

    let outcome = record_post(&db, &log_path, &[]).unwrap();
    assert_eq!(outcome.transaction_id, tx_id);
    assert_eq!(outcome.status, TransactionStatus::Completed);
    assert_eq!(outcome.delta_count, 1);
    let saved = db.get_transaction_with_deltas(tx_id).unwrap().unwrap();
    assert_eq!(saved.deltas[0].package_name, "mesa");
}
