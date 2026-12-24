use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use nadi::db::{BaselineSource, HealthStatus, LedgerDb};
use nadi::error::Result;
use nadi::sys::{parse_failed_units_json, parse_journal_jsonl};
use nadi::traits::{
    CachedArchive, FailedUnit, JournalEntry, LocalPackageMeta, PackageManager, PacmanConfig,
    SystemProbe,
};
use nadi::watchdog::{
    build_cold_start_noise, compute_fingerprint, extract_user_unit_failures_from_journal,
    normalize_message, run_check,
};
use tempfile::TempDir;

struct MockProbe {
    boot_id: String,
    kernel_version: String,
    journals: HashMap<String, Vec<JournalEntry>>,
    failed_sys: Vec<FailedUnit>,
    failed_user: Vec<FailedUnit>,
}

impl SystemProbe for MockProbe {
    fn boot_id(&self) -> Result<String> {
        Ok(self.boot_id.clone())
    }

    fn kernel_version(&self) -> Result<String> {
        Ok(self.kernel_version.clone())
    }

    fn journal_errors(&self, boot_selector: &str, min_priority: u8) -> Result<Vec<JournalEntry>> {
        let entries = self
            .journals
            .get(boot_selector)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.priority <= min_priority)
            .collect();
        Ok(entries)
    }

    fn failed_system_units(&self) -> Result<Vec<FailedUnit>> {
        Ok(self.failed_sys.clone())
    }

    fn failed_user_units(&self, _uid: Option<u32>) -> Result<Vec<FailedUnit>> {
        Ok(self.failed_user.clone())
    }

    fn root_fstype(&self) -> Result<String> {
        Ok("btrfs".to_string())
    }
}

struct NoopPkgMgr;

impl PackageManager for NoopPkgMgr {
    fn parse_pacman_conf(&self) -> Result<PacmanConfig> {
        Ok(PacmanConfig::default())
    }
    fn query_owner(&self, _path: &Path) -> Result<Option<String>> {
        Ok(None)
    }
    fn unit_fragment_path(&self, _unit: &str, _is_user: bool) -> Result<Option<PathBuf>> {
        Ok(None)
    }
    fn local_packages(&self) -> Result<Vec<LocalPackageMeta>> {
        Ok(Vec::new())
    }
    fn reverse_deps(&self, _pkg: &str, _depth: usize) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn vercmp(&self, _a: &str, _b: &str) -> Result<std::cmp::Ordering> {
        Ok(std::cmp::Ordering::Equal)
    }
    fn scan_cache(&self, _cache_dirs: &[PathBuf]) -> Result<Vec<CachedArchive>> {
        Ok(Vec::new())
    }
}

fn fixture(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel);
    fs::read_to_string(path).unwrap()
}

#[test]
fn normalize_message_strips_volatile_tokens() {
    let a = "[  1651][27180.193352] (i2c_open_bus_basic ) Open failed for /dev/i2c-12 ptr=0xdeadBEEF uuid=123e4567-e89b-12d3-a456-426614174000 tty3 session-42 xauth_AbC99 pid=1234";
    let b = "[  9912][102.000111] (i2c_open_bus_basic ) Open failed for /dev/i2c-13 ptr=0x1234 uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee tty7 session-9 xauth_Zxy00 pid 5678";
    assert_eq!(normalize_message(a), normalize_message(b));
    let norm = normalize_message(a);
    assert!(norm.contains("/dev/i2c-<N>"));
    assert!(norm.contains("<HEX>"));
    assert!(norm.contains("<UUID>"));
    assert!(norm.contains("tty<N>"));
    assert!(norm.contains("session-<N>"));
    assert!(norm.contains("xauth_<TOK>"));
    assert!(norm.contains("pid=<N>"));
}

#[test]
fn parse_journal_jsonl_handles_byte_array_message() {
    let raw = r#"{"_BOOT_ID":"b1","PRIORITY":2,"_TRANSPORT":"kernel","MESSAGE":[78,86,82,77,58,32,98,97,100]}"#;
    let parsed = parse_journal_jsonl(raw);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].priority, 2);
    assert_eq!(parsed[0].message, "NVRM: bad");
}

#[test]
fn healthy_boots_produce_identical_sha256_fingerprints() {
    let h1 = parse_journal_jsonl(&fixture("journal/boot_healthy_1.jsonl"));
    let h2 = parse_journal_jsonl(&fixture("journal/boot_healthy_2.jsonl"));
    assert_eq!(h1.len(), 2);
    assert_eq!(h2.len(), 2);

    assert_eq!(
        compute_fingerprint(&h1[0]).fingerprint,
        compute_fingerprint(&h2[0]).fingerprint
    );
    assert_eq!(
        compute_fingerprint(&h1[1]).fingerprint,
        compute_fingerprint(&h2[1]).fingerprint
    );
    assert_eq!(compute_fingerprint(&h1[0]).fingerprint.len(), 64);

    let cold = build_cold_start_noise(&h1, &h2);
    assert_eq!(cold.len(), 2);
}

#[test]
fn cold_start_baseline_suppresses_known_noise_and_flags_regressed_boot() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();

    let h1 = parse_journal_jsonl(&fixture("journal/boot_healthy_1.jsonl"));
    let h2 = parse_journal_jsonl(&fixture("journal/boot_healthy_2.jsonl"));
    let reg = parse_journal_jsonl(&fixture("journal/boot_regressed.jsonl"));
    let failed_empty = parse_failed_units_json(&fixture("systemctl/failed_empty.json"), false);

    let mut journals = HashMap::new();
    journals.insert("-1".to_string(), h1);
    journals.insert("-2".to_string(), h2);
    journals.insert("0".to_string(), reg);

    // failed_user is intentionally empty to prove journald fallback catches pipewire-pulse.service.
    let probe = MockProbe {
        boot_id: "boot-reg".to_string(),
        kernel_version: "6.18.1-2-cachyos".to_string(),
        journals,
        failed_sys: failed_empty,
        failed_user: Vec::new(),
    };

    let report = run_check(
        &db,
        &probe,
        &NoopPkgMgr,
        "2026-12-23T12:00:00Z".parse().unwrap(),
    )
    .unwrap();
    assert_eq!(report.baseline_source, BaselineSource::JournalPrevBoots);
    assert_eq!(report.health_status, HealthStatus::Regressed);
    // powerdevil + wpa_supplicant suppressed; NVRM + pipewire + pipewire-pulse remain new.
    assert_eq!(report.new_error_count, 3);
    assert_eq!(report.failed_user_unit_count, 1);
}

#[test]
fn warm_db_history_promotes_baseline_noise_and_is_idempotent_per_boot() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("ledger.db")).unwrap();

    let h1 = parse_journal_jsonl(&fixture("journal/boot_healthy_1.jsonl"));
    let h2 = parse_journal_jsonl(&fixture("journal/boot_healthy_2.jsonl"));

    // Boot 1 (no baseline yet -> degraded because 2 entries are unseen).
    let mut j1 = HashMap::new();
    j1.insert("0".to_string(), h1.clone());
    let p1 = MockProbe {
        boot_id: "boot-h1".into(),
        kernel_version: "6.18.1".into(),
        journals: j1,
        failed_sys: vec![],
        failed_user: vec![],
    };
    let r1 = run_check(
        &db,
        &p1,
        &NoopPkgMgr,
        "2026-12-20T10:00:00Z".parse().unwrap(),
    )
    .unwrap();
    assert_eq!(r1.baseline_source, BaselineSource::None);
    assert_eq!(r1.health_status, HealthStatus::Degraded);

    // Boot 2 sees the same 2 normalized fingerprints -> promotes both to baseline noise.
    let mut j2 = HashMap::new();
    j2.insert("0".to_string(), h2.clone());
    let p2 = MockProbe {
        boot_id: "boot-h2".into(),
        kernel_version: "6.18.1".into(),
        journals: j2,
        failed_sys: vec![],
        failed_user: vec![],
    };
    run_check(
        &db,
        &p2,
        &NoopPkgMgr,
        "2026-12-21T10:00:00Z".parse().unwrap(),
    )
    .unwrap();

    // Re-running in boot-h2 must not increment seen_boot_count beyond 2.
    run_check(
        &db,
        &p2,
        &NoopPkgMgr,
        "2026-12-21T11:00:00Z".parse().unwrap(),
    )
    .unwrap();
    let list = db.list_noise_fingerprints(false).unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|n| n.is_baseline_noise));
    assert!(list.iter().all(|n| n.seen_boot_count == 2));

    // Boot 3 uses db_history baseline and reports Healthy with zero new errors.
    let mut j3 = HashMap::new();
    j3.insert("0".to_string(), h2);
    let p3 = MockProbe {
        boot_id: "boot-h3".into(),
        kernel_version: "6.18.1".into(),
        journals: j3,
        failed_sys: vec![],
        failed_user: vec![],
    };
    let r3 = run_check(
        &db,
        &p3,
        &NoopPkgMgr,
        Timestamp::from_second(1766500000).unwrap(),
    )
    .unwrap();
    assert_eq!(r3.baseline_source, BaselineSource::DbHistory);
    assert_eq!(r3.health_status, HealthStatus::Healthy);
    assert_eq!(r3.new_error_count, 0);

    // Mute and unmute via unique prefix.
    let prefix = &list[0].fingerprint[..12];
    let muted_full = db
        .set_noise_muted(prefix, true, Some("known hw quirk"))
        .unwrap();
    assert_eq!(muted_full, list[0].fingerprint);
    assert_eq!(db.list_noise_fingerprints(true).unwrap().len(), 1);
    db.set_noise_muted(prefix, false, None).unwrap();
    assert_eq!(db.list_noise_fingerprints(true).unwrap().len(), 0);

    // Read-only connection rejects mute cleanly with PermissionDenied.
    let ro = LedgerDb::open_read_only(dir.path().join("ledger.db")).unwrap();
    let err = ro.set_noise_muted(prefix, true, None).unwrap_err();
    assert!(err.is_permission_denied());

    // Non-writable DB file (0444) passed to open_read_write fails immediately with PermissionDenied.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_path = dir.path().join("readonly.db");
        fs::copy(dir.path().join("ledger.db"), &ro_path).unwrap();
        let mut perms = fs::metadata(&ro_path).unwrap().permissions();
        perms.set_mode(0o444);
        fs::set_permissions(&ro_path, perms).unwrap();
        let open_err = LedgerDb::open_read_write(&ro_path).err().unwrap();
        assert!(open_err.is_permission_denied());
    }
}

#[test]
fn extracts_user_unit_failure_from_journal_without_dbus() {
    let reg = parse_journal_jsonl(&fixture("journal/boot_regressed.jsonl"));
    let failures = extract_user_unit_failures_from_journal(&reg);
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].unit, "pipewire-pulse.service");
    assert!(failures[0].is_user);
}

#[test]
fn high_priority_non_failure_user_unit_message_is_not_a_failed_unit() {
    use nadi::traits::JournalEntry;

    let entries = vec![
        JournalEntry {
            cursor: None,
            boot_id: "boot-1".into(),
            priority: 2,
            message: "CRITICAL: thermal zone reached configured throttle threshold".into(),
            syslog_identifier: Some("power-profiles-daemon".into()),
            transport: Some("journal".into()),
            exe: None,
            systemd_unit: None,
            systemd_user_unit: Some("power-profiles-daemon.service".into()),
            realtime_timestamp: None,
        },
        JournalEntry {
            cursor: None,
            boot_id: "boot-1".into(),
            priority: 2,
            message: "pulseaudio.service: Failed with result 'exit-code'.".into(),
            syslog_identifier: Some("systemd".into()),
            transport: Some("journal".into()),
            exe: None,
            systemd_unit: None,
            systemd_user_unit: Some("pulseaudio.service".into()),
            realtime_timestamp: None,
        },
    ];

    let failures = extract_user_unit_failures_from_journal(&entries);
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].unit, "pulseaudio.service");
}

#[test]
fn corrupt_persisted_json_returns_db_error_instead_of_empty_data() {
    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("corrupt.db")).unwrap();

    db.execute_raw(
        r#"
        INSERT INTO boot_snapshots (id, boot_id, recorded_at, kernel_version, failed_system_units_json, failed_user_units_json, health_status, baseline_source)
        VALUES
          (7, 'boot-corrupt', '2026-12-24T00:00:00Z', '6.18.1', '{not-json', '[]', 'degraded', 'none'),
          (8, 'boot-corrupt-user', '2026-12-24T00:00:00Z', '6.18.1', '[]', '{bad-user', 'degraded', 'none');
        INSERT INTO blame_results (boot_snapshot_id, transaction_id, package_name, score, confidence, old_version, new_version, reasons_json, rollback_status, computed_at)
        VALUES (7, NULL, 'mesa', 42, 'high', '1.0-1', '1.0-2', '[broken', NULL, '2026-12-24T00:00:01Z');
        "#,
    )
    .unwrap();

    let snap_err = db.get_boot_snapshot_by_boot_id("boot-corrupt");
    assert!(matches!(
        snap_err,
        Err(nadi::error::NadiError::Database { .. })
    ));
    let user_err = db.get_boot_snapshot_by_boot_id("boot-corrupt-user");
    assert!(matches!(
        user_err,
        Err(nadi::error::NadiError::Database { .. })
    ));
    assert!(user_err
        .unwrap_err()
        .to_string()
        .contains("failed_user_units_json"));

    let blame_err = db.get_blame_results(7);
    assert!(matches!(
        blame_err,
        Err(nadi::error::NadiError::Database { .. })
    ));
    let rendered = blame_err.unwrap_err().to_string();
    assert!(rendered.contains("reasons_json") || rendered.contains("JSON"));
}

#[test]
fn existing_world_readable_ledger_permissions_are_hardened_on_open() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("shared").join("ledger.db");
        {
            let _ = LedgerDb::open_read_write(&db_path).unwrap();
        }
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
        let _ = LedgerDb::open_read_write(&db_path).unwrap();
        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o007, 0);
        assert_eq!(mode, 0o640);
    }
}

#[test]
fn noise_mute_validates_hex_and_reports_ambiguity_distinctly() {
    use nadi::error::NadiError;

    let dir = TempDir::new().unwrap();
    let db = LedgerDb::open_read_write(dir.path().join("mute.db")).unwrap();
    db.execute_raw(
        r#"
        INSERT INTO noise_fingerprints (fingerprint, scope, min_priority, sample_message, normalized_message, first_boot_id, last_boot_id)
        VALUES
          ('abc123', 'syslog', 3, 'a', 'a', 'b1', 'b1'),
          ('abc456', 'syslog', 3, 'b', 'b', 'b1', 'b1'),
          ('def789', 'syslog', 3, 'c', 'c', 'b1', 'b1');
        "#,
    )
    .unwrap();

    for bad in [
        "",
        "   ",
        "%",
        "_%",
        "abc*",
        "zzzz",
        "a".repeat(65).as_str(),
    ] {
        let err = db.set_noise_muted(bad, true, None).unwrap_err();
        assert!(
            matches!(err, NadiError::InvalidFingerprint { .. }),
            "input={bad:?}, err={err:?}"
        );
    }

    // Wildcard-looking input is rejected rather than matching everything.
    let err = db.set_noise_muted("abc", true, None).unwrap_err();
    assert!(matches!(err, NadiError::AmbiguousFingerprint { .. }));
    assert!(!err.to_string().contains("timestamp"));

    // Unique prefix resolves, including uppercase input.
    let resolved = db.set_noise_muted("ABC1", true, Some("known")).unwrap();
    assert_eq!(resolved, "abc123");
    let muted = db.list_noise_fingerprints(true).unwrap();
    assert_eq!(muted.len(), 1);
    assert_eq!(muted[0].fingerprint, "abc123");
    assert_eq!(db.set_noise_muted("DEF7", false, None).unwrap(), "def789");
}
