use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use clap::{Parser, Subcommand};
use jiff::Timestamp;
use serde::Serialize;

use crate::config::{DEFAULT_CACHE_DIR, DEFAULT_DB_PATH, DEFAULT_PACMAN_CONF, DEFAULT_PACMAN_LOG};
use crate::correlator::{self, BlameReport};
use crate::db::{
    BootSnapshotRecord, HealthStatus, LedgerDb, NewPinnedPackage, PackageAction,
    PinnedPackageRecord, TransactionRecord, TransactionWithDeltas,
};
use crate::error::NadiError;
use crate::llm::{self, ExplainOutcome, HttpLlmClient, LlmConfig};
use crate::recorder;
use crate::recovery::{self, RollbackPlan, SafetyStatus};
use crate::sys::{RealPackageManager, RealSystemProbe};
use crate::traits::{PackageManager, SnapshotBackend, SystemProbe};
use crate::tui;
use crate::watchdog;

#[derive(Debug, Parser)]
#[command(
    name = "nadi",
    version,
    about = "TTY-first diagnostic and recovery tool for Arch-based rolling-release Linux"
)]
pub struct Cli {
    /// Path to the Nadi SQLite ledger database
    #[arg(long, global = true, default_value = DEFAULT_DB_PATH)]
    pub db: PathBuf,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Record pacman hook lifecycle events (called by libalpm hooks)
    Record {
        #[command(subcommand)]
        phase: RecordPhase,
    },

    /// Idempotently ingest transactions from pacman.log into the ledger
    SyncLog {
        /// Path to pacman.log
        #[arg(long, default_value = DEFAULT_PACMAN_LOG)]
        log: PathBuf,

        /// Package cache directory (repeatable)
        #[arg(long = "cache-dir", default_value = DEFAULT_CACHE_DIR)]
        cache_dirs: Vec<PathBuf>,

        /// Output JSON summary
        #[arg(long)]
        json: bool,
    },

    /// Show recorded transaction history and package deltas
    History {
        /// Maximum number of transactions to display
        #[arg(long, default_value_t = 20)]
        limit: usize,

        /// Show full details for a single transaction ID
        #[arg(long)]
        tx: Option<i64>,

        /// Output JSON instead of human-readable TTY table
        #[arg(long)]
        json: bool,
    },

    /// Apply ledger retention rules and prune expired rows
    Prune {
        /// Preview what would be pruned without modifying the ledger
        #[arg(long)]
        dry_run: bool,

        /// Output JSON summary
        #[arg(long)]
        json: bool,
    },

    /// Run post-boot health watchdog checks
    Watchdog {
        #[command(subcommand)]
        action: WatchdogAction,
    },

    /// Show concise system health, latest transaction, and pinned package summary
    Status {
        /// Output JSON summary
        #[arg(long)]
        json: bool,
    },

    /// Deterministically blame culprit packages for boot/service regressions
    Blame {
        /// Specific boot ID to analyze (default: latest recorded boot or live boot)
        #[arg(long)]
        boot: Option<String>,

        /// Include low-scoring packages below the default threshold (score < 15)
        #[arg(long)]
        all: bool,

        /// Ask an optional local OpenAI-compatible LLM for a short summary
        #[arg(long)]
        explain: bool,

        /// Local LLM chat completions endpoint URL (overrides NADI_LLM_URL)
        #[arg(long)]
        llm_url: Option<String>,

        /// Local LLM model name (overrides NADI_LLM_MODEL)
        #[arg(long)]
        llm_model: Option<String>,

        /// Output JSON instead of human-readable TTY report
        #[arg(long)]
        json: bool,
    },

    /// Manage normalized journal noise fingerprints
    Noise {
        #[command(subcommand)]
        action: NoiseAction,
    },

    /// Preview or apply a safe atomic package or transaction rollback
    Rollback {
        /// Roll back an entire transaction by ID
        #[arg(long, conflicts_with = "pkg")]
        tx: Option<i64>,

        /// Roll back a single package (with automatic co-downgrade closure)
        #[arg(long, conflicts_with = "tx")]
        pkg: Option<String>,

        /// Execute rollback command after explicit [y/N] confirmation (default: dry-run)
        #[arg(long, conflicts_with = "json")]
        apply: bool,

        /// Allow overriding UNSAFE_BLOCKED guard when --apply is set
        #[arg(long)]
        force_unsafe: bool,

        /// Output JSON rollback plan
        #[arg(long)]
        json: bool,
    },

    /// Pin a package in pacman.conf [options] IgnorePkg (dry-run by default)
    Pin {
        /// Package name to pin
        pkg: String,

        /// Path to pacman.conf
        #[arg(long, default_value = DEFAULT_PACMAN_CONF)]
        pacman_conf: PathBuf,

        /// Reason stored in the Nadi ledger
        #[arg(long, default_value = "Pinned via Nadi recovery")]
        reason: String,

        /// Write backup + updated pacman.conf and record pin after [y/N] confirmation
        #[arg(long, conflicts_with = "json")]
        apply: bool,

        /// Output JSON preview
        #[arg(long)]
        json: bool,
    },

    /// Remove a package from pacman.conf [options] IgnorePkg (dry-run by default)
    Unpin {
        /// Package name to unpin
        pkg: String,

        /// Path to pacman.conf
        #[arg(long, default_value = DEFAULT_PACMAN_CONF)]
        pacman_conf: PathBuf,

        /// Write backup + updated pacman.conf and deactivate pin after [y/N] confirmation
        #[arg(long, conflicts_with = "json")]
        apply: bool,

        /// Output JSON preview
        #[arg(long)]
        json: bool,
    },

    /// List available Btrfs snapshots (Snapper or Timeshift)
    Snapshots {
        /// Output JSON list
        #[arg(long)]
        json: bool,
    },

    /// Launch interactive TTY-first TUI (also default when running bare 'nadi' on a TTY)
    Tui,
}

#[derive(Debug, Subcommand)]
pub enum RecordPhase {
    /// Capture pre-transaction log offset and stdin target hints
    Pre {
        /// Path to pacman.log
        #[arg(long, default_value = DEFAULT_PACMAN_LOG)]
        log: PathBuf,
    },

    /// Parse post-transaction deltas from pacman.log and complete the pending row
    Post {
        /// Path to pacman.log
        #[arg(long, default_value = DEFAULT_PACMAN_LOG)]
        log: PathBuf,

        /// Package cache directory (repeatable)
        #[arg(long = "cache-dir", default_value = DEFAULT_CACHE_DIR)]
        cache_dirs: Vec<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum WatchdogAction {
    /// Snapshot current boot errors and failed units and diff against baseline
    Check {
        /// Suppress output unless a regression is detected
        #[arg(long)]
        quiet: bool,

        /// Output JSON report
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum NoiseAction {
    /// List recorded noise fingerprints
    List {
        /// Show only user-muted fingerprints
        #[arg(long)]
        muted: bool,

        /// Output JSON list
        #[arg(long)]
        json: bool,
    },

    /// Mute a noisy fingerprint (full SHA-256 hex or unique prefix)
    Mute {
        /// Full fingerprint or unique hex prefix
        fingerprint: String,

        /// Optional reason for muting
        #[arg(long)]
        reason: Option<String>,
    },

    /// Unmute a previously muted fingerprint
    Unmute {
        /// Full fingerprint or unique hex prefix
        fingerprint: String,
    },
}

#[derive(Debug, Serialize)]
struct StatusOutput {
    db_path: String,
    latest_boot: Option<BootSnapshotRecord>,
    latest_transaction: Option<TransactionRecord>,
    pinned_packages: Vec<PinnedPackageRecord>,
    live_health: HealthStatus,
    top_suspect_count: usize,
}

pub fn dispatch(cli: Cli) -> Result<()> {
    let Some(command) = cli.command else {
        if io::stdin().is_terminal() && io::stdout().is_terminal() {
            tui::run_tui(&cli.db)?;
            return Ok(());
        }
        return handle_status(&cli.db, false);
    };

    match command {
        Commands::Record { phase } => handle_record(&cli.db, phase),
        Commands::SyncLog {
            log,
            cache_dirs,
            json,
        } => handle_sync_log(&cli.db, &log, &cache_dirs, json),
        Commands::History { limit, tx, json } => handle_history(&cli.db, limit, tx, json),
        Commands::Prune { dry_run, json } => handle_prune(&cli.db, dry_run, json),
        Commands::Watchdog { action } => handle_watchdog(&cli.db, action),
        Commands::Status { json } => handle_status(&cli.db, json),
        Commands::Blame {
            boot,
            all,
            explain,
            llm_url,
            llm_model,
            json,
        } => handle_blame(
            &cli.db,
            boot.as_deref(),
            all,
            explain,
            llm_url.as_deref(),
            llm_model.as_deref(),
            json,
        ),
        Commands::Noise { action } => handle_noise(&cli.db, action),
        Commands::Rollback {
            tx,
            pkg,
            apply,
            force_unsafe,
            json,
        } => handle_rollback(&cli.db, tx, pkg.as_deref(), apply, force_unsafe, json),
        Commands::Pin {
            pkg,
            pacman_conf,
            reason,
            apply,
            json,
        } => handle_pin(&cli.db, &pkg, &pacman_conf, &reason, apply, json),
        Commands::Unpin {
            pkg,
            pacman_conf,
            apply,
            json,
        } => handle_unpin(&cli.db, &pkg, &pacman_conf, apply, json),
        Commands::Snapshots { json } => handle_snapshots(json),
        Commands::Tui => {
            tui::run_tui(&cli.db)?;
            Ok(())
        }
    }
}

fn handle_record(db_path: &Path, phase: RecordPhase) -> Result<()> {
    // ALPM hooks must never block or pollute pacman transactions with non-zero exits.
    let result = match phase {
        RecordPhase::Pre { log } => LedgerDb::open_read_write(db_path).and_then(|db| {
            let stdin = io::stdin();
            let locked = stdin.lock();
            recorder::record_pre(&db, &log, locked).map(|_| ())
        }),
        RecordPhase::Post { log, cache_dirs } => LedgerDb::open_read_write(db_path)
            .and_then(|db| recorder::record_post(&db, &log, &cache_dirs).map(|_| ())),
    };

    if let Err(err) = result {
        eprintln!("[nadi] warning: {err}");
    }
    Ok(())
}

fn handle_sync_log(
    db_path: &Path,
    log_path: &Path,
    cache_dirs: &[PathBuf],
    json: bool,
) -> Result<()> {
    let db = LedgerDb::open_read_write(db_path)?;
    let report = recorder::sync_log(&db, log_path, cache_dirs)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Synced {}: parsed={}, inserted={}, skipped_duplicates={}",
            log_path.display(),
            report.parsed,
            report.inserted,
            report.skipped_duplicates
        );
    }
    Ok(())
}

fn handle_history(db_path: &Path, limit: usize, tx_id: Option<i64>, json: bool) -> Result<()> {
    let db = LedgerDb::open_read_only(db_path)?;
    let entries = if let Some(id) = tx_id {
        match db.get_transaction_with_deltas(id)? {
            Some(entry) => vec![entry],
            None => anyhow::bail!("No transaction found with id {id}"),
        }
    } else {
        db.list_transactions_with_deltas(limit)?
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }

    if entries.is_empty() {
        println!("No transactions recorded in {}.", db_path.display());
        return Ok(());
    }

    for entry in &entries {
        print_transaction_entry(entry);
    }
    Ok(())
}

fn handle_prune(db_path: &Path, dry_run: bool, json: bool) -> Result<()> {
    let db = LedgerDb::open_read_write(db_path)?;
    let report = db.prune(Timestamp::now(), dry_run)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let prefix = if report.dry_run {
            "[dry-run] Would prune"
        } else {
            "Pruned"
        };
        println!(
            "{prefix}: aborted_stale_pending={}, transactions={}, boot_snapshots={}, noise_fingerprints={}, vacuumed={}",
            report.aborted_stale_pending,
            report.pruned_transactions,
            report.pruned_boot_snapshots,
            report.pruned_noise_fingerprints,
            report.vacuumed
        );
    }
    Ok(())
}

fn handle_watchdog(db_path: &Path, action: WatchdogAction) -> Result<()> {
    match action {
        WatchdogAction::Check { quiet, json } => {
            let db = LedgerDb::open_read_write(db_path)?;
            let probe = RealSystemProbe::new();
            let pkg_mgr = RealPackageManager::default();
            run_watchdog_check(&db, &probe, &pkg_mgr, quiet, json, Timestamp::now())
        }
    }
}

fn run_watchdog_check(
    db: &LedgerDb,
    probe: &dyn SystemProbe,
    pkg_mgr: &dyn PackageManager,
    quiet: bool,
    json: bool,
    now: Timestamp,
) -> Result<()> {
    let report = match watchdog::run_check(db, probe, pkg_mgr, now) {
        Ok(report) => report,
        Err(err) => {
            // The watchdog oneshot service must never enter failed state because
            // of a transient probe/journal error. Surface the error and skip
            // persisting a misleading snapshot.
            eprintln!("Nadi watchdog check skipped due to probe error: {err}");
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "probe_error",
                        "error": err.to_string(),
                    })
                );
            }
            return Ok(());
        }
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if report.health_status == HealthStatus::Regressed {
        eprintln!(
            "Nadi detected boot regression [REGRESSED]: {} new error(s), {} new failed unit(s) (baseline={}). Run 'nadi blame' to inspect.",
            report.new_error_count,
            report.new_failed_unit_count,
            report.baseline_source.as_str()
        );
    } else if !quiet {
        println!(
            "Watchdog [{}]: boot={} kernel={} errors={} (new={}) failed_sys={} failed_user={} baseline={}",
            health_tag(report.health_status),
            short_id(&report.boot_id),
            report.kernel_version,
            report.total_error_count,
            report.new_error_count,
            report.failed_system_unit_count,
            report.failed_user_unit_count,
            report.baseline_source.as_str()
        );
    }
    // Always exit 0 even when degraded/regressed or probe errors occur so
    // nadi-watchdog.service never pollutes `systemctl --failed`.
    Ok(())
}

fn handle_status(db_path: &Path, json: bool) -> Result<()> {
    let db = LedgerDb::open_read_only(db_path)?;
    let probe = RealSystemProbe::new();
    let pkg_mgr = RealPackageManager::default();

    let latest_boot = db.latest_boot_snapshot()?;
    let latest_tx = db.list_transactions(1)?.into_iter().next();
    let pinned = db.list_active_pinned_packages()?;
    let blame = correlator::run_blame(&db, &probe, &pkg_mgr, None, false, Timestamp::now())?;

    if json {
        let out = StatusOutput {
            db_path: db_path.display().to_string(),
            latest_boot,
            latest_transaction: latest_tx,
            pinned_packages: pinned,
            live_health: blame.health_status,
            top_suspect_count: blame.suspects.len(),
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!(
        "Nadi Status [{}] (read-only ledger: {})",
        health_tag(blame.health_status),
        db_path.display()
    );
    if let Some(ref boot) = latest_boot {
        println!(
            "  Last Boot : {} | kernel={} | baseline={} | new_errors={} | failed_sys={} failed_user={}",
            short_id(&boot.boot_id),
            boot.kernel_version,
            boot.baseline_source.as_str(),
            boot.new_error_count,
            boot.failed_system_units.len(),
            boot.failed_user_units.len()
        );
    } else {
        println!(
            "  Live Boot : {} | kernel={} | no watchdog snapshot yet (computed in-memory)",
            short_id(&blame.boot_id),
            blame.kernel_version
        );
    }

    if let Some(ref tx) = latest_tx {
        let snap = format_snapshot_pair(
            tx.snapshot_backend,
            tx.pre_snapshot_id.as_deref(),
            tx.post_snapshot_id.as_deref(),
        );
        println!(
            "  Last TX   : #{} [{}] {} | pkgs={} | snap={} | cmd: {}",
            tx.id,
            tx.status.as_str().to_ascii_uppercase(),
            tx.started_at,
            tx.pkg_count,
            snap,
            tx.pacman_cmd.as_deref().unwrap_or("-")
        );
    } else {
        println!("  Last TX   : none recorded");
    }

    if !pinned.is_empty() {
        let names: Vec<&str> = pinned.iter().map(|p| p.package_name.as_str()).collect();
        println!(
            "  Pinned    : {} (remember to unpin after fix)",
            names.join(", ")
        );
    }

    if !blame.suspects.is_empty() {
        println!(
            "  Suspects  : {} candidate(s) — run 'nadi blame' for details",
            blame.suspects.len()
        );
    }

    Ok(())
}

fn handle_blame(
    db_path: &Path,
    boot_id: Option<&str>,
    include_all: bool,
    explain: bool,
    llm_url: Option<&str>,
    llm_model: Option<&str>,
    json: bool,
) -> Result<()> {
    let db = LedgerDb::open_read_only(db_path)?;
    let probe = RealSystemProbe::new();
    let pkg_mgr = RealPackageManager::default();
    let report = correlator::run_blame(
        &db,
        &probe,
        &pkg_mgr,
        boot_id,
        include_all,
        Timestamp::now(),
    )?;

    let outcome = if explain {
        let cfg = LlmConfig::from_env_and_args(llm_url, llm_model);
        let url = cfg.url.clone();
        let client = HttpLlmClient::new(cfg);
        Some(llm::explain_with_fallback(&client, &url, &report, None))
    } else {
        None
    };

    if json {
        if let Some(out) = outcome {
            let mut value = serde_json::to_value(&report)?;
            if let Some(obj) = value.as_object_mut() {
                match out {
                    ExplainOutcome::Explanation(text) => {
                        obj.insert("explanation".into(), serde_json::Value::String(text));
                    }
                    ExplainOutcome::Unavailable(notice) => {
                        obj.insert("llm_notice".into(), serde_json::Value::String(notice));
                    }
                }
            }
            println!("{}", serde_json::to_string_pretty(&value)?);
        } else {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        return Ok(());
    }

    print_blame_report(&report);
    if let Some(out) = outcome {
        match out {
            ExplainOutcome::Explanation(text) => {
                println!("\nLocal LLM Explanation:\n{text}");
            }
            ExplainOutcome::Unavailable(notice) => {
                println!("\n{notice}");
            }
        }
    }
    Ok(())
}

fn handle_noise(db_path: &Path, action: NoiseAction) -> Result<()> {
    match action {
        NoiseAction::List { muted, json } => {
            let db = LedgerDb::open_read_only(db_path)?;
            let items = db.list_noise_fingerprints(muted)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(());
            }
            if items.is_empty() {
                println!("No noise fingerprints recorded.");
                return Ok(());
            }
            for item in &items {
                let tag = if item.muted_by_user {
                    "[MUTED]"
                } else if item.is_baseline_noise {
                    "[BASELINE]"
                } else {
                    "[ACTIVE]"
                };
                let src = item
                    .unit_name
                    .as_deref()
                    .or(item.syslog_identifier.as_deref())
                    .unwrap_or("-");
                println!(
                    "{} {:<12} {} | boots={} occ={} | {}",
                    tag,
                    short_id(&item.fingerprint),
                    src,
                    item.seen_boot_count,
                    item.total_occurrences,
                    item.sample_message
                );
            }
            Ok(())
        }
        NoiseAction::Mute {
            fingerprint,
            reason,
        } => {
            let db = LedgerDb::open_read_write(db_path)?;
            let full = db.set_noise_muted(&fingerprint, true, reason.as_deref())?;
            println!("Muted noise fingerprint {}", short_id(&full));
            Ok(())
        }
        NoiseAction::Unmute { fingerprint } => {
            let db = LedgerDb::open_read_write(db_path)?;
            let full = db.set_noise_muted(&fingerprint, false, None)?;
            println!("Unmuted noise fingerprint {}", short_id(&full));
            Ok(())
        }
    }
}

fn handle_rollback(
    db_path: &Path,
    tx_id: Option<i64>,
    pkg_name: Option<&str>,
    apply: bool,
    force_unsafe: bool,
    json: bool,
) -> Result<()> {
    if apply && json {
        anyhow::bail!(
            "--apply cannot be combined with --json; use --json alone for a dry-run preview or --apply without --json"
        );
    }
    let db = LedgerDb::open_read_only(db_path)?;
    let pkg_mgr = RealPackageManager::default();
    let snap_provider = recovery::detect_snapshot_provider();
    let snap_ref = snap_provider.as_deref();

    let (label, plan) = if let Some(pkg) = pkg_name {
        let Some((tx, delta)) = db.find_latest_delta_for_package(pkg)? else {
            return Err(NadiError::PackageNotFound {
                name: pkg.to_string(),
            }
            .into());
        };
        let txw = db
            .get_transaction_with_deltas(tx.id)?
            .ok_or(NadiError::TransactionNotFound { id: tx.id })?;
        (
            format!("package {pkg} (from TX #{})", tx.id),
            recovery::plan_package_rollback(&delta, &txw, &pkg_mgr, snap_ref)?,
        )
    } else if let Some(id) = tx_id {
        let txw = db
            .get_transaction_with_deltas(id)?
            .ok_or(NadiError::TransactionNotFound { id })?;
        (
            format!("transaction TX #{id}"),
            recovery::plan_transaction_rollback(&txw, &pkg_mgr, snap_ref)?,
        )
    } else {
        // Default to the most recent completed transaction.
        let txw = db
            .list_transactions_with_deltas(10)?
            .into_iter()
            .find(|t| t.transaction.status.as_str() == "completed")
            .ok_or_else(|| anyhow::anyhow!("No completed transactions found in ledger."))?;
        let id = txw.transaction.id;
        (
            format!("latest completed transaction TX #{id}"),
            recovery::plan_transaction_rollback(&txw, &pkg_mgr, snap_ref)?,
        )
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }

    print_rollback_plan(&label, &plan);

    if !apply {
        println!("\n[dry-run] No changes executed. Re-run with --apply to confirm.");
        return Ok(());
    }

    if plan.status == SafetyStatus::UnsafeBlocked && !force_unsafe {
        anyhow::bail!(
            "Refusing to apply UNSAFE_BLOCKED rollback. Prefer the snapshot fallback above or pass --force-unsafe explicitly."
        );
    }

    let commands = recovery::apply_commands(&plan);
    if commands.is_empty() {
        anyhow::bail!(
            "No rollback commands available (status {}). Use snapshot fallback instead.",
            plan.status.tag()
        );
    }

    let command_preview = commands
        .iter()
        .enumerate()
        .map(|(idx, cmd)| format!("  {}. {}", idx + 1, recovery::format_command(cmd)))
        .collect::<Vec<_>>()
        .join("\n");
    if !recovery::confirm_interactive(&format!(
        "\nExecute the following rollback command(s)?\n{command_preview}"
    ))? {
        println!("Cancelled. No changes executed.");
        return Ok(());
    }

    for (idx, cmd) in commands.iter().enumerate() {
        let cmd_str = recovery::format_command(cmd);
        let status = execute_resolved_command(cmd)?.status()?;
        if !status.success() {
            let remaining = commands.len().saturating_sub(idx + 1);
            anyhow::bail!(
                "Rollback command '{cmd_str}' exited with status {status}; {remaining} later command(s) not run and earlier commands may already have been applied"
            );
        }
    }
    Ok(())
}

fn allowlisted_binary(name: &str) -> Option<&'static str> {
    match name {
        "sudo" => Some("/usr/bin/sudo"),
        "pacman" => Some("/usr/bin/pacman"),
        "snapper" => Some("/usr/bin/snapper"),
        "timeshift" => Some("/usr/bin/timeshift"),
        _ => None,
    }
}

fn execute_resolved_command(cmd: &[String]) -> Result<Command> {
    let first = cmd
        .first()
        .ok_or_else(|| anyhow::anyhow!("refusing to execute an empty rollback command"))?;
    let resolved_first = allowlisted_binary(first)
        .ok_or_else(|| anyhow::anyhow!("refusing to execute non-allowlisted binary '{first}'"))?;
    let mut command = crate::sys::sanitized_command(resolved_first);
    let mut args = cmd[1..].to_vec();
    if first == "sudo" {
        let Some(target) = args.first_mut() else {
            anyhow::bail!("refusing to execute sudo without an allowlisted target executable");
        };
        let Some(resolved) = allowlisted_binary(target) else {
            anyhow::bail!(
                "refusing to execute sudo with non-allowlisted target executable '{target}'"
            );
        };
        *target = resolved.to_string();
    }
    command.args(args);
    Ok(command)
}

fn handle_pin(
    db_path: &Path,
    pkg: &str,
    pacman_conf: &Path,
    reason: &str,
    apply: bool,
    json: bool,
) -> Result<()> {
    if apply && json {
        anyhow::bail!(
            "--apply cannot be combined with --json; use --json alone for a dry-run preview or --apply without --json"
        );
    }
    let content =
        fs::read_to_string(pacman_conf).map_err(|e| NadiError::from_io(pacman_conf, e))?;
    let edit = recovery::plan_ignore_pkg_edit(&content, &[pkg.to_string()], &[])?;

    if json {
        let out = serde_json::json!({
            "action": "pin",
            "package": pkg,
            "pacman_conf": pacman_conf.display().to_string(),
            "changed": edit.changed,
            "previous_ignore_pkg": edit.previous_ignore_pkg,
            "new_ignore_pkg": edit.new_ignore_pkg,
            "diff": edit.diff,
            "applied": false,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!(
        "IgnorePkg Pin Preview for '{pkg}' ({}):",
        pacman_conf.display()
    );
    if edit.changed {
        println!("{}", edit.diff);
    } else {
        println!("  '{pkg}' is already listed in [options] IgnorePkg.");
    }

    if !apply {
        println!("\n[dry-run] No files modified. Re-run with --apply to confirm.");
        return Ok(());
    }

    let db = LedgerDb::open_read_write(db_path)?;
    if edit.changed {
        let prompt = format!("\nBack up {} and update it?", pacman_conf.display());
        if !recovery::confirm_interactive(&prompt)? {
            println!("Cancelled. No files modified.");
            return Ok(());
        }
        let bak = recovery::apply_pacman_conf_edit(pacman_conf, &edit)?;
        println!(
            "Updated {} (backup: {})",
            pacman_conf.display(),
            bak.display()
        );
    }

    let latest_ver = db
        .find_latest_delta_for_package(pkg)?
        .and_then(|(_, d)| d.old_version.or(d.new_version));
    let related_boot_id = db.latest_boot_snapshot()?.map(|b| b.boot_id);
    db.upsert_pinned_package(&NewPinnedPackage {
        package_name: pkg.to_string(),
        pinned_version: latest_ver,
        reason: reason.to_string(),
        related_boot_id,
        applied_to_pacman_conf: true,
        created_at: Timestamp::now().to_string(),
    })?;
    println!("Recorded active pin for '{pkg}' in {}", db_path.display());
    Ok(())
}

fn handle_unpin(
    db_path: &Path,
    pkg: &str,
    pacman_conf: &Path,
    apply: bool,
    json: bool,
) -> Result<()> {
    if apply && json {
        anyhow::bail!(
            "--apply cannot be combined with --json; use --json alone for a dry-run preview or --apply without --json"
        );
    }
    let content =
        fs::read_to_string(pacman_conf).map_err(|e| NadiError::from_io(pacman_conf, e))?;
    let edit = recovery::plan_ignore_pkg_edit(&content, &[], &[pkg.to_string()])?;

    if json {
        let out = serde_json::json!({
            "action": "unpin",
            "package": pkg,
            "pacman_conf": pacman_conf.display().to_string(),
            "changed": edit.changed,
            "previous_ignore_pkg": edit.previous_ignore_pkg,
            "new_ignore_pkg": edit.new_ignore_pkg,
            "diff": edit.diff,
            "applied": false,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!(
        "IgnorePkg Unpin Preview for '{pkg}' ({}):",
        pacman_conf.display()
    );
    if edit.changed {
        println!("{}", edit.diff);
    } else {
        println!("  '{pkg}' was not present in [options] IgnorePkg.");
    }

    if !apply {
        println!("\n[dry-run] No files modified. Re-run with --apply to confirm.");
        return Ok(());
    }

    let db = LedgerDb::open_read_write(db_path)?;
    if edit.changed {
        let prompt = format!("\nBack up {} and update it?", pacman_conf.display());
        if !recovery::confirm_interactive(&prompt)? {
            println!("Cancelled. No files modified.");
            return Ok(());
        }
        let bak = recovery::apply_pacman_conf_edit(pacman_conf, &edit)?;
        println!(
            "Updated {} (backup: {})",
            pacman_conf.display(),
            bak.display()
        );
    }

    db.deactivate_pinned_package(pkg, &Timestamp::now().to_string())?;
    println!("Deactivated pin for '{pkg}' in {}", db_path.display());
    Ok(())
}

fn handle_snapshots(json: bool) -> Result<()> {
    let Some(provider) = recovery::detect_snapshot_provider() else {
        if json {
            println!(
                "{}",
                serde_json::json!({ "backend": "none", "snapshots": [] })
            );
        } else {
            println!("No snapshot provider detected (snapper/timeshift not configured).");
        }
        return Ok(());
    };

    let backend = provider.backend_name();
    let snaps = match provider.list_snapshots() {
        Ok(list) => list,
        Err(err) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "backend": backend.as_str(),
                        "snapshots": [],
                        "error": err.to_string(),
                    })
                );
            } else {
                println!(
                    "Snapshot provider '{}' detected, but listing failed: {err}",
                    backend.as_str()
                );
            }
            return Ok(());
        }
    };

    if json {
        println!(
            "{}",
            serde_json::json!({
                "backend": backend.as_str(),
                "snapshots": snaps,
            })
        );
        return Ok(());
    }

    println!("Snapshots ({}): {}", backend.as_str(), snaps.len());
    for s in snaps.iter().rev().take(20) {
        let pre = s.pre_number.as_deref().unwrap_or("-");
        println!(
            "  #{:<6} {:<8} pre={:<5} {} | {}",
            s.id, s.snapshot_type, pre, s.date, s.description
        );
    }
    Ok(())
}

fn print_rollback_plan(label: &str, plan: &RollbackPlan) {
    println!("Nadi Rollback Plan {} — {}", plan.status.tag(), label);

    if !plan.targets.is_empty() {
        println!("\nTarget Package(s) ({}):", plan.targets.len());
        for t in &plan.targets {
            let co = if t.added_as_co_downgrade {
                "[CO-DOWNGRADE]"
            } else {
                "[TARGET]"
            };
            let cache = if t.archive_path.is_some() {
                if t.has_sig {
                    "[CACHED+SIG]"
                } else {
                    "[CACHED NO-SIG]"
                }
            } else {
                "[MISSING]"
            };
            println!(
                "  {co:<14} {} -> {} {cache} ({})",
                t.package_name, t.target_version, t.reason
            );
        }
    }

    if let Some(ref cmd) = plan.pacman_command {
        println!("\nAtomic Rollback Command:");
        println!("  {}", recovery::format_command(cmd));
    }

    if let Some(ref rcmd) = plan.remove_command {
        println!("\nRemove Newly Installed Package(s) (apply executes this first):");
        println!("  {}", recovery::format_command(rcmd));
    }

    if !plan.missing_archives.is_empty() {
        println!(
            "\nMissing Cached Archive(s) ({}):",
            plan.missing_archives.len()
        );
        for m in &plan.missing_archives {
            println!(
                "  - {} {} (expected {})",
                m.package_name, m.target_version, m.expected_pattern
            );
        }
    }

    if !plan.unresolved_conflicts.is_empty() {
        println!(
            "\nUnresolved Reverse-Dependency Conflict(s) ({}):",
            plan.unresolved_conflicts.len()
        );
        for c in &plan.unresolved_conflicts {
            println!("  - {}", c.detail);
        }
    }

    if let Some(ref snap) = plan.snapshot_fallback {
        println!("\nSnapshot Fallback ({}):", snap.backend.as_str());
        if !snap.command.is_empty() {
            println!("  {}", recovery::format_command(&snap.command));
        }
        println!("  {}", snap.note);
    }

    if !plan.warnings.is_empty() {
        println!("\nWarnings:");
        for w in &plan.warnings {
            println!("  ! {w}");
        }
    }
}

fn print_blame_report(report: &BlameReport) {
    let mode = if report.persisted {
        "cached"
    } else {
        "in-memory"
    };
    println!(
        "Nadi Blame [{}] boot={} kernel={} baseline={} tx_window={} ({mode})",
        health_tag(report.health_status),
        short_id(&report.boot_id),
        report.kernel_version,
        report.baseline_source.as_str(),
        report.window_tx_count
    );

    if !report.failed_units.is_empty() {
        println!("\nFailed Units ({}):", report.failed_units.len());
        for u in &report.failed_units {
            let kind = if u.is_user { "user" } else { "sys" };
            println!("  [{kind}] {} ({})", u.unit, u.description);
        }
    }

    if !report.new_errors.is_empty() {
        let (visible, hidden) = correlator::filter_actionable_errors(&report.new_errors);
        if hidden > 0 {
            println!(
                "\nNew Errors ({}, {hidden} kernel oops/module dump line(s) hidden):",
                visible.len()
            );
        } else {
            println!("\nNew Errors ({}):", visible.len());
        }
        for err in visible.iter().take(12) {
            let src = err
                .unit_name
                .as_deref()
                .or(err.syslog_identifier.as_deref())
                .unwrap_or("-");
            println!(
                "  [p{} {}] {} (x{}): {}",
                err.priority,
                short_id(&err.fingerprint),
                src,
                err.occurrences,
                err.raw_excerpt
            );
        }
        if visible.len() > 12 {
            println!("  ... and {} more", visible.len() - 12);
        }
    }

    if report.suspects.is_empty() {
        println!("\nNo suspect packages correlated in the lookback window.");
        return;
    }

    println!("\nRanked Suspects ({}):", report.suspects.len());
    for s in &report.suspects {
        let ver = match s.action {
            PackageAction::Installed => {
                format!("(new) {}", s.new_version.as_deref().unwrap_or("?"))
            }
            PackageAction::Removed => {
                format!("{} (removed)", s.old_version.as_deref().unwrap_or("?"))
            }
            PackageAction::Reinstalled => s.new_version.as_deref().unwrap_or("?").to_string(),
            PackageAction::Upgraded | PackageAction::Downgraded => format!(
                "{} -> {}",
                s.old_version.as_deref().unwrap_or("?"),
                s.new_version.as_deref().unwrap_or("?")
            ),
        };
        println!(
            "  [{:<6}] {:>3}  {} ({})",
            s.confidence.as_str().to_ascii_uppercase(),
            s.score,
            s.package_name,
            ver
        );
        for r in &s.reasons {
            println!("           +{:<2} {:<24} {}", r.points, r.code, r.detail);
        }
    }
}

fn print_transaction_entry(entry: &TransactionWithDeltas) {
    let tx = &entry.transaction;
    let snap = format_snapshot_pair(
        tx.snapshot_backend,
        tx.pre_snapshot_id.as_deref(),
        tx.post_snapshot_id.as_deref(),
    );
    let cmd = tx.pacman_cmd.as_deref().unwrap_or("-");
    println!(
        "TX #{} [{}] {} | pkgs={} | snap={} | src={} | cmd: {}",
        tx.id,
        tx.status.as_str().to_ascii_uppercase(),
        tx.started_at,
        tx.pkg_count,
        snap,
        tx.source.as_str(),
        cmd
    );

    for delta in &entry.deltas {
        let version_str = match delta.action {
            PackageAction::Installed => {
                format!("(new) {}", delta.new_version.as_deref().unwrap_or("?"))
            }
            PackageAction::Removed => {
                format!("{} (removed)", delta.old_version.as_deref().unwrap_or("?"))
            }
            PackageAction::Reinstalled => delta.new_version.as_deref().unwrap_or("?").to_string(),
            PackageAction::Upgraded | PackageAction::Downgraded => format!(
                "{} -> {}",
                delta.old_version.as_deref().unwrap_or("?"),
                delta.new_version.as_deref().unwrap_or("?")
            ),
        };
        let cache_tag = match delta.action {
            PackageAction::Upgraded | PackageAction::Downgraded | PackageAction::Removed => {
                if delta.cached_old_path.is_some() {
                    "[CACHED]"
                } else {
                    "[NO-CACHE]"
                }
            }
            PackageAction::Installed | PackageAction::Reinstalled => {
                if delta.cached_new_path.is_some() {
                    "[CACHED]"
                } else {
                    "[NO-CACHE]"
                }
            }
        };
        println!(
            "  {:<11} {} {} {}",
            delta.action.as_str(),
            delta.package_name,
            version_str,
            cache_tag
        );
    }
}

fn format_snapshot_pair(
    backend: Option<SnapshotBackend>,
    pre: Option<&str>,
    post: Option<&str>,
) -> String {
    match (backend, pre, post) {
        (Some(b), Some(p), Some(q)) => format!("{}:#{p}->#{q}", b.as_str()),
        (Some(b), Some(p), None) => format!("{}:#{p}->-", b.as_str()),
        (Some(b), None, Some(q)) => format!("{}:-->#{q}", b.as_str()),
        _ => "-".to_string(),
    }
}

fn health_tag(status: HealthStatus) -> &'static str {
    match status {
        HealthStatus::Healthy => "OK",
        HealthStatus::Degraded => "DEGRADED",
        HealthStatus::Regressed => "REGRESSED",
    }
}

fn short_id(id: &str) -> &str {
    match id.char_indices().nth(12) {
        Some((idx, _)) => &id[..idx],
        None => id,
    }
}

#[cfg(test)]
mod tests {
    use super::{execute_resolved_command, run_watchdog_check, short_id};
    use crate::db::LedgerDb;
    use crate::error::{NadiError, Result as NadiResult};
    use crate::traits::{
        CachedArchive, FailedUnit, LocalPackageMeta, PackageManager, PacmanConfig, SystemProbe,
    };
    use jiff::Timestamp;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    struct FailingProbe;

    impl SystemProbe for FailingProbe {
        fn boot_id(&self) -> NadiResult<String> {
            Ok("boot-test".into())
        }
        fn kernel_version(&self) -> NadiResult<String> {
            Ok("6.18.1".into())
        }
        fn journal_errors(
            &self,
            _boot_selector: &str,
            _min_priority: u8,
        ) -> NadiResult<Vec<crate::traits::JournalEntry>> {
            Ok(Vec::new())
        }
        fn failed_system_units(&self) -> NadiResult<Vec<FailedUnit>> {
            Err(NadiError::Config("systemctl probe failed".into()))
        }
        fn failed_user_units(&self, _uid: Option<u32>) -> NadiResult<Vec<FailedUnit>> {
            Ok(Vec::new())
        }
        fn root_fstype(&self) -> NadiResult<String> {
            Ok("btrfs".into())
        }
    }

    struct NoopPkgMgr;

    impl PackageManager for NoopPkgMgr {
        fn parse_pacman_conf(&self) -> NadiResult<PacmanConfig> {
            Ok(PacmanConfig::default())
        }
        fn query_owner(&self, _path: &Path) -> NadiResult<Option<String>> {
            Ok(None)
        }
        fn unit_fragment_path(&self, _unit: &str, _is_user: bool) -> NadiResult<Option<PathBuf>> {
            Ok(None)
        }
        fn local_packages(&self) -> NadiResult<Vec<LocalPackageMeta>> {
            Ok(Vec::new())
        }
        fn reverse_deps(&self, _pkg: &str, _depth: usize) -> NadiResult<Vec<String>> {
            Ok(Vec::new())
        }
        fn vercmp(&self, _a: &str, _b: &str) -> NadiResult<std::cmp::Ordering> {
            Ok(std::cmp::Ordering::Equal)
        }
        fn scan_cache(&self, _cache_dirs: &[PathBuf]) -> NadiResult<Vec<CachedArchive>> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn short_id_truncates_on_char_boundaries() {
        let multi_byte = "abcdefghij🚀xxxxx";
        assert_eq!(short_id(multi_byte), "abcdefghij🚀x");
        assert_eq!(short_id("short"), "short");
        assert_eq!(short_id("启动-🚀"), "启动-🚀");
        assert_eq!(short_id("🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀").chars().count(), 12);
    }

    #[test]
    fn execute_resolved_command_enforces_allowlist_for_direct_and_sudo_targets() {
        let err = execute_resolved_command(&["rm".into(), "-rf".into()]).unwrap_err();
        assert!(err.to_string().contains("non-allowlisted binary 'rm'"));

        let err = execute_resolved_command(&["sudo".into(), "sh".into(), "-c".into(), "id".into()])
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("non-allowlisted target executable 'sh'"));

        let err = execute_resolved_command(&["sudo".into()]).unwrap_err();
        assert!(err.to_string().contains("without an allowlisted target"));

        let cmd = execute_resolved_command(&[
            "sudo".into(),
            "pacman".into(),
            "-U".into(),
            "/tmp/pkg.pkg.tar.zst".into(),
        ])
        .unwrap();
        assert_eq!(cmd.get_program(), "/usr/bin/sudo");
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["/usr/bin/pacman", "-U", "/tmp/pkg.pkg.tar.zst"]);
    }

    #[test]
    fn watchdog_probe_error_logs_and_still_returns_ok_without_persisting() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("watchdog.db");
        {
            let db = LedgerDb::open_read_write(&db_path).unwrap();
            let result = run_watchdog_check(
                &db,
                &FailingProbe,
                &NoopPkgMgr,
                false,
                false,
                Timestamp::now(),
            );
            assert!(result.is_ok(), "watchdog must exit 0 on probe errors");
        }
        let db = LedgerDb::open_read_only(&db_path).unwrap();
        assert!(db.latest_boot_snapshot().unwrap().is_none());
    }
}
