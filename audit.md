# Nadi Repository Audit Report

**Scope:** Full scan of `src/`, `tests/`, `packaging/`, `Cargo.toml`, `README.md`, and `PLAN.md` (the last two are gitignored local docs).
**Repository state at audit time:** No source files were modified. No mutating `pacman` commands or host-system edits were performed.

## Verification Summary

| Check | Result |
|---|---|
| `cargo fmt --check` | Pass |
| `cargo clippy --all-targets -- -D warnings` | Pass, with a Cargo manifest warning on `Cargo.toml:7-8` |
| `cargo test` | Pass |
| `cargo test --no-default-features` | Pass (10 + 4 + 11 + 8 + 6 tests) |
| `cargo clippy --all-targets --no-default-features -- -D warnings` | Pass, same manifest warning |
| `bash -n packaging/PKGBUILD` | Pass |
| CLI smoke test (`sync-log`, `history`, `status` against `/tmp/opencode/nadi-test.db`) | Pass |
| `nadi --help` | Pass |

---

## 1. High-Severity Correctness and Safety Bugs

### H1. `--apply` is silently ignored when `--json` is also passed — **FIXED**
- **Files:**
  - `src/cli.rs:729-738` (`handle_rollback`)
  - `src/cli.rs:779-792` (`handle_pin`)
  - `src/cli.rs:855-868` (`handle_unpin`)
- **Problem:** All three handlers check `if json { print preview; return Ok(()); }` before checking or acting on `apply`. A user running:
  - `nadi rollback --tx 12 --apply --json`
  - `nadi pin pipewire --apply --json`
  - `nadi unpin pipewire --apply --json`
  gets JSON containing `"applied": false` but the command exits successfully, making automation believe the mutation succeeded.
- **Impact:** Silent failure in scripts, unsafe recovery automation, misleading exit status `0`.
- **Fix:** Either reject `--json` + `--apply` as mutually exclusive, or emit final JSON only after the interactive confirmation and execution path completes.
- **Status:** **FIXED** (2026-12-23).
- **Fix applied:** Declared `conflicts_with = "json"` on `--apply` for `Rollback`, `Pin`, and `Unpin` in `src/cli.rs`, and added runtime `apply && json` guards at the top of `handle_rollback`, `handle_pin`, and `handle_unpin` so direct/internal calls also fail with an explicit error instead of silently skipping mutation. Added `tests/cli_audit_tests.rs` covering all three parser conflicts. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### H2. Rollback apply never executes `remove_command` — **FIXED**
- **Files:** `src/recovery.rs:152-190`, `src/cli.rs:735-762`
- **Problem:** For a package that was newly `Installed`, `plan_package_rollback` returns `SafetyStatus::Safe`, `pacman_command: None`, and `remove_command: Some(["sudo", "pacman", "-Rns", pkg])`. `handle_rollback --apply` only executes `plan.pacman_command`; when it is `None`, it errors with:
  > `No atomic pacman -U command available ...`
- **Impact:** Newly installed packages cannot be rolled back via `--apply`, even though a valid removal command was generated. For mixed transactions, newly installed packages are never removed during the apply path.
- **Fix:** Execute or explicitly sequence `remove_command` and `pacman_command`, or return a structured multi-command plan and execute all required actions with appropriate confirmation.
- **Status:** **FIXED** (2026-12-23).
- **Fix applied:** Added `recovery::apply_commands(&RollbackPlan)`, which returns all required commands in deterministic order: `remove_command` first (clearing newly installed packages and their dependency constraints), then `pacman_command` (atomic `pacman -U`). Updated `handle_rollback` (`src/cli.rs`) to confirm and execute every command in that sequence, report exactly which command failed with remaining-command/partial-apply context, and updated the plan preview wording. Added tests in `tests/recovery_tests.rs` for single newly-installed package rollback and mixed transaction sequencing. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### H3. Rollback safety checks are silently bypassed on filesystem/parse errors — **FIXED**
- **File:** `src/recovery.rs:323-330`
- **Code:**
  ```rust
  let conf = pkg_mgr.parse_pacman_conf().unwrap_or_default();
  let archives = pkg_mgr.scan_cache(&cache_dirs).unwrap_or_default();
  let local_pkgs = pkg_mgr.local_packages().unwrap_or_default();
  ```
- **Problem:** Any failure to read `/etc/pacman.conf`, scan the package cache, or read `/var/lib/pacman/local` is converted to empty/default data. Missing local package metadata silently removes dependency checks, which can turn a plan into `Safe` or `SafeWithCoDowngrade`.
- **Impact:** A broken or unreadable dependency database can make an unsafe upgrade/downgrade appear safe. This contradicts the "No Partial-Upgrade Traps" rule in `AGENTS.md`.
- **Fix:** Propagate errors from `parse_pacman_conf`, `scan_cache`, and `local_packages`. If metadata is incomplete, fail closed with `UnsafeBlocked`/`PartialCacheMissing` rather than defaulting.
- **Status:** **FIXED** (2026-12-23).
- **Fix applied:** Replaced the three `unwrap_or_default()` calls in `evaluate_rollback_plan` (`src/recovery.rs`) with `?` propagation so rollback safety cannot silently evaluate against empty package metadata/cache. Hardened `RealPackageManager::scan_cache` and `read_local_db` (`src/sys.rs`) to return errors for unreadable/non-directory cache and local-DB paths (while still treating a genuinely absent cache dir as empty, which yields `PARTIAL_CACHE_MISSING` when archives are needed, and absent local DB as empty). Added failing-mock propagation tests and non-directory reader tests in `tests/recovery_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### H4. Journal fallback misclassifies ordinary high-priority user-unit messages as failed units — **FIXED**
- **File:** `src/watchdog.rs:298-315`
- **Problem:** Operator precedence means the condition is effectively:
  ```rust
  failed_with_result || failed_to_start
    || (main_process_exited && status_present && !status_zero)
    || entry.priority <= 2
  ```
  Any journal entry with priority `<= 2` carrying a `_SYSTEMD_USER_UNIT` is treated as a failed user unit, regardless of whether it describes a failure.
- **Impact:** False failed units, false `Regressed` boot classification, incorrect blame input. This can hide real signals or send users chasing non-failing services.
- **Fix:** Parenthesize the `||` branches clearly and make the priority rule an additional sanity signal, not a standalone failure trigger. Add a regression test for a non-failure `err`/`crit` user-unit log line.
- **Status:** **FIXED** (2026-12-23).
- **Fix applied:** Rewrote `extract_user_unit_failures_from_journal` in `src/watchdog.rs` so the "main process exited" conjunction is explicitly parenthesized into `failure_text`, and priority is only a sanity gate (`failure_text && entry.priority <= DEFAULT_MIN_PRIORITY`). An err/crit user-unit log line without failure text no longer becomes a `FailedUnit`. Added a regression test in `tests/watchdog_tests.rs` with a priority-2 non-failure message plus a real `Failed with result` message. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### H5. Live blame fallback reports incorrect health and disables correlated-error regression detection — **FIXED**
- **File:** `src/correlator.rs:325-377`
- **Problem:** In the no-snapshot live fallback:
  ```rust
  let health = watchdog::classify_health_status(
      units.len(), has_crit, errors.len(), 0, units.len()
  );
  ```
  - All live failed units are passed as `new_failed_units`, so any pre-existing failed unit on the current boot immediately looks like a new regression.
  - `correlated_new_err_count` is hardcoded to `0`, so the `>= 3` correlated-error regression condition can never fire in live fallback mode.
  - `known_noise_fingerprints()` and `count_prior_baseline_boots()` failures are also swallowed with `.unwrap_or_default()`.
- **Impact:** `nadi status`, `nadi blame`, and TUI blame can produce inconsistent health status compared to `watchdog check`, potentially flagging healthy boots as regressed or missing correlated regressions.
- **Fix:** Share the same health-evaluation path between `watchdog::run_check` and `run_blame` live fallback; compute correlated errors and compare against a known baseline rather than treating every current failed unit as new.
- **Status:** **FIXED** (2026-12-23).
- **Fix applied:** Extracted `watchdog::evaluate_boot` + `BootEvaluation` (`src/watchdog.rs`) so `run_check` and the live fallback in `correlator::run_blame` use the same baseline detection, last-healthy failed-unit diffing, correlated-error counting, health classification, and error propagation. `run_check` now only persists the evaluation, while `run_blame` consumes it directly and no longer hardcodes `correlated_new_err_count = 0`, treats every live failed unit as new, or swallows ledger/probe errors with `unwrap_or_default`. Added live-fallback tests in `tests/correlator_tests.rs` covering pre-existing failed units staying `Healthy` and three package-correlated errors classifying as `Regressed`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### H6. Log-rotation fallback and lost UTF-8 offsets can corrupt transaction attribution — **FIXED**
- **Files:** `src/recorder.rs:188-227`, `src/recorder.rs:702-710`, `src/recorder.rs:428-460`
- **Problems:**
  1. On log rotation/truncation, `record_post` parses the whole current log with `parse_full_log` and unconditionally attaches `txs.pop()` — the last transaction in the file — to the pending transaction ID, even if that block belongs to a different transaction.
  2. `read_file_lossy` reads the entire log slice into memory every time. `sync-log` always reads the full log; large `pacman.log` files cause avoidable memory spikes.
  3. `String::from_utf8_lossy` changes byte lengths when invalid UTF-8 exists, but stored `log_offset_*` values are byte offsets into the original file and later used with `SeekFrom::Start`. That can drift or split lines after malformed data.
  4. `parse_log_slice` only captures post-snapshot IDs if the `[ALPM-SCRIPTLET]` line appears after `transaction completed`; hook ordering differences can silently lose snapshot IDs.
- **Impact:** Wrong deltas assigned to a transaction, duplicate/aborted rows, broken incremental offsets, large memory usage on big logs.
- **Fix:** Match the pending transaction by timestamp/offset/log identity; parse rotation fallback into a search keyed by pending start marker; stream bytes rather than lossy full-string conversion; verify offset invariants with tests involving multi-transaction logs and non-UTF-8 bytes.
- **Status:** **FIXED** (2026-12-23).
- **Fix applied:** Rewrote `src/recorder.rs` to stream raw bytes line-by-line (`stream_log_lines` + incremental `FullLogParser`/`SliceParser`) instead of reading whole logs through `from_utf8_lossy`; byte offsets are now measured from raw bytes while only each line is lossily decoded. Rotation fallback in `record_post` now searches candidates and requires pending-transaction evidence (`pacman_cmd`, target-hint/delta overlap, and plausible start timestamp), supports mid-transaction tail remainders only when no complete block exists, and marks the pending transaction aborted rather than attaching an unrelated block. `SliceParser` classifies snap-pac snapshot scriptlets using pre/post hook markers and no longer drops post snapshots logged before `transaction completed`. Added regression tests in `tests/recorder_tests.rs` for unrelated rotation blocks, partial rotated remainders, post-snapshot ordering, and raw offsets with invalid UTF-8. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### H7. `apply_pacman_conf_edit` uses predictable temp/backup paths and unsafe file operations — **FIXED**
- **File:** `src/recovery.rs:905-961`
- **Problems:**
  - Temp filename is predictable: `.{fname}.nadi.tmp.{pid}` in the target directory.
  - `fs::copy(path, &backup_path)` and `fs::File::create(&tmp_path)` follow symlinks and can overwrite attacker-chosen targets when `--pacman-conf` points into a writable directory and Nadi is run as root.
  - `fs::copy` overwrites an existing `<file>.nadi.bak` without preserving prior backups.
  - Writeability is probed via `OpenOptions::write(true)` before copying, but there is a TOCTOU window.
  - `set_file_mode_0644` forces mode `0644` on every edit even if the original config had stricter permissions.
- **Impact:** Local privilege escalation or file clobbering when used with a non-default `--pacman-conf` in a user-controlled directory; loss of prior backup.
- **Fix:** Use `tempfile`/`O_EXCL` in the target directory with random names, write via `create_new`, preserve original file mode, use `rename` only after `fsync`, and avoid following symlinks (`O_NOFOLLOW`) where appropriate. Rotate or timestamp backups rather than overwriting `.nadi.bak`.
- **Status:** **FIXED** (2026-12-23).
- **Fix applied:** Reworked `apply_pacman_conf_edit` (`src/recovery.rs`) to open the target with `O_NOFOLLOW` and require a regular file, create backups and temp files with `O_CREAT | O_EXCL | O_NOFOLLOW` (`create_new`) and `/dev/urandom`-randomized temp names, copy backup contents from the already-opened original descriptor, preserve the original file mode on both backup and replacement, `fsync` before rename, sync the parent directory, and clean up partial temp files. Existing `.nadi.bak` files are never overwritten: subsequent backups use timestamped `.nadi.bak.<epoch>.<n>` names (and preexisting backup symlinks are skipped). Updated CLI prompts and added tests in `tests/recovery_tests.rs` for mode preservation, backup rotation, predictable-temp/backup symlink attacks, and symlinked target rejection. Added `libc` for `O_NOFOLLOW`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### H8. Panics on non-ASCII strings in short-ID display code — **FIXED**
- **Files:**
  - `src/cli.rs:1209-1215` (`short_id`)
  - `src/tui/blame.rs:29-33` (`boot_id[..12]`)
  - `src/tui/blame.rs:159-165` (`fingerprint[..8]`)
- **Problem:** Direct byte slicing on `str` panics if the cut index is not a UTF-8 character boundary.
- **Impact:** TUI or CLI crash on corrupted/custom DB content or non-ASCII boot IDs/fingerprints.
- **Fix:** Use `char_indices()` or a safe helper like `s.get(..n).unwrap_or(s)` / character-based truncation. Add tests with multi-byte identifiers.
- **Status:** **FIXED** (2026-12-23).
- **Fix applied:** Replaced byte slicing in `short_id` (`src/cli.rs`) and TUI `boot_id`/`fingerprint` rendering (`src/tui/blame.rs`) with `char_indices().nth(max_chars)` boundary-safe character truncation. Added a unit test for multi-byte `short_id` strings and a TUI render test with non-ASCII boot ID/fingerprint identifiers in `tests/recovery_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### H9. LLM prompt token budget can be exceeded for non-ASCII content — **FIXED**
- **File:** `src/llm.rs:178-181`, `src/llm.rs:374-380`
- **Problem:** `max_bytes` is computed from a `max_bytes` token approximation, then passed to `truncate_chars`, which counts **characters**, not bytes. With multi-byte UTF-8 content, the resulting prompt can be several times over the intended byte/token budget.
- **Impact:** Violates the documented `< 1,500` total-token ceiling and can cause local LLM context overflow.
- **Fix:** Truncate by UTF-8 byte length while respecting char boundaries, and add a test with non-ASCII/mixed-width text.
- **Status:** **FIXED** (2026-12-23).
- **Fix applied:** Added boundary-safe `truncate_bytes` in `src/llm.rs` and used it for the final prompt-budget trim instead of character-count truncation. Added a mixed-width multi-byte regression test in `tests/llm_tests.rs` verifying total tokens stay within `TOTAL_TOKEN_CEILING`, user context tokens within `MAX_CONTEXT_TOKENS`, and user prompt bytes match the token-derived byte budget. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

---

## 2. Risky Code and Vulnerabilities

### R1. Diagnostic commands silently return empty results on failures — **FIXED**
- **File:** `src/sys.rs:60-125`, `175-250`
- **Problem:** `journal_errors`, `failed_system_units`, `failed_user_units`, `unit_fragment_path`, `vercmp`, and `query_owner` swallow non-zero exits and many spawn errors, returning `Ok(Vec::new())`, `Ok(None)`, or a fallback result.
- **Impact:** Permission denied, missing D-Bus, malformed tool output, or a broken systemd/journal can look exactly like "no errors" or "no failed units", producing a false `Healthy` status. This is a diagnostic false-negative risk, especially in recovery scenarios.
- **Fix:** Distinguish "not present/not configured" from "execution failed/permission denied". At minimum emit warnings/status fields in reports and avoid marking a boot healthy when data collection failed.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** `RealSystemProbe` and `RealPackageManager` now propagate non-zero exits, spawn failures, and malformed JSON output (`try_parse_journal_jsonl`, `try_parse_failed_units_json`) instead of returning empty data; only expected absences (missing prior boot journals, unit not found, unavailable user D-Bus manager, absent `pacman` owner at exit code 1) degrade to empty/`None`. `systemctl --user` queries forward only a minimal allowlisted user-session environment (`XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `HOME`, `USER`, `LOGNAME`) so `env_clear()` does not silently break user-unit checks. Downstream `correlator::run_blame`/`score_candidates` now propagate probe errors rather than swallowing them; the watchdog CLI catches probe errors at the oneshot service boundary, logs a warning, skips persisting a misleading snapshot, and still exits `0` per the documented service contract. Added strict-parser, environment-sanitization, exit-code-classification, and watchdog-error tests in `src/sys.rs` and `src/cli.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### R2. External binaries are resolved from `PATH` in root contexts — **FIXED**
- **File:** `src/sys.rs:49,62,90,108,191,208,238`; `src/recovery.rs:1012-1063`
- **Problem:** `uname`, `journalctl`, `systemctl`, `pacman`, `vercmp`, `snapper`, and `timeshift` are invoked via bare names. In hooks, systemd services, or sudo environments, a hijacked `PATH` could execute attacker binaries as root.
- **Impact:** Local privilege escalation if an attacker can influence `PATH` or write to an early `PATH` directory.
- **Fix:** Resolve fixed system binaries via absolute paths (`/usr/bin/...`) or validate paths. Keep environment sanitized when spawning children.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Added `sys::sanitized_command`, which clears the child environment and sets a fixed safe `PATH`/`LC_ALL`, and routed all `uname`, `journalctl`, `systemctl`, `pacman`, `vercmp`, `snapper`, and `timeshift` invocations through absolute `/usr/bin/...` paths. Rollback `--apply` command execution now resolves allowlisted binaries (`sudo`, `pacman`, `snapper`, `timeshift`) to absolute paths, rejects non-allowlisted direct executables, and validates/resolves the target executable after `sudo` instead of allowing arbitrary second arguments. Added allowlist/argument-resolution tests in `src/cli.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### R3. Shell-quoting preview is incomplete and unsafe for copy-paste — **FIXED**
- **File:** `src/recovery.rs:708-718`
- **Problem:** `format_command` quotes arguments only when they contain a space or single quote. Shell metacharacters such as `$`, `;`, `&`, backticks, `"`, newlines, `(`, and `)` are left unquoted.
- **Impact:** A malicious/crafted cache or config path displayed in the rollback preview can inject commands if the user copies and pastes the printed command.
- **Fix:** Single-quote every argument and escape embedded single quotes, e.g. shell-words style; test with metacharacter-containing paths.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Added `recovery::shell_quote` and changed `recovery::format_command` to single-quote every argument while escaping embedded single quotes as `'\''`, so shell metacharacters (`$`, backticks, `;`, `&`, quotes, newlines) cannot be interpreted when previews are copied and pasted. Added metacharacter/newline/empty-argument coverage in `tests/recovery_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### R4. `vercmp_fallback` is only an approximation of ALPM version ordering — **FIXED**
- **File:** `src/sys.rs:559-610`
- **Problem:** The fallback tokenizes ASCII alphanumeric runs and compares numeric/alpha tokens, but does not implement all ALPM `vercmp` edge cases (leading zeros, separators, special characters, epoch/pkgrel edge cases). `RealPackageManager::vercmp` silently uses it when `vercmp` is absent or fails.
- **Impact:** Dependency safety checks may accept a version that real `pacman`/`libalpm` considers conflicting, or block a valid rollback.
- **Fix:** Treat fallback as best-effort and emit a prominent warning or `UnsafeBlocked` when safety-critical comparisons use the approximation; add differential tests against real `vercmp` fixtures.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Added `PackageManager::vercmp_with_source` returning `VersionOrdering { ordering, approximate }`; `RealPackageManager` marks any result from `vercmp_fallback` as approximate. `check_dep_conflict` propagates the approximation flag, `evaluate_rollback_plan` emits an `APPROXIMATE_VERCMP` warning and forces `SafetyStatus::UnsafeBlocked` whenever a safety-critical dependency comparison used the fallback. Improved fallback ALPM behavior for omitted `pkgrel` and prerelease suffixes, and added fixture cases captured from `/usr/bin/vercmp` plus an approximate-flag rollback test. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### R5. Deserialization failures silently become empty data — **FIXED**
- **File:** `src/db.rs:2160-2161`, `2221`
- **Problem:**
  ```rust
  failed_system_units: serde_json::from_str(&sys_json).unwrap_or_default(),
  failed_user_units: serde_json::from_str(&user_json).unwrap_or_default(),
  reasons: serde_json::from_str(&reasons_json).unwrap_or_default(),
  ```
- **Impact:** Corrupted JSON in SQLite silently erases failed-unit history or blame reasons, hiding regressions from future baseline diffs.
- **Fix:** Return a proper DB/data corruption error, or at least record/log a warning and avoid using empty data as a baseline.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Replaced all three `serde_json::from_str(...).unwrap_or_default()` row decoders in `src/db.rs` (`failed_system_units_json`, `failed_user_units_json`, `reasons_json`) with `rusqlite::Error::FromSqlConversionFailure` mapping that names the corrupt column. `LedgerDb` callers now surface a structured `NadiError::Database` error instead of silently treating corrupt history as empty data. Added corruption tests in `tests/watchdog_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### R6. World-readable ledger may expose sensitive journal data — **FIXED**
- **File:** `src/db.rs:673-705`, `README.md` permissions/security model
- **Problem:** `/var/lib/nadi/ledger.db` is explicitly created `0644` and directory `0755`. The database stores raw normalized/sample journal messages (`noise_fingerprints.sample_message`, `boot_errors.raw_excerpt`), which may contain hostnames, paths, usernames, service identifiers, and command lines.
- **Impact:** Any local user can read diagnostic journal excerpts and package history. This is intentional for non-root read access, but privacy risk is not called out strongly.
- **Fix:** Consider `0600` default for the DB with a dedicated group/ACL, or sanitize/redact stored excerpts. Document that the ledger is world-readable.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** New ledger directories are created with `0700` and new ledger files with `0600` (pre-creating the file `0600` on Unix to avoid a permissive creation window); existing ledger files have world-accessible bits stripped while preserving group permissions so administrators can explicitly opt in to trusted group read access. Updated README permissions/security docs with the default owner-only model and opt-in read-only group instructions, and updated permission assertions in `tests/recorder_tests.rs` plus an existing-ledger hardening test in `tests/watchdog_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### R7. Snapshot fallback can emit a placeholder command as if usable — **FIXED**
- **File:** `src/recovery.rs:648-690`
- **Problem:** `build_snapshot_fallback` uses `prov.list_snapshots().ok().and_then(...)` and falls back to `<SNAPSHOT_ID>`; it still constructs `snapper undochange <SNAPSHOT_ID>..0`. Additionally, selecting `.pop()` assumes provider list ordering.
- **Impact:** User may copy an invalid command, or restore an unexpectedly chosen snapshot if provider ordering changes.
- **Fix:** Only emit a fallback command when a concrete snapshot ID is known; otherwise show guidance to list snapshots manually.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Added deterministic `select_provider_snapshot_id` (prefers the recorded pre-snapshot ID, otherwise selects via a total-order key: numeric IDs first by numeric value, non-numeric IDs by date then ID) and changed `build_snapshot_fallback` to return `Result` so snapshot listing failures propagate instead of being reported as an unknown ID. The fallback leaves `command` empty when no concrete snapshot ID is recorded, with guidance to run `nadi snapshots` / manual restore; CLI and TUI previews only print restore commands when non-empty. Added tests for missing-ID guidance, listing-failure propagation, mixed numeric/non-numeric IDs, and order-independent snapshot selection in `tests/recovery_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### R8. TUI `e` key blocks the UI on network I/O — **FIXED**
- **File:** `src/tui/mod.rs:191-210`
- **Problem:** Pressing `e` synchronously constructs and calls the LLM client inside the event loop. The HTTP timeout can be up to 15 seconds (plus 3s connect), freezing the TUI with no progress indication.
- **Impact:** Apparent hang in a raw TTY during recovery; repeated key presses can stack delays.
- **Fix:** Do not perform blocking HTTP in the TUI event loop; show a message directing to `nadi blame --explain`, or use a non-blocking/background request with cancellation.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Removed the synchronous LLM client construction/HTTP call from the `e` key handler in `src/tui/mod.rs`; the key now only sets an offline notice directing users to `nadi blame --explain`. Updated the footer, README keybinding docs, and added a TUI key-handler regression test in `tests/recovery_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, `cargo test --no-default-features`, and `cargo clippy --all-targets -- -D warnings`.

### R9. `set_noise_muted` misuses `InvalidTimestamp` and SQL `LIKE` wildcards — **FIXED**
- **File:** `src/db.rs:1511-1548`
- **Problems:**
  - Ambiguous prefixes return `NadiError::InvalidTimestamp` with `"ambiguous fingerprint prefix"`, which is misleading and breaks error classification.
  - `LIKE ?1` treats `%` and `_` in the user-provided prefix as wildcards.
- **Impact:** Incorrect error reporting; a crafted prefix can match unintended fingerprints or trigger ambiguity errors unexpectedly.
- **Fix:** Add an `AmbiguousFingerprint` error variant, validate input as hex, and use `GLOB` or escape `LIKE` wildcards.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Added `NadiError::AmbiguousFingerprint` and `NadiError::InvalidFingerprint` in `src/error.rs`. `LedgerDb::set_noise_muted` now rejects empty, over-64-character, or non-hex prefixes with `InvalidFingerprint`, lowercases valid hex, and matches with `GLOB` against `normalized*` (wildcard characters are impossible after hex validation); ambiguity returns `AmbiguousFingerprint`. Added tests for wildcard rejection, hex validation, ambiguity classification, and case-insensitive unique prefix resolution in `tests/watchdog_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### R10. TUI key `y` does not apply pending actions — **FIXED**
- **File:** `src/tui/mod.rs:145-160`, `src/tui/mod.rs:115-137`
- **Problem:** Confirmation modal accepts `y`, but only sets a notice "Confirmed preview only...". This is safer than executing mutations, but conflicts with the modal's `[y/N]` visual affordance and README recovery guidance; `ConfirmAction::Rollback` is never constructed.
- **Impact:** Misleading UX; user may believe a pin/rollback was applied.
- **Fix:** Either make `y` explicitly unavailable in the TUI modal (e.g., "Press Esc to close; execute via CLI"), or implement a clearly scoped apply flow. Remove dead modal branch.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Removed the unused `ConfirmAction` enum and preview modal entirely (both rollback and pin variants were unreachable because the TUI always opens the ledger read-only). Pressing `p` now renders the dry-run IgnorePkg diff and sets a notice instructing users to run `sudo nadi pin <pkg> --apply` from the CLI; pressing `y`/`Y` explicitly reports that the TUI is preview-only and applies nothing. Updated README TUI safety notes and production `p`/`y` key-handler tests in `tests/recovery_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

### R11. `check_dep_conflict` and `parse_dep_spec` edge cases — **FIXED**
- **File:** `src/recovery.rs:78-104`, `619-645`
- **Problem:** `parse_dep_spec` detects sonames by `name.contains(".so")`, which can misclassify unusual package names; `check_dep_conflict` handles `Eq/Ge/Gt/Le/Lt/Any` but has no explicit test for all operators and multi-constraint strings. The closure checks dependencies only through exact versions/`providers`, and `provides` comparisons use `strip_dep_name` without validating versioned provides.
- **Impact:** Missed or false dependency conflicts for unusual package metadata.
- **Fix:** Tighten soname detection to versioned `.so` patterns (`name.ends_with(".so")` or `.so.N`), add fixture tests for all operators, versioned provides/replaces, and Arch epoch/version formats.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Replaced `name.contains(".so")` with `is_soname_name`, accepting only `.so` or `.so.<numeric segments>` names with a non-empty library base. `parse_dep_spec` now locates the first comparison operator and trims the version at whitespace or the next operator, handling `=`, `>=`, `<=`, `>`, `<`, bare names, epochs, and multi-constraint strings without misclassifying unrelated names. `build_providers_map` now retains provider entries with their recorded provide versions, including soname aliases so soname dependencies still emit `SONAME_CHECK_RECOMMENDED` warnings before any version comparison, skips empty/self aliases, and `correlator.rs`/`sys.rs` now use `parse_dep_spec` instead of `strip_dep_name`. Versioned alias provides fail closed into an unresolved conflict because the downgraded archive's provide version is not available in local metadata; unversioned alias dependencies remain unaffected, and own-name dependencies still compare against the target version. Added parser/operator/versioned-provides/fail-closed/unversioned-dependency/desc-fixture tests in `tests/recovery_tests.rs`. Verified with `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings`.

---

## 3. Dead Code and Unused Surface

### D1. `ConfirmAction::Rollback` is never constructed — **FIXED**
- **Files:** `src/tui/state.rs:37-41`, `src/tui/mod.rs:123-125`
- **Finding:** Only `ConfirmAction::Pin` is created (`src/tui/mod.rs:314`). The `Rollback` variant and its modal text are dead branches.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Removed the entire unused confirmation-modal surface (`ConfirmAction`, `confirm_modal`, `render_confirm_modal`) as part of R10; the TUI is now consistently preview-only with CLI apply guidance and tests covering the real `p`/`y` key path.

### D2. `AppState.db_path` is stored but never read — **FIXED**
- **File:** `src/tui/state.rs:45-46`, construction at `71-85`
- **Finding:** Search shows no read-site for `state.db_path`; it is dead state.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Removed the unused `db_path` field from `AppState` and its constructor parameter, updating `run_tui` and the TUI render tests.

### D3. Unused `classify_health_status` parameter — **FIXED**
- **File:** `src/watchdog.rs:205-212`
- **Finding:** `_total_failed_units` is deliberately prefixed underscore and ignored. Either remove it or use it in the health rule.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Removed the ignored `_total_failed_units` parameter from `classify_health_status` and its `evaluate_boot` call site; the health rule now exposes only the inputs it actually uses.

### D4. Public helpers with no production call site — **FIXED**
- **Files/items:**
  - `src/config.rs:29-44`: `Config::with_db_path`, `with_pacman_log`, `with_cache_dirs` (appear unused outside definitions).
  - `src/recovery.rs:40-48`: `SafetyStatus::to_rollback_status` (no production caller found).
  - `src/llm.rs:210-220`: `parse_chat_completion_response` is used by tests, while production `HttpLlmClient::explain` duplicates the logic inline instead of calling it.
  - `src/db.rs:1605-1626`: `get_blame_results` appears used only by tests; production blame writes/reads via other paths.
  - `src/traits.rs:101-135`: Several trait methods are annotated `#[allow(dead_code)]`, hiding unused interface requirements (`root_fstype`, `reverse_deps`, etc.).
- **Impact:** API surface confusion, misleading documentation, unnecessary maintenance. `#[allow(dead_code)]` suppresses useful compiler warnings.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Removed the unused `Config` struct/builders (keeping default path constants), removed `SafetyStatus::to_rollback_status`, and wired `HttpLlmClient::explain` through the shared `parse_chat_completion_response` parser. Removed the test-only `LedgerDb::get_blame_results` API along with its `BlameResultRecord` row type/decoder, now-unused `Confidence::parse`, and vestigial `RollbackStatus` enum, `NewBlameResult.rollback_status` field, and rollback status column; R5 snapshot corrupt-JSON coverage remains in `tests/watchdog_tests.rs`. Removed all trait-level `#[allow(dead_code)]` attributes and the unused `SystemProbe::root_fstype`, `PackageManager::reverse_deps`, `compute_reverse_deps`, and `strip_dep_name` helpers from implementations and test mocks, updating the local-DB fixture test to assert parsed package metadata.

### D5. Ignored packaging build artifacts are bloating the workspace — **FIXED**
- **Paths:** `packaging/src/` (~1.5 GB), `packaging/pkg/` (~5 MB), `packaging/nadi-0.1.0.tar.gz`, `packaging/nadi-0.1.0-1-x86_64.pkg.tar.zst`
- **Finding:** These are ignored by `.gitignore`, but are present in the working tree and contain an entire duplicated copy of the source and target build tree. They are not tracked, so not part of Git history, but can confuse searches/scans and consume space.
- **Fix:** Add cleanup instructions/scripts; avoid scanning ignored artifact trees; keep only tracked packaging templates in repo.
- **Status:** **FIXED** (2026-12-24).
- **Fix applied:** Added executable `packaging/clean.sh` to remove ignored `src/`, `pkg/`, source archives, and package archives while preserving tracked templates; documented it under README source-build instructions and validated it in the packaging CI script check. Cleaned the existing ignored packaging artifacts (including the ~3.1 GB `packaging/src` tree) from the workspace so only tracked packaging templates remain.

---

## 4. Duplicate Code and Maintenance Risks

1. **Response parsing duplicated — FIXED**
   - `src/llm.rs:210-220` (`parse_chat_completion_response`) and `src/llm.rs:270-282` (`HttpLlmClient::explain`) both parse `choices[0].message.content` and validate non-empty content. They can drift; make HTTP client call the pure parser.
   - **Status:** **FIXED** (2026-12-24).
   - **Fix applied:** `HttpLlmClient::explain` now calls the shared `parse_chat_completion_response` parser from D4, leaving one implementation for both production HTTP responses and the pure parser tests in `tests/llm_tests.rs`.
2. **Sanitizer duplicated — FIXED**
   - `replace_xauth_tokens` exists in both `src/llm.rs:331-355` and `src/watchdog.rs` (normalization pipeline). Similar `truncate_chars` logic exists in `src/llm.rs:374-380` and `src/watchdog.rs`.
   - Consolidate into a shared text-normalization module so LLM privacy and journal fingerprinting stay consistent.
   - **Status:** **FIXED** (2026-12-24).
   - **Fix applied:** Added `src/text.rs` with shared `replace_xauth_tokens`, `replace_home_paths`, `truncate_chars`, and `truncate_bytes` helpers (with Unicode boundary tests). `src/llm.rs` and `src/watchdog.rs` now import these helpers and keep their duplicate local implementations removed.
3. **EVR splitting duplicated — FIXED**
   - `split_evr` appears in `src/recorder.rs:690-700` and `src/sys.rs:574-582`. Centralize version parsing/splitting, and eventually reuse the same implementation for `classify_bump` and `vercmp_fallback`.
   - **Status:** **FIXED** (2026-12-24).
   - **Fix applied:** Added `src/version.rs` with shared `Evr`/`split_evr`/`pkgrel_or_zero` (preserving `Option` pkgrel for ALPM comparison semantics and implicit `"0"` pkgrel for bump classification). Both `recorder::classify_bump` and `sys::vercmp_fallback` now use it, with epoch/hyphen/missing-pkgrel unit tests.
4. **Error swallowing pattern repeated — FIXED**
   - `.unwrap_or_default()` / `.ok()` appears in `recovery.rs`, `correlator.rs`, `watchdog.rs`, `recorder.rs`, `sys.rs`, and `db.rs`. Standardize on explicit "data unavailable" states rather than empty defaults, especially for safety-critical paths.
   - **Status:** **FIXED** (2026-12-24).
   - **Fix applied:** Replaced operational error swallowing with propagation or explicit unavailable states: `watchdog` now propagates `query_owner` and avoids `unwrap_or_default` baseline defaults; `recorder` propagates pending target-hint JSON corruption and only treats a missing log file (`NotFound`) as no pending command; `sys` removed the lossy public `parse_journal_jsonl`/`parse_failed_units_json` wrappers and rejects malformed `PRIORITY`/`__REALTIME_TIMESTAMP` fields while keeping clearly optional display metadata empty; `recovery` makes `parse_snapper_json` and `parse_timeshift_list` return errors on malformed output and propagates them through the real snapshot providers; remaining `.ok()` uses are explicitly optional timestamp parses, not dropped operational errors. Updated integration tests to use the fallible `try_parse_*` parsers and added malformed parser cases.
5. **Sibling exact-pin expansion code duplicated — FIXED**
   - `src/recovery.rs:378-417` and `src/recovery.rs:437-462` both build co-downgrade targets with nearly identical `sibling_old_versions` logic. Extract a helper to avoid divergent `unwrap_or_default()` behavior and reason strings.
   - **Status:** **FIXED** (2026-12-24).
   - **Fix applied:** Extracted `sibling_co_downgrade_target` in `src/recovery.rs` to construct sibling co-downgrade targets in one place and return `None` when the prior version is unavailable instead of defaulting to an empty target version. Both dependency-closure expansion branches now use the helper.
6. **Snapshot fallback command construction duplicated — FIXED**
   - `src/recovery.rs:648-690` and provider implementations `src/recovery.rs:1010-1026`, `1057-1068` build similar `sudo snapper/timeshift` command vectors in different places.
   - **Status:** **FIXED** (2026-12-24).
   - **Fix applied:** Added shared `snapper_rollback_command` and `timeshift_rollback_command` builders in `src/recovery.rs`; `build_snapshot_fallback`, `RealSnapperProvider::rollback_command`, and `RealTimeshiftProvider::rollback_command` now all delegate to them.
7. **Test fixture duplication — FIXED**
   - Tests define mock `SystemProbe`, `PackageManager`, `SnapshotProvider`, and `LlmClient` implementations repeatedly across test files. Shared mock helpers would reduce duplication and make new negative-path tests easier.
   - **Status:** **FIXED** (2026-12-24).
   - **Fix applied:** Added `tests/common/mod.rs` with shared `StubPackageManager`, `StubSystemProbe`, `StubSnapshotProvider`, `StubLlmClient`, and fixture readers. Migrated `tests/watchdog_tests.rs`, `tests/correlator_tests.rs`, `tests/recovery_tests.rs`, and `tests/llm_tests.rs` to the shared mocks, removing repeated trait implementations while preserving negative-path coverage.

---

## 5. Bad Practices and Documentation/Hallucinated Claims

### B1. Cargo manifest warning
- **File:** `Cargo.toml:7-8`
- **Problem:** `homepage` is identical to `repository`, producing the `cargo::redundant_homepage` warning on every build. Remove `homepage`.

### B2. Stale PKGBUILD comment
- **File:** `packaging/PKGBUILD:23`
- **Problem:** Comment says:
  > `# Replace 'SKIP' with the real checksum by running updpkgsums after tagging v0.1.0.`
  But `sha256sums` already contains a real checksum (`971d...`). This is stale/hallucinated build guidance.
- **Fix:** Remove or update the comment.

### B3. Systemd unit `Documentation` URL mismatch
- **File:** `packaging/systemd/nadi-watchdog.service:3`
- **Problem:** `Documentation=https://github.com/nadi-linux/nadi` does not match the repository URL used in `Cargo.toml`, `README.md`, `PKGBUILD`, and `.SRCINFO` (`https://github.com/Ronak-jain-afk/nadi`). This appears to be a hallucinated or stale URL.
- **Fix:** Correct the URL or remove the line if no documentation site exists.

### B4. Missing runtime dependency declaration for generated commands
- **Files:** `packaging/PKGBUILD:13-21`, `src/recovery.rs` command builders
- **Problem:** Generated rollback/removal/snapshot preview commands use `sudo`, and `RealPackageManager::vercmp` prefers external `vercmp` (from `pacman-contrib`), but `PKGBUILD` does not depend on or optionally depend on `sudo` or `pacman-contrib`.
- **Impact:** On minimal systems, `--apply` executes `sudo` and may fail if `sudo` is absent; version comparison silently falls back to approximate semantics.
- **Fix:** Add appropriate `depends`/`optdepends` entries or avoid shelling out to `sudo` (run privilege elevation outside Nadi, e.g., execute `pacman` directly and document `sudo nadi ... --apply`).

### B5. `--force-unsafe` is underdocumented in README
- **Files:** `src/cli.rs:146-151`, `README.md:259-263`
- **Finding:** CLI exposes `--force-unsafe`, but README recovery instructions only say `[BLOCKED]` should use snapshots and do not document the override or its risk. This is not a code hallucination, but an incomplete safety doc.
- **Fix:** Either document `--force-unsafe` as explicitly dangerous or remove it.

### B6. README TUI key table omits modal confirmation behavior
- **File:** `README.md:212-235`
- **Finding:** README lists `m` as "Mute notice", which matches current behavior, but the modal UI says `[y/N]` and `p` opens a confirmation modal. `y` only displays "Confirmed preview only" and applies nothing. This is confusing/partially misleading documentation and UI copy.
- **Fix:** Align modal text with read-only TUI behavior; clearly state no action is applied from TUI.

### B7. `--apply --json` behavior contradicts documented dry-run/apply contract
- **File:** `README.md:206-209`, `src/cli.rs` handlers
- **Problem:** Docs describe `--apply` as executing after confirmation, with no caveat that `--json` disables execution. The implementation returns early on `--json`.
- **Fix:** Update docs or change implementation (prefer implementation fix H1).

### B8. Test coverage gaps
Existing tests are strong for parser/scoring happy paths and mock isolation, but the following important paths are untested:
- CLI `handle_rollback`, `handle_pin`, `handle_unpin` including `--apply`/`--json` combinations and error exits.
- TUI key handling (`handle_key`) and confirmation modal outcomes.
- `apply_pacman_conf_edit` failure cases, symlink behavior, permission preservation, backup overwrite.
- Multiple transactions in one log and log-rotation attribution.
- Non-ASCII boot IDs/fingerprints/package strings (H8/H9).
- `sys` command failure/non-zero exit behavior and permission-denied diagnostics.
- `vercmp_fallback` differential coverage against real `vercmp`.
- Packaging installation/layout checks (hooks, systemd unit paths, script permissions).

### B9. `NadiError::from_sqlite` incomplete permission mapping
- **File:** `src/error.rs:53-73`
- **Problem:** Only `ReadOnly` and `CannotOpen` with a readonly file bit map to `PermissionDenied`. Directory permission errors, immutable files, or SQLite busy/locked errors become generic `Database` errors. Some callers therefore may not present the documented sudo guidance.
- **Fix:** Broaden permission mapping to OS error kinds/permission codes where possible, and add error classification tests for `0444` file, non-writable directory, and read-only connection.

### B10. `read_local_db` and cache scanning silently ignore unreadable entries
- **File:** `src/sys.rs:383-405`, `src/sys.rs:258-278` (`scan_cache`)
- **Problem:** Unreadable `desc` files and cache directories are skipped silently. This can produce partial dependency/cache metadata without warning.
- **Impact:** Same fail-open risk as H3; user may not know their local DB or cache is partially unreadable.
- **Fix:** Count/report skipped entries; fail closed for rollback safety when metadata read errors occur.

### B11. `parse_local_desc` is hand-rolled and returns `None` silently
- **File:** `src/sys.rs:407-438`
- **Problem:** Missing `%NAME%` or `%VERSION%` yields `None`; malformed/partial desc files are silently skipped. Only a subset of sections is parsed (`DEPENDS`, `PROVIDES`, `REPLACES`), ignoring `OPTDEPENDS`, `CONFLICTS`, and version constraints in provides/replaces.
- **Impact:** Incomplete dependency safety analysis for packages with `CONFLICTS`, `PROVIDES` versions, or malformed metadata.
- **Fix:** Parse more relevant fields, log skipped packages, and add tests for versioned provides/conflicts.

---

## 6. General Quality Observations

- **Good:** `rusqlite` is bundled; tests use `tempfile` and mocks; log parsing and scoring are largely pure functions; error types are structured; CLI/TUI degrade cleanly when optional tools are missing; formatting and clippy are clean.
- **Architecture concern:** The `#[allow(dead_code)]` annotations on trait definitions mask interface drift. Prefer splitting traits into minimal production traits and test-only extensions, or remove unused methods.
- **Robustness concern:** Many system probe methods return `Result` but translate essentially every failure into "empty success". For a recovery tool whose core value is trustworthy diagnosis, it is safer to surface degraded probe status in reports (e.g., `ProbeStatus::Unavailable`) rather than silently pretending the system is clean.
- **Security concern:** Running mutating paths as root with string-generated commands/previews and predictable temp files deserves a dedicated threat model. The `Command` execution itself avoids a shell for `cmd`, which is good, but previews and `sudo`/PATH handling need hardening.

---

## Recommended Priority Order

1. Fix `--apply --json` early returns (H1) and `remove_command` apply path (H2).
2. Make rollback safety fail closed on metadata/cache/parse errors (H3, R5, B10).
3. Fix watchdog/journal fallback classification and live blame health logic (H4, H5).
4. Harden `apply_pacman_conf_edit` and `format_command` (H7, R3).
5. Fix UTF-8 slicing and LLM token budget bugs (H8, H9).
6. Stop swallowing diagnostic command failures; expose degraded probe status (R1).
7. Remove dead code and duplicated helpers; fix Cargo/PKGBUILD/systemd documentation issues (D1–D5, B1–B4).
8. Add negative-path, CLI apply-path, non-ASCII, rotation, and dependency edge-case tests (B8).
