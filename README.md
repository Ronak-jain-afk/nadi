# Nadi

[![CI](https://github.com/Ronak-jain-afk/nadi/actions/workflows/ci.yml/badge.svg)](https://github.com/Ronak-jain-afk/nadi/actions/workflows/ci.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

Nadi is a TTY-first diagnostic, correlation, and recovery tool for Arch-based rolling-release Linux distributions (Arch Linux, CachyOS, EndeavourOS).

It records `pacman` transactions through native `libalpm` hooks, captures post-boot health snapshots with a single `systemd` oneshot timer, deterministically blames culprit packages when services or boots regress, and guides safe atomic rollbacks. Nadi is built to run offline in a raw Linux virtual console (`Ctrl+Alt+F3`) with no display server and no background polling daemon.

## Features

- **Transaction Ledger:** Captures pre/post `pacman` deltas, package actions, cache paths, and Snapper snapshot IDs via non-blocking `libalpm` hooks (`sync-log` idempotently imports history).
- **Boot Health Watchdog:** Single delayed post-boot `systemd` oneshot timer comparing normalized `journalctl` and `systemctl` errors against warm DB or cold-start (`-b -1` / `-b -2`) baselines.
- **Deterministic Blame Engine:** Scores candidate packages using executable ownership, systemd unit fragments, kernel subsystem rules, and 1-hop dependency links while filtering kernel oops register and wrapped module dumps.
- **Safe Atomic Rollback:** Scans multi-arch package caches and `.sig` files, expands sibling exact-version pins into atomic `pacman -U` co-downgrades, blocks unsafe downgrades, and provides Snapper/Timeshift fallbacks.
- **Section-Aware `IgnorePkg` Pinning:** Edits only `[options]` in `pacman.conf`, preserves existing user pins, writes `.nadi.bak`, and applies changes atomically.
- **TTY-First TUI and Optional AI:** Three-tab `ratatui` interface compatible with `TERM=linux` (`80x24`), plus opt-in local OpenAI-compatible `--explain` summaries gated behind the `llm` feature.

## Table of Contents

- [Features](#features)
- [Design Principles](#design-principles)
- [Architecture Overview](#architecture-overview)
- [Requirements](#requirements)
- [Installation](#installation)
- [Post-Install Setup](#post-install-setup)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Interactive TUI](#interactive-tui)
- [Raw TTY Emergency Recovery](#raw-tty-emergency-recovery)
- [How Blame Scoring Works](#how-blame-scoring-works)
- [Safe Rollback and IgnorePkg Editing](#safe-rollback-and-ignorepkg-editing)
- [Optional Local LLM Integration](#optional-local-llm-integration)
- [Permissions and Security Model](#permissions-and-security-model)
- [Database Location and Retention](#database-location-and-retention)
- [Development and Testing](#development-and-testing)
- [Project Layout](#project-layout)
- [License](#license)

## Design Principles

- **TTY and Offline First:** Runs cleanly in a raw Linux virtual console (`TERM=linux`, minimum `80x24`) using standard 16 ANSI colors, ASCII text tags, and plain box-drawing borders. No Nerd Fonts, emoji, display server, or internet connection are required.
- **Deterministic Core:** Log parsing, noise fingerprinting, baseline comparison, blame scoring, dependency safety checks, and rollback command generation are 100% deterministic and rule-based. Optional local LLM explanations are strictly opt-in.
- **Dry-Run by Default:** Every mutating action (`pacman -U`, `IgnorePkg` updates, snapshot guidance) prints an exact command or unified diff first. Execution requires `--apply` plus explicit interactive `[y/N]` confirmation (defaulting to `N`).
- **No Partial-Upgrade Traps:** Package rollback plans inspect local database dependencies and reverse dependencies, automatically expand sibling exact-version pins into atomic co-downgrade sets, and block unsafe downgrades in favor of snapshot fallback.
- **Zero Background Polling:** Transaction capture runs only inside `libalpm` hooks, and boot health checks run once per boot via a delayed `systemd` timer.
- **Non-Blocking Hooks:** ALPM hooks intentionally omit `AbortOnFail` and `NetworkAccess`, and always exit `0`, so a Nadi error or read-only filesystem cannot block system updates.

## Architecture Overview

```text
pacman transaction
  |-- 01-nadi-pre.hook      -> nadi record pre   (captures log offset + targets)
  |-- 05-snap-pac-pre.hook  -> optional Snapper pre-snapshot ID
  |-- [ALPM install/upgrade/downgrade/reinstall/remove]
  |-- zz-snap-pac-post.hook -> optional Snapper post-snapshot ID
  +-- zzz-nadi-post.hook    -> nadi record post  (parses deltas + cache paths)
                                  |
                                  v
                     /var/lib/nadi/ledger.db (SQLite, DELETE journal mode)
                                  ^
                                  |
nadi-watchdog.timer (OnBootSec=45s)
  +-- nadi-watchdog.service -> nadi watchdog check --quiet
        |-- journalctl -b 0 / -1 / -2 -p err -o json
        |-- systemctl --failed --output=json (plus --user / journal fallback)
        +-- SHA-256 normalized noise baseline diff

User (raw TTY or terminal, root or non-root)
  +-- nadi / nadi status / nadi blame / nadi rollback / nadi pin / nadi snapshots
```

## Requirements

- Arch-based Linux distribution using `pacman` and `systemd`
- Rust stable toolchain (minimum `1.80`, 2021 edition) to build from source
- Optional runtime tools (gracefully handled when absent):
  - `snapper` or `timeshift` for Btrfs snapshot listing and fallback recovery
  - `vercmp` (from `pacman-contrib`) for version comparison (includes a pure-Rust fallback)
  - `llama-server` (`llama.cpp`) or `ollama` for optional `--explain` summaries

Note: SQLite is compiled in via `rusqlite` with the `bundled` feature, so Nadi does not depend on system `libsqlite3.so` surviving a broken library upgrade.

## Installation

### Prebuilt Package (GitHub Release)

Install the prebuilt Arch package directly with `pacman`:

```bash
sudo pacman -U https://github.com/Ronak-jain-afk/nadi/releases/download/v0.1.3/nadi-0.1.3-1-x86_64.pkg.tar.zst
```

### Build the Arch Package from Source

```bash
git clone https://github.com/Ronak-jain-afk/nadi.git
cd nadi/packaging
makepkg -si
```

`makepkg` leaves ignored source extraction, build output, and package archives under `packaging/`. Return to the repository root and remove them with:

```bash
cd ..
./packaging/clean.sh
```

Note: Publication to the AUR (`yay -S nadi` / `paru -S nadi`) is pending AUR new-account registration reopening. An AUR-ready template is included at [packaging/PKGBUILD](packaging/PKGBUILD) with [packaging/.SRCINFO](packaging/.SRCINFO) and [packaging/nadi.install](packaging/nadi.install).

### Manual Build with Cargo

Standard build (includes optional local LLM support via `ureq`):

```bash
cargo build --release
```

Minimal offline build without `ureq` or HTTP dependencies:

```bash
cargo build --release --no-default-features
```

Install the binary, hooks, systemd units, and license manually:

```bash
sudo install -Dm755 target/release/nadi /usr/bin/nadi
sudo install -Dm644 packaging/hooks/01-nadi-pre.hook /usr/share/libalpm/hooks/01-nadi-pre.hook
sudo install -Dm644 packaging/hooks/zzz-nadi-post.hook /usr/share/libalpm/hooks/zzz-nadi-post.hook
sudo install -Dm644 packaging/systemd/nadi-watchdog.service /usr/lib/systemd/system/nadi-watchdog.service
sudo install -Dm644 packaging/systemd/nadi-watchdog.timer /usr/lib/systemd/system/nadi-watchdog.timer
sudo install -Dm644 LICENSE /usr/share/licenses/nadi/LICENSE
```

## Post-Install Setup

1. Seed existing `pacman` history from `/var/log/pacman.log` into the ledger (safe to re-run; deduplication is idempotent):

   ```bash
   sudo nadi sync-log
   ```

2. Reload `systemd` and enable the post-boot watchdog timer:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now nadi-watchdog.timer
   ```

3. Optionally run an initial health snapshot immediately:

   ```bash
   sudo nadi watchdog check
   ```

## Quick Start

Check system status as an unprivileged user (opens the ledger read-only when granted access as described in [Permissions and Security Model](#permissions-and-security-model)):

```bash
nadi status
```

Inspect ranked suspects for the current or latest boot:

```bash
nadi blame
```

Launch the interactive TTY interface:

```bash
nadi
```

Preview rollback safety for a package or transaction (dry-run only):

```bash
nadi rollback --pkg pipewire
nadi rollback --tx 12
```

## CLI Reference

Global option:

- `--db <PATH>`: Path to the SQLite ledger database (default: `/var/lib/nadi/ledger.db`).

### Ledger and Hooks

| Command | Description |
| :--- | :--- |
| `nadi record pre [--log <PATH>]` | Called by `01-nadi-pre.hook` to record log offset and target hints. Always exits `0`. |
| `nadi record post [--log <PATH>] [--cache-dir <DIR>...]` | Called by `zzz-nadi-post.hook` to parse completed deltas and Snapper IDs. Handles log rotation/truncation and always exits `0`. |
| `nadi sync-log [--log <PATH>] [--cache-dir <DIR>...] [--json]` | Idempotently ingests historical transactions from `pacman.log` into the ledger. |
| `nadi history [--limit <N>] [--tx <ID>] [--json]` | Displays recorded transactions, package deltas, cache status, and Snapper snapshot pairs. |
| `nadi prune [--dry-run] [--json]` | Applies retention rules, aborts stale pending transactions, and vacuums when thresholds are met. |

### Diagnostics and Noise Control

| Command | Description |
| :--- | :--- |
| `nadi watchdog check [--quiet] [--json]` | Records a boot health snapshot and diffs normalized errors against the baseline. Probe failures are logged, skip snapshot persistence, and still exit `0` so `nadi-watchdog.service` never pollutes `systemctl --failed`. |
| `nadi status [--json]` | Prints concise boot health, latest transaction, active pins, and suspect count (read-only). |
| `nadi blame [--boot <ID>] [--all] [--explain] [--llm-url <URL>] [--llm-model <NAME>] [--json]` | Runs deterministic blame correlation. `--all` includes packages without direct signal matches or below the default score threshold. `--explain` requests an optional local LLM summary. |
| `nadi noise list [--muted] [--json]` | Lists normalized journal error fingerprints, occurrence counts, and baseline/mute flags. |
| `nadi noise mute <FP> [--reason <TEXT>]` | Mutes a fingerprint by full SHA-256 hex or unique prefix. Requires write access (`sudo`). |
| `nadi noise unmute <FP>` | Unmutes a previously muted fingerprint. Requires write access (`sudo`). |

### Recovery and Snapshots

| Command | Description |
| :--- | :--- |
| `nadi rollback [--tx <ID> \| --pkg <NAME>] [--apply] [--force-unsafe] [--json]` | Evaluates dependency safety and prints an atomic `pacman -U` plan or snapshot fallback. Dry-run by default. |
| `nadi pin <PKG> [--pacman-conf <PATH>] [--reason <TEXT>] [--apply] [--json]` | Previews or applies an `[options] IgnorePkg` addition in `pacman.conf`, preserving existing pins. Dry-run by default. |
| `nadi unpin <PKG> [--pacman-conf <PATH>] [--apply] [--json]` | Previews or removes a single package from `[options] IgnorePkg`, preserving all other pins. Dry-run by default. |
| `nadi snapshots [--json]` | Lists available Btrfs snapshots from `snapper` (with automatic `--no-dbus` fallback) or `timeshift`. |
| `nadi tui` | Launches the interactive TUI (also the default when running bare `nadi` on a TTY). |

## Interactive TUI

Running `nadi` on an interactive terminal opens a three-tab TUI built with `ratatui` and `crossterm`. If stdout/stdin is not a TTY (for example, piped output), bare `nadi` prints `nadi status` instead.

### Tabs

1. **`[1] History`:** Lists recorded transactions with timestamps, package counts, Snapper `#pre->#post` IDs, and status, paired with a package delta detail pane showing `[CACHED]` or `[MISSING]` status.
2. **`[2] Blame`:** Displays the boot health banner (`[OK]`, `[DEGRADED]`, `[REGRESSED]`), ranked suspects with confidence and top reason code, and actionable new errors (with kernel oops register dumps and wrapped module lists hidden and counted in the pane title).
3. **`[3] Rollback`:** Displays the safety badge (`[SAFE]`, `[CO-DOWNGRADE]`, `[CACHE-MISS]`, `[BLOCKED]`), atomic `pacman -U` preview, missing archive list, unresolved dependency conflicts, snapshot fallback command, and `[options] IgnorePkg` diff preview.

### Keybindings

| Key | Action |
| :--- | :--- |
| `1`, `2`, `3`, `Tab` | Switch between History, Blame, and Rollback tabs |
| `j` / `k` or `Up` / `Down` | Move selection up or down |
| `Enter` | Toggle focus between Suspects and Errors on Blame; preview rollback on History |
| `r` | Load a dry-run rollback preview for the selected suspect or transaction |
| `p` | Preview an `[options] IgnorePkg` pin diff for the selected package |
| `m` | Mute notice (shows permission notice when ledger is read-only) |
| `e` | Show CLI instructions for an optional local LLM explanation (`nadi blame --explain`); the TUI never performs blocking HTTP |
| `y` | Explicitly preview-only: reports that no changes were applied and directs to the CLI (`--apply`) |
| `q` | Quit and cleanly restore terminal state |

The TUI always opens the ledger strictly read-only and never executes mutating commands directly. There is no apply/confirmation modal: rollback and pin previews only direct you to run the explicit CLI command with `sudo`.

## Raw TTY Emergency Recovery

If a desktop session (KDE, Wayland, SDDM, Hyprland, etc.) fails to start after an update:

1. Switch to a virtual console with `Ctrl+Alt+F3` and log in.
2. Inspect system health and blame results (works without root or internet):

   ```bash
   nadi status
   nadi blame
   ```

   Or launch `nadi` to browse History, Blame, and Rollback interactively.
3. Generate a dry-run rollback plan:

   ```bash
   nadi rollback --pkg pipewire
   # or for an entire transaction:
   nadi rollback --tx 12
   ```

4. Check the safety badge:
   - `[SAFE]` or `[CO-DOWNGRADE]`: All required archives are present in cache and dependency constraints are satisfied. Re-run with `sudo` and `--apply`, review the exact command, and confirm `[y/N]`:

     ```bash
     sudo nadi rollback --tx 12 --apply
     ```

   - `[CACHE-MISS]` or `[BLOCKED]`: One or more required archives are missing or an external installed package conflicts with downgrading. Do not force a partial downgrade; use the displayed `snapper` or `timeshift` fallback command instead.
5. Optionally pin the culprit package until an upstream fix arrives:

   ```bash
   nadi pin pipewire               # preview diff
   sudo nadi pin pipewire --apply  # backup pacman.conf.nadi.bak + atomic write
   ```

   Remember to unpin after updating past the regression:

   ```bash
   sudo nadi unpin pipewire --apply
   ```

6. If you restored a Btrfs root snapshot that rolled back `/var/lib/nadi/ledger.db`, run `sudo nadi sync-log` after rebooting to resynchronize the ledger from `pacman.log`.

## How Blame Scoring Works

### Noise Normalization and Baselines

Before hashing, journal messages are normalized deterministically:

- Source scope is classified as `kernel`, `user_unit`, `system_unit`, or `syslog`.
- Volatile tokens are replaced: leading bracketed PID/timestamp prefixes, hex addresses (`<HEX>`), UUIDs (`<UUID>`), `/dev/i2c-<N>`, `tty<N>`, `session-<N>`, `xauth_<TOK>`, and `pid=<N>` / `tid=<N>`.
- Each normalized record is hashed with SHA-256 over `{scope}|{unit_or_ident}|{normalized_message}`.
- **Warm baseline (`db_history`):** Fingerprints seen in at least 2 prior healthy/degraded boots or explicitly muted by the user are treated as known noise.
- **Cold-start fallback (`journal_prev_boots`):** On fresh installs with fewer than 2 recorded boots (including live in-memory `nadi blame` runs before `watchdog check` has executed), Nadi compares `journalctl -b -1` and `-b -2` and treats fingerprints present in both boots as provisional noise.
- **Display filtering:** Kernel `Modules linked in:` lines, their wrapped continuation lines (up to `CPU:`, `Call Trace:`, or `end trace`), register dumps (`Code:`, `RSP:`, `RAX:`, `RDX:`, `RBP:`, `R10:`, `R13:`, `FS:`, `CR2:`, etc.), and raw `? symbol+0x...` stack frames are excluded from subsystem matching and hidden from the `New Errors` display list while remaining stored in SQLite for forensics.

### Ownership Resolution and Point Rules

Signals are mapped to packages modified in the lookback window (between the last healthy boot and current boot, capped at 5 transactions / 7 days) using:

1. Direct executable ownership (`pacman -Qoq <_EXE>`)
2. Systemd unit fragment ownership (`systemctl show -p FragmentPath` + `pacman -Qoq`)
3. Deterministic kernel/subsystem keyword mapping (`NVRM:`, `amdgpu`, `i915`, `snd_`, `pipewire`, `kwin`, `bluez`, `iwlwifi`, `btrfs`, etc.)
4. 1-hop dependency expansion using `/var/lib/pacman/local/*/desc`

| Rule Code | Points | Condition |
| :--- | :---: | :--- |
| `FAILED_UNIT_OWNER` | `+50` | Package owns a failed system or user systemd unit |
| `DIRECT_EXE_OWNER` | `+45` | Package owns `_EXE` of a new error (`+10` per additional distinct exe, cap `+20`) |
| `KERNEL_SUBSYSTEM_MATCH` | `+30` | Package matches a subsystem keyword in a new kernel/error line |
| `DEPENDENCY_LINK` | `+25` | Direct dependency of an implicated package changed in the same transaction |
| `SEVERITY_CRIT` | `+20` | Implicated error has priority `<= 2` (`emerg`, `alert`, `crit`) |
| `ACTION_REMOVED` | `+15` | Package was removed in the lookback window |
| `TX_MOST_RECENT` | `+15` / `+10` / `+5` | Modified in the 1st / 2nd / 3rd most recent transaction |
| `BUMP_EPOCH_OR_MAJOR` | `+12` | Epoch or major version bump |
| `CRITICAL_CLASS` | `+10` | Kernel, GPU, compositor, audio, or init package class |
| `SEVERITY_ERR` | `+8` | Implicated error has priority `3` (`err`) |
| `BUMP_MINOR` | `+6` | Minor version bump |
| `BUMP_PATCH_OR_PKGREL` | `+2` | Patch or pkgrel-only rebuild |
| `RECURRING_SIGNAL_CAP` | `min(+15, 3 * extra)` | Additional distinct new error fingerprints for the same package |

Confidence bands: **High** (`>= 75`), **Medium** (`40..=74`), **Low** (`15..=39`).

By default, `nadi blame` excludes candidates scoring below `15` and candidates with zero signal matches (none of `DIRECT_EXE_OWNER`, `FAILED_UNIT_OWNER`, `KERNEL_SUBSYSTEM_MATCH`, or `DEPENDENCY_LINK`). Pass `--all` to view all changed packages in the window. Tie-breaking is deterministic: `(score DESC, tx_completed_at DESC, critical_class DESC, package_name ASC)`.

## Safe Rollback and IgnorePkg Editing

### Cache Scanning and Co-Downgrade Closure

- Reads `CacheDir` and `Architecture` from `/etc/pacman.conf` `[options]`.
- Parses archive filenames right-to-left to preserve epochs (`1:1.6.11-1`), hyphens (`alsa-card-profiles`), and multi-arch suffixes (`x86_64_v3`, `x86_64`, `any`).
- Checks companion `.sig` files and emits warnings when signatures are absent.
- Evaluates exact (`=`), minimum (`>=`), upper-bound (`<=`, `<`, `>`), and soname (`.so`) constraints across installed packages in `/var/lib/pacman/local/*/desc`, including versioned `provides` metadata.
- Versioned virtual-provide dependencies on a rollback target are checked conservatively: because the old archive's provide version is not available from local metadata, the rollback is blocked for manual verification instead of assuming the installed provide version still applies.
- Expands exact sibling pins from the same transaction into a single atomic `sudo pacman -U <archives...>` invocation.

### Section-Aware `IgnorePkg` Editing

When running `nadi pin` or `nadi unpin`:

- Parses only the `[options]` section of `pacman.conf` (stops at the next `[section]` header and never appends at EOF under a repo section).
- Refuses to edit if no `[options]` section exists.
- Merges and deduplicates multiple active `IgnorePkg = ...` lines while preserving existing user-defined pins.
- On `--apply` and `[y/N]` confirmation, preserves the original file mode, creates a backup at `<file>.nadi.bak` (rotating to timestamped `<file>.nadi.bak.<epoch>.<n>` names if a backup already exists), writes an exclusive `O_NOFOLLOW` temporary file in the same directory, `fsync`s the file and parent directory, and atomically renames it into place.

### Snapshot Providers

- **Snapper:** Detected when `/usr/bin/snapper` exists and `/etc/snapper/configs/root` is present. Runs `/usr/bin/snapper --jsonout --iso` in a sanitized environment and automatically retries with `--no-dbus` in raw TTY or chroot environments. Correlates transaction `pre_snapshot_id` values directly.
- **Timeshift:** Detected when `/usr/bin/timeshift` exists and `/etc/timeshift/timeshift.json` is configured for Btrfs mode.
- Providers are invoked by absolute path rather than via `PATH`. Snapshot fallback commands are emitted only for a concrete recorded or deterministically selected snapshot ID; listing failures are surfaced instead of being treated as an unknown ID.
- If neither tool is installed or configured, Nadi reports that no snapshot provider was detected and exits cleanly.

## Optional Local LLM Integration

Nadi works fully without any LLM. To request a concise plain-text explanation from a local OpenAI-compatible server:

```bash
# Default: llama-server at http://localhost:8080/v1/chat/completions
nadi blame --explain

# Ollama example:
nadi blame --explain \
  --llm-url http://localhost:11434/v1/chat/completions \
  --llm-model qwen2.5:3b
```

Configuration overrides:

- `--llm-url` or `NADI_LLM_URL` (default: `http://localhost:8080/v1/chat/completions`)
- `--llm-model` or `NADI_LLM_MODEL` (default: `local`)

Safety and privacy controls:

- Sanitizes `_HOSTNAME=...`, `_MACHINE_ID=...`, `xauth_*`, and `/home/<user>` paths before sending.
- Enforces a strict ceiling below `1,500` total tokens (`<= 1,100` context, `256` max completion tokens), dropping lowest-ranked errors and suspects if needed.
- Uses a 15s global timeout and 3s connect timeout. If the endpoint is unreachable (or Nadi was compiled with `--no-default-features`), it prints an `[info]` notice, shows the deterministic analysis, and exits `0`.

## Permissions and Security Model

- **Directory and DB permissions (owner-only by default):** Nadi creates new ledger directories as `0700` and `/var/lib/nadi/ledger.db` as `0600`, and strips world-accessible permission bits from an existing ledger file. The ledger stores raw journal excerpts and diagnostic messages that may include hostnames, usernames, paths, or command lines, so it is not world-readable by default.
- **Non-root read access is opt-in:** To let a trusted local user or group inspect the ledger read-only, grant explicit group access, for example:
  ```bash
  sudo chgrp -R nadi /var/lib/nadi
  sudo chmod 0750 /var/lib/nadi
  sudo chmod 0640 /var/lib/nadi/ledger.db
  sudo usermod -aG nadi "$USER"
  ```
  Nadi preserves group permission bits and only clears world-accessible bits on subsequent writes. Only grant this access if you accept exposing stored journal excerpts to that group.
- **SQLite `DELETE` journal mode:** Used instead of `WAL` so permitted read-only users can open the ledger without needing write access to create `-wal` or `-shm` files.
- **Explicit write probe:** Mutating commands probe write permissions up front and report `Permission denied: <path> is not writable by this user; re-run with sudo.` instead of raw SQLite errors.
- **Hardened systemd unit:** `nadi-watchdog.service` enables `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectHome=read-only`, `ProtectSystem=strict`, and `ReadWritePaths=/var/lib/nadi`.

## Database Location and Retention

Default path: `/var/lib/nadi/ledger.db`.

Running `nadi prune` (or `nadi prune --dry-run`) applies these defaults:

- Pending transactions older than 6 hours are transitioned to `aborted`.
- Retains the most recent 100 completed transactions or everything from the last 180 days (whichever keeps more), plus transactions referenced by active pins or the last 5 regressed boots.
- Retains the most recent 50 boot snapshots plus any `regressed` boot within the last 90 days.
- Removes unreferenced one-off noise fingerprints and caps stored fingerprints at 2,000 rows (LRU eviction).
- Runs `VACUUM` only when freelist ratio exceeds 25% and DB size exceeds 4 MB.

## Development and Testing

All unit and integration tests mock system tools behind traits (`SystemProbe`, `PackageManager`, `SnapshotProvider`, `LlmClient`) and run against deterministic fixtures in `tests/fixtures/` without touching host paths or running mutating `pacman` commands.

Quality gates:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --no-default-features
bash -n packaging/PKGBUILD
bash -n packaging/clean.sh
```

Smoke-test the CLI against a temporary database:

```bash
nadi --db /tmp/nadi-test.db sync-log --log tests/fixtures/pacman/pacman.log
nadi --db /tmp/nadi-test.db history
nadi --db /tmp/nadi-test.db status
nadi --db /tmp/nadi-test.db blame --explain --llm-url http://127.0.0.1:1/v1/chat/completions
```

## Project Layout

```text
.
|-- Cargo.toml
|-- Cargo.lock
|-- README.md
|-- src/
|   |-- main.rs            # Binary entry point
|   |-- lib.rs             # Module exports
|   |-- cli.rs             # clap CLI definitions and command handlers
|   |-- config.rs          # Default paths and runtime configuration
|   |-- error.rs           # Structured NadiError types
|   |-- traits.rs          # SystemProbe, PackageManager, SnapshotProvider, LlmClient
|   |-- db.rs              # SQLite schema v1, migrations, queries, retention pruning
|   |-- recorder.rs        # ALPM hook ingestion and pacman.log parser
|   |-- sys.rs             # Read-only journalctl, systemctl, pacman, local DB readers
|   |-- watchdog.rs        # Boot snapshot recording and noise fingerprinting
|   |-- correlator.rs      # Deterministic blame scoring and oops/dump filtering
|   |-- recovery.rs        # Cache scanner, co-downgrade closure, IgnorePkg, snapshots
|   |-- llm.rs             # Optional local OpenAI-compatible explainer
|   +-- tui/               # ratatui views (mod, state, history, blame, rollback)
|-- packaging/
|   |-- PKGBUILD           # AUR packaging template
|   |-- nadi.install       # Post-install reminders
|   |-- hooks/             # 01-nadi-pre.hook and zzz-nadi-post.hook
|   +-- systemd/           # nadi-watchdog.service and nadi-watchdog.timer
+-- tests/
    |-- recorder_tests.rs
    |-- watchdog_tests.rs
    |-- correlator_tests.rs
    |-- recovery_tests.rs
    |-- llm_tests.rs
    +-- fixtures/          # Mock logs, pacman.conf, local_db, cache, journal, snapshots
```

## License

This project is licensed under the MIT + NO CLAUDE License (`MITNC-1.0`, SPDX: `LicenseRef-MITNC-1.0`). See [LICENSE](LICENSE) for the full text.

Note: `MITNC-1.0` is a source-available license derived from MIT that grants permissive rights to everyone except Anthropic, PBC and its affiliates, personnel acting on its behalf, crawlers, training/evaluation pipelines, products, and internal research models. It is not an OSI-approved open-source license.
