pub mod blame;
pub mod history;
pub mod rollback;
pub mod state;

use std::fs;
use std::path::Path;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use jiff::Timestamp;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Tabs, Wrap};
use ratatui::Frame;

use crate::config::DEFAULT_PACMAN_CONF;
use crate::correlator;
use crate::db::LedgerDb;
use crate::error::Result;
use crate::recovery;
use crate::sys::{RealPackageManager, RealSystemProbe};
use crate::tui::state::{AppState, Tab};

/// Launch the interactive TTY-first TUI using `ratatui::run(...)` so terminal
/// raw mode and alternate screen are always cleanly restored on exit or panic.
pub fn run_tui(db_path: &Path) -> Result<()> {
    let db = LedgerDb::open_read_only(db_path)?;
    let probe = RealSystemProbe::new();
    let pkg_mgr = RealPackageManager::default();
    let transactions = db.list_transactions_with_deltas(50)?;
    let blame_report = correlator::run_blame(&db, &probe, &pkg_mgr, None, false, Timestamp::now())?;
    let pinned = db.list_active_pinned_packages()?;

    let mut state = AppState::new(
        db_path.to_path_buf(),
        Path::new(DEFAULT_PACMAN_CONF).to_path_buf(),
        transactions,
        blame_report,
        pinned,
        db.is_read_only(),
    );

    ratatui::run(|terminal| {
        while !state.should_quit {
            terminal
                .draw(|frame| render_app(frame, &state))
                .map_err(|e| crate::error::NadiError::from_io("terminal", e))?;

            if event::poll(Duration::from_millis(200))
                .map_err(|e| crate::error::NadiError::from_io("terminal", e))?
            {
                if let Event::Key(key) =
                    event::read().map_err(|e| crate::error::NadiError::from_io("terminal", e))?
                {
                    if key.kind == KeyEventKind::Press {
                        handle_key(&mut state, key.code, &pkg_mgr);
                    }
                }
            }
        }
        Ok(())
    })
}

/// Pure render function (also invoked directly by `TestBackend` tests at `80x24`).
pub fn render_app(frame: &mut Frame, state: &AppState) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(10),
        Constraint::Length(2),
    ])
    .split(area);

    let tab_titles = vec!["[1] History", "[2] Blame", "[3] Rollback"];
    let title = format!(" Nadi {} ", state.health_tag());
    let tabs = Tabs::new(tab_titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Plain)
                .title(title),
        )
        .select(state.tab.index())
        .style(Style::default().fg(Color::White))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .divider(" | ");
    frame.render_widget(tabs, chunks[0]);

    match state.tab {
        Tab::History => history::render(frame, chunks[1], state),
        Tab::Blame => blame::render(frame, chunks[1], state),
        Tab::Rollback => rollback::render(frame, chunks[1], state),
    }

    let status_text = state.status_message.as_deref().unwrap_or(
        "1-3/Tab view | j/k move | r rollback | p pin | m mute | e explain (CLI) | q quit",
    );
    let footer = Paragraph::new(status_text)
        .style(Style::default().fg(Color::Yellow))
        .wrap(Wrap { trim: true });
    frame.render_widget(footer, chunks[2]);
}

pub fn handle_key(state: &mut AppState, code: KeyCode, pkg_mgr: &RealPackageManager) {
    match code {
        KeyCode::Char('q') => state.should_quit = true,
        KeyCode::Char('1') => state.tab = Tab::History,
        KeyCode::Char('2') => state.tab = Tab::Blame,
        KeyCode::Char('3') => state.tab = Tab::Rollback,
        KeyCode::Tab => state.tab = state.tab.next(),
        KeyCode::Char('j') | KeyCode::Down => state.move_down(),
        KeyCode::Char('k') | KeyCode::Up => state.move_up(),
        KeyCode::Enter => {
            if state.tab == Tab::Blame {
                state.toggle_blame_focus();
            } else if state.tab == Tab::History {
                preview_rollback_for_selection(state, pkg_mgr);
            }
        }
        KeyCode::Char('r') => {
            preview_rollback_for_selection(state, pkg_mgr);
        }
        KeyCode::Char('p') => {
            preview_pin_for_selection(state);
        }
        KeyCode::Char('m') => {
            if state.read_only_ledger {
                state.set_notice("Permission denied: re-run with sudo to mute noise fingerprints.");
            } else {
                state.set_notice("Use 'nadi noise mute <fp>' to persist mute rule.");
            }
        }
        KeyCode::Char('e') => {
            state.set_notice(
                "TUI stays offline: run 'nadi blame --explain' in the terminal for an optional local LLM explanation.",
            );
        }
        KeyCode::Char('y') | KeyCode::Char('Y') => {
            state.set_notice(
                "TUI is preview-only: 'y' does not apply changes. Run the CLI command with 'sudo nadi ... --apply'.",
            );
        }
        _ => {}
    }
}

fn preview_rollback_for_selection(state: &mut AppState, pkg_mgr: &RealPackageManager) {
    let snap_provider = recovery::detect_snapshot_provider();
    let snap_ref = snap_provider.as_deref();

    if state.tab == Tab::Blame {
        if let Some(suspect) = state.blame.suspects.get(state.selected_suspect) {
            if let Some(tx_id) = suspect.transaction_id {
                if let Some(txw) = state
                    .transactions
                    .iter()
                    .find(|t| t.transaction.id == tx_id)
                {
                    if let Some(delta) = txw
                        .deltas
                        .iter()
                        .find(|d| d.package_name == suspect.package_name)
                    {
                        match recovery::plan_package_rollback(delta, txw, pkg_mgr, snap_ref) {
                            Ok(plan) => {
                                state.rollback_label =
                                    format!("package {} (TX #{tx_id})", suspect.package_name);
                                state.rollback_plan = Some(plan);
                                state.tab = Tab::Rollback;
                                state.set_notice(
                                    "Dry-run rollback preview loaded. Press 'p' to preview IgnorePkg pin.",
                                );
                                return;
                            }
                            Err(e) => {
                                state.set_notice(format!("Rollback preview failed: {e}"));
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(txw) = state.current_tx() {
        match recovery::plan_transaction_rollback(txw, pkg_mgr, snap_ref) {
            Ok(plan) => {
                state.rollback_label = format!("full transaction TX #{}", txw.transaction.id);
                state.rollback_plan = Some(plan);
                state.tab = Tab::Rollback;
                state.set_notice("Dry-run transaction rollback preview loaded.");
            }
            Err(e) => {
                state.set_notice(format!("Rollback preview failed: {e}"));
            }
        }
    } else {
        state.set_notice("No transaction selected for rollback preview.");
    }
}

fn preview_pin_for_selection(state: &mut AppState) {
    let pkg_name = match state.tab {
        Tab::Blame => state.current_suspect_name().map(ToString::to_string),
        Tab::Rollback => state
            .rollback_plan
            .as_ref()
            .and_then(|p| p.targets.first().map(|t| t.package_name.clone())),
        Tab::History => state
            .current_tx()
            .and_then(|t| t.deltas.first().map(|d| d.package_name.clone())),
    };

    let Some(pkg) = pkg_name else {
        state.set_notice("No package selected to pin.");
        return;
    };

    let content = match fs::read_to_string(&state.pacman_conf_path) {
        Ok(c) => c,
        Err(_) => {
            state.set_notice("Permission denied: re-run with sudo to read/pin pacman.conf.");
            return;
        }
    };

    match recovery::plan_ignore_pkg_edit(&content, std::slice::from_ref(&pkg), &[]) {
        Ok(edit) => {
            state.ignore_pkg_preview = Some(edit);
            state.tab = Tab::Rollback;
            state.set_notice(format!(
                "Dry-run IgnorePkg diff for '{pkg}': no changes applied. Run 'sudo nadi pin {pkg} --apply' from the CLI to apply."
            ));
        }
        Err(e) => {
            state.set_notice(format!("IgnorePkg preview failed: {e}"));
        }
    }
}
