use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::db::PackageAction;
use crate::traits::SnapshotBackend;
use crate::tui::state::AppState;

pub fn render(frame: &mut Frame, area: Rect, state: &AppState) {
    let chunks =
        Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).split(area);

    render_tx_table(frame, chunks[0], state);
    render_delta_pane(frame, chunks[1], state);
}

fn render_tx_table(frame: &mut Frame, area: Rect, state: &AppState) {
    let header = Row::new(["ID", "TIMESTAMP", "PKGS", "SNAPSHOT", "STATUS"]).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = state
        .transactions
        .iter()
        .map(|entry| {
            let tx = &entry.transaction;
            let ts = tx.started_at.get(..16).unwrap_or(&tx.started_at);
            let snap = match (
                tx.snapshot_backend,
                tx.pre_snapshot_id.as_deref(),
                tx.post_snapshot_id.as_deref(),
            ) {
                (Some(SnapshotBackend::Snapper), Some(p), Some(q)) => format!("#{p}->#{q}"),
                (Some(SnapshotBackend::Snapper), Some(p), None) => format!("#{p}->-"),
                (Some(b), Some(p), _) => format!("{}:{p}", b.as_str()),
                _ => "-".to_string(),
            };
            let status_color = match tx.status.as_str() {
                "completed" => Color::Green,
                "aborted" => Color::Red,
                "recovered" => Color::Cyan,
                _ => Color::Yellow,
            };
            Row::new(vec![
                Cell::from(format!("#{}", tx.id)),
                Cell::from(ts.to_string()),
                Cell::from(tx.pkg_count.to_string()),
                Cell::from(snap),
                Cell::from(tx.status.as_str().to_ascii_uppercase())
                    .style(Style::default().fg(status_color)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(18),
            Constraint::Length(6),
            Constraint::Length(14),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .title(" Transactions (j/k move, r preview rollback) "),
    )
    .row_highlight_style(Style::default().bg(Color::DarkGray).fg(Color::White));

    let mut tstate = TableState::default();
    if !state.transactions.is_empty() {
        tstate.select(Some(state.selected_tx.min(state.transactions.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut tstate);
}

fn render_delta_pane(frame: &mut Frame, area: Rect, state: &AppState) {
    let content = if let Some(entry) = state.current_tx() {
        let mut lines = Vec::new();
        let cmd = entry.transaction.pacman_cmd.as_deref().unwrap_or("-");
        lines.push(format!("Command: {cmd}"));
        for d in &entry.deltas {
            let ver = match d.action {
                PackageAction::Installed => {
                    format!("(new) {}", d.new_version.as_deref().unwrap_or("?"))
                }
                PackageAction::Removed => {
                    format!("{} (removed)", d.old_version.as_deref().unwrap_or("?"))
                }
                PackageAction::Reinstalled => d.new_version.as_deref().unwrap_or("?").to_string(),
                PackageAction::Upgraded | PackageAction::Downgraded => format!(
                    "{} -> {}",
                    d.old_version.as_deref().unwrap_or("?"),
                    d.new_version.as_deref().unwrap_or("?")
                ),
            };
            let cache_tag = match d.action {
                PackageAction::Upgraded | PackageAction::Downgraded | PackageAction::Removed => {
                    if d.cached_old_path.is_some() {
                        "[CACHED]"
                    } else {
                        "[MISSING]"
                    }
                }
                PackageAction::Installed | PackageAction::Reinstalled => {
                    if d.cached_new_path.is_some() {
                        "[CACHED]"
                    } else {
                        "[MISSING]"
                    }
                }
            };
            lines.push(format!(
                "{:<10} {} {} {}",
                d.action.as_str(),
                d.package_name,
                ver,
                cache_tag
            ));
        }
        lines.join("\n")
    } else {
        "No transactions recorded yet. Run 'nadi sync-log' to populate ledger.".to_string()
    };

    let para = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Plain)
                .title(" Package Deltas "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(para, area);
}
