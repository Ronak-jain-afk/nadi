use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::correlator::filter_actionable_errors;
use crate::db::{Confidence, HealthStatus};
use crate::tui::state::{AppState, BlameFocus};

pub fn render(frame: &mut Frame, area: Rect, state: &AppState) {
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Percentage(55),
        Constraint::Min(5),
    ])
    .split(area);

    render_banner(frame, chunks[0], state);
    render_suspects(frame, chunks[1], state);
    render_errors(frame, chunks[2], state);
}

fn render_banner(frame: &mut Frame, area: Rect, state: &AppState) {
    let color = match state.blame.health_status {
        HealthStatus::Healthy => Color::Green,
        HealthStatus::Degraded => Color::Yellow,
        HealthStatus::Regressed => Color::Red,
    };
    let short_boot = truncate_chars(&state.blame.boot_id, 12);
    let text = format!(
        "Health: {} | boot={} | kernel={} | baseline={} | failed_units={} | new_errors={}",
        state.health_tag(),
        short_boot,
        state.blame.kernel_version,
        state.blame.baseline_source.as_str(),
        state.blame.failed_units.len(),
        state.blame.new_errors.len()
    );
    let banner = Paragraph::new(text)
        .style(Style::default().fg(color).add_modifier(Modifier::BOLD))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Plain)
                .title(" Boot Health "),
        );
    frame.render_widget(banner, area);
}

fn render_suspects(frame: &mut Frame, area: Rect, state: &AppState) {
    let border_style = if state.blame_focus == BlameFocus::Suspects {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::White)
    };

    let header = Row::new(["CONF", "SCORE", "PACKAGE", "VERSION", "TOP REASON"]).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = state
        .blame
        .suspects
        .iter()
        .map(|s| {
            let conf_color = match s.confidence {
                Confidence::High => Color::Red,
                Confidence::Medium => Color::Yellow,
                Confidence::Low => Color::White,
            };
            let ver = format!(
                "{}->{}",
                s.old_version.as_deref().unwrap_or("?"),
                s.new_version.as_deref().unwrap_or("?")
            );
            let reason = s
                .reasons
                .first()
                .map(|r| format!("+{} {}", r.points, r.code))
                .unwrap_or_else(|| "-".to_string());
            Row::new(vec![
                Cell::from(s.confidence.as_str().to_ascii_uppercase())
                    .style(Style::default().fg(conf_color)),
                Cell::from(s.score.to_string()),
                Cell::from(s.package_name.clone()),
                Cell::from(ver),
                Cell::from(reason),
            ])
        })
        .collect();

    let title = if state.blame.suspects.is_empty() {
        " Suspects (none correlated) "
    } else {
        " Suspects (Enter switch pane, r rollback, p pin) "
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Fill(3),
            Constraint::Fill(2),
            Constraint::Fill(2),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .border_style(border_style)
            .title(title),
    )
    .row_highlight_style(Style::default().bg(Color::DarkGray).fg(Color::White));

    let mut tstate = TableState::default();
    if !state.blame.suspects.is_empty() {
        tstate.select(Some(
            state.selected_suspect.min(state.blame.suspects.len() - 1),
        ));
    }
    frame.render_stateful_widget(table, area, &mut tstate);
}

fn render_errors(frame: &mut Frame, area: Rect, state: &AppState) {
    let border_style = if state.blame_focus == BlameFocus::Errors {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::White)
    };

    let (visible_errors, hidden_count) = filter_actionable_errors(&state.blame.new_errors);
    let content = if visible_errors.is_empty() {
        if hidden_count > 0 {
            format!("No actionable errors ({hidden_count} kernel oops/module dump line(s) hidden).")
        } else {
            "Zero new journal errors beyond baseline.".to_string()
        }
    } else {
        let mut lines = Vec::new();
        for (idx, err) in visible_errors.iter().enumerate() {
            let marker = if state.blame_focus == BlameFocus::Errors
                && idx
                    == state
                        .selected_error
                        .min(visible_errors.len().saturating_sub(1))
            {
                ">"
            } else {
                " "
            };
            let fp_short = truncate_chars(&err.fingerprint, 8);
            let src = err
                .unit_name
                .as_deref()
                .or(err.syslog_identifier.as_deref())
                .unwrap_or("-");
            lines.push(format!(
                "{marker} [p{} {fp_short}] {src}: {}",
                err.priority, err.raw_excerpt
            ));
        }
        lines.join("\n")
    };

    let title = if hidden_count > 0 {
        format!(" New Errors (m mute, {hidden_count} oops/dump hidden) ")
    } else {
        " New Errors (m mute fingerprint) ".to_string()
    };

    let para = Paragraph::new(content)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Plain)
                .border_style(border_style)
                .title(title),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(para, area);
}

fn truncate_chars(value: &str, max_chars: usize) -> &str {
    match value.char_indices().nth(max_chars) {
        Some((idx, _)) => &value[..idx],
        None => value,
    }
}
