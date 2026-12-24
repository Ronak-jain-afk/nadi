use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::recovery::{format_command, SafetyStatus};
use crate::tui::state::AppState;

pub fn render(frame: &mut Frame, area: Rect, state: &AppState) {
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Percentage(55),
        Constraint::Min(5),
    ])
    .split(area);

    let (badge, badge_color) = if let Some(ref plan) = state.rollback_plan {
        let color = match plan.status {
            SafetyStatus::Safe => Color::Green,
            SafetyStatus::SafeWithCoDowngrade => Color::Yellow,
            SafetyStatus::PartialCacheMissing | SafetyStatus::UnsafeBlocked => Color::Red,
        };
        (
            format!("{} {}", plan.status.tag(), state.rollback_label),
            color,
        )
    } else {
        (state.rollback_label.clone(), Color::White)
    };

    let header = Paragraph::new(badge)
        .style(
            Style::default()
                .fg(badge_color)
                .add_modifier(Modifier::BOLD),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Plain)
                .title(" Rollback Safety "),
        );
    frame.render_widget(header, chunks[0]);

    let mut preview_lines = Vec::new();
    if let Some(ref plan) = state.rollback_plan {
        if let Some(ref cmd) = plan.pacman_command {
            preview_lines.push("Atomic Rollback Command (DRY-RUN):".to_string());
            preview_lines.push(format!("  {}", format_command(cmd)));
        } else {
            preview_lines.push(
                "Atomic Rollback Command: unavailable (see missing/blocked below)".to_string(),
            );
        }

        if let Some(ref rcmd) = plan.remove_command {
            preview_lines.push(String::new());
            preview_lines.push("Optional remove newly installed:".to_string());
            preview_lines.push(format!("  {}", format_command(rcmd)));
        }

        if !plan.missing_archives.is_empty() {
            preview_lines.push(String::new());
            preview_lines.push("Missing Cached Archives:".to_string());
            for m in &plan.missing_archives {
                preview_lines.push(format!(
                    "  - {} ({}) expected {}",
                    m.package_name, m.target_version, m.expected_pattern
                ));
            }
        }

        if !plan.unresolved_conflicts.is_empty() {
            preview_lines.push(String::new());
            preview_lines.push("Unresolved Dependency Conflicts:".to_string());
            for c in &plan.unresolved_conflicts {
                preview_lines.push(format!("  - {}", c.detail));
            }
        }

        if let Some(ref snap) = plan.snapshot_fallback {
            preview_lines.push(String::new());
            preview_lines.push(format!("Snapshot Fallback ({}):", snap.backend.as_str()));
            if !snap.command.is_empty() {
                preview_lines.push(format!("  {}", format_command(&snap.command)));
            }
            preview_lines.push(format!("  {}", snap.note));
        }

        if !plan.warnings.is_empty() {
            preview_lines.push(String::new());
            preview_lines.push("Warnings:".to_string());
            for w in &plan.warnings {
                preview_lines.push(format!("  ! {w}"));
            }
        }
    } else {
        preview_lines.push(
            "Select a transaction in History (1) or a suspect in Blame (2) and press 'r'."
                .to_string(),
        );
        preview_lines.push("No mutating commands are executed automatically.".to_string());
    }

    let preview = Paragraph::new(preview_lines.join("\n"))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Plain)
                .title(" Command Preview "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(preview, chunks[1]);

    let mut diff_lines = Vec::new();
    if let Some(ref edit) = state.ignore_pkg_preview {
        if edit.changed {
            diff_lines.push("pacman.conf [options] IgnorePkg diff (DRY-RUN):".to_string());
            diff_lines.push(edit.diff.clone());
        } else {
            diff_lines
                .push("Requested package(s) already pinned in [options] IgnorePkg.".to_string());
        }
    } else if !state.pinned_packages.is_empty() {
        let names: Vec<&str> = state
            .pinned_packages
            .iter()
            .map(|p| p.package_name.as_str())
            .collect();
        diff_lines.push(format!(
            "Pinned packages ({}): {} (unpin after upstream fix)",
            names.len(),
            names.join(", ")
        ));
    } else {
        diff_lines.push("Press 'p' on a suspect to preview [options] IgnorePkg diff.".to_string());
    }

    let diff_widget = Paragraph::new(diff_lines.join("\n"))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Plain)
                .title(" IgnorePkg / Pins "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(diff_widget, chunks[2]);
}
