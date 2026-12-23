use std::path::PathBuf;

use crate::correlator::BlameReport;
use crate::db::{HealthStatus, PinnedPackageRecord, TransactionWithDeltas};
use crate::recovery::{PacmanConfEdit, RollbackPlan};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    History,
    Blame,
    Rollback,
}

impl Tab {
    pub fn next(self) -> Self {
        match self {
            Self::History => Self::Blame,
            Self::Blame => Self::Rollback,
            Self::Rollback => Self::History,
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::History => 0,
            Self::Blame => 1,
            Self::Rollback => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlameFocus {
    Suspects,
    Errors,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    Rollback { summary: String },
    Pin { package_name: String },
}

#[derive(Debug, Clone)]
pub struct AppState {
    pub db_path: PathBuf,
    pub pacman_conf_path: PathBuf,
    pub tab: Tab,
    pub should_quit: bool,
    pub status_message: Option<String>,
    pub confirm_modal: Option<ConfirmAction>,
    pub read_only_ledger: bool,

    pub transactions: Vec<TransactionWithDeltas>,
    pub selected_tx: usize,

    pub blame: BlameReport,
    pub blame_focus: BlameFocus,
    pub selected_suspect: usize,
    pub selected_error: usize,

    pub pinned_packages: Vec<PinnedPackageRecord>,

    pub rollback_plan: Option<RollbackPlan>,
    pub rollback_label: String,
    pub ignore_pkg_preview: Option<PacmanConfEdit>,
}

impl AppState {
    pub fn new(
        db_path: PathBuf,
        pacman_conf_path: PathBuf,
        transactions: Vec<TransactionWithDeltas>,
        blame: BlameReport,
        pinned_packages: Vec<PinnedPackageRecord>,
        read_only_ledger: bool,
    ) -> Self {
        Self {
            db_path,
            pacman_conf_path,
            tab: Tab::Blame,
            should_quit: false,
            status_message: Some(
                "1-3/Tab view | j/k move | r rollback | p pin | m mute | e explain | q quit"
                    .to_string(),
            ),
            confirm_modal: None,
            read_only_ledger,
            transactions,
            selected_tx: 0,
            blame,
            blame_focus: BlameFocus::Suspects,
            selected_suspect: 0,
            selected_error: 0,
            pinned_packages,
            rollback_plan: None,
            rollback_label: "No rollback target selected yet (press 'r' on a suspect or TX)."
                .to_string(),
            ignore_pkg_preview: None,
        }
    }

    pub fn health_tag(&self) -> &'static str {
        match self.blame.health_status {
            HealthStatus::Healthy => "[OK]",
            HealthStatus::Degraded => "[DEGRADED]",
            HealthStatus::Regressed => "[REGRESSED]",
        }
    }

    pub fn current_tx(&self) -> Option<&TransactionWithDeltas> {
        self.transactions.get(self.selected_tx)
    }

    pub fn current_suspect_name(&self) -> Option<&str> {
        self.blame
            .suspects
            .get(self.selected_suspect)
            .map(|s| s.package_name.as_str())
    }

    pub fn move_down(&mut self) {
        match self.tab {
            Tab::History => {
                if !self.transactions.is_empty() && self.selected_tx + 1 < self.transactions.len() {
                    self.selected_tx += 1;
                }
            }
            Tab::Blame => match self.blame_focus {
                BlameFocus::Suspects => {
                    if !self.blame.suspects.is_empty()
                        && self.selected_suspect + 1 < self.blame.suspects.len()
                    {
                        self.selected_suspect += 1;
                    }
                }
                BlameFocus::Errors => {
                    if !self.blame.new_errors.is_empty()
                        && self.selected_error + 1 < self.blame.new_errors.len()
                    {
                        self.selected_error += 1;
                    }
                }
            },
            Tab::Rollback => {}
        }
    }

    pub fn move_up(&mut self) {
        match self.tab {
            Tab::History => {
                self.selected_tx = self.selected_tx.saturating_sub(1);
            }
            Tab::Blame => match self.blame_focus {
                BlameFocus::Suspects => {
                    self.selected_suspect = self.selected_suspect.saturating_sub(1);
                }
                BlameFocus::Errors => {
                    self.selected_error = self.selected_error.saturating_sub(1);
                }
            },
            Tab::Rollback => {}
        }
    }

    pub fn toggle_blame_focus(&mut self) {
        self.blame_focus = match self.blame_focus {
            BlameFocus::Suspects => BlameFocus::Errors,
            BlameFocus::Errors => BlameFocus::Suspects,
        };
    }

    pub fn set_notice(&mut self, msg: impl Into<String>) {
        self.status_message = Some(msg.into());
    }
}
