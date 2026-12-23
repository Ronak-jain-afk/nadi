use std::path::PathBuf;

pub const DEFAULT_DB_PATH: &str = "/var/lib/nadi/ledger.db";
pub const DEFAULT_PACMAN_LOG: &str = "/var/log/pacman.log";
pub const DEFAULT_PACMAN_CONF: &str = "/etc/pacman.conf";
pub const DEFAULT_CACHE_DIR: &str = "/var/cache/pacman/pkg";

/// Runtime filesystem paths and defaults for Nadi.
#[derive(Debug, Clone)]
pub struct Config {
    pub db_path: PathBuf,
    pub pacman_log_path: PathBuf,
    pub pacman_conf_path: PathBuf,
    pub cache_dirs: Vec<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            db_path: PathBuf::from(DEFAULT_DB_PATH),
            pacman_log_path: PathBuf::from(DEFAULT_PACMAN_LOG),
            pacman_conf_path: PathBuf::from(DEFAULT_PACMAN_CONF),
            cache_dirs: vec![PathBuf::from(DEFAULT_CACHE_DIR)],
        }
    }
}

impl Config {
    pub fn with_db_path(mut self, path: PathBuf) -> Self {
        self.db_path = path;
        self
    }

    pub fn with_pacman_log(mut self, path: PathBuf) -> Self {
        self.pacman_log_path = path;
        self
    }

    pub fn with_cache_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        if !dirs.is_empty() {
            self.cache_dirs = dirs;
        }
        self
    }
}
