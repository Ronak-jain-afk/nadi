use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use crate::config::{DEFAULT_CACHE_DIR, DEFAULT_PACMAN_CONF};
use crate::error::{NadiError, Result};
use crate::recorder::parse_archive_filename;
use crate::traits::{
    CachedArchive, FailedUnit, JournalEntry, LocalPackageMeta, PackageManager, PacmanConfig,
    SystemProbe,
};

pub const DEFAULT_LOCAL_DB_PATH: &str = "/var/lib/pacman/local";

/// Read-only production implementation of [`SystemProbe`].
#[derive(Debug, Default, Clone)]
pub struct RealSystemProbe;

impl RealSystemProbe {
    pub fn new() -> Self {
        Self
    }
}

impl SystemProbe for RealSystemProbe {
    fn boot_id(&self) -> Result<String> {
        let path = Path::new("/proc/sys/kernel/random/boot_id");
        if let Ok(raw) = fs::read_to_string(path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        Ok("unknown-boot".to_string())
    }

    fn kernel_version(&self) -> Result<String> {
        let path = Path::new("/proc/sys/kernel/osrelease");
        if let Ok(raw) = fs::read_to_string(path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        if let Ok(output) = Command::new("uname").arg("-r").output() {
            if output.status.success() {
                let s = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !s.is_empty() {
                    return Ok(s);
                }
            }
        }
        Ok("unknown-kernel".to_string())
    }

    fn journal_errors(&self, boot_selector: &str, min_priority: u8) -> Result<Vec<JournalEntry>> {
        let prio_arg = min_priority.min(7).to_string();
        let output = match Command::new("journalctl")
            .args([
                "-b",
                boot_selector,
                "-p",
                &prio_arg,
                "-o",
                "json",
                "--no-pager",
            ])
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(NadiError::from_io("journalctl", err)),
        };

        if !output.status.success() {
            // Missing previous boot (e.g. -b -1/-2 on a fresh machine) or unreadable
            // journal in a container degrades cleanly to empty results.
            return Ok(Vec::new());
        }

        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_journal_jsonl(&text))
    }

    fn failed_system_units(&self) -> Result<Vec<FailedUnit>> {
        let output = match Command::new("systemctl")
            .args(["--failed", "--output=json", "--no-pager"])
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Ok(Vec::new()),
        };

        if !output.status.success() {
            return Ok(Vec::new());
        }

        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_failed_units_json(&text, false))
    }

    fn failed_user_units(&self, uid: Option<u32>) -> Result<Vec<FailedUnit>> {
        let mut cmd = Command::new("systemctl");
        cmd.arg("--user");
        if let Some(u) = uid {
            cmd.arg(format!("--machine={u}@.host"));
        }
        cmd.args(["--failed", "--output=json", "--no-pager"]);

        let output = match cmd.output() {
            Ok(out) => out,
            Err(_) => return Ok(Vec::new()),
        };

        // Common in root TTY / oneshot service without DBUS_SESSION_BUS_ADDRESS:
        // degrade cleanly; watchdog supplements user failures from journald.
        if !output.status.success() {
            return Ok(Vec::new());
        }

        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_failed_units_json(&text, true))
    }

    fn root_fstype(&self) -> Result<String> {
        let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
            return Ok("unknown".to_string());
        };
        for line in mounts.lines() {
            let mut parts = line.split_whitespace();
            let _dev = parts.next();
            let target = parts.next();
            let fstype = parts.next();
            if target == Some("/") {
                if let Some(fs) = fstype {
                    return Ok(fs.to_string());
                }
            }
        }
        Ok("unknown".to_string())
    }
}

/// Read-only production implementation of [`PackageManager`].
#[derive(Debug, Clone)]
pub struct RealPackageManager {
    pacman_conf_path: PathBuf,
    local_db_path: PathBuf,
}

impl Default for RealPackageManager {
    fn default() -> Self {
        Self {
            pacman_conf_path: PathBuf::from(DEFAULT_PACMAN_CONF),
            local_db_path: PathBuf::from(DEFAULT_LOCAL_DB_PATH),
        }
    }
}

impl RealPackageManager {
    pub fn new(pacman_conf_path: impl Into<PathBuf>, local_db_path: impl Into<PathBuf>) -> Self {
        Self {
            pacman_conf_path: pacman_conf_path.into(),
            local_db_path: local_db_path.into(),
        }
    }
}

impl PackageManager for RealPackageManager {
    fn parse_pacman_conf(&self) -> Result<PacmanConfig> {
        let content = match fs::read_to_string(&self.pacman_conf_path) {
            Ok(c) => c,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PacmanConfig {
                    cache_dirs: vec![PathBuf::from(DEFAULT_CACHE_DIR)],
                    ignore_pkg: Vec::new(),
                    architecture: Vec::new(),
                });
            }
            Err(err) => return Err(NadiError::from_io(&self.pacman_conf_path, err)),
        };
        Ok(parse_pacman_conf_str(&content))
    }

    fn query_owner(&self, path: &Path) -> Result<Option<String>> {
        let output = match Command::new("pacman").args(["-Qoq"]).arg(path).output() {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(NadiError::from_io("pacman", err)),
        };
        if !output.status.success() {
            return Ok(None);
        }
        let pkg = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(ToString::to_string);
        Ok(pkg)
    }

    fn unit_fragment_path(&self, unit: &str, is_user: bool) -> Result<Option<PathBuf>> {
        let mut cmd = Command::new("systemctl");
        if is_user {
            cmd.arg("--user");
        }
        cmd.args(["show", "-p", "FragmentPath", "--value", unit]);
        let output = match cmd.output() {
            Ok(out) => out,
            Err(_) => return Ok(None),
        };
        if !output.status.success() {
            return Ok(None);
        }
        let trimmed = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(trimmed)))
        }
    }

    fn local_packages(&self) -> Result<Vec<LocalPackageMeta>> {
        read_local_db(&self.local_db_path)
    }

    fn reverse_deps(&self, pkg: &str, depth: usize) -> Result<Vec<String>> {
        let packages = self.local_packages()?;
        Ok(compute_reverse_deps(&packages, pkg, depth))
    }

    fn vercmp(&self, a: &str, b: &str) -> Result<Ordering> {
        if let Ok(output) = Command::new("vercmp").args([a, b]).output() {
            if output.status.success() {
                if let Ok(val) = String::from_utf8_lossy(&output.stdout)
                    .trim()
                    .parse::<i32>()
                {
                    return Ok(val.cmp(&0));
                }
            }
        }
        Ok(vercmp_fallback(a, b))
    }

    fn scan_cache(&self, cache_dirs: &[PathBuf]) -> Result<Vec<CachedArchive>> {
        let mut archives = Vec::new();
        for dir in cache_dirs {
            let read_dir = match fs::read_dir(dir) {
                Ok(rd) => rd,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(NadiError::from_io(dir, err)),
            };
            for item in read_dir {
                let item = item.map_err(|e| NadiError::from_io(dir, e))?;
                let path = item.path();
                let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some(parsed) = parse_archive_filename(fname) else {
                    continue;
                };
                let sig_path = PathBuf::from(format!("{}.sig", path.display()));
                archives.push(CachedArchive {
                    package_name: parsed.package_name,
                    version: parsed.version,
                    arch: parsed.arch,
                    path,
                    has_sig: sig_path.exists(),
                });
            }
        }
        Ok(archives)
    }
}

/// Parse `journalctl -o json` JSONL output into structured [`JournalEntry`] items.
pub fn parse_journal_jsonl(input: &str) -> Vec<JournalEntry> {
    let mut entries = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(obj) = value.as_object() else {
            continue;
        };

        let message = match obj.get("MESSAGE") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(bytes)) => {
                let raw: Vec<u8> = bytes
                    .iter()
                    .filter_map(|v| v.as_u64().map(|n| n as u8))
                    .collect();
                String::from_utf8_lossy(&raw).into_owned()
            }
            _ => continue,
        };

        let priority = obj
            .get("PRIORITY")
            .and_then(|v| match v {
                Value::String(s) => s.parse::<u8>().ok(),
                Value::Number(n) => n.as_u64().map(|x| x as u8),
                _ => None,
            })
            .unwrap_or(6);

        let realtime_timestamp = obj.get("__REALTIME_TIMESTAMP").and_then(|v| match v {
            Value::String(s) => s.parse::<u64>().ok(),
            Value::Number(n) => n.as_u64(),
            _ => None,
        });

        let get_str = |key: &str| {
            obj.get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        };

        entries.push(JournalEntry {
            cursor: get_str("__CURSOR"),
            boot_id: get_str("_BOOT_ID").unwrap_or_else(|| "unknown-boot".to_string()),
            priority,
            message,
            syslog_identifier: get_str("SYSLOG_IDENTIFIER"),
            transport: get_str("_TRANSPORT"),
            exe: get_str("_EXE"),
            systemd_unit: get_str("_SYSTEMD_UNIT"),
            systemd_user_unit: get_str("_SYSTEMD_USER_UNIT"),
            realtime_timestamp,
        });
    }
    entries
}

/// Parse `systemctl --failed --output=json` array output.
pub fn parse_failed_units_json(input: &str, is_user: bool) -> Vec<FailedUnit> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let get_str = |k: &str| {
            obj.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let unit = get_str("unit");
        if unit.is_empty() {
            continue;
        }
        out.push(FailedUnit {
            unit,
            load: get_str("load"),
            active: get_str("active"),
            sub: get_str("sub"),
            description: get_str("description"),
            is_user,
        });
    }
    out
}

/// Read all `<dir>/<pkg>-<ver>/desc` files from a pacman local database directory.
pub fn read_local_db(local_db_path: &Path) -> Result<Vec<LocalPackageMeta>> {
    let read_dir = match fs::read_dir(local_db_path) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(NadiError::from_io(local_db_path, err)),
    };

    let mut packages = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|e| NadiError::from_io(local_db_path, e))?;
        let desc_path = entry.path().join("desc");
        if !desc_path.is_file() {
            continue;
        }
        let content =
            fs::read_to_string(&desc_path).map_err(|e| NadiError::from_io(&desc_path, e))?;
        if let Some(meta) = parse_local_desc(&content) {
            packages.push(meta);
        }
    }
    packages.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(packages)
}

/// Parse a single `/var/lib/pacman/local/<pkg>-<ver>/desc` file.
pub fn parse_local_desc(content: &str) -> Option<LocalPackageMeta> {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut depends = Vec::new();
    let mut provides = Vec::new();
    let mut replaces = Vec::new();

    let mut section = "";
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            section = "";
            continue;
        }
        if line.starts_with('%') && line.ends_with('%') {
            section = line;
            continue;
        }
        match section {
            "%NAME%" => name = Some(line.to_string()),
            "%VERSION%" => version = Some(line.to_string()),
            "%ARCH%" => arch = Some(line.to_string()),
            "%DEPENDS%" => depends.push(line.to_string()),
            "%PROVIDES%" => provides.push(line.to_string()),
            "%REPLACES%" => replaces.push(line.to_string()),
            _ => {}
        }
    }

    Some(LocalPackageMeta {
        name: name?,
        version: version?,
        arch,
        depends,
        provides,
        replaces,
    })
}

/// Strip version constraint operators (`=`, `>=`, `<=`, `>`, `<`) from a dependency spec.
pub fn strip_dep_name(spec: &str) -> &str {
    spec.split(['=', '>', '<']).next().unwrap_or(spec).trim()
}

/// Compute reverse dependents up to `depth` hops from local package metadata.
pub fn compute_reverse_deps(
    packages: &[LocalPackageMeta],
    target: &str,
    depth: usize,
) -> Vec<String> {
    if depth == 0 {
        return Vec::new();
    }

    // Map provided virtual/soname name -> owning package names.
    let mut providers: HashMap<&str, Vec<&str>> = HashMap::new();
    for pkg in packages {
        providers.entry(&pkg.name).or_default().push(&pkg.name);
        for prov in &pkg.provides {
            let p_name = strip_dep_name(prov);
            providers.entry(p_name).or_default().push(&pkg.name);
        }
    }

    // Map dependency package name -> direct reverse dependents.
    let mut rev_map: HashMap<&str, HashSet<&str>> = HashMap::new();
    for pkg in packages {
        for dep in &pkg.depends {
            let dep_name = strip_dep_name(dep);
            if let Some(owners) = providers.get(dep_name) {
                for owner in owners {
                    if *owner != pkg.name.as_str() {
                        rev_map.entry(*owner).or_default().insert(&pkg.name);
                    }
                }
            }
        }
    }

    let mut visited = HashSet::new();
    visited.insert(target);
    let mut queue = VecDeque::new();
    queue.push_back((target, 0usize));
    let mut result = Vec::new();

    while let Some((current, d)) = queue.pop_front() {
        if d >= depth {
            continue;
        }
        if let Some(rev) = rev_map.get(current) {
            for r in rev {
                if visited.insert(*r) {
                    result.push((*r).to_string());
                    queue.push_back((*r, d + 1));
                }
            }
        }
    }
    result.sort();
    result
}

/// Parse `[options]` section of `/etc/pacman.conf` for `CacheDir`, `IgnorePkg`, and `Architecture`.
pub fn parse_pacman_conf_str(content: &str) -> PacmanConfig {
    let mut cfg = PacmanConfig::default();
    let mut in_options = false;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_options = line.eq_ignore_ascii_case("[options]");
            continue;
        }
        if !in_options {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "CacheDir" => {
                for dir in value.split_whitespace() {
                    cfg.cache_dirs.push(PathBuf::from(dir));
                }
            }
            "IgnorePkg" => {
                for pkg in value.split_whitespace() {
                    cfg.ignore_pkg.push(pkg.to_string());
                }
            }
            "Architecture" => {
                for arch in value.split_whitespace() {
                    cfg.architecture.push(arch.to_string());
                }
            }
            _ => {}
        }
    }

    if cfg.cache_dirs.is_empty() {
        cfg.cache_dirs.push(PathBuf::from(DEFAULT_CACHE_DIR));
    }
    cfg
}

/// Pure-Rust fallback approximation of `vercmp` when `vercmp` binary is unavailable.
pub fn vercmp_fallback(a: &str, b: &str) -> Ordering {
    let (ea, va, ra) = split_evr(a);
    let (eb, vb, rb) = split_evr(b);
    ea.parse::<u64>()
        .unwrap_or(0)
        .cmp(&eb.parse::<u64>().unwrap_or(0))
        .then_with(|| cmp_alpm_segment(va, vb))
        .then_with(|| cmp_alpm_segment(ra, rb))
}

fn split_evr(ver: &str) -> (&str, &str, &str) {
    let (epoch, rest) = match ver.split_once(':') {
        Some((e, r)) => (e, r),
        None => ("0", ver),
    };
    let (pkgver, pkgrel) = match rest.rsplit_once('-') {
        Some((v, r)) => (v, r),
        None => (rest, "0"),
    };
    (epoch, pkgver, pkgrel)
}

fn cmp_alpm_segment(a: &str, b: &str) -> Ordering {
    let ta = tokenize_ver(a);
    let tb = tokenize_ver(b);
    for (x, y) in ta.iter().zip(tb.iter()) {
        let ord = match (x, y) {
            (VerTok::Num(nx), VerTok::Num(ny)) => nx.cmp(ny),
            (VerTok::Alpha(ax), VerTok::Alpha(ay)) => ax.cmp(ay),
            (VerTok::Num(_), VerTok::Alpha(_)) => Ordering::Greater,
            (VerTok::Alpha(_), VerTok::Num(_)) => Ordering::Less,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ta.len().cmp(&tb.len())
}

#[derive(Debug, PartialEq, Eq)]
enum VerTok<'a> {
    Num(u64),
    Alpha(&'a str),
}

fn tokenize_ver(s: &str) -> Vec<VerTok<'_>> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if bytes[i].is_ascii_digit() {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let num = s[start..i].trim_start_matches('0');
            let parsed = if num.is_empty() {
                0
            } else {
                num.parse::<u64>().unwrap_or(u64::MAX)
            };
            out.push(VerTok::Num(parsed));
        } else {
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            out.push(VerTok::Alpha(&s[start..i]));
        }
    }
    out
}
