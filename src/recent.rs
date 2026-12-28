// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{is_unsafe_display_char, sanitize_log_text};
use renku_kit::{atomic_write_private, read_bounded_file_nofollow};
use std::path::{Component, Path, PathBuf};

/// Maximum number of recent log files tracked and displayed in File -> Open Recent.
pub const MAX_RECENT_LOGS: usize = 10;

const MAX_RECENT_FILE_BYTES: usize = 64 * 1024;
const MAX_LABEL_CHARS: usize = 42;

/// Most-recently-used list of up to [`MAX_RECENT_LOGS`] opened log/report files,
/// persisted privately (`0600`, atomic `O_EXCL | O_NOFOLLOW` write) in user settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecentLogs {
    paths: Vec<PathBuf>,
}

impl RecentLogs {
    pub fn new() -> Self {
        Self { paths: Vec::new() }
    }

    pub fn entries(&self) -> &[PathBuf] {
        &self.paths
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    pub fn default_storage_path() -> Option<PathBuf> {
        #[cfg(target_os = "haiku")]
        {
            Some(
                renku_kit::user_home_dir("/boot/home")
                    .join("config")
                    .join("settings")
                    .join("RenkuConsole")
                    .join("recent_logs.txt"),
            )
        }
        #[cfg(not(target_os = "haiku"))]
        {
            let home = std::env::var("HOME").ok()?;
            if home.is_empty() || !Path::new(&home).is_absolute() {
                return None;
            }
            Some(
                PathBuf::from(home)
                    .join(".config")
                    .join("renku-console")
                    .join("recent_logs.txt"),
            )
        }
    }

    pub fn load_default() -> Self {
        Self::default_storage_path()
            .map(|p| Self::load_from_file(&p))
            .unwrap_or_default()
    }

    pub fn save_default(&self) {
        if let Some(p) = Self::default_storage_path() {
            let _ = self.save_to_file(&p);
        }
    }

    /// Record a validated absolute path without following symlinks (never calls
    /// `fs::canonicalize`, preventing symlink-target recording bypass of `O_NOFOLLOW`).
    pub fn record(&mut self, path: PathBuf) {
        let Some(s) = path.to_str() else {
            return;
        };
        if !is_valid_recent_line(s) {
            return;
        }
        // If path currently exists on disk, refuse recording symlinks or non-regular files.
        if let Ok(meta) = path.symlink_metadata()
            && !meta.file_type().is_file()
        {
            return;
        }
        self.paths.retain(|p| p != &path);
        self.paths.insert(0, path);
        self.paths.truncate(MAX_RECENT_LOGS);
    }

    pub fn remove(&mut self, path: &Path) -> bool {
        let before = self.paths.len();
        self.paths.retain(|p| p != path);
        self.paths.len() != before
    }

    pub fn clear(&mut self) {
        self.paths.clear();
    }

    pub fn load_from_file(file_path: &Path) -> Self {
        let Ok(raw) = read_bounded_file_nofollow(file_path, MAX_RECENT_FILE_BYTES) else {
            return Self::new();
        };
        let mut out = Self::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if !is_valid_recent_line(trimmed) {
                continue;
            }
            let p = PathBuf::from(trimmed);
            if !out.paths.contains(&p) {
                out.paths.push(p);
                if out.paths.len() >= MAX_RECENT_LOGS {
                    break;
                }
            }
        }
        out
    }

    pub fn save_to_file(&self, file_path: &Path) -> Result<(), String> {
        let mut content = String::new();
        for p in self.paths.iter().take(MAX_RECENT_LOGS) {
            if let Some(s) = p.to_str()
                && is_valid_recent_line(s)
            {
                content.push_str(s);
                content.push('\n');
            }
        }
        atomic_write_private(file_path, content.as_bytes())
    }

    pub fn display_labels(&self) -> Vec<String> {
        let mut counts = std::collections::HashMap::<String, usize>::new();
        for p in &self.paths {
            let name = sanitize_log_text(&file_basename(p));
            *counts.entry(name).or_insert(0) += 1;
        }
        self.paths
            .iter()
            .map(|p| {
                let name = sanitize_log_text(&file_basename(p));
                let raw = if counts.get(&name).copied().unwrap_or(0) > 1 {
                    if let Some(parent) = p
                        .parent()
                        .and_then(|par| par.file_name())
                        .and_then(|n| n.to_str())
                        .map(sanitize_log_text)
                        .filter(|s| !s.is_empty())
                    {
                        format!("{parent}/{name}")
                    } else {
                        name
                    }
                } else {
                    name
                };
                truncate_label(&raw, MAX_LABEL_CHARS)
            })
            .collect()
    }
}

fn is_valid_recent_line(s: &str) -> bool {
    if s.is_empty() || s.len() > 4096 || s.chars().any(is_unsafe_display_char) {
        return false;
    }
    let p = Path::new(s);
    p.is_absolute()
        && !p
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

fn file_basename(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars < 4 {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn recent_logs_dedup_cap_bidi_and_symlink_record_rejection() {
        let dir = std::env::temp_dir().join(format!("renku_console_rec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("recent_logs.txt");
        let real_log = dir.join("real.log");
        fs::write(&real_log, "KERN: ok\n").unwrap();
        let sym_log = dir.join("symlink_input.log");
        let _ = std::os::unix::fs::symlink(&real_log, &sym_log);

        let mut recent = RecentLogs::new();
        // Recording a symlink must be refused without canonicalizing to its target!
        recent.record(sym_log);
        assert!(recent.is_empty());

        // Recording a path with Unicode BiDi override must be refused
        recent.record(PathBuf::from("/var/log/\u{202E}evil.log"));
        assert!(recent.is_empty());

        for i in 1..=12 {
            recent.record(PathBuf::from(format!("/var/log/app_{i}.log")));
        }
        assert_eq!(recent.entries().len(), MAX_RECENT_LOGS);
        assert_eq!(recent.entries()[0], PathBuf::from("/var/log/app_12.log"));

        recent.record(PathBuf::from("/var/log/app_5.log"));
        assert_eq!(recent.entries()[0], PathBuf::from("/var/log/app_5.log"));
        assert_eq!(recent.entries().len(), MAX_RECENT_LOGS);

        recent.record(PathBuf::from("relative.log"));
        recent.record(PathBuf::from("/var/../etc/passwd"));
        assert_eq!(recent.entries().len(), MAX_RECENT_LOGS);

        recent.save_to_file(&file).unwrap();
        assert_eq!(RecentLogs::load_from_file(&file).entries(), recent.entries());

        let link = dir.join("link.txt");
        if std::os::unix::fs::symlink(&file, &link).is_ok() {
            assert!(RecentLogs::load_from_file(&link).is_empty());
            assert!(recent.save_to_file(&link).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
