// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{LogEntry, Severity};
use crate::source::open_regular_nofollow;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;

/// Maximum compiled regex NFA/DFA size (1 MiB) to prevent memory exhaustion.
const MAX_REGEX_SIZE_BYTES: usize = 1024 * 1024;
const MAX_SAVED_FILTERS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFilter {
    pub name: String,
    pub query: String,
    pub use_regex: bool,
    pub severity: Option<String>,
    pub team: Option<String>,
}

impl SavedFilter {
    pub fn built_in_presets() -> Vec<SavedFilter> {
        vec![
            SavedFilter {
                name: "Errors & Faults".to_string(),
                query: String::new(),
                use_regex: false,
                severity: Some("error+".to_string()),
                team: None,
            },
            SavedFilter {
                name: "Kernel Warnings".to_string(),
                query: String::new(),
                use_regex: false,
                severity: Some("warning".to_string()),
                team: Some("kernel".to_string()),
            },
            SavedFilter {
                name: "Network & Wi-Fi".to_string(),
                query: "wifi|dhcp|net_server|wlan".to_string(),
                use_regex: true,
                severity: None,
                team: None,
            },
        ]
    }
}

#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    pub severity: Option<Severity>,
    pub min_severity: Option<Severity>,
    pub team: Option<String>,
    pub kernel_only: bool,
    pub query: String,
    pub use_regex: bool,
}

pub enum CompiledQuery {
    None,
    Substring(String),
    Regex(Regex),
    InvalidRegex(String),
}

impl LogFilter {
    pub fn compile(&self) -> CompiledQuery {
        let q = self.query.trim();
        if q.is_empty() {
            return CompiledQuery::None;
        }
        if self.use_regex {
            match RegexBuilder::new(q)
                .case_insensitive(true)
                .size_limit(MAX_REGEX_SIZE_BYTES)
                .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
                .build()
            {
                Ok(re) => CompiledQuery::Regex(re),
                Err(e) => CompiledQuery::InvalidRegex(e.to_string()),
            }
        } else {
            CompiledQuery::Substring(q.to_ascii_lowercase())
        }
    }

    pub fn matches(&self, entry: &LogEntry, compiled: &CompiledQuery) -> bool {
        if self.kernel_only && !entry.is_kernel {
            return false;
        }
        if let Some(sev) = self.severity
            && entry.severity != sev
        {
            return false;
        }
        if let Some(min_sev) = self.min_severity
            && entry.severity < min_sev
        {
            return false;
        }
        if let Some(ref team) = self.team
            && !entry.team.eq_ignore_ascii_case(team)
        {
            return false;
        }
        match compiled {
            CompiledQuery::None => true,
            CompiledQuery::InvalidRegex(_) => false,
            CompiledQuery::Substring(needle) => {
                entry.message.to_ascii_lowercase().contains(needle)
                    || entry.team.to_ascii_lowercase().contains(needle)
            }
            CompiledQuery::Regex(re) => re.is_match(&entry.message) || re.is_match(&entry.team),
        }
    }
}

pub fn load_saved_filters(path: &Path) -> Vec<SavedFilter> {
    const MAX_FILTER_BYTES: u64 = 256 * 1024;
    let Ok(file) = open_regular_nofollow(path) else {
        return SavedFilter::built_in_presets();
    };
    let mut bytes = Vec::new();
    if file.take(MAX_FILTER_BYTES + 1).read_to_end(&mut bytes).is_err()
        || bytes.len() > MAX_FILTER_BYTES as usize
    {
        return SavedFilter::built_in_presets();
    }
    match serde_json::from_slice::<Vec<SavedFilter>>(&bytes) {
        Ok(mut list) if !list.is_empty() => {
            list.truncate(MAX_SAVED_FILTERS);
            list
        }
        _ => SavedFilter::built_in_presets(),
    }
}

pub fn save_saved_filters(path: &Path, filters: &[SavedFilter]) -> Result<(), String> {
    let capped: Vec<&SavedFilter> = filters.iter().take(MAX_SAVED_FILTERS).collect();
    let json = serde_json::to_vec_pretty(&capped).map_err(|e| e.to_string())?;
    renku_kit::atomic_write_private(path, &json).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(sev: Severity, team: &str, msg: &str) -> LogEntry {
        LogEntry {
            id: 1,
            timestamp: "10:00:00".into(),
            severity: sev,
            team: team.into(),
            pid: None,
            message: msg.into(),
            raw_line: msg.into(),
            source_label: "syslog".into(),
            is_kernel: team == "kernel",
            crash_frames: Vec::new(),
        }
    }

    #[test]
    fn substring_and_regex_filtering_work() {
        let mut f = LogFilter {
            severity: Some(Severity::Error),
            query: "timeout".into(),
            ..Default::default()
        };
        let c = f.compile();
        assert!(f.matches(&entry(Severity::Error, "net", "DHCP Timeout"), &c));
        assert!(!f.matches(&entry(Severity::Info, "net", "DHCP Timeout"), &c));

        f.severity = None;
        f.use_regex = true;
        f.query = "wifi|dhcp".into();
        let c2 = f.compile();
        assert!(f.matches(&entry(Severity::Info, "net_server", "WiFi connected"), &c2));
        assert!(!f.matches(&entry(Severity::Info, "audio", "Mixer ready"), &c2));
    }

    #[test]
    fn invalid_regex_is_handled_gracefully() {
        let f = LogFilter {
            query: "[unclosed".into(),
            use_regex: true,
            ..Default::default()
        };
        assert!(matches!(f.compile(), CompiledQuery::InvalidRegex(_)));
    }
}
