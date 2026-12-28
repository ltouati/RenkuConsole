// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{LogEntry, SeverityMask, sanitize_log_text};
use regex::{Regex, RegexBuilder};
use renku_kit::{atomic_write_private, read_bounded_bytes_nofollow};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

/// Maximum compiled regex NFA/DFA size (1 MiB) to prevent memory exhaustion.
const MAX_REGEX_SIZE_BYTES: usize = 1024 * 1024;
pub const MAX_SAVED_FILTERS: usize = 32;
const MAX_FILTER_FILE_BYTES: usize = 256 * 1024;
const MAX_QUERY_TERMS: usize = 32;
const MAX_EXCLUDED_TEAMS: usize = 64;
const MAX_FIELD_CHARS: usize = 64;
const MAX_QUERY_CHARS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFilter {
    pub name: String,
    pub query: String,
    pub use_regex: bool,
    pub severity: Option<String>,
    pub team: Option<String>,
    #[serde(default)]
    pub excluded_teams: Vec<String>,
    #[serde(default)]
    pub built_in: bool,
}

fn sanitize_bounded(raw: &str, max_chars: usize) -> String {
    sanitize_log_text(raw).chars().take(max_chars).collect()
}

impl SavedFilter {
    pub fn sanitized(mut self) -> Option<Self> {
        self.name = sanitize_bounded(self.name.trim(), MAX_FIELD_CHARS);
        if self.name.is_empty() {
            return None;
        }
        self.query = sanitize_bounded(&self.query, MAX_QUERY_CHARS);
        self.severity = self
            .severity
            .map(|s| sanitize_bounded(&s, 32))
            .filter(|s| !s.is_empty());
        self.team = self
            .team
            .map(|t| sanitize_bounded(t.trim(), MAX_FIELD_CHARS))
            .filter(|t| !t.is_empty());
        self.excluded_teams = self
            .excluded_teams
            .into_iter()
            .map(|t| sanitize_bounded(t.trim(), MAX_FIELD_CHARS).to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .take(MAX_EXCLUDED_TEAMS)
            .collect();
        Some(self)
    }

    pub fn built_in_presets() -> Vec<SavedFilter> {
        vec![
            SavedFilter {
                name: "Errors & Faults".to_string(),
                query: String::new(),
                use_regex: false,
                severity: Some("error+".to_string()),
                team: None,
                excluded_teams: Vec::new(),
                built_in: true,
            },
            SavedFilter {
                name: "Kernel Warnings".to_string(),
                query: String::new(),
                use_regex: false,
                severity: Some("warning+".to_string()),
                team: Some("kernel".to_string()),
                excluded_teams: Vec::new(),
                built_in: true,
            },
            SavedFilter {
                name: "Network & Wi-Fi".to_string(),
                query: "wifi|dhcp|net_server|wlan|b43".to_string(),
                use_regex: true,
                severity: None,
                team: None,
                excluded_teams: Vec::new(),
                built_in: true,
            },
        ]
    }
}

#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    pub severities: SeverityMask,
    pub team: Option<String>,
    pub excluded_teams: HashSet<String>,
    pub kernel_only: bool,
    pub query: String,
    pub use_regex: bool,
}

pub enum CompiledQuery {
    None,
    Terms {
        include: Vec<String>,
        exclude: Vec<String>,
    },
    Regex(Regex),
    InvalidRegex(String),
}

/// Collapse a multi-line `regex::Error` string into a clean single-line status message
/// (<= 110 chars) so it never overflows the single-line status bar.
pub fn format_single_line_regex_error(err: &str) -> String {
    let mut reason = "";
    for line in err.lines().rev() {
        let t = line.trim();
        if let Some(after) = t.strip_prefix("error:") {
            reason = after.trim();
            break;
        }
    }
    let chosen = if reason.is_empty() {
        err.lines().next().unwrap_or("invalid pattern").trim()
    } else {
        reason
    };
    let clean = sanitize_log_text(chosen);
    let max_chars = 110;
    if clean.chars().count() <= max_chars {
        clean
    } else {
        let mut s: String = clean.chars().take(max_chars - 1).collect();
        s.push('…');
        s
    }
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
                Err(e) => {
                    CompiledQuery::InvalidRegex(format_single_line_regex_error(&e.to_string()))
                }
            }
        } else {
            let mut include = Vec::new();
            let mut exclude = Vec::new();
            for raw_tok in q.split_whitespace().take(MAX_QUERY_TERMS) {
                if let Some(neg) = raw_tok.strip_prefix('-') {
                    if !neg.is_empty() {
                        exclude.push(neg.to_ascii_lowercase());
                    }
                } else {
                    include.push(raw_tok.to_ascii_lowercase());
                }
            }
            if include.is_empty() && exclude.is_empty() {
                CompiledQuery::None
            } else {
                CompiledQuery::Terms { include, exclude }
            }
        }
    }

    pub fn matches(&self, entry: &LogEntry, compiled: &CompiledQuery) -> bool {
        if entry.is_marker {
            return true;
        }
        if self.kernel_only && !entry.is_kernel {
            return false;
        }
        if !self.severities.contains(entry.severity) {
            return false;
        }
        if let Some(ref team) = self.team
            && !entry.team.eq_ignore_ascii_case(team)
        {
            return false;
        }
        // O(1) HashSet lookup (all stored excluded_teams keys are lowercased)
        if !self.excluded_teams.is_empty()
            && self
                .excluded_teams
                .contains(&entry.team.to_ascii_lowercase())
        {
            return false;
        }
        match compiled {
            CompiledQuery::None => true,
            CompiledQuery::InvalidRegex(_) => false,
            CompiledQuery::Terms { include, exclude } => {
                let msg_lower = entry.message.to_ascii_lowercase();
                let team_lower = entry.team.to_ascii_lowercase();
                for inc in include {
                    if !msg_lower.contains(inc) && !team_lower.contains(inc) {
                        return false;
                    }
                }
                for exc in exclude {
                    if msg_lower.contains(exc) || team_lower.contains(exc) {
                        return false;
                    }
                }
                true
            }
            CompiledQuery::Regex(re) => re.is_match(&entry.message) || re.is_match(&entry.team),
        }
    }

    pub fn is_active(&self) -> bool {
        !self.severities.is_all()
            || self.team.is_some()
            || !self.excluded_teams.is_empty()
            || !self.query.trim().is_empty()
    }

    pub fn toggle_exclude_team(&mut self, team: &str) {
        let key = team.to_ascii_lowercase();
        if self.excluded_teams.contains(&key) {
            self.excluded_teams.remove(&key);
        } else {
            if self
                .team
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(team))
            {
                self.team = None;
            }
            if self.excluded_teams.len() < MAX_EXCLUDED_TEAMS {
                self.excluded_teams.insert(key);
            }
        }
    }

    pub fn is_team_excluded(&self, team: &str) -> bool {
        self.excluded_teams.contains(&team.to_ascii_lowercase())
    }
}

pub fn load_saved_filters(path: &Path) -> Vec<SavedFilter> {
    let Ok(bytes) = read_bounded_bytes_nofollow(path, MAX_FILTER_FILE_BYTES) else {
        return SavedFilter::built_in_presets();
    };
    match serde_json::from_slice::<Vec<SavedFilter>>(&bytes) {
        Ok(list) => {
            let cleaned: Vec<SavedFilter> = list
                .into_iter()
                .filter_map(SavedFilter::sanitized)
                .take(MAX_SAVED_FILTERS)
                .collect();
            if cleaned.is_empty() {
                SavedFilter::built_in_presets()
            } else {
                cleaned
            }
        }
        Err(_) => SavedFilter::built_in_presets(),
    }
}

pub fn save_saved_filters(path: &Path, filters: &[SavedFilter]) -> Result<(), String> {
    let capped: Vec<SavedFilter> = filters
        .iter()
        .cloned()
        .filter_map(SavedFilter::sanitized)
        .take(MAX_SAVED_FILTERS)
        .collect();
    let json = serde_json::to_vec_pretty(&capped).map_err(|e| e.to_string())?;
    atomic_write_private(path, &json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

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
            is_marker: false,
            crash_frames: Vec::new(),
        }
    }

    #[test]
    fn substring_exclusion_and_regex_filtering_work() {
        let mut f = LogFilter {
            severities: SeverityMask::only(Severity::Error),
            query: "timeout".into(),
            ..Default::default()
        };
        let c = f.compile();
        assert!(f.matches(&entry(Severity::Error, "net", "DHCP Timeout"), &c));
        assert!(!f.matches(&entry(Severity::Info, "net", "DHCP Timeout"), &c));

        f.severities = SeverityMask::ALL;
        f.query = "dhcp -discover -ack".into();
        let c_terms = f.compile();
        assert!(f.matches(&entry(Severity::Info, "DHCP", "Received DHCP_OFFER"), &c_terms));
        assert!(!f.matches(&entry(Severity::Info, "DHCP", "Send DHCP_DISCOVER"), &c_terms));
        assert!(!f.matches(&entry(Severity::Info, "DHCP", "Received DHCP_ACK"), &c_terms));

        f.query = "-sshd -getsockopt".into();
        let c_exc = f.compile();
        assert!(!f.matches(&entry(Severity::Info, "sshd-session", "Accepted"), &c_exc));
        assert!(!f.matches(&entry(Severity::Info, "kernel", "IPv4::getsockopt()"), &c_exc));
        assert!(f.matches(&entry(Severity::Info, "kernel", "wlan ready"), &c_exc));

        f.use_regex = true;
        f.query = "wifi|dhcp".into();
        let c2 = f.compile();
        assert!(f.matches(&entry(Severity::Info, "net_server", "WiFi connected"), &c2));
        assert!(!f.matches(&entry(Severity::Info, "audio", "Mixer ready"), &c2));
    }

    #[test]
    fn excluded_teams_and_markers_behave_properly() {
        let mut f = LogFilter::default();
        f.toggle_exclude_team("sshd-session");
        assert!(f.is_team_excluded("sshd-session"));
        let c = f.compile();
        assert!(!f.matches(&entry(Severity::Info, "SSHD-SESSION", "Accepted"), &c));
        assert!(f.matches(&entry(Severity::Info, "kernel", "ok"), &c));

        f.severities = SeverityMask::only(Severity::Fault);
        let marker = LogEntry::marker("16:35:00", "Before Wi-Fi reconnect");
        assert!(f.matches(&marker, &c));
    }

    #[test]
    fn invalid_regex_error_is_collapsed_to_single_line() {
        let f = LogFilter {
            query: "DHCP[bad".into(),
            use_regex: true,
            ..Default::default()
        };
        match f.compile() {
            CompiledQuery::InvalidRegex(msg) => {
                assert!(!msg.contains('\n'), "regex error must be single-line: {msg}");
                assert!(!msg.contains('\r'));
                assert!(msg.len() <= 120);
                assert!(!msg.is_empty());
            }
            _ => panic!("expected InvalidRegex"),
        }
    }

    #[test]
    fn saved_filter_sanitizes_bidi_and_caps_oversized_fields() {
        let evil = SavedFilter {
            name: "\u{202E}Spoof\x1b[31m".to_string(),
            query: "a ".repeat(500),
            use_regex: false,
            severity: None,
            team: Some("team\x00name".to_string()),
            excluded_teams: (0..200).map(|i| format!("TEAM_{i}")).collect(),
            built_in: false,
        };
        let clean = evil.sanitized().unwrap();
        assert_eq!(clean.name, "Spoof");
        assert!(clean.query.chars().count() <= MAX_QUERY_CHARS);
        assert_eq!(clean.team.as_deref(), Some("teamname"));
        assert_eq!(clean.excluded_teams.len(), MAX_EXCLUDED_TEAMS);
        assert_eq!(clean.excluded_teams[0], "team_0");
    }
}
