// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

/// Maximum number of log entries retained in the ring buffer.
pub const MAX_ENTRIES: usize = 100_000;
/// Maximum estimated heap byte budget for retained log entries (64 MiB).
pub const MAX_BYTES: usize = 64 * 1024 * 1024;
/// Maximum length of a single sanitized line/message stored in memory.
pub const MAX_LINE_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Error,
    Fault,
}

impl Severity {
    pub const ALL: [Severity; 4] = [
        Severity::Info,
        Severity::Warning,
        Severity::Error,
        Severity::Fault,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Warning => "Warning",
            Severity::Error => "Error",
            Severity::Fault => "Fault",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warning => "WARN",
            Severity::Error => "ERR",
            Severity::Fault => "FAULT",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
            Severity::Fault => "fault",
        }
    }

    /// Accent color (0xRRGGBB) for severity badges.
    pub fn color_rgb(self) -> u32 {
        match self {
            Severity::Info => 0x2F7CF6,
            Severity::Warning => 0xD98218,
            Severity::Error => 0xDC3545,
            Severity::Fault => 0x9B2C9B,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LogSource {
    LiveSyslog,
    KernelBoot,
    CrashReports,
    OldSyslog,
    CustomFile(PathBuf),
}

impl LogSource {
    pub fn id(&self) -> String {
        match self {
            LogSource::LiveSyslog => "live_syslog".to_string(),
            LogSource::KernelBoot => "kernel_boot".to_string(),
            LogSource::CrashReports => "crash_reports".to_string(),
            LogSource::OldSyslog => "old_syslog".to_string(),
            LogSource::CustomFile(p) => format!("file:{}", p.display()),
        }
    }

    pub fn default_path(&self) -> Option<PathBuf> {
        match self {
            LogSource::LiveSyslog => Some(PathBuf::from("/var/log/syslog")),
            LogSource::KernelBoot => Some(PathBuf::from("/var/log/syslog")),
            LogSource::CrashReports => Some(PathBuf::from("/var/log/debug_reports")),
            LogSource::OldSyslog => Some(PathBuf::from("/var/log/syslog.old")),
            LogSource::CustomFile(p) => Some(p.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp: String,
    pub severity: Severity,
    pub team: String,
    pub pid: Option<u32>,
    pub message: String,
    pub raw_line: String,
    pub source_label: String,
    pub is_kernel: bool,
    pub crash_frames: Vec<String>,
}

impl LogEntry {
    pub fn approx_bytes(&self) -> usize {
        self.timestamp.len()
            + self.team.len()
            + self.message.len()
            + self.raw_line.len()
            + self.source_label.len()
            + self.crash_frames.iter().map(String::len).sum::<usize>()
            + std::mem::size_of::<Self>()
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SeverityCounts {
    pub info: usize,
    pub warning: usize,
    pub error: usize,
    pub fault: usize,
}

impl SeverityCounts {
    pub fn total(&self) -> usize {
        self.info + self.warning + self.error + self.fault
    }

    pub fn get(&self, sev: Severity) -> usize {
        match sev {
            Severity::Info => self.info,
            Severity::Warning => self.warning,
            Severity::Error => self.error,
            Severity::Fault => self.fault,
        }
    }

    fn inc(&mut self, sev: Severity) {
        match sev {
            Severity::Info => self.info += 1,
            Severity::Warning => self.warning += 1,
            Severity::Error => self.error += 1,
            Severity::Fault => self.fault += 1,
        }
    }

    fn dec(&mut self, sev: Severity) {
        match sev {
            Severity::Info => self.info = self.info.saturating_sub(1),
            Severity::Warning => self.warning = self.warning.saturating_sub(1),
            Severity::Error => self.error = self.error.saturating_sub(1),
            Severity::Fault => self.fault = self.fault.saturating_sub(1),
        }
    }
}

/// Bounded FIFO ring buffer enforcing both entry-count and heap-byte ceilings.
#[derive(Debug)]
pub struct LogRingBuffer {
    entries: VecDeque<LogEntry>,
    max_entries: usize,
    max_bytes: usize,
    total_bytes: usize,
    next_id: u64,
    counts: SeverityCounts,
    team_counts: HashMap<String, usize>,
}

impl Default for LogRingBuffer {
    fn default() -> Self {
        Self::new(MAX_ENTRIES, MAX_BYTES)
    }
}

impl LogRingBuffer {
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1024),
            total_bytes: 0,
            next_id: 1,
            counts: SeverityCounts::default(),
            team_counts: HashMap::new(),
        }
    }

    pub fn push(&mut self, mut entry: LogEntry) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        entry.id = id;
        let bytes = entry.approx_bytes();

        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(bytes) > self.max_bytes)
        {
            self.evict_oldest();
        }

        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.counts.inc(entry.severity);
        *self.team_counts.entry(entry.team.clone()).or_insert(0) += 1;
        self.entries.push_back(entry);
        id
    }

    fn evict_oldest(&mut self) {
        if let Some(old) = self.entries.pop_front() {
            self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes());
            self.counts.dec(old.severity);
            if let Some(c) = self.team_counts.get_mut(&old.team) {
                if *c <= 1 {
                    self.team_counts.remove(&old.team);
                } else {
                    *c -= 1;
                }
            }
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
        self.counts = SeverityCounts::default();
        self.team_counts.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn counts(&self) -> SeverityCounts {
        self.counts
    }

    pub fn iter(&self) -> impl Iterator<Item = &LogEntry> {
        self.entries.iter()
    }

    pub fn get(&self, idx: usize) -> Option<&LogEntry> {
        self.entries.get(idx)
    }

    /// Top active team emitters sorted by descending count then alphabetically.
    pub fn top_teams(&self, limit: usize) -> Vec<(String, usize)> {
        let mut list: Vec<(String, usize)> = self
            .team_counts
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        list.truncate(limit);
        list
    }
}

/// Strip ANSI CSI/OSC escape sequences, C0/C1 control characters (except `\t`),
/// and Unicode BiDi override/isolate controls to prevent log-spoofing attacks.
pub fn sanitize_log_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_LINE_BYTES));
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if out.len() >= MAX_LINE_BYTES {
            break;
        }
        // Strip ANSI escape sequences: ESC '[' ... final byte (0x40..=0x7E)
        // or ESC ']' ... BEL / ST.
        if ch == '\x1B' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                    continue;
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1B' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                    continue;
                }
                _ => continue,
            }
        }
        // Strip Unicode BiDi override / isolate / directional marks and line/paragraph separators.
        if matches!(
            ch,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{2028}'
                | '\u{2029}'
        ) {
            continue;
        }
        // Strip C0/C1 control chars except tab (normalized to spaces).
        if ch == '\t' {
            out.push_str("  ");
            continue;
        }
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_LINE_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(sev: Severity, team: &str, msg: &str) -> LogEntry {
        LogEntry {
            id: 0,
            timestamp: "12:00:00".into(),
            severity: sev,
            team: team.into(),
            pid: Some(42),
            message: msg.into(),
            raw_line: msg.into(),
            source_label: "syslog".into(),
            is_kernel: team == "kernel",
            crash_frames: Vec::new(),
        }
    }

    #[test]
    fn ring_buffer_enforces_entry_limit_and_updates_counts() {
        let mut buf = LogRingBuffer::new(3, 1024 * 1024);
        buf.push(sample_entry(Severity::Info, "kernel", "m1"));
        buf.push(sample_entry(Severity::Warning, "app_server", "m2"));
        buf.push(sample_entry(Severity::Error, "kernel", "m3"));
        buf.push(sample_entry(Severity::Fault, "net_server", "m4"));

        assert_eq!(buf.len(), 3);
        assert_eq!(buf.counts().info, 0);
        assert_eq!(buf.counts().warning, 1);
        assert_eq!(buf.counts().error, 1);
        assert_eq!(buf.counts().fault, 1);
        assert_eq!(buf.get(0).unwrap().message, "m2");
    }

    #[test]
    fn ring_buffer_enforces_byte_limit() {
        let mut buf = LogRingBuffer::new(100, 1024);
        for i in 0..20 {
            let msg = format!("entry-{i}-{}", "x".repeat(120));
            buf.push(sample_entry(Severity::Info, "team", &msg));
        }
        assert!(buf.total_bytes() <= 1024);
        assert!(buf.len() < 10);
    }

    #[test]
    fn sanitize_strips_ansi_bidi_and_controls() {
        let evil = "\x1b[31mFAKE\x1b[0m \u{202E}reversed\u{202C}\x00\x07\tok";
        assert_eq!(sanitize_log_text(evil), "FAKE reversed  ok");
    }
}
