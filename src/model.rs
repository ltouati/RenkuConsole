// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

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

    pub const fn index(self) -> usize {
        match self {
            Severity::Info => 0,
            Severity::Warning => 1,
            Severity::Error => 2,
            Severity::Fault => 3,
        }
    }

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

/// Multi-select severity filter mask. All 4 enabled represents "All".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SeverityMask {
    bits: [bool; 4],
}

impl Default for SeverityMask {
    fn default() -> Self {
        Self::ALL
    }
}

impl SeverityMask {
    pub const ALL: Self = Self {
        bits: [true, true, true, true],
    };

    pub const fn only(sev: Severity) -> Self {
        let mut bits = [false; 4];
        bits[sev.index()] = true;
        Self { bits }
    }

    pub const fn is_all(self) -> bool {
        self.bits[0] && self.bits[1] && self.bits[2] && self.bits[3]
    }

    pub const fn contains(self, sev: Severity) -> bool {
        self.bits[sev.index()]
    }

    /// Toggle a severity chip:
    /// - When all 4 are active ("All"), clicking a specific chip isolates it.
    /// - Otherwise, toggle that chip; if none remain active, reset to `ALL`.
    pub fn toggle_chip(&mut self, sev: Severity) {
        if self.is_all() {
            *self = Self::only(sev);
            return;
        }
        let idx = sev.index();
        self.bits[idx] = !self.bits[idx];
        if !self.bits.iter().any(|&b| b) {
            *self = Self::ALL;
        }
    }

    pub fn from_preset_str(spec: Option<&str>) -> Self {
        let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::ALL;
        };
        let mut bits = [false; 4];
        for tok in raw.split(',') {
            match tok.trim().to_ascii_lowercase().as_str() {
                "all" => return Self::ALL,
                "info" => bits[Severity::Info.index()] = true,
                "warning" | "warn" => bits[Severity::Warning.index()] = true,
                "error" | "err" => bits[Severity::Error.index()] = true,
                "fault" => bits[Severity::Fault.index()] = true,
                "warning+" | "warn+" => {
                    bits[Severity::Warning.index()] = true;
                    bits[Severity::Error.index()] = true;
                    bits[Severity::Fault.index()] = true;
                }
                "error+" | "err+" => {
                    bits[Severity::Error.index()] = true;
                    bits[Severity::Fault.index()] = true;
                }
                _ => {}
            }
        }
        if bits.iter().any(|&b| b) {
            Self { bits }
        } else {
            Self::ALL
        }
    }

    pub fn to_preset_str(self) -> Option<String> {
        if self.is_all() {
            return None;
        }
        if !self.contains(Severity::Info)
            && !self.contains(Severity::Warning)
            && self.contains(Severity::Error)
            && self.contains(Severity::Fault)
        {
            return Some("error+".to_string());
        }
        let parts: Vec<&'static str> = Severity::ALL
            .into_iter()
            .filter(|&s| self.contains(s))
            .map(Severity::as_str)
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(","))
        }
    }
}

pub fn is_report_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("report"))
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
            LogSource::LiveSyslog | LogSource::KernelBoot => Some(PathBuf::from("/var/log/syslog")),
            LogSource::CrashReports => Some(PathBuf::from("/var/log/debug_reports")),
            LogSource::OldSyslog => {
                Some(crate::source::resolve_previous_syslog_path(Path::new("/var/log")))
            }
            LogSource::CustomFile(p) => Some(p.clone()),
        }
    }

    /// Whether this source supports live tail streaming (excludes static `.report` files).
    pub fn supports_live_tail(&self) -> bool {
        match self {
            LogSource::LiveSyslog | LogSource::KernelBoot => true,
            LogSource::CustomFile(p) => !is_report_path(p),
            LogSource::CrashReports | LogSource::OldSyslog => false,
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
    pub is_marker: bool,
    pub crash_frames: Vec<String>,
}

impl LogEntry {
    pub fn marker(timestamp: impl Into<String>, label: impl Into<String>) -> Self {
        let ts = sanitize_log_text(&timestamp.into());
        let lbl = sanitize_log_text(&label.into());
        let raw = format!("--- {lbl} ({ts}) ---");
        Self {
            id: 0,
            timestamp: ts,
            severity: Severity::Info,
            team: String::new(),
            pid: None,
            message: lbl,
            raw_line: raw,
            source_label: "marker".to_string(),
            is_kernel: false,
            is_marker: true,
            crash_frames: Vec::new(),
        }
    }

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
        self.next_id = self.next_id.saturating_add(1).max(1);
        entry.id = id;
        let bytes = entry.approx_bytes();

        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(bytes) > self.max_bytes)
        {
            self.evict_oldest();
        }

        self.total_bytes = self.total_bytes.saturating_add(bytes);
        if !entry.is_marker {
            self.counts.inc(entry.severity);
            if !entry.team.is_empty() {
                *self.team_counts.entry(entry.team.clone()).or_insert(0) += 1;
            }
        }
        self.entries.push_back(entry);
        id
    }

    fn evict_oldest(&mut self) {
        if let Some(old) = self.entries.pop_front() {
            self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes());
            if !old.is_marker {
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

    /// O(log N) lookup by monotonically increasing entry ID.
    pub fn get_by_id(&self, id: u64) -> Option<&LogEntry> {
        self.entries
            .binary_search_by_key(&id, |e| e.id)
            .ok()
            .and_then(|idx| self.entries.get(idx))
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

/// Returns true for dangerous invisible directional / tag / separator code points.
pub fn is_unsafe_display_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Strip ANSI CSI/OSC/DCS/APC/PM/SOS escape sequences, C0/C1 control characters
/// (except `\t`), Unicode BiDi overrides/isolates, BOM, and Unicode Tag chars.
/// Strictly caps output length to `MAX_LINE_BYTES` bytes.
pub fn sanitize_log_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_LINE_BYTES));
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if out.len() >= MAX_LINE_BYTES {
            break;
        }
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
                // OSC (`]`), DCS (`P`), APC (`_`), PM (`^`), SOS (`X`) -> BEL or ST (`ESC \`)
                Some(']' | 'P' | '_' | '^' | 'X') => {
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
        if ch == '\t' {
            if out.len() + 2 > MAX_LINE_BYTES {
                break;
            }
            out.push_str("  ");
            continue;
        }
        if is_unsafe_display_char(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_LINE_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

/// Compute a safe, finite HiDPI UI scale factor in `[1.0, 2.0]`.
pub fn safe_ui_scale(plain_font_size: f32) -> f32 {
    if !plain_font_size.is_finite() || plain_font_size <= 0.0 {
        return 1.0;
    }
    (plain_font_size / 12.0).clamp(1.0, 2.0)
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
            is_marker: false,
            crash_frames: Vec::new(),
        }
    }

    #[test]
    fn ring_buffer_enforces_entry_limit_updates_counts_and_binary_searches_id() {
        let mut buf = LogRingBuffer::new(3, 1024 * 1024);
        let id1 = buf.push(sample_entry(Severity::Info, "kernel", "m1"));
        let id2 = buf.push(sample_entry(Severity::Warning, "app_server", "m2"));
        let id3 = buf.push(sample_entry(Severity::Error, "kernel", "m3"));
        let id4 = buf.push(sample_entry(Severity::Fault, "net_server", "m4"));

        assert_eq!(buf.len(), 3);
        assert_eq!(buf.counts().info, 0);
        assert_eq!(buf.counts().warning, 1);
        assert_eq!(buf.counts().error, 1);
        assert_eq!(buf.counts().fault, 1);
        assert!(buf.get_by_id(id1).is_none());
        assert_eq!(buf.get_by_id(id2).unwrap().message, "m2");
        assert_eq!(buf.get_by_id(id3).unwrap().message, "m3");
        assert_eq!(buf.get_by_id(id4).unwrap().message, "m4");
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
    fn markers_do_not_distort_severity_or_team_counts() {
        let mut buf = LogRingBuffer::new(10, 64 * 1024);
        buf.push(sample_entry(Severity::Info, "kernel", "boot"));
        buf.push(LogEntry::marker("16:30:00", "Marker #1"));
        assert_eq!(buf.len(), 2);
        assert_eq!(buf.counts().total(), 1);
        assert_eq!(buf.top_teams(5), vec![("kernel".to_string(), 1)]);
        assert!(buf.get(1).unwrap().is_marker);
    }

    #[test]
    fn severity_mask_toggles_multi_select_and_round_trips_presets() {
        let mut mask = SeverityMask::ALL;
        assert!(mask.is_all());

        mask.toggle_chip(Severity::Error);
        assert!(!mask.is_all());
        assert!(mask.contains(Severity::Error));
        assert!(!mask.contains(Severity::Fault));

        mask.toggle_chip(Severity::Fault);
        assert!(mask.contains(Severity::Error) && mask.contains(Severity::Fault));
        assert_eq!(mask.to_preset_str().as_deref(), Some("error+"));
        assert_eq!(SeverityMask::from_preset_str(Some("error+")), mask);

        mask.toggle_chip(Severity::Error);
        mask.toggle_chip(Severity::Fault);
        assert!(mask.is_all());
        assert_eq!(mask.to_preset_str(), None);

        let combo = SeverityMask::from_preset_str(Some("warning,error"));
        assert!(combo.contains(Severity::Warning));
        assert!(combo.contains(Severity::Error));
        assert!(!combo.contains(Severity::Info));
        assert!(!combo.contains(Severity::Fault));
    }

    #[test]
    fn sanitize_strips_ansi_dcs_bidi_tags_and_enforces_tab_byte_cap() {
        let evil = "\x1b[31mFAKE\x1b[0m \x1bPpayload\x1b\\ \u{202E}rev\u{202C}\u{FEFF}\u{E0041}\x00\tok";
        assert_eq!(sanitize_log_text(evil), "FAKE  rev  ok");

        let near_cap = format!("{}\t", "a".repeat(MAX_LINE_BYTES - 1));
        assert!(sanitize_log_text(&near_cap).len() <= MAX_LINE_BYTES);

        assert_eq!(safe_ui_scale(f32::NAN), 1.0);
        assert_eq!(safe_ui_scale(18.0), 1.5);
        assert!(!LogSource::CustomFile(PathBuf::from("/tmp/app.report")).supports_live_tail());
        assert!(LogSource::CustomFile(PathBuf::from("/tmp/app.log")).supports_live_tail());
    }
}
