// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{LogEntry, Severity, sanitize_log_text};

/// Parse a single Haiku `/var/log/syslog` or generic log line into a `LogEntry`.
pub fn parse_syslog_line(raw: &str, source_label: &str) -> Option<LogEntry> {
    let clean = sanitize_log_text(raw);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (timestamp, rest) = extract_timestamp(trimmed);
    let (team, pid, is_kernel, message) = extract_emitter(rest);
    let severity = classify_severity(&team, &message);

    Some(LogEntry {
        id: 0,
        timestamp,
        severity,
        team,
        pid,
        message,
        raw_line: trimmed.to_string(),
        source_label: sanitize_log_text(source_label),
        is_kernel,
        is_marker: false,
        crash_frames: Vec::new(),
    })
}

/// Parse a Haiku `debug_server` crash report file (`.report`) into a single `Fault`
/// `LogEntry` with extracted crash reason, timestamp, stack frames, and newline-preserving
/// sanitized raw preview.
pub fn parse_crash_report(filename: &str, content: &str) -> LogEntry {
    let clean_name = sanitize_log_text(filename);
    let mut team = clean_name
        .strip_suffix(".report")
        .unwrap_or(&clean_name)
        .to_string();
    let mut pid: Option<u32> = None;
    let mut timestamp = "Crash".to_string();
    let mut reason = String::new();
    let mut frames: Vec<String> = Vec::new();
    let mut raw_lines: Vec<String> = Vec::new();
    let mut raw_bytes = 0usize;
    const MAX_RAW_PREVIEW_BYTES: usize = 4096;

    for line in content.lines().take(512) {
        let s = sanitize_log_text(line);
        if raw_bytes < MAX_RAW_PREVIEW_BYTES {
            let remaining = MAX_RAW_PREVIEW_BYTES.saturating_sub(raw_bytes);
            if s.len() <= remaining {
                raw_bytes = raw_bytes.saturating_add(s.len() + 1);
                raw_lines.push(s.clone());
            } else {
                let trunc: String = s
                    .chars()
                    .scan(0usize, |acc, c| {
                        let next = *acc + c.len_utf8();
                        if next <= remaining {
                            *acc = next;
                            Some(c)
                        } else {
                            None
                        }
                    })
                    .collect();
                raw_bytes = MAX_RAW_PREVIEW_BYTES;
                raw_lines.push(trunc);
            }
        }

        let t = s.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(after) = t.strip_prefix("Debug information for team ") {
            if let Some((path_part, pid_part)) = after.rsplit_once('(') {
                let path_trimmed = path_part.trim();
                if let Some(base) = path_trimmed.rsplit('/').next()
                    && !base.is_empty()
                {
                    team = base.to_string();
                }
                let digits: String = pid_part.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(parsed) = digits.parse::<u32>() {
                    pid = Some(parsed);
                }
            }
        } else if timestamp == "Crash"
            && let Some(date_val) = t.strip_prefix("Date:")
        {
            let trimmed_date = date_val.trim();
            if let Some(time_tok) = trimmed_date
                .split_whitespace()
                .find(|tok| tok.len() == 8 && tok.as_bytes()[2] == b':' && tok.as_bytes()[5] == b':')
            {
                timestamp = time_tok.to_string();
            }
        } else if reason.is_empty()
            && !t.starts_with("CPUs:")
            && (t.contains("stopped:")
                || t.contains("Segment violation")
                || t.contains("Violation")
                || t.contains("Abort")
                || t.contains("Illegal instruction")
                || t.contains("signal")
                || t.starts_with("State:"))
        {
            reason = t.to_string();
        } else if (t.starts_with("0x") || t.starts_with('#') || t.contains(" + 0x"))
            && frames.len() < 48
        {
            frames.push(t.to_string());
        }
    }

    let message = if reason.is_empty() {
        format!("Crash report: {clean_name} ({} stack frames)", frames.len())
    } else {
        reason
    };

    LogEntry {
        id: 0,
        timestamp,
        severity: Severity::Fault,
        team,
        pid,
        message,
        raw_line: raw_lines.join("\n"),
        source_label: clean_name,
        is_kernel: false,
        is_marker: false,
        crash_frames: frames,
    }
}

fn is_month_abbrev(tok: &str) -> bool {
    matches!(
        tok,
        "Jan"
            | "Feb"
            | "Mar"
            | "Apr"
            | "May"
            | "Jun"
            | "Jul"
            | "Aug"
            | "Sep"
            | "Oct"
            | "Nov"
            | "Dec"
    )
}

fn extract_timestamp(line: &str) -> (String, &str) {
    // ISO-like: `2026-12-27 14:22:01 ...` or `2026-12-27T14:22:01 ...`
    if line.len() >= 19 {
        let b = line.as_bytes();
        let digits_ok = b[0..4].iter().all(u8::is_ascii_digit)
            && b[5..7].iter().all(u8::is_ascii_digit)
            && b[8..10].iter().all(u8::is_ascii_digit)
            && b[11..13].iter().all(u8::is_ascii_digit)
            && b[14..16].iter().all(u8::is_ascii_digit)
            && b[17..19].iter().all(u8::is_ascii_digit);
        if digits_ok
            && b[4] == b'-'
            && b[7] == b'-'
            && (b[10] == b' ' || b[10] == b'T')
            && b[13] == b':'
            && b[16] == b':'
        {
            let ts = &line[11..19];
            let rest = line[19..].trim_start();
            return (ts.to_string(), rest);
        }
    }
    // Classic syslog: `Dec  7 14:22:01 ...` or `Dec 27 14:22:01 ...`
    if line.len() >= 15
        && let Some(month) = line.get(0..3)
        && is_month_abbrev(month)
        && line.as_bytes()[3] == b' '
    {
        let after_month = line[4..].trim_start();
        if let Some((day, after_day)) = after_month.split_once(' ')
            && !day.is_empty()
            && day.len() <= 2
            && day.bytes().all(|b| b.is_ascii_digit())
        {
            let after_day = after_day.trim_start();
            if let Some((hms, rest)) = after_day.split_once(' ')
                && hms.len() == 8
                && hms.as_bytes()[2] == b':'
                && hms.as_bytes()[5] == b':'
            {
                return (hms.to_string(), rest.trim_start());
            }
        }
    }
    ("—".to_string(), line)
}

fn is_bare_facility(head: &str) -> bool {
    matches!(
        head,
        "USER" | "DAEMON" | "AUTH" | "AUTHPRIV" | "MAIL" | "SYSLOG" | "LOCAL0" | "LOCAL1"
    )
}

fn is_team_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn extract_emitter(rest: &str) -> (String, Option<u32>, bool, String) {
    if let Some(msg) = rest.strip_prefix("KERN:") {
        return ("kernel".to_string(), Some(1), true, msg.trim().to_string());
    }
    if let Some(after_user) = rest.strip_prefix("USER ")
        && let Some((head, msg)) = after_user.split_once(':')
        && !head.is_empty()
        && head.len() <= 48
        && !head.contains("  ")
    {
        let (team, pid) = parse_team_and_pid(head.trim());
        return (team, pid, false, msg.trim().to_string());
    }
    if let Some((head, msg)) = rest.split_once(':')
        && !head.is_empty()
        && head.len() <= 48
        && !head.contains("  ")
    {
        let head_trimmed = head.trim();
        let msg_trimmed = msg.trim();
        if is_bare_facility(head_trimmed) {
            if msg_trimmed.starts_with("ServerApp ") {
                return (
                    "app_server".to_string(),
                    None,
                    false,
                    msg_trimmed.to_string(),
                );
            }
            if let Some((sub_head, sub_msg)) = msg_trimmed.split_once(':') {
                let (sub_team, sub_pid) = parse_team_and_pid(sub_head.trim());
                if is_team_token(&sub_team) {
                    return (sub_team, sub_pid, false, sub_msg.trim().to_string());
                }
            }
            return (
                head_trimmed.to_ascii_lowercase(),
                None,
                false,
                msg_trimmed.to_string(),
            );
        }

        let (team, pid) = parse_team_and_pid(head_trimmed);
        let is_kern = team.eq_ignore_ascii_case("kern") || team.eq_ignore_ascii_case("kernel");
        return (
            if is_kern { "kernel".to_string() } else { team },
            pid,
            is_kern,
            msg_trimmed.to_string(),
        );
    }
    ("system".to_string(), None, false, rest.to_string())
}

fn parse_team_and_pid(head: &str) -> (String, Option<u32>) {
    let trimmed = head.trim();
    let stripped = [
        "AUTH ", "AUTHPRIV ", "DAEMON ", "USER ", "MAIL ", "SYSLOG ", "LOCAL0 ", "LOCAL1 ",
    ]
    .iter()
    .find_map(|p| trimmed.strip_prefix(p))
    .unwrap_or(trimmed)
    .trim();

    if let Some((name_part, bracket_part)) = stripped.rsplit_once('[') {
        let pid_str = bracket_part.trim_end_matches(']');
        if let Ok(pid) = pid_str.parse::<u32>() {
            let clean_name = name_part.trim().trim_matches('\'').trim_matches('"');
            return (
                if clean_name.is_empty() {
                    "system".to_string()
                } else {
                    clean_name.to_string()
                },
                Some(pid),
            );
        }
    }
    let clean_name = stripped.trim_matches('\'').trim_matches('"');
    (
        if clean_name.is_empty() {
            "system".to_string()
        } else {
            clean_name.to_string()
        },
        None,
    )
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let h = haystack.as_bytes();
    let w = word.as_bytes();
    if w.is_empty() || w.len() > h.len() {
        return false;
    }
    let step = word.chars().next().map_or(1, char::len_utf8);
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !h[abs - 1].is_ascii_alphanumeric();
        let right = abs + w.len();
        let right_ok = right == h.len() || !h[right].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + step;
    }
    false
}

fn contains_unnegated_word(haystack: &str, word: &str) -> bool {
    let h = haystack.as_bytes();
    let w = word.as_bytes();
    if w.is_empty() || w.len() > h.len() {
        return false;
    }
    let step = word.chars().next().map_or(1, char::len_utf8);
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !h[abs - 1].is_ascii_alphanumeric();
        let right = abs + w.len();
        let right_ok = right == h.len() || !h[right].is_ascii_alphanumeric();
        if left_ok && right_ok {
            let prefix = haystack[..abs].trim_end();
            let negated = prefix.ends_with("no")
                && (prefix.len() == 2
                    || !prefix.as_bytes()[prefix.len() - 3].is_ascii_alphanumeric())
                || prefix.ends_with('0')
                    && (prefix.len() == 1
                        || !prefix.as_bytes()[prefix.len() - 2].is_ascii_alphanumeric());
            // Ignore PCIe capability descriptor "Advanced Error Reporting"
            let pci_cap = prefix.ends_with("advanced") && haystack[right..].starts_with(" reporting");
            if !negated && !pci_cap {
                return true;
            }
        }
        start = abs + step;
    }
    false
}

fn classify_severity(team: &str, msg: &str) -> Severity {
    let lower = msg.to_ascii_lowercase();
    if contains_word(&lower, "panic")
        || contains_word(&lower, "fault")
        || contains_word(&lower, "segfault")
        || contains_word(&lower, "fatal")
        || contains_word(&lower, "crash")
        || contains_word(&lower, "crashed")
        || lower.contains("segment violation")
        || lower.contains("kernel debugger")
        || lower.contains("general protection")
        || team.eq_ignore_ascii_case("debug_server")
    {
        return Severity::Fault;
    }
    let has_timeout = (contains_word(&lower, "timeout") && !lower.contains("timeout shift"))
        || lower.contains("timed out");
    if contains_unnegated_word(&lower, "error")
        || contains_unnegated_word(&lower, "errors")
        || contains_word(&lower, "failed")
        || contains_word(&lower, "failure")
        || contains_word(&lower, "denied")
        || contains_word(&lower, "unreachable")
        || contains_word(&lower, "corrupt")
        || contains_word(&lower, "corrupted")
        || has_timeout
    {
        return Severity::Error;
    }
    if contains_word(&lower, "warn")
        || contains_word(&lower, "warning")
        || contains_word(&lower, "deprecated")
        || contains_word(&lower, "retry")
        || contains_word(&lower, "fallback")
        || contains_word(&lower, "throttled")
        || contains_word(&lower, "throttling")
    {
        return Severity::Warning;
    }
    Severity::Info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_haiku_kernel_and_user_syslog_lines() {
        let e1 =
            parse_syslog_line("2026-12-27 09:15:42 KERN: nvme: device ready", "syslog").unwrap();
        assert_eq!(e1.timestamp, "09:15:42");
        assert_eq!(e1.team, "kernel");
        assert!(e1.is_kernel);
        assert_eq!(e1.severity, Severity::Info);

        let e2 = parse_syslog_line(
            "USER 'app_server'[112]: Warning: slow frame blit fallback",
            "syslog",
        )
        .unwrap();
        assert_eq!(e2.team, "app_server");
        assert_eq!(e2.pid, Some(112));
        assert_eq!(e2.severity, Severity::Warning);

        let e3 = parse_syslog_line(
            "2026-12-27 09:16:00 net_server[88]: DHCP lease failed: timeout",
            "syslog",
        )
        .unwrap();
        assert_eq!(e3.team, "net_server");
        assert_eq!(e3.pid, Some(88));
        assert_eq!(e3.severity, Severity::Error);

        let e4 = parse_syslog_line(
            "2026-12-27 09:16:05 AUTH 'sshd-session'[402]: Accepted publickey",
            "syslog",
        )
        .unwrap();
        assert_eq!(e4.team, "sshd-session");
        assert_eq!(e4.pid, Some(402));
    }

    #[test]
    fn parses_classic_syslog_single_digit_day_and_utf8_safety() {
        let e1 = parse_syslog_line("Dec  7 14:22:01 daemon[42]: started", "syslog").unwrap();
        assert_eq!(e1.timestamp, "14:22:01");
        assert_eq!(e1.team, "daemon");
        assert_eq!(e1.pid, Some(42));

        let evil = "0000-00-00 00:00:0é: bad utf8 boundary";
        let e2 = parse_syslog_line(evil, "syslog").unwrap();
        assert_eq!(e2.timestamp, "—");
    }

    #[test]
    fn parses_real_haiku_debug_server_crash_report_without_cpus_hijack_and_keeps_newlines() {
        let report = "\
Debug information for team /boot/system/apps/WebPositive (412):
CPU(s): 8x Intel Core i7
CPUs: 8, memory: 16384 MB, used 1024 MB
Date: Mon Dec 28 16:45:12 2026
Thread 415 stopped: Segment violation occurred at 0x0000000000000018
0x00007f01a000  libwebkit.so + 0x1234
0x00007f01b000  WebPositive + 0x0567
";
        let entry = parse_crash_report("WebPositive-412.report", report);
        assert_eq!(entry.severity, Severity::Fault);
        assert_eq!(entry.team, "WebPositive");
        assert_eq!(entry.pid, Some(412));
        assert_eq!(entry.timestamp, "16:45:12");
        assert_eq!(entry.crash_frames.len(), 2);
        assert!(
            entry.message.contains("Segment violation"),
            "reason should not be hijacked by CPUs: got '{}'",
            entry.message
        );
        assert!(
            entry.raw_line.lines().count() >= 5,
            "raw_line must preserve line breaks for Inspector Raw mode"
        );
    }

    #[test]
    fn avoids_false_positive_severity_and_parses_user_facility_lines() {
        let e1 = parse_syslog_line(
            "2026-12-28 16:09:31 USER: media_server: default audio output \"HD Audio\" is present again; using it",
            "/var/log/syslog",
        )
        .unwrap();
        assert_eq!(e1.team, "media_server");
        assert_eq!(e1.severity, Severity::Info);

        let e2 = parse_syslog_line(
            "2026-12-28 16:09:31 DAEMON 'DHCP': /dev/net/broadcom43xxac/0: DHCP status = No error",
            "/var/log/syslog",
        )
        .unwrap();
        assert_eq!(e2.team, "DHCP");
        assert_eq!(e2.severity, Severity::Info);

        let e3 = parse_syslog_line(
            "2026-12-28 16:09:31 DAEMON 'DHCP': /dev/net/broadcom43xxac/0: Timeout shift: 500 msecs (try 1)",
            "/var/log/syslog",
        )
        .unwrap();
        assert_eq!(e3.team, "DHCP");
        assert_eq!(e3.severity, Severity::Info);

        let e4 = parse_syslog_line(
            "2026-12-28 16:17:01 KERN: b43-bcmn0:1: TX fault: width 3",
            "/var/log/syslog",
        )
        .unwrap();
        assert_eq!(e4.team, "kernel");
        assert_eq!(e4.severity, Severity::Fault);

        let e5 = parse_syslog_line(
            "2026-12-28 16:15:40 USER: ServerApp application/x-vnd.RenkuOS-Console: ServerWindow doesn't respond!",
            "/var/log/syslog",
        )
        .unwrap();
        assert_eq!(e5.team, "app_server");
        assert!(e5.message.contains("ServerWindow doesn't respond"));

        let e6 = parse_syslog_line(
            "2026-12-28 16:32:10 KERN: PCI: Extended capabilities: Serial Number, Advanced Error Reporting, Virtual Channel",
            "/var/log/syslog",
        )
        .unwrap();
        assert_eq!(e6.severity, Severity::Info);
    }
}
