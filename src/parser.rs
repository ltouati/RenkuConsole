// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{LogEntry, Severity, sanitize_log_text};

/// Parse a single Haiku `/var/log/syslog` line into a structured `LogEntry`.
///
/// Handles common Haiku formats:
/// - `KERN: <message>`
/// - `USER 'TeamName'[123]: <message>`
/// - `2026-12-27 14:22:01 KERN: <message>`
/// - `Dec 27 14:22:01 host daemon[42]: <message>`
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
        source_label: source_label.to_string(),
        is_kernel,
        crash_frames: Vec::new(),
    })
}

/// Parse a Haiku crash report file (`.report`) into a single `Fault` `LogEntry`
/// with extracted stack frames.
pub fn parse_crash_report(filename: &str, content: &str) -> LogEntry {
    let clean_name = sanitize_log_text(filename);
    let mut team = clean_name
        .strip_suffix(".report")
        .unwrap_or(&clean_name)
        .to_string();
    let mut pid: Option<u32> = None;
    let mut reason = String::new();
    let mut frames: Vec<String> = Vec::new();

    for line in content.lines().take(512) {
        let s = sanitize_log_text(line);
        let t = s.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(after) = t.strip_prefix("Debug information for team ") {
            // Format: `/boot/system/apps/Foo (1234):`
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
        } else if reason.is_empty()
            && (t.starts_with("CPU")
                || t.contains("Segment violation")
                || t.contains("Violation")
                || t.contains("Abort")
                || t.contains("Illegal instruction")
                || t.contains("signal"))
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
        timestamp: "Crash".to_string(),
        severity: Severity::Fault,
        team,
        pid,
        message,
        raw_line: sanitize_log_text(&content.chars().take(4096).collect::<String>()),
        source_label: clean_name,
        is_kernel: false,
        crash_frames: frames,
    }
}

fn extract_timestamp(line: &str) -> (String, &str) {
    // ISO-like: `2026-12-27 14:22:01 ...` or `2026-12-27T14:22:01 ...`
    // Verify all 19 prefix bytes are valid ASCII digits/separators so byte slicing
    // at 11..19 and 19.. is guaranteed to land on UTF-8 char boundaries.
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
    // Classic syslog: `Dec 27 14:22:01 ...`
    if line.len() >= 15 {
        let parts: Vec<&str> = line.splitn(4, ' ').collect();
        if parts.len() >= 4 && parts[0].len() == 3 && parts[2].contains(':') {
            return (parts[2].to_string(), parts[3].trim_start());
        }
    }
    ("—".to_string(), line)
}

fn extract_emitter(rest: &str) -> (String, Option<u32>, bool, String) {
    if let Some(msg) = rest.strip_prefix("KERN:") {
        return ("kernel".to_string(), Some(1), true, msg.trim().to_string());
    }
    if let Some(after_user) = rest.strip_prefix("USER ") {
        // `USER 'app_server'[104]: message` or `USER 'app_server': message`
        if let Some((head, msg)) = after_user.split_once(':') {
            let (team, pid) = parse_team_and_pid(head.trim());
            return (team, pid, false, msg.trim().to_string());
        }
    }
    // Generic `team[123]: message`
    if let Some((head, msg)) = rest.split_once(':')
        && !head.is_empty()
        && head.len() <= 48
        && !head.contains("  ")
    {
        let (team, pid) = parse_team_and_pid(head.trim());
        let is_kern = team.eq_ignore_ascii_case("kern") || team.eq_ignore_ascii_case("kernel");
        return (
            if is_kern { "kernel".to_string() } else { team },
            pid,
            is_kern,
            msg.trim().to_string(),
        );
    }
    ("system".to_string(), None, false, rest.to_string())
}

fn parse_team_and_pid(head: &str) -> (String, Option<u32>) {
    let trimmed = head.trim();
    // Strip Haiku syslog facility prefixes such as `AUTH 'sshd-session'`, `DAEMON 'DHCP'`, `USER 'app_server'`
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

fn classify_severity(team: &str, msg: &str) -> Severity {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("panic")
        || lower.contains("fault")
        || lower.contains("segfault")
        || lower.contains("segment violation")
        || lower.contains("fatal")
        || lower.contains("kernel debugger")
        || lower.contains("crash")
    {
        return Severity::Fault;
    }
    if lower.contains("error")
        || lower.contains("failed")
        || lower.contains("denied")
        || lower.contains("unreachable")
        || lower.contains("timeout")
        || lower.contains("corrupt")
    {
        return Severity::Error;
    }
    if lower.contains("warn")
        || lower.contains("deprecated")
        || lower.contains("retry")
        || lower.contains("fallback")
        || lower.contains("throttl")
    {
        return Severity::Warning;
    }
    if team.eq_ignore_ascii_case("debug_server") {
        return Severity::Fault;
    }
    Severity::Info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_haiku_kernel_and_user_syslog_lines() {
        let e1 = parse_syslog_line("2026-12-27 09:15:42 KERN: nvme: device ready", "syslog")
            .unwrap();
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
    fn crafted_utf8_timestamp_never_panics() {
        let evil = "0000-00-00 00:00:0é: bad utf8 boundary";
        let e = parse_syslog_line(evil, "syslog").unwrap();
        assert_eq!(e.timestamp, "—");
    }

    #[test]
    fn parses_haiku_crash_report() {
        let report = "\
Debug information for team /boot/system/apps/WebPositive (412):
Segment violation occurred
0x00007f01a000  libwebkit.so + 0x1234
0x00007f01b000  WebPositive + 0x0567
";
        let entry = parse_crash_report("WebPositive-412.report", report);
        assert_eq!(entry.severity, Severity::Fault);
        assert_eq!(entry.team, "WebPositive");
        assert_eq!(entry.pid, Some(412));
        assert_eq!(entry.crash_frames.len(), 2);
        assert!(entry.message.contains("Segment violation"));
    }
}
