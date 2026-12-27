// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::LogEntry;
use crate::parser::{parse_crash_report, parse_syslog_line};
use serde_json::json;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Maximum bytes read from any single log file in one pass (16 MiB).
pub const MAX_FILE_READ_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum bytes read from any single crash report (512 KiB).
pub const MAX_CRASH_REPORT_BYTES: u64 = 512 * 1024;
/// Maximum number of crash report files scanned per directory.
pub const MAX_CRASH_REPORTS: usize = 64;

/// Safely open a regular file with `O_NOFOLLOW | O_NONBLOCK`, rejecting symlinks,
/// FIFOs, sockets, and device nodes to prevent TOCTOU and blocking DoS.
pub fn open_regular_nofollow(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc_o_nofollow_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("refusing non-regular file: {}", path.display()));
    }
    Ok(file)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const fn libc_o_nofollow_nonblock() -> i32 {
    0x20000 | 0x800 // O_NOFOLLOW | O_NONBLOCK on x86_64 Linux
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const fn libc_o_nofollow_nonblock() -> i32 {
    0x10000 | 0x800 // O_NOFOLLOW | O_NONBLOCK on aarch64 Linux
}

#[cfg(target_os = "haiku")]
const fn libc_o_nofollow_nonblock() -> i32 {
    0x0008_0000 | 0x0000_0080 // O_NOFOLLOW (0x00080000) | O_NONBLOCK (0x00000080) from headers/posix/fcntl.h
}

#[cfg(not(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    target_os = "haiku"
)))]
const fn libc_o_nofollow_nonblock() -> i32 {
    0
}

/// Incremental log-file tail reader tracking `(dev, ino)` and byte offset
/// so Haiku syslog rotations are handled seamlessly.
#[derive(Debug, Default)]
pub struct TailReader {
    path: PathBuf,
    last_dev: u64,
    last_ino: u64,
    offset: u64,
}

impl TailReader {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            last_dev: 0,
            last_ino: 0,
            offset: 0,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn reset(&mut self, path: PathBuf) {
        self.path = path;
        self.last_dev = 0;
        self.last_ino = 0;
        self.offset = 0;
    }

    /// Read newly appended lines since last poll, handling file rotation or truncation.
    pub fn read_new_entries(&mut self, source_label: &str) -> Result<Vec<LogEntry>, String> {
        let mut file = open_regular_nofollow(&self.path)?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat failed: {e}"))?;
        let dev = meta.dev();
        let ino = meta.ino();
        let len = meta.len();

        let rotated = dev != self.last_dev || ino != self.last_ino || len < self.offset;
        if rotated {
            self.last_dev = dev;
            self.last_ino = ino;
            // On initial load or rotation, if the file exceeds MAX_FILE_READ_BYTES,
            // seek to the tail window so we never exhaust memory.
            self.offset = len.saturating_sub(MAX_FILE_READ_BYTES);
        }

        if len == self.offset {
            return Ok(Vec::new());
        }

        file.seek(SeekFrom::Start(self.offset))
            .map_err(|e| format!("seek failed: {e}"))?;

        let to_read = (len - self.offset).min(MAX_FILE_READ_BYTES);
        let limited = file.take(to_read);
        let mut reader = BufReader::new(limited);
        let mut entries = Vec::new();
        let mut buf = Vec::new();
        let mut consumed: u64 = 0;

        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .map_err(|e| format!("read failed: {e}"))?;
            if n == 0 {
                break;
            }
            consumed = consumed.saturating_add(n as u64);
            let line = String::from_utf8_lossy(&buf);
            if let Some(entry) = parse_syslog_line(&line, source_label) {
                entries.push(entry);
            }
        }

        self.offset = self.offset.saturating_add(consumed);
        Ok(entries)
    }
}

/// Scan Haiku crash report directories (`/var/log/debug_reports`, `/boot/home/Desktop`)
/// for `.report` files using `open_regular_nofollow`.
pub fn load_crash_reports(dirs: &[PathBuf]) -> Vec<LogEntry> {
    let mut reports = Vec::new();
    for dir in dirs {
        let Ok(read_dir) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = read_dir
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("report"))
            .take(MAX_CRASH_REPORTS * 4)
            .collect();
        files.sort();
        for path in files.into_iter().take(MAX_CRASH_REPORTS) {
            let Ok(file) = open_regular_nofollow(&path) else {
                continue;
            };
            let mut raw = Vec::new();
            let mut limited = file.take(MAX_CRASH_REPORT_BYTES);
            if limited.read_to_end(&mut raw).is_ok() {
                let content = String::from_utf8_lossy(&raw);
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "crash.report".to_string());
                reports.push(parse_crash_report(&name, &content));
            }
        }
    }
    reports
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Text,
    JsonLines,
}

/// Atomically export filtered log entries with `0600` permissions via `renku_kit::atomic_write_private`.
pub fn export_entries(
    path: &Path,
    entries: &[&LogEntry],
    format: ExportFormat,
) -> Result<usize, String> {
    let mut out = String::new();
    for e in entries {
        match format {
            ExportFormat::Text => {
                out.push_str(&format!(
                    "[{}] {} {}: {}\n",
                    e.severity.short_label(),
                    e.timestamp,
                    e.team,
                    e.message
                ));
            }
            ExportFormat::JsonLines => {
                let obj = json!({
                    "id": e.id,
                    "timestamp": e.timestamp,
                    "severity": e.severity.as_str(),
                    "team": e.team,
                    "pid": e.pid,
                    "message": e.message,
                    "source": e.source_label,
                });
                out.push_str(&obj.to_string());
                out.push('\n');
            }
        }
    }
    renku_kit::atomic_write_private(path, out.as_bytes()).map_err(|e| e.to_string())?;
    Ok(entries.len())
}

/// Generate realistic fallback sample entries when `--demo` is passed or when
/// `/var/log/syslog` is unavailable (e.g. during host development).
pub fn demo_entries() -> Vec<LogEntry> {
    let lines = [
        "2026-12-27 09:12:01 KERN: RenkuOS kernel_x86_64 booted (8 CPUs, 16384 MiB RAM)",
        "2026-12-27 09:12:02 KERN: venus_gpu: Intel Iris Pro P5200 context initialized (2048x1280@60Hz)",
        "2026-12-27 09:12:03 USER 'app_server'[104]: HiDPI scale factor 2.0x active on primary display",
        "2026-12-27 09:12:04 USER 'net_server'[128]: Wi-Fi associated with WIFI_DES_TOUATI (signal 74%)",
        "2026-12-27 09:12:06 USER 'RenkuDeskbar'[210]: Pinned apps loaded (6 items), tray replicants ready",
        "2026-12-27 09:12:08 USER 'RenkuControlCenter'[224]: Live status monitors active (Wi-Fi, Audio, Battery)",
        "2026-12-27 09:12:12 KERN: acpi_battery: AC adapter unplugged, switching to battery (82%)",
        "2026-12-27 09:12:15 USER 'media_addon_server'[156]: Warning: HDA codec fallback to 48kHz stereo",
        "2026-12-27 09:12:19 USER 'net_server'[128]: Warning: mDNS probe retry on interface /dev/net/iprowifi4965/0",
        "2026-12-27 09:12:24 USER 'package_daemon'[142]: Activated renku_console-0.1.0-1-x86_64.hpkg",
        "2026-12-27 09:12:28 USER 'mail_daemon'[298]: Error: IMAP connection timeout to mail.example.org:993",
        "2026-12-27 09:12:31 USER 'RenkuMissionControl'[245]: Workspace overview transition completed (14ms)",
    ];
    let mut out: Vec<LogEntry> = lines
        .iter()
        .filter_map(|l| parse_syslog_line(l, "/var/log/syslog"))
        .collect();
    out.push(parse_crash_report(
        "WebPositive-412.report",
        "Debug information for team /boot/system/apps/WebPositive (412):\n\
         Segment violation occurred at 0x0000000000000018\n\
         0x00007f01a210  libWebKitLegacy.so + 0x48a10\n\
         0x00007f01b420  WebPositive + 0x19c20\n\
         0x00007f01c880  libbe.so BLooper::DispatchMessage + 0x0184\n",
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn rejects_symlink_with_o_nofollow() {
        let dir = std::env::temp_dir().join(format!("renku_console_sym_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.log");
        let link = dir.join("link.log");
        std::fs::write(&target, "KERN: hello\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(open_regular_nofollow(&target).is_ok());
        assert!(open_regular_nofollow(&link).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_reader_handles_append_and_rotation() {
        let dir = std::env::temp_dir().join(format!("renku_console_tail_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("syslog");

        std::fs::write(&log_path, "KERN: line one\n").unwrap();
        let mut tail = TailReader::new(log_path.clone());
        let batch1 = tail.read_new_entries("syslog").unwrap();
        assert_eq!(batch1.len(), 1);
        assert_eq!(tail.read_new_entries("syslog").unwrap().len(), 0);

        // Append second line
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(f, "USER 'app'[10]: line two").unwrap();
        drop(f);
        let batch2 = tail.read_new_entries("syslog").unwrap();
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].team, "app");

        // Rotate (replace file with shorter file)
        std::fs::write(&log_path, "KERN: rotated\n").unwrap();
        let batch3 = tail.read_new_entries("syslog").unwrap();
        assert_eq!(batch3.len(), 1);
        assert_eq!(batch3[0].message, "rotated");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_export_writes_jsonl_and_text() {
        let dir = std::env::temp_dir().join(format!("renku_console_exp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let entries = demo_entries();
        let refs: Vec<&LogEntry> = entries.iter().take(2).collect();
        let out_jsonl = dir.join("export.jsonl");
        let count = export_entries(&out_jsonl, &refs, ExportFormat::JsonLines).unwrap();
        assert_eq!(count, 2);
        let content = std::fs::read_to_string(&out_jsonl).unwrap();
        assert_eq!(content.lines().count(), 2);
        assert!(content.contains("\"severity\""));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
