// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{LogEntry, MAX_ENTRIES, MAX_LINE_BYTES, is_report_path, sanitize_log_text};
use crate::parser::{parse_crash_report, parse_syslog_line};
use serde_json::json;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum bytes read from any single log file in one pass (16 MiB).
pub const MAX_FILE_READ_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum raw line bytes buffered before discarding the rest of an overlong line.
const MAX_RAW_LINE_BUFFER: usize = MAX_LINE_BYTES * 2;
/// Maximum entries read per incremental tail poll tick (prevents batch OOM).
pub const MAX_TAIL_BATCH_ENTRIES: usize = 4_096;
/// Maximum bytes read from any single crash report (512 KiB).
pub const MAX_CRASH_REPORT_BYTES: u64 = 512 * 1024;
/// Maximum number of crash report files scanned per directory.
pub const MAX_CRASH_REPORTS: usize = 64;
/// Maximum directory entries inspected per `read_dir` scan.
const MAX_DIR_SCAN_ENTRIES: usize = 1024;
/// Maximum auto-discovered `.log` files shown in the sidebar.
pub const MAX_DISCOVERED_LOGS: usize = 24;
/// Maximum cache subdirectories inspected during discovery.
const MAX_CACHE_SUBDIRS: usize = 64;
/// Maximum clipboard payload size for "Copy All Filtered" (2 MiB).
pub const MAX_CLIPBOARD_BYTES: usize = 2 * 1024 * 1024;

static EXPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Safely open a regular file with `O_NOFOLLOW | O_NONBLOCK`, rejecting symlinks,
/// FIFOs, sockets, and device nodes to prevent TOCTOU and blocking DoS.
pub fn open_regular_nofollow(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(o_nofollow_flag() | o_nonblock_flag());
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
const fn o_nofollow_flag() -> i32 {
    0x20000
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const fn o_nonblock_flag() -> i32 {
    0x800
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const fn o_nofollow_flag() -> i32 {
    0x10000
}
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const fn o_nonblock_flag() -> i32 {
    0x800
}

#[cfg(target_os = "haiku")]
const fn o_nofollow_flag() -> i32 {
    0x0008_0000 // O_NOFOLLOW from headers/posix/fcntl.h
}
#[cfg(target_os = "haiku")]
const fn o_nonblock_flag() -> i32 {
    0x0000_0080 // O_NONBLOCK from headers/posix/fcntl.h
}

#[cfg(not(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    target_os = "haiku"
)))]
compile_error!("Unsupported Unix target: define O_NOFOLLOW and O_NONBLOCK constants");

/// Returns true iff `path` is a regular file (NOT a symlink, directory, FIFO, or device).
pub fn is_regular_file_nofollow(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.file_type().is_file())
}

/// Resolve Haiku's rotated previous syslog file: Haiku `syslog_daemon` rotates
/// to `/var/log/syslog.1`, with fallback to `/var/log/syslog.old` if present.
pub fn resolve_previous_syslog_path(var_log_dir: &Path) -> PathBuf {
    let primary = var_log_dir.join("syslog.1");
    if is_regular_file_nofollow(&primary) {
        return primary;
    }
    let legacy = var_log_dir.join("syslog.old");
    if is_regular_file_nofollow(&legacy) {
        return legacy;
    }
    primary
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredLog {
    pub label: String,
    pub path: PathBuf,
}

/// Discover regular `.log` files in `/var/log` and `<cache>/<app>/*.log`
/// (refusing symlinks, skipping `syslog*`, and bounding every directory scan).
pub fn discover_log_files(var_log_dir: &Path, cache_dir: &Path) -> Vec<DiscoveredLog> {
    let mut out = Vec::new();

    if let Ok(entries) = std::fs::read_dir(var_log_dir) {
        let mut paths: Vec<PathBuf> = entries
            .take(MAX_DIR_SCAN_ENTRIES)
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| is_discoverable_log_file(p))
            .collect();
        paths.sort();
        for path in paths {
            if out.len() >= MAX_DISCOVERED_LOGS {
                return out;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let clean = sanitize_log_text(name);
                if !clean.is_empty() {
                    out.push(DiscoveredLog {
                        label: clean,
                        path,
                    });
                }
            }
        }
    }

    if let Ok(subdirs) = std::fs::read_dir(cache_dir) {
        let mut dirs: Vec<PathBuf> = subdirs
            .take(MAX_DIR_SCAN_ENTRIES)
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| p.symlink_metadata().is_ok_and(|m| m.file_type().is_dir()))
            .take(MAX_CACHE_SUBDIRS)
            .collect();
        dirs.sort();
        for dir in dirs {
            let Some(app_name) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let clean_app = sanitize_log_text(app_name);
            let Ok(files) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut log_files: Vec<PathBuf> = files
                .take(MAX_DIR_SCAN_ENTRIES)
                .filter_map(|e| e.ok().map(|de| de.path()))
                .filter(|p| is_discoverable_log_file(p))
                .collect();
            log_files.sort();
            for path in log_files {
                if out.len() >= MAX_DISCOVERED_LOGS {
                    return out;
                }
                if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                    let clean_f = sanitize_log_text(fname);
                    if !clean_f.is_empty() {
                        out.push(DiscoveredLog {
                            label: format!("{clean_app}/{clean_f}"),
                            path,
                        });
                    }
                }
            }
        }
    }

    out
}

fn is_discoverable_log_file(path: &Path) -> bool {
    if !is_regular_file_nofollow(path) {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.starts_with('.') || name.starts_with("syslog") {
        return false;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("log"))
}

/// Read one newline-delimited line from `reader`, storing at most `MAX_RAW_LINE_BUFFER`
/// bytes in `buf` while draining any remainder up to `\n`.
/// Returns `(bytes_consumed, ended_with_newline)`.
fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> Result<(u64, bool), String> {
    buf.clear();
    let mut consumed: u64 = 0;
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("read failed: {e}"))?;
        if avail.is_empty() {
            return Ok((consumed, false));
        }
        let nl_pos = avail.iter().position(|&b| b == b'\n');
        let take_len = nl_pos.map_or(avail.len(), |i| i + 1);
        if buf.len() < MAX_RAW_LINE_BUFFER {
            let room = MAX_RAW_LINE_BUFFER - buf.len();
            buf.extend_from_slice(&avail[..take_len.min(room)]);
        }
        reader.consume(take_len);
        consumed = consumed.saturating_add(take_len as u64);
        if nl_pos.is_some() {
            return Ok((consumed, true));
        }
    }
}

/// Incremental log-file tail reader tracking `(dev, ino)` and byte offset
/// so Haiku syslog rotations are handled seamlessly without OOM or mid-line splits.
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

    /// Position the reader at EOF without parsing historical lines (for fresh resume).
    pub fn seek_to_eof(&mut self) -> Result<(), String> {
        let file = open_regular_nofollow(&self.path)?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat failed: {e}"))?;
        self.last_dev = meta.dev();
        self.last_ino = meta.ino();
        self.offset = meta.len();
        Ok(())
    }

    /// Initial bounded load (keeps up to the newest `MAX_ENTRIES` within the tail 16 MiB).
    pub fn read_initial_entries(&mut self, source_label: &str) -> Result<Vec<LogEntry>, String> {
        self.read_entries_bounded(source_label, MAX_ENTRIES, true)
    }

    /// Incremental live tail poll (bounded to `MAX_TAIL_BATCH_ENTRIES` per tick,
    /// deferring incomplete trailing lines until `\n` is written).
    pub fn read_new_entries(&mut self, source_label: &str) -> Result<Vec<LogEntry>, String> {
        self.read_entries_bounded(source_label, MAX_TAIL_BATCH_ENTRIES, false)
    }

    fn read_entries_bounded(
        &mut self,
        source_label: &str,
        max_entries: usize,
        rolling_tail: bool,
    ) -> Result<Vec<LogEntry>, String> {
        let mut file = open_regular_nofollow(&self.path)?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat failed: {e}"))?;
        let dev = meta.dev();
        let ino = meta.ino();
        let len = meta.len();

        let rotated = dev != self.last_dev || ino != self.last_ino || len < self.offset;
        let mut skip_first_partial = false;
        if rotated {
            self.last_dev = dev;
            self.last_ino = ino;
            let start = len.saturating_sub(MAX_FILE_READ_BYTES);
            self.offset = start;
            skip_first_partial = start > 0;
        }

        if len == self.offset {
            return Ok(Vec::new());
        }

        file.seek(SeekFrom::Start(self.offset))
            .map_err(|e| format!("seek failed: {e}"))?;

        let to_read = (len - self.offset).min(MAX_FILE_READ_BYTES);
        let limited = file.take(to_read);
        let mut reader = BufReader::new(limited);
        let mut entries = VecDeque::new();
        let mut buf = Vec::new();
        let mut consumed: u64 = 0;

        if skip_first_partial {
            let (skipped, _) = read_bounded_line(&mut reader, &mut buf)?;
            consumed = consumed.saturating_add(skipped);
        }

        loop {
            if !rolling_tail && entries.len() >= max_entries {
                break;
            }
            let (n, saw_nl) = read_bounded_line(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            // In incremental tail mode, defer an incomplete trailing line without `\n`
            // until the writer finishes flushing it (unless it already hit the line cap).
            if !rolling_tail && !saw_nl && (n as usize) < MAX_LINE_BYTES {
                break;
            }
            consumed = consumed.saturating_add(n);
            let line = String::from_utf8_lossy(&buf);
            if let Some(entry) = parse_syslog_line(&line, source_label) {
                if rolling_tail && entries.len() >= max_entries {
                    entries.pop_front();
                }
                entries.push_back(entry);
            }
        }

        self.offset = self.offset.saturating_add(consumed);
        Ok(entries.into_iter().collect())
    }
}

/// Fast count of regular `.report` files across crash directories without reading file bodies.
pub fn count_crash_reports(dirs: &[PathBuf]) -> usize {
    let mut total = 0usize;
    for dir in dirs {
        let Ok(read_dir) = std::fs::read_dir(dir) else {
            continue;
        };
        let count = read_dir
            .take(MAX_DIR_SCAN_ENTRIES)
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| is_report_path(p) && is_regular_file_nofollow(p))
            .take(MAX_CRASH_REPORTS)
            .count();
        total = total.saturating_add(count);
    }
    total
}

/// Scan Haiku crash report directories (`/var/log/debug_reports`, `/boot/home/Desktop`)
/// for `.report` files using `open_regular_nofollow`, keeping the newest reports first.
pub fn load_crash_reports(dirs: &[PathBuf]) -> Vec<LogEntry> {
    let mut reports = Vec::new();
    for dir in dirs {
        let Ok(read_dir) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut files: Vec<(u64, PathBuf)> = read_dir
            .take(MAX_DIR_SCAN_ENTRIES)
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| is_report_path(p))
            .filter_map(|p| {
                let meta = p.symlink_metadata().ok()?;
                if !meta.file_type().is_file() {
                    return None;
                }
                let mtime = meta.mtime().max(0) as u64;
                Some((mtime, p))
            })
            .collect();
        // Sort newest-first (descending mtime, then descending name) before truncating
        files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (_, path) in files.into_iter().take(MAX_CRASH_REPORTS) {
            if let Ok(entry) = load_single_crash_report(&path) {
                reports.push(entry);
            }
        }
    }
    reports
}

/// Load a single `.report` file cleanly via `open_regular_nofollow`.
pub fn load_single_crash_report(path: &Path) -> Result<LogEntry, String> {
    let file = open_regular_nofollow(path)?;
    let mut raw = Vec::new();
    let mut limited = file.take(MAX_CRASH_REPORT_BYTES);
    limited
        .read_to_end(&mut raw)
        .map_err(|e| format!("read failed: {e}"))?;
    let content = String::from_utf8_lossy(&raw);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "crash.report".to_string());
    Ok(parse_crash_report(&name, &content))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Text,
    JsonLines,
}

/// Format log entries as plain text up to `max_bytes`, returning `(text, entries_included)`.
pub fn format_entries_text(entries: &[&LogEntry], max_bytes: usize) -> (String, usize) {
    let mut out = String::new();
    let mut included = 0usize;
    for e in entries {
        let line = format_single_entry_text(e);
        if max_bytes > 0 && out.len().saturating_add(line.len()) > max_bytes {
            break;
        }
        out.push_str(&line);
        included += 1;
    }
    (out, included)
}

fn format_single_entry_text(e: &LogEntry) -> String {
    if e.is_marker {
        format!("--- {} ({}) ---\n", e.message, e.timestamp)
    } else if e.crash_frames.is_empty() {
        format!(
            "[{}] {} {}: {}\n",
            e.severity.short_label(),
            e.timestamp,
            e.team,
            e.message
        )
    } else {
        format!(
            "[{}] {} {}: {}\n{}\n",
            e.severity.short_label(),
            e.timestamp,
            e.team,
            e.message,
            e.crash_frames.join("\n")
        )
    }
}

/// Stream-export filtered log entries atomically (`0600`, `O_CREAT | O_EXCL | O_NOFOLLOW`
/// temp file + `sync_all` + `rename`) **without** mutating permissions on existing user
/// parent directories such as `/boot/home/Desktop` or `/tmp`.
pub fn export_entries(
    path: &Path,
    entries: &[&LogEntry],
    format: ExportFormat,
) -> Result<usize, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "export path has no parent directory".to_string())?;
    if !parent.exists() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {e}"))?;
    }
    let parent_meta = parent
        .symlink_metadata()
        .map_err(|e| format!("stat parent failed: {e}"))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err("refusing symlink or non-directory export parent".to_string());
    }
    if let Ok(dst_meta) = path.symlink_metadata()
        && (dst_meta.file_type().is_symlink() || !dst_meta.file_type().is_file())
    {
        return Err("refusing to overwrite symlink or non-regular file".to_string());
    }

    let pid = std::process::id();
    let mut created: Option<(PathBuf, File)> = None;
    for _ in 0..32 {
        let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".renku-console-export-{pid}-{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        #[cfg(unix)]
        {
            opts.custom_flags(o_nofollow_flag());
        }
        match opts.open(&tmp) {
            Ok(f) => {
                created = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("open temp export failed: {e}")),
        }
    }
    let (tmp_path, file) =
        created.ok_or_else(|| "could not allocate unique temp export file".to_string())?;

    let write_res: Result<(), String> = (|| {
        let mut w = BufWriter::new(file);
        for e in entries {
            match format {
                ExportFormat::Text => {
                    let line = format_single_entry_text(e);
                    w.write_all(line.as_bytes())
                        .map_err(|err| format!("write failed: {err}"))?;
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
                        "is_marker": e.is_marker,
                        "crash_frames": e.crash_frames,
                    });
                    let s = obj.to_string();
                    w.write_all(s.as_bytes())
                        .and_then(|_| w.write_all(b"\n"))
                        .map_err(|err| format!("write failed: {err}"))?;
                }
            }
        }
        w.flush().map_err(|err| format!("flush failed: {err}"))?;
        let inner = w
            .into_inner()
            .map_err(|err| format!("flush failed: {err}"))?;
        inner
            .sync_all()
            .map_err(|err| format!("sync failed: {err}"))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("rename export failed: {e}"));
    }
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
         CPUs: 8, memory: 16384 MB, used 1024 MB\n\
         Date: Mon Dec 28 09:12:35 2026\n\
         Thread 415 stopped: Segment violation occurred at 0x0000000000000018\n\
         0x00007f01a210  libWebKitLegacy.so + 0x48a10\n\
         0x00007f01b420  WebPositive + 0x19c20\n\
         0x00007f01c880  libbe.so BLooper::DispatchMessage + 0x0184\n\
         0x00007f01d990  libbe.so BApplication::Run + 0x00c0\n",
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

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
    fn resolves_previous_syslog_preferring_syslog_1() {
        let dir = std::env::temp_dir().join(format!("renku_console_prev_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        std::fs::write(dir.join("syslog.old"), "KERN: old\n").unwrap();
        assert_eq!(resolve_previous_syslog_path(&dir), dir.join("syslog.old"));

        std::fs::write(dir.join("syslog.1"), "KERN: rotated\n").unwrap();
        assert_eq!(resolve_previous_syslog_path(&dir), dir.join("syslog.1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_system_and_app_cache_logs_skipping_symlinks_and_syslog() {
        let root = std::env::temp_dir().join(format!("renku_console_disc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let var_log = root.join("var_log");
        let cache = root.join("cache");
        std::fs::create_dir_all(&var_log).unwrap();
        std::fs::create_dir_all(cache.join("renku-cast")).unwrap();

        std::fs::write(var_log.join("syslog"), "KERN: main\n").unwrap();
        std::fs::write(var_log.join("venus-microvm.log"), "boot\n").unwrap();
        std::fs::write(cache.join("renku-cast/airplay.log"), "ready\n").unwrap();
        let _ = std::os::unix::fs::symlink(
            var_log.join("venus-microvm.log"),
            var_log.join("evil.log"),
        );

        let found = discover_log_files(&var_log, &cache);
        let labels: Vec<&str> = found.iter().map(|d| d.label.as_str()).collect();
        assert_eq!(labels, vec!["venus-microvm.log", "renku-cast/airplay.log"]);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tail_reader_handles_append_partial_line_and_rotation() {
        let dir = std::env::temp_dir().join(format!("renku_console_tail_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("syslog");

        std::fs::write(&log_path, "KERN: line one\n").unwrap();
        let mut tail = TailReader::new(log_path.clone());
        let batch1 = tail.read_initial_entries("syslog").unwrap();
        assert_eq!(batch1.len(), 1);
        assert_eq!(tail.read_new_entries("syslog").unwrap().len(), 0);

        // Partial line without newline must be deferred until flushed with `\n`
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        write!(f, "USER 'app'[10]: half ").unwrap();
        drop(f);
        assert_eq!(tail.read_new_entries("syslog").unwrap().len(), 0);

        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(f, "line two").unwrap();
        drop(f);
        let batch2 = tail.read_new_entries("syslog").unwrap();
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].team, "app");
        assert_eq!(batch2[0].message, "half line two");

        // Rotate (replace file with shorter file)
        std::fs::write(&log_path, "KERN: rotated\n").unwrap();
        let batch3 = tail.read_new_entries("syslog").unwrap();
        assert_eq!(batch3.len(), 1);
        assert_eq!(batch3[0].message, "rotated");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_preserves_parent_dir_permissions_and_includes_crash_frames() {
        let dir = std::env::temp_dir().join(format!("renku_console_exp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let entries = demo_entries();
        let refs: Vec<&LogEntry> = entries.iter().collect();
        let out_jsonl = dir.join("export.jsonl");
        let out_txt = dir.join("export.log");
        assert_eq!(
            export_entries(&out_jsonl, &refs, ExportFormat::JsonLines).unwrap(),
            refs.len()
        );
        assert_eq!(
            export_entries(&out_txt, &refs, ExportFormat::Text).unwrap(),
            refs.len()
        );

        // Parent directory mode MUST remain 0o755 (never chmod 0700'd!)
        let parent_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o755);

        let content_jsonl = std::fs::read_to_string(&out_jsonl).unwrap();
        assert!(content_jsonl.contains("\"crash_frames\""));
        assert!(content_jsonl.contains("libWebKitLegacy.so"));

        let content_txt = std::fs::read_to_string(&out_txt).unwrap();
        assert!(content_txt.contains("[INFO]"));

        // Refuses overwriting a symlink destination
        let sym_dst = dir.join("sym_dst.log");
        std::os::unix::fs::symlink(&out_txt, &sym_dst).unwrap();
        assert!(export_entries(&sym_dst, &refs, ExportFormat::Text).is_err());

        // Bounded clipboard formatting respects byte limit
        let (capped, count) = format_entries_text(&refs, 120);
        assert!(capped.len() <= 120);
        assert!(count < refs.len());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
