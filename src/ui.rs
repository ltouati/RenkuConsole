// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use gpui::{
    ClipboardItem, Context, FocusHandle, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled,
    UniformListScrollHandle, Window, div, px, rgb, rgba, uniform_list,
};
use renku_kit::HaikuTheme;
use renku_kit::animation::{Edge, Motion, RenkuAnimateExt, Transition, ms};
use renku_console::filter::{
    CompiledQuery, LogFilter, SavedFilter, load_saved_filters, save_saved_filters,
};
use renku_console::i18n::Catalog;
use renku_console::model::{LogEntry, LogRingBuffer, LogSource, Severity};
use renku_console::source::{
    ExportFormat, TailReader, demo_entries, export_entries, load_crash_reports,
};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const SIDEBAR_WIDTH: f32 = 228.0;
const ROW_HEIGHT: f32 = 26.0;

pub struct ConsoleView {
    focus_handle: FocusHandle,
    theme: HaikuTheme,
    catalog: Catalog,
    source: LogSource,
    buffer: LogRingBuffer,
    filter: LogFilter,
    filtered_indices: Vec<usize>,
    regex_error: Option<String>,
    saved_filters: Vec<SavedFilter>,
    selected_entry_id: Option<u64>,
    streaming: bool,
    auto_scroll: bool,
    search_focused: bool,
    status_toast: Option<(String, Instant)>,
    crash_count: usize,
    scroll_handle: UniformListScrollHandle,
    tail_rx: Option<mpsc::Receiver<Vec<LogEntry>>>,
    tail_stop_tx: Option<mpsc::SyncSender<()>>,
    settings_path: Option<PathBuf>,
    demo_mode: bool,
}

impl ConsoleView {
    pub fn new(
        theme: HaikuTheme,
        catalog: Catalog,
        initial_source: LogSource,
        demo_mode: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let settings_path = std::env::var("HOME")
            .ok()
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(format!("{h}/config/settings/RenkuConsole/saved_filters.json")));
        let saved_filters = settings_path
            .as_deref()
            .map(load_saved_filters)
            .unwrap_or_else(SavedFilter::built_in_presets);
        let mut view = Self {
            focus_handle,
            theme,
            catalog,
            source: initial_source.clone(),
            buffer: LogRingBuffer::default(),
            filter: LogFilter {
                kernel_only: matches!(initial_source, LogSource::KernelBoot),
                ..Default::default()
            },
            filtered_indices: Vec::new(),
            regex_error: None,
            saved_filters,
            selected_entry_id: None,
            streaming: true,
            auto_scroll: true,
            search_focused: false,
            status_toast: None,
            crash_count: 0,
            scroll_handle: UniformListScrollHandle::new(),
            tail_rx: None,
            tail_stop_tx: None,
            settings_path,
            demo_mode,
        };
        view.load_source(initial_source, demo_mode);

        // Background UI wakeup loop: drains live tail batches and expires toasts.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(500))
                    .await;
                let keep_going = this
                    .update(cx, |view, cx| {
                        let added = view.drain_tail();
                        let toast_expired = view
                            .status_toast
                            .as_ref()
                            .is_some_and(|(_, ts)| ts.elapsed() > Duration::from_secs(4));
                        if toast_expired {
                            view.status_toast = None;
                        }
                        if added || toast_expired {
                            cx.notify();
                        }
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
            }
        })
        .detach();

        view
    }

    fn stop_tail_worker(&mut self) {
        if let Some(tx) = self.tail_stop_tx.take() {
            let _ = tx.try_send(());
        }
        self.tail_rx = None;
    }

    fn start_tail_worker(&mut self, mut reader: TailReader, source_label: String) {
        self.stop_tail_worker();
        let (tx, rx) = mpsc::sync_channel::<Vec<LogEntry>>(32);
        let (stop_tx, stop_rx) = mpsc::sync_channel::<()>(1);
        std::thread::Builder::new()
            .name("renku-console-tail".into())
            .spawn(move || {
                loop {
                    if stop_rx.recv_timeout(Duration::from_millis(500)).is_ok() {
                        break;
                    }
                    match reader.read_new_entries(&source_label) {
                        Ok(batch) if !batch.is_empty() => {
                            if tx.send(batch).is_err() {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            })
            .ok();
        self.tail_rx = Some(rx);
        self.tail_stop_tx = Some(stop_tx);
    }

    fn load_source(&mut self, source: LogSource, demo_mode: bool) {
        self.stop_tail_worker();
        self.source = source.clone();
        self.buffer.clear();
        self.selected_entry_id = None;
        self.filter.kernel_only = matches!(source, LogSource::KernelBoot);

        // Count crash reports across standard Haiku locations.
        let crash_dirs = vec![
            PathBuf::from("/var/log/debug_reports"),
            PathBuf::from("/boot/home/Desktop"),
        ];
        let crashes = load_crash_reports(&crash_dirs);
        self.crash_count = crashes.len();

        match &source {
            LogSource::CrashReports => {
                for c in crashes {
                    self.buffer.push(c);
                }
                if self.buffer.is_empty() && demo_mode {
                    for e in demo_entries().into_iter().filter(|e| !e.crash_frames.is_empty()) {
                        self.buffer.push(e);
                    }
                }
            }
            LogSource::LiveSyslog | LogSource::KernelBoot => {
                let syslog = PathBuf::from("/var/log/syslog");
                if !demo_mode && syslog.is_file() {
                    let mut reader = TailReader::new(syslog);
                    if let Ok(entries) = reader.read_new_entries("/var/log/syslog") {
                        for e in entries {
                            self.buffer.push(e);
                        }
                    }
                    if self.streaming {
                        self.start_tail_worker(reader, "/var/log/syslog".into());
                    }
                } else {
                    for e in demo_entries() {
                        self.buffer.push(e);
                    }
                    self.crash_count = self.crash_count.max(1);
                }
            }
            LogSource::OldSyslog => {
                let old = PathBuf::from("/var/log/syslog.old");
                if old.is_file() {
                    let mut reader = TailReader::new(old);
                    if let Ok(entries) = reader.read_new_entries("/var/log/syslog.old") {
                        for e in entries {
                            self.buffer.push(e);
                        }
                    }
                } else if demo_mode {
                    for e in demo_entries() {
                        self.buffer.push(e);
                    }
                }
            }
            LogSource::CustomFile(path) => {
                let mut reader = TailReader::new(path.clone());
                let label = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                if let Ok(entries) = reader.read_new_entries(&label) {
                    for e in entries {
                        self.buffer.push(e);
                    }
                }
            }
        }

        self.rebuild_filtered();
        if let Some(&first_idx) = self.filtered_indices.last()
            && let Some(entry) = self.buffer.get(first_idx)
        {
            self.selected_entry_id = Some(entry.id);
        }
    }

    fn drain_tail(&mut self) -> bool {
        if !self.streaming {
            return false;
        }
        let mut added = false;
        if let Some(rx) = &self.tail_rx {
            while let Ok(batch) = rx.try_recv() {
                for entry in batch {
                    self.buffer.push(entry);
                    added = true;
                }
            }
        }
        if added {
            self.rebuild_filtered();
            if self.auto_scroll && !self.filtered_indices.is_empty() {
                self.scroll_handle
                    .scroll_to_item(self.filtered_indices.len().saturating_sub(1), gpui::ScrollStrategy::Bottom);
            }
        }
        added
    }

    fn rebuild_filtered(&mut self) {
        let compiled = self.filter.compile();
        self.regex_error = match &compiled {
            CompiledQuery::InvalidRegex(err) => Some(err.clone()),
            _ => None,
        };
        self.filtered_indices.clear();
        for (idx, entry) in self.buffer.iter().enumerate() {
            if self.filter.matches(entry, &compiled) {
                self.filtered_indices.push(idx);
            }
        }
    }

    fn selected_entry(&self) -> Option<&LogEntry> {
        let target = self.selected_entry_id?;
        self.buffer.iter().find(|e| e.id == target)
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.status_toast = Some((msg.into(), Instant::now()));
    }

    fn handle_export(&mut self, cx: &mut Context<Self>) {
        let entries: Vec<LogEntry> = self
            .filtered_indices
            .iter()
            .filter_map(|&idx| self.buffer.get(idx).cloned())
            .collect();
        cx.spawn(async move |this, cx| {
            let chosen = cx
                .background_executor()
                .spawn(async move {
                    let bin = std::path::Path::new("/boot/system/bin/filepanel");
                    if bin.symlink_metadata().is_ok_and(|m| m.is_file()) {
                        let mut cmd = std::process::Command::new(bin);
                        cmd.arg("-s")
                            .arg("-t")
                            .arg("Export Logs")
                            .arg("-n")
                            .arg("console-export.jsonl")
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::piped())
                            .stderr(std::process::Stdio::null());
                        if let Ok(home) = std::env::var("HOME")
                            && !home.is_empty()
                            && !home.starts_with('-')
                            && std::path::Path::new(&home).is_absolute()
                        {
                            let desktop = PathBuf::from(format!("{home}/Desktop"));
                            if desktop.is_dir() {
                                cmd.arg("-d").arg(&desktop);
                            }
                        }
                        if let Ok(mut child) = cmd.spawn() {
                            let mut buf = Vec::new();
                            if let Some(stdout) = child.stdout.take() {
                                use std::io::Read;
                                let _ = stdout.take(4096).read_to_end(&mut buf);
                            }
                            let _ = child.wait();
                            let line = String::from_utf8_lossy(&buf)
                                .lines()
                                .next()
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            return if line.is_empty() {
                                Ok(None)
                            } else {
                                Ok(Some(PathBuf::from(line)))
                            };
                        }
                    }
                    let Ok(home) = std::env::var("HOME") else {
                        return Err("Export skipped: HOME is not set".to_string());
                    };
                    if home.is_empty() {
                        return Err("Export skipped: HOME is empty".to_string());
                    }
                    Ok(Some(PathBuf::from(format!(
                        "{home}/Desktop/console-export.jsonl"
                    ))))
                })
                .await;
            let _ = this.update(cx, |view, cx| {
                match chosen {
                    Ok(Some(target)) => {
                        let refs: Vec<&LogEntry> = entries.iter().collect();
                        match export_entries(&target, &refs, ExportFormat::JsonLines) {
                            Ok(n) => view.set_toast(format!(
                                "Exported {n} entries to {}",
                                target.display()
                            )),
                            Err(e) => view.set_toast(format!("Export failed: {e}")),
                        }
                    }
                    Ok(None) => {}
                    Err(e) => view.set_toast(e),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn save_current_filter(&mut self) {
        let name = if !self.filter.query.trim().is_empty() {
            self.filter.query.trim().to_string()
        } else if let Some(ref t) = self.filter.team {
            format!("Team: {t}")
        } else if let Some(sev) = self.filter.severity {
            format!("Level: {}", sev.label())
        } else {
            return;
        };
        let sf = SavedFilter {
            name,
            query: self.filter.query.clone(),
            use_regex: self.filter.use_regex,
            severity: self.filter.severity.map(|s| s.as_str().to_string()),
            team: self.filter.team.clone(),
        };
        if self.saved_filters.len() >= 32 {
            self.saved_filters.remove(0);
        }
        self.saved_filters.push(sf);
        if let Some(ref path) = self.settings_path
            && let Err(e) = save_saved_filters(path, &self.saved_filters)
        {
            self.set_toast(format!("Save filter failed: {e}"));
            return;
        }
        self.set_toast("Saved filter preset");
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        if key == "escape" {
            self.search_focused = false;
            self.filter.query.clear();
            self.rebuild_filtered();
            cx.notify();
            return;
        }
        if event.keystroke.modifiers.control || event.keystroke.modifiers.platform {
            if key == "f" {
                self.search_focused = true;
                cx.notify();
                return;
            }
            if key == "k" {
                self.buffer.clear();
                self.filtered_indices.clear();
                self.selected_entry_id = None;
                cx.notify();
                return;
            }
        }
        if key == "up" || key == "down" {
            if !self.filtered_indices.is_empty() {
                let cur_pos = self
                    .selected_entry_id
                    .and_then(|id| {
                        self.filtered_indices.iter().position(|&buf_idx| {
                            self.buffer.get(buf_idx).is_some_and(|e| e.id == id)
                        })
                    })
                    .unwrap_or(0);
                let next_pos = if key == "up" {
                    cur_pos.saturating_sub(1)
                } else {
                    (cur_pos + 1).min(self.filtered_indices.len().saturating_sub(1))
                };
                if let Some(&buf_idx) = self.filtered_indices.get(next_pos)
                    && let Some(entry) = self.buffer.get(buf_idx)
                {
                    self.selected_entry_id = Some(entry.id);
                    self.auto_scroll = false;
                    self.scroll_handle
                        .scroll_to_item(next_pos, gpui::ScrollStrategy::Nearest);
                }
                cx.notify();
            }
            return;
        }
        if self.search_focused {
            if key == "backspace" {
                self.filter.query.pop();
                self.rebuild_filtered();
                cx.notify();
            } else if let Some(ch) = event.keystroke.key_char.as_deref()
                && !ch.chars().all(|c| c.is_control())
                && self.filter.query.len() < 128
            {
                self.filter.query.push_str(ch);
                self.rebuild_filtered();
                cx.notify();
            }
        }
    }

    fn colors(&self) -> ConsolePalette {
        if self.theme.is_dark() {
            ConsolePalette {
                bg: 0x1E1F22,
                sidebar_bg: 0x18191C,
                toolbar_bg: 0x24262B,
                surface: 0x2B2D33,
                surface_hover: 0x33363E,
                row_alt: 0x222428,
                row_sel: 0x2A4365,
                border: 0x33363E,
                text: 0xECEFF4,
                muted: 0x9BA3B0,
                accent: 0x4A90E2,
                input_bg: 0x151619,
            }
        } else {
            ConsolePalette {
                bg: 0xF7F8FA,
                sidebar_bg: 0xECEEF2,
                toolbar_bg: 0xF2F3F6,
                surface: 0xFFFFFF,
                surface_hover: 0xE5E8EE,
                row_alt: 0xF2F4F8,
                row_sel: 0xD8E8FC,
                border: 0xD4D8E0,
                text: 0x1C1E21,
                muted: 0x5E6570,
                accent: 0x2F7CF6,
                input_bg: 0xFFFFFF,
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ConsolePalette {
    bg: u32,
    sidebar_bg: u32,
    toolbar_bg: u32,
    surface: u32,
    surface_hover: u32,
    row_alt: u32,
    row_sel: u32,
    border: u32,
    text: u32,
    muted: u32,
    accent: u32,
    input_bg: u32,
}

impl Drop for ConsoleView {
    fn drop(&mut self) {
        self.stop_tail_worker();
    }
}

impl Render for ConsoleView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.drain_tail();
        if let Some((_, ts)) = &self.status_toast
            && ts.elapsed() > Duration::from_secs(4)
        {
            self.status_toast = None;
        }

        let pal = self.colors();
        let counts = self.buffer.counts();
        let top_teams = self.buffer.top_teams(6);
        let filtered_len = self.filtered_indices.len();
        let total_len = self.buffer.len();
        let mem_kib = self.buffer.total_bytes() / 1024;
        let selected_entry = self.selected_entry().cloned();

        // Top toolbar
        let stream_label = if self.streaming {
            self.catalog.tr("Streaming")
        } else {
            self.catalog.tr("Paused")
        };

        let toolbar = div()
            .w_full()
            .h(px(46.0))
            .px(px(12.0))
            .bg(rgb(pal.toolbar_bg))
            .border_b_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    // Streaming toggle with animated emerald status dot
                    .child(
                        div()
                            .id("btn-stream")
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .text_xs()
                            .text_color(rgb(pal.text))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.streaming = !this.streaming;
                                if this.streaming && this.tail_rx.is_none() && !this.demo_mode
                                    && matches!(
                                        this.source,
                                        LogSource::LiveSyslog | LogSource::KernelBoot
                                    )
                                {
                                    let syslog = PathBuf::from("/var/log/syslog");
                                    if syslog.is_file() {
                                        let mut reader = TailReader::new(syslog);
                                        let _ = reader.read_new_entries("/var/log/syslog");
                                        this.start_tail_worker(reader, "/var/log/syslog".into());
                                    }
                                }
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .w(px(8.0))
                                    .h(px(8.0))
                                    .rounded_full()
                                    .animated("stream-dot", Motion::ease_out(ms(220)))
                                    .bg(if self.streaming { 0x2EE57B } else { 0x8E95A0 }),
                            )
                            .child(
                                div()
                                    .text_color(rgb(if self.streaming { 0xFFFFFF } else { pal.text }))
                                    .child(stream_label.to_string()),
                            )
                            .animated("stream-btn", Motion::snappy())
                            .bg(if self.streaming { 0x1D5C3A } else { pal.surface }),
                    )
                    .child(
                        div()
                            .id("btn-clear")
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .bg(rgb(pal.surface))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .cursor_pointer()
                            .text_xs()
                            .text_color(rgb(pal.text))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.buffer.clear();
                                this.filtered_indices.clear();
                                this.selected_entry_id = None;
                                cx.notify();
                            }))
                            .child(self.catalog.tr("Clear").to_string()),
                    )
                    .child(
                        div()
                            .id("btn-export")
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .bg(rgb(pal.surface))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .cursor_pointer()
                            .text_xs()
                            .text_color(rgb(pal.text))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.handle_export(cx);
                                cx.notify();
                            }))
                            .child(self.catalog.tr("Export…").to_string()),
                    ),
            )
            // Segmented severity chips with live tabular counts
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .child(self.severity_chip(None, "All", counts.total(), pal, cx))
                    .child(self.severity_chip(
                        Some(Severity::Info),
                        "Info",
                        counts.info,
                        pal,
                        cx,
                    ))
                    .child(self.severity_chip(
                        Some(Severity::Warning),
                        "Warning",
                        counts.warning,
                        pal,
                        cx,
                    ))
                    .child(self.severity_chip(
                        Some(Severity::Error),
                        "Error",
                        counts.error,
                        pal,
                        cx,
                    ))
                    .child(self.severity_chip(
                        Some(Severity::Fault),
                        "Fault",
                        counts.fault,
                        pal,
                        cx,
                    )),
            )
            // Search input + regex toggle
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .child(
                        div()
                            .id("search-box")
                            .w(px(210.0))
                            .h(px(28.0))
                            .px(px(8.0))
                            .rounded(px(6.0))
                            .bg(rgb(pal.input_bg))
                            .border_1()
                            .border_color(rgb(if self.search_focused {
                                pal.accent
                            } else {
                                pal.border
                            }))
                            .flex()
                            .items_center()
                            .justify_between()
                            .cursor_text()
                            .text_xs()
                            .text_color(rgb(if self.filter.query.is_empty() {
                                pal.muted
                            } else {
                                pal.text
                            }))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.search_focused = true;
                                cx.notify();
                            }))
                            .child(if self.filter.query.is_empty() {
                                if self.search_focused {
                                    "|".to_string()
                                } else {
                                    self.catalog.tr("Filter logs (Ctrl+F)…").to_string()
                                }
                            } else if self.search_focused {
                                format!("{}|", self.filter.query)
                            } else {
                                self.filter.query.clone()
                            })
                            .children((!self.filter.query.is_empty()).then(|| {
                                div()
                                    .id("btn-clear-search")
                                    .px(px(4.0))
                                    .cursor_pointer()
                                    .text_color(rgb(pal.muted))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.filter.query.clear();
                                        this.rebuild_filtered();
                                        cx.notify();
                                    }))
                                    .child("×")
                            })),
                    )
                    .child(
                        div()
                            .id("btn-regex")
                            .px(px(8.0))
                            .h(px(28.0))
                            .rounded(px(6.0))
                            .flex()
                            .items_center()
                            .cursor_pointer()
                            .text_xs()
                            .border_1()
                            .border_color(rgb(pal.border))
                            .text_color(rgb(if self.filter.use_regex {
                                0xFFFFFF
                            } else {
                                pal.text
                            }))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.filter.use_regex = !this.filter.use_regex;
                                this.rebuild_filtered();
                                cx.notify();
                            }))
                            .child("Regex")
                            .animated("regex-toggle", Motion::snappy())
                            .bg(if self.filter.use_regex {
                                pal.accent
                            } else {
                                pal.surface
                            }),
                    ),
            );

        // Left Sidebar: Sources, Teams & Services, Saved Filters
        let sidebar = div()
            .w(px(SIDEBAR_WIDTH))
            .h_full()
            .bg(rgb(pal.sidebar_bg))
            .border_r_1()
            .border_color(rgb(pal.border))
            .p(px(10.0))
            .flex()
            .flex_col()
            .gap(px(14.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .child(
                        div()
                            .px(px(6.0))
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child(self.catalog.tr("SOURCES").to_string()),
                    )
                    .child(self.source_row(
                        "src-syslog",
                        self.catalog.tr("Live System Log").to_string(),
                        LogSource::LiveSyslog,
                        None,
                        pal,
                        cx,
                    ))
                    .child(self.source_row(
                        "src-kernel",
                        self.catalog.tr("Kernel & Boot Log").to_string(),
                        LogSource::KernelBoot,
                        None,
                        pal,
                        cx,
                    ))
                    .child(self.source_row(
                        "src-crashes",
                        self.catalog.tr("Crash Reports").to_string(),
                        LogSource::CrashReports,
                        (self.crash_count > 0).then_some(self.crash_count),
                        pal,
                        cx,
                    ))
                    .child(self.source_row(
                        "src-old",
                        self.catalog.tr("Old Syslog").to_string(),
                        LogSource::OldSyslog,
                        None,
                        pal,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .child(
                        div()
                            .px(px(6.0))
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child(self.catalog.tr("TEAMS & SERVICES").to_string()),
                    )
                    .children(top_teams.into_iter().enumerate().map(|(i, (team, cnt))| {
                        let active = self.filter.team.as_deref() == Some(team.as_str());
                        let team_clone = team.clone();
                        div()
                            .id(SharedString::from(format!("team-{i}")))
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_xs()
                            .bg(rgb(if active { pal.accent } else { pal.sidebar_bg }))
                            .text_color(rgb(if active { 0xFFFFFF } else { pal.text }))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.filter.team.as_deref() == Some(team_clone.as_str()) {
                                    this.filter.team = None;
                                } else {
                                    this.filter.team = Some(team_clone.clone());
                                }
                                this.rebuild_filtered();
                                cx.notify();
                            }))
                            .child(team)
                            .child(
                                div()
                                    .text_color(rgb(if active { 0xE6F0FF } else { pal.muted }))
                                    .child(cnt.to_string()),
                            )
                    })),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .child(
                        div()
                            .px(px(6.0))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child(self.catalog.tr("SAVED FILTERS").to_string()),
                            )
                            .child(
                                div()
                                    .id("btn-save-filter")
                                    .px(px(5.0))
                                    .rounded(px(4.0))
                                    .cursor_pointer()
                                    .text_xs()
                                    .text_color(rgb(pal.accent))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save_current_filter();
                                        cx.notify();
                                    }))
                                    .child("+ Save"),
                            ),
                    )
                    .children(self.saved_filters.clone().into_iter().enumerate().map(|(i, sf)| {
                        div()
                            .id(SharedString::from(format!("sf-{i}")))
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .cursor_pointer()
                            .text_xs()
                            .text_color(rgb(pal.text))
                            .hover(move |s| s.bg(rgb(pal.surface_hover)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.filter.query = sf.query.clone();
                                this.filter.use_regex = sf.use_regex;
                                this.filter.team = sf.team.clone();
                                this.filter.kernel_only =
                                    matches!(this.source, LogSource::KernelBoot);
                                this.filter.severity = None;
                                this.filter.min_severity = None;
                                match sf.severity.as_deref() {
                                    Some("info") => this.filter.severity = Some(Severity::Info),
                                    Some("warning") => {
                                        this.filter.severity = Some(Severity::Warning)
                                    }
                                    Some("error") => this.filter.severity = Some(Severity::Error),
                                    Some("fault") => this.filter.severity = Some(Severity::Fault),
                                    Some("error+") => {
                                        this.filter.min_severity = Some(Severity::Error)
                                    }
                                    _ => {}
                                }
                                this.rebuild_filtered();
                                cx.notify();
                            }))
                            .child(sf.name)
                    })),
            );

        // Main virtualized log table
        let table_header = div()
            .w_full()
            .h(px(28.0))
            .px(px(10.0))
            .bg(rgb(pal.toolbar_bg))
            .border_b_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .gap(px(10.0))
            .text_xs()
            .text_color(rgb(pal.muted))
            .child(div().w(px(62.0)).child("LEVEL"))
            .child(div().w(px(74.0)).child("TIME"))
            .child(div().w(px(150.0)).child("TEAM"))
            .child(div().flex_1().child("MESSAGE"));

        let list_view = uniform_list(
            "log-table",
            filtered_len,
            cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let mut items = Vec::with_capacity(range.len());
                for row_idx in range {
                    let Some(&buf_idx) = this.filtered_indices.get(row_idx) else {
                        continue;
                    };
                    let Some(entry) = this.buffer.get(buf_idx) else {
                        continue;
                    };
                    let selected = this.selected_entry_id == Some(entry.id);
                    let row_bg = if selected {
                        pal.row_sel
                    } else if row_idx % 2 == 1 {
                        pal.row_alt
                    } else {
                        pal.bg
                    };
                    let entry_id = entry.id;
                    let sev_color = entry.severity.color_rgb();
                    let sev_label = entry.severity.short_label();
                    let ts = entry.timestamp.clone();
                    let team = match entry.pid {
                        Some(p) => format!("{}[{}]", entry.team, p),
                        None => entry.team.clone(),
                    };
                    let msg = entry.message.clone();

                    items.push(
                        div()
                            .id(SharedString::from(format!("row-{entry_id}")))
                            .w_full()
                            .h(px(ROW_HEIGHT))
                            .px(px(10.0))
                            .bg(rgb(row_bg))
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .text_xs()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.selected_entry_id = Some(entry_id);
                                this.auto_scroll = false;
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .w(px(62.0))
                                    .flex()
                                    .items_center()
                                    .child(
                                        div()
                                            .px(px(6.0))
                                            .py(px(1.0))
                                            .rounded(px(4.0))
                                            .bg(rgb(sev_color))
                                            .text_color(rgb(0xFFFFFF))
                                            .child(sev_label),
                                    ),
                            )
                            .child(div().w(px(74.0)).text_color(rgb(pal.muted)).child(ts))
                            .child(
                                div()
                                    .w(px(150.0))
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(rgb(pal.text))
                                    .child(team),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(rgb(pal.text))
                                    .child(msg),
                            ),
                    );
                }
                items
            }),
        )
        .flex_1()
        .track_scroll(&self.scroll_handle);

        // Detail / Stack-Trace Inspector with animated appear transition
        let detail_pane = if let Some(entry) = selected_entry {
            let sev_color = entry.severity.color_rgb();
            let pid_str = entry
                .pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "—".to_string());
            let mut inspector = div()
                .w_full()
                .h(px(176.0))
                .bg(rgb(pal.surface))
                .border_t_1()
                .border_color(rgb(pal.border))
                .p(px(12.0))
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .text_xs()
                                .child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(rgb(sev_color))
                                        .text_color(rgb(0xFFFFFF))
                                        .child(entry.severity.label()),
                                )
                                .child(
                                    div()
                                        .text_color(rgb(pal.text))
                                        .child(format!("{} (PID {pid_str})", entry.team)),
                                )
                                .child(
                                    div()
                                        .text_color(rgb(pal.muted))
                                        .child(format!("{}  •  {}", entry.timestamp, entry.source_label)),
                                ),
                        )
                        .child(
                            div()
                                .id("btn-copy-entry")
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(5.0))
                                .bg(rgb(pal.toolbar_bg))
                                .border_1()
                                .border_color(rgb(pal.border))
                                .cursor_pointer()
                                .text_xs()
                                .text_color(rgb(pal.text))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(e) = this.selected_entry() {
                                        let payload = if e.crash_frames.is_empty() {
                                            e.raw_line.clone()
                                        } else {
                                            format!("{}\n{}", e.message, e.crash_frames.join("\n"))
                                        };
                                        cx.write_to_clipboard(ClipboardItem::new_string(payload));
                                        this.set_toast("Copied entry to clipboard");
                                    }
                                    cx.notify();
                                }))
                                .child(if entry.crash_frames.is_empty() {
                                    "Copy Entry"
                                } else {
                                    "Copy Stack"
                                }),
                        ),
                )
                .child(
                    div()
                        .p(px(8.0))
                        .rounded(px(6.0))
                        .bg(rgb(pal.input_bg))
                        .border_1()
                        .border_color(rgb(pal.border))
                        .text_xs()
                        .text_color(rgb(pal.text))
                        .child(entry.message.clone()),
                );

            if !entry.crash_frames.is_empty() {
                inspector = inspector.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .text_xs()
                        .text_color(rgb(pal.muted))
                        .children(entry.crash_frames.iter().take(4).cloned()),
                );
            }
            inspector
                .animated("detail-pane", Motion::ease_out(ms(160)))
                .transition(true, Transition::opacity_from(0.5))
                .into_any_element()
        } else {
            div()
                .w_full()
                .h(px(64.0))
                .bg(rgb(pal.surface))
                .border_t_1()
                .border_color(rgb(pal.border))
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(rgb(pal.muted))
                .child("Select a log entry to inspect details")
                .into_any_element()
        };

        // Animated floating Jump to Live pill when auto_scroll is paused
        let jump_pill = (!self.auto_scroll && self.streaming).then(|| {
            div()
                .id("btn-jump-live")
                .absolute()
                .bottom(px(14.0))
                .right(px(18.0))
                .px(px(12.0))
                .py(px(6.0))
                .rounded_full()
                .bg(rgb(pal.accent))
                .text_color(rgb(0xFFFFFF))
                .text_xs()
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.auto_scroll = true;
                    if !this.filtered_indices.is_empty() {
                        this.scroll_handle.scroll_to_item(
                            this.filtered_indices.len().saturating_sub(1),
                            gpui::ScrollStrategy::Bottom,
                        );
                    }
                    cx.notify();
                }))
                .child("↓ Jump to Live")
                .animated("jump-live-pill", Motion::snappy())
                .transition(
                    true,
                    Transition::move_edge(Edge::Bottom, 12.0)
                        .combined(Transition::opacity_from(0.5)),
                )
        });

        // Bottom status bar
        let toast_text = self
            .regex_error
            .as_ref()
            .map(|e| format!("Invalid regex: {e}"))
            .or_else(|| self.status_toast.as_ref().map(|(s, _)| s.clone()))
            .unwrap_or_else(|| {
                self.source
                    .default_path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "System Log".into())
            });

        let status_bar = div()
            .w_full()
            .h(px(26.0))
            .px(px(12.0))
            .bg(rgb(pal.toolbar_bg))
            .border_t_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .justify_between()
            .text_xs()
            .text_color(rgb(pal.muted))
            .child(toast_text)
            .child(format!(
                "Showing {filtered_len} of {total_len} entries  •  {mem_kib} KiB buffer"
            ));

        div()
            .size_full()
            .track_focus(&self.focus_handle)
            .bg(rgb(pal.bg))
            .text_color(rgb(pal.text))
            .flex()
            .flex_col()
            .on_key_down(cx.listener(Self::on_key_down))
            .child(toolbar)
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .flex()
                    .overflow_hidden()
                    .child(sidebar)
                    .child(
                        div()
                            .flex_1()
                            .h_full()
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(table_header)
                            .child(
                                div()
                                    .flex_1()
                                    .w_full()
                                    .relative()
                                    .flex()
                                    .flex_col()
                                    .overflow_hidden()
                                    .child(list_view)
                                    .children(jump_pill),
                            )
                            .child(detail_pane),
                    ),
            )
            .child(status_bar)
    }
}

impl ConsoleView {
    fn severity_chip(
        &self,
        target: Option<Severity>,
        label: &'static str,
        count: usize,
        pal: ConsolePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let active = self.filter.severity == target;
        let bg_color = if active {
            target.map(Severity::color_rgb).unwrap_or(pal.accent)
        } else {
            pal.surface
        };
        let fg_color = if active { 0xFFFFFF } else { pal.text };
        div()
            .id(SharedString::from(format!("sev-{label}")))
            .px(px(8.0))
            .py(px(4.0))
            .rounded(px(6.0))
            .cursor_pointer()
            .border_1()
            .border_color(rgb(if active { bg_color } else { pal.border }))
            .flex()
            .items_center()
            .gap(px(5.0))
            .text_xs()
            .text_color(rgb(fg_color))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.filter.severity = target;
                this.filter.min_severity = None;
                this.rebuild_filtered();
                cx.notify();
            }))
            .child(label)
            .child(
                div()
                    .px(px(4.0))
                    .rounded(px(4.0))
                    .bg(rgba(if active { 0xFFFFFF33 } else { 0x80808022 }))
                    .child(count.to_string()),
            )
            .animated(SharedString::from(format!("sev-anim-{label}")), Motion::snappy())
            .bg(bg_color)
    }

    fn source_row(
        &self,
        id: &'static str,
        label: String,
        target: LogSource,
        badge: Option<usize>,
        pal: ConsolePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let active = self.source == target;
        div()
            .id(id)
            .px(px(8.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_between()
            .text_xs()
            .text_color(rgb(if active { 0xFFFFFF } else { pal.text }))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.load_source(target.clone(), false);
                cx.notify();
            }))
            .child(label)
            .children(badge.map(|n| {
                div()
                    .px(px(6.0))
                    .py(px(1.0))
                    .rounded_full()
                    .bg(rgb(0xDC3545))
                    .text_color(rgb(0xFFFFFF))
                    .child(n.to_string())
            }))
            .animated(SharedString::from(format!("anim-{id}")), Motion::snappy())
            .bg(if active { pal.accent } else { pal.sidebar_bg })
    }
}
