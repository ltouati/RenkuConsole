// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use gpui::prelude::FluentBuilder;
use gpui::{
    App, ClipboardItem, Context, FocusHandle, Focusable, FontWeight, InteractiveElement,
    IntoElement, KeyDownEvent, MouseButton, MouseMoveEvent, MouseUpEvent, ParentElement, Render,
    ScrollDelta, ScrollEvent, SharedString, StatefulInteractiveElement, Styled, Window, div, px,
    rgb, rgba,
};
use renku_console::filter::{
    CompiledQuery, LogFilter, MAX_SAVED_FILTERS, SavedFilter, load_saved_filters,
    save_saved_filters,
};
use renku_console::i18n::Catalog;
use renku_console::menus::{ConsoleCmd, ConsoleMenuState, build_console_menus};
use renku_console::model::{
    LogEntry, LogRingBuffer, LogSource, Severity, SeverityMask, is_report_path,
    is_unsafe_display_char, safe_ui_scale, sanitize_log_text,
};
use renku_console::print_doc::{MAX_PRINT_PAGES, MAX_PRINT_SNAPSHOT_ENTRIES, PrintDocument};
use renku_console::recent::RecentLogs;
use renku_console::source::{
    DiscoveredLog, ExportFormat, MAX_CLIPBOARD_BYTES, TailReader, count_crash_reports,
    demo_entries, discover_log_files, export_entries, format_entries_text,
    is_regular_file_nofollow, load_crash_reports, load_single_crash_report,
    resolve_previous_syslog_path,
};
use renku_kit::animation::{Edge, Motion, RenkuAnimateExt, Transition};
use renku_kit::{
    ArrowDirection, CaretBlinkState, DialogAction, DialogSpec, HaikuTheme, MenuBarState,
    ScrollBarState, flush_evicted_kit_images, renku_arrow, renku_dialog_modal_animated,
    renku_menu_bar_backdrop, renku_menu_bar_height, renku_menu_bar_with_submenus,
    renku_vertical_scrollbar, user_home_dir,
};
use renku_window::print::{PrintJob, print_page_setup};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

const MAX_DRAIN_BATCHES_PER_TICK: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TailControl {
    Running,
    Paused,
    Stopped,
}

#[derive(Debug, Clone)]
struct SaveFilterDialog {
    name: String,
    error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectorMode {
    Formatted,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DragTarget {
    Table,
    Sidebar,
    Inspector,
}

struct LoadedSourcePayload {
    entries: Vec<LogEntry>,
    crash_count: usize,
    discovered: Vec<DiscoveredLog>,
    resolved_path: String,
    loaded_custom_path: Option<PathBuf>,
    tail_reader: Option<(TailReader, String)>,
    error: Option<String>,
}

pub struct ConsoleView {
    focus_handle: FocusHandle,
    theme: HaikuTheme,
    catalog: Catalog,
    source: LogSource,
    resolved_source_path: String,
    buffer: LogRingBuffer,
    filter: LogFilter,
    filtered_indices: Vec<usize>,
    regex_error: Option<String>,
    saved_filters: Vec<SavedFilter>,
    active_saved_filter: Option<usize>,
    discovered_logs: Vec<DiscoveredLog>,
    recent_logs: RecentLogs,
    selected_entry_id: Option<u64>,
    streaming: bool,
    auto_scroll: bool,
    loading: bool,
    load_gen: u64,
    marker_seq: u32,
    show_sidebar: bool,
    show_inspector: bool,
    inspector_mode: InspectorMode,
    search_focused: bool,
    search_caret: CaretBlinkState,
    dialog_caret: CaretBlinkState,
    menu_bar: MenuBarState,
    open_submenu: Option<usize>,
    save_dialog: Option<SaveFilterDialog>,
    status_toast: Option<(String, Instant)>,
    toast_task: Option<gpui::Task<()>>,
    crash_count: usize,
    table_scroll: ScrollBarState,
    sidebar_scroll: ScrollBarState,
    inspector_scroll: ScrollBarState,
    active_drag: Option<(DragTarget, f32)>,
    tail_rx: Option<mpsc::Receiver<Vec<LogEntry>>>,
    tail_ctrl: Option<Arc<(Mutex<TailControl>, Condvar)>>,
    tail_poll_task: Option<gpui::Task<()>>,
    settings_path: Option<PathBuf>,
    recent_logs_path: Option<PathBuf>,
    print_settings: Option<Vec<u8>>,
    printing: bool,
    exporting: bool,
    active_filepanel: bool,
    cancel_print: Arc<AtomicBool>,
    demo_mode: bool,
}

impl Focusable for ConsoleView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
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
        window.focus(&focus_handle, cx);

        let settings_path = default_saved_filters_path();
        let saved_filters = settings_path
            .as_deref()
            .map(load_saved_filters)
            .unwrap_or_else(SavedFilter::built_in_presets);
        let recent_logs_path = RecentLogs::default_storage_path();
        let recent_logs = recent_logs_path
            .as_deref()
            .map(RecentLogs::load_from_file)
            .unwrap_or_default();

        let cancel_print = Arc::new(AtomicBool::new(false));
        let cancel_on_close = Arc::clone(&cancel_print);
        window.on_window_should_close(cx, move |_win, _cx| {
            cancel_on_close.store(true, Ordering::SeqCst);
            true
        });

        let mut view = Self {
            focus_handle,
            theme,
            catalog,
            source: initial_source.clone(),
            resolved_source_path: String::new(),
            buffer: LogRingBuffer::default(),
            filter: LogFilter {
                kernel_only: matches!(initial_source, LogSource::KernelBoot),
                ..Default::default()
            },
            filtered_indices: Vec::new(),
            regex_error: None,
            saved_filters,
            active_saved_filter: None,
            discovered_logs: Vec::new(),
            recent_logs,
            selected_entry_id: None,
            streaming: true,
            auto_scroll: true,
            loading: true,
            load_gen: 0,
            marker_seq: 0,
            show_sidebar: true,
            show_inspector: true,
            inspector_mode: InspectorMode::Formatted,
            search_focused: false,
            search_caret: CaretBlinkState::new(),
            dialog_caret: CaretBlinkState::new(),
            menu_bar: MenuBarState::new(Vec::new()),
            open_submenu: None,
            save_dialog: None,
            status_toast: None,
            toast_task: None,
            crash_count: 0,
            table_scroll: ScrollBarState::new(),
            sidebar_scroll: ScrollBarState::new(),
            inspector_scroll: ScrollBarState::new(),
            active_drag: None,
            tail_rx: None,
            tail_ctrl: None,
            tail_poll_task: None,
            settings_path,
            recent_logs_path,
            print_settings: None,
            printing: false,
            exporting: false,
            active_filepanel: false,
            cancel_print,
            demo_mode,
        };

        view.load_source_async(initial_source, demo_mode, cx);
        view
    }

    fn ui_scale(&self) -> f32 {
        safe_ui_scale(self.theme.plain_font_size)
    }

    fn is_live_tailing(&self) -> bool {
        self.streaming
            && !self.demo_mode
            && self.source.supports_live_tail()
            && self.tail_rx.is_some()
    }

    fn set_tail_control(&self, next: TailControl) {
        if let Some(ctrl) = &self.tail_ctrl {
            let (lock, cvar) = &**ctrl;
            let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
            *state = next;
            cvar.notify_all();
        }
    }

    fn sync_tail_polling(&mut self, cx: &mut Context<Self>) {
        if self.is_live_tailing() {
            if self.tail_poll_task.is_none() {
                self.tail_poll_task = Some(cx.spawn(async move |this, cx| {
                    loop {
                        cx.background_executor()
                            .timer(Duration::from_millis(500))
                            .await;
                        let keep_going = this
                            .update(cx, |view, cx| {
                                if !view.is_live_tailing() {
                                    view.tail_poll_task = None;
                                    return false;
                                }
                                if view.drain_tail() {
                                    cx.notify();
                                }
                                true
                            })
                            .unwrap_or(false);
                        if !keep_going {
                            break;
                        }
                    }
                }));
            }
        } else {
            self.tail_poll_task = None;
        }
    }

    fn stop_tail_worker(&mut self) {
        self.set_tail_control(TailControl::Stopped);
        self.tail_ctrl = None;
        self.tail_rx = None;
        self.tail_poll_task = None;
    }

    fn start_tail_worker(
        &mut self,
        mut reader: TailReader,
        source_label: String,
        cx: &mut Context<Self>,
    ) {
        self.stop_tail_worker();
        if self.demo_mode || !self.source.supports_live_tail() {
            return;
        }
        let (tx, rx) = mpsc::sync_channel::<Vec<LogEntry>>(4);
        let initial_state = if self.streaming {
            TailControl::Running
        } else {
            TailControl::Paused
        };
        let ctrl = Arc::new((Mutex::new(initial_state), Condvar::new()));
        let ctrl_worker = Arc::clone(&ctrl);
        let spawn_res = std::thread::Builder::new()
            .name("renku-console-tail".into())
            .spawn(move || {
                let (lock, cvar) = &*ctrl_worker;
                loop {
                    let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                    // Park indefinitely at 0 Hz while streaming is paused.
                    while *state == TailControl::Paused {
                        state = cvar.wait(state).unwrap_or_else(|e| e.into_inner());
                    }
                    if *state == TailControl::Stopped {
                        break;
                    }
                    let (guard, _) = cvar
                        .wait_timeout(state, Duration::from_millis(500))
                        .unwrap_or_else(|e| e.into_inner());
                    if *guard == TailControl::Stopped {
                        break;
                    }
                    if *guard == TailControl::Paused {
                        continue;
                    }
                    drop(guard);
                    match reader.read_new_entries(&source_label) {
                        Ok(batch) if !batch.is_empty() => {
                            if tx.send(batch).is_err() {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            });
        if spawn_res.is_ok() {
            self.tail_rx = Some(rx);
            self.tail_ctrl = Some(ctrl);
            self.sync_tail_polling(cx);
        }
    }

    fn set_search_focused(&mut self, focused: bool) {
        if focused {
            if !self.search_focused {
                self.search_caret.reset();
            }
            self.search_focused = true;
        } else {
            self.search_focused = false;
            self.search_caret.disarm();
        }
    }

    fn close_save_filter_dialog(&mut self) {
        self.save_dialog = None;
        self.dialog_caret.disarm();
    }

    fn load_source_async(&mut self, source: LogSource, demo_mode: bool, cx: &mut Context<Self>) {
        self.stop_tail_worker();
        self.load_gen = self.load_gen.wrapping_add(1);
        let seq = self.load_gen;
        self.demo_mode = demo_mode;
        self.source = source.clone();
        self.resolved_source_path = sanitize_log_text(&self.source_title());
        self.buffer.clear();
        self.filtered_indices.clear();
        self.selected_entry_id = None;
        self.table_scroll.offset = 0;
        self.inspector_scroll.offset = 0;
        self.filter.kernel_only = matches!(source, LogSource::KernelBoot);
        self.loading = true;
        self.auto_scroll = true;
        let can_tail = source.supports_live_tail() && !demo_mode;
        cx.notify();

        cx.spawn(async move |this, cx| {
            let payload = cx
                .background_executor()
                .spawn(async move { load_source_blocking(&source, demo_mode, can_tail) })
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.load_gen != seq {
                    return;
                }
                view.loading = false;
                view.crash_count = payload.crash_count;
                view.discovered_logs = payload.discovered;
                view.resolved_source_path = payload.resolved_path;
                for entry in payload.entries {
                    view.buffer.push(entry);
                }
                if let Some(err) = payload.error {
                    view.set_toast(
                        format!("{}: {}", view.catalog.tr("Failed to open log"), err),
                        cx,
                    );
                }
                // Only record custom file into RecentLogs AFTER open_regular_nofollow succeeded!
                if let Some(valid_path) = payload.loaded_custom_path {
                    view.recent_logs.record(valid_path);
                    view.persist_recent_logs(cx);
                }
                view.rebuild_filtered();
                view.jump_to_live_end();
                if let Some((reader, label)) = payload.tail_reader {
                    view.start_tail_worker(reader, label, cx);
                } else {
                    view.sync_tail_polling(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn persist_recent_logs(&self, cx: &mut Context<Self>) {
        if let Some(path) = self.recent_logs_path.clone() {
            let to_save = self.recent_logs.clone();
            cx.background_executor()
                .spawn(async move {
                    let _ = to_save.save_to_file(&path);
                })
                .detach();
        }
    }

    fn jump_to_live_end(&mut self) {
        self.auto_scroll = true;
        if let Some(&last_buf_idx) = self.filtered_indices.last()
            && let Some(entry) = self.buffer.get(last_buf_idx)
            && self.selected_entry_id != Some(entry.id)
        {
            self.selected_entry_id = Some(entry.id);
            self.inspector_scroll.offset = 0;
        }
        self.table_scroll.offset = self.table_scroll.max_offset();
    }

    fn drain_tail(&mut self) -> bool {
        if !self.streaming || !self.source.supports_live_tail() {
            return false;
        }
        let mut added = false;
        if let Some(rx) = &self.tail_rx {
            for _ in 0..MAX_DRAIN_BATCHES_PER_TICK {
                match rx.try_recv() {
                    Ok(batch) => {
                        for entry in batch {
                            self.buffer.push(entry);
                            added = true;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        if added {
            self.rebuild_filtered();
            if self.auto_scroll {
                self.jump_to_live_end();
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
        self.table_scroll.update_bounds(
            self.filtered_indices.len(),
            self.table_scroll.visible_items.max(1),
        );

        let sel_visible = self.selected_entry_id.is_some_and(|id| {
            self.filtered_indices
                .iter()
                .any(|&buf_idx| self.buffer.get(buf_idx).is_some_and(|e| e.id == id))
        });
        if !sel_visible {
            self.selected_entry_id = self
                .filtered_indices
                .last()
                .and_then(|&buf_idx| self.buffer.get(buf_idx))
                .map(|e| e.id);
            self.inspector_scroll.offset = 0;
        }
    }

    fn selected_entry(&self) -> Option<&LogEntry> {
        let target = self.selected_entry_id?;
        self.buffer.get_by_id(target)
    }

    fn set_toast(&mut self, msg: impl Into<String>, cx: &mut Context<Self>) {
        self.status_toast = Some((sanitize_log_text(&msg.into()), Instant::now()));
        self.toast_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(4)).await;
            let _ = this.update(cx, |view, cx| {
                let expired = view
                    .status_toast
                    .as_ref()
                    .is_some_and(|(_, ts)| ts.elapsed() >= Duration::from_secs(4));
                if expired {
                    view.status_toast = None;
                    view.toast_task = None;
                    cx.notify();
                }
            });
        }));
    }

    fn insert_marker(&mut self, cx: &mut Context<Self>) {
        self.marker_seq = self.marker_seq.saturating_add(1);
        let ts = current_local_hms();
        let label = format!("{} #{}", self.catalog.tr("Marker"), self.marker_seq);
        let id = self.buffer.push(LogEntry::marker(ts, label));
        self.rebuild_filtered();
        self.selected_entry_id = Some(id);
        self.auto_scroll = true;
        self.table_scroll.offset = self.table_scroll.max_offset();
        self.set_toast(self.catalog.tr("Inserted marker").to_string(), cx);
    }

    fn toggle_streaming(&mut self, cx: &mut Context<Self>) {
        if !self.source.supports_live_tail() {
            return;
        }
        self.streaming = !self.streaming;
        self.set_tail_control(if self.streaming {
            TailControl::Running
        } else {
            TailControl::Paused
        });
        self.sync_tail_polling(cx);
        // If resuming when no worker exists yet (e.g., initial file did not exist on load),
        // initialize a fresh TailReader at EOF on the background executor (zero UI-thread I/O).
        if self.streaming
            && self.tail_rx.is_none()
            && !self.demo_mode
            && let Some(path) = self.source.default_path()
        {
            let seq = self.load_gen;
            cx.spawn(async move |this, cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move {
                        let label = sanitize_log_text(&path.display().to_string());
                        let mut reader = TailReader::new(path);
                        reader.seek_to_eof().map(|()| (reader, label))
                    })
                    .await;
                let _ = this.update(cx, |view, cx| {
                    if view.load_gen == seq
                        && view.streaming
                        && view.tail_rx.is_none()
                        && let Ok((reader, label)) = res
                    {
                        view.start_tail_worker(reader, label, cx);
                        cx.notify();
                    }
                });
            })
            .detach();
        }
    }

    fn clear_all_filters(&mut self) {
        self.filter.severities = SeverityMask::ALL;
        self.filter.team = None;
        self.filter.excluded_teams.clear();
        self.filter.query.clear();
        self.filter.use_regex = false;
        self.active_saved_filter = None;
        self.rebuild_filtered();
    }

    fn open_file_panel(&mut self, cx: &mut Context<Self>) {
        if self.active_filepanel {
            return;
        }
        self.active_filepanel = true;
        let title = self.catalog.tr("Open Log File").to_string();
        cx.spawn(async move |this, cx| {
            let chosen = cx
                .background_executor()
                .spawn(async move { run_haiku_filepanel_open(&title) })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.active_filepanel = false;
                if let Some(path) = chosen {
                    view.load_source_async(LogSource::CustomFile(path), false, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn handle_export(&mut self, format: ExportFormat, cx: &mut Context<Self>) {
        if self.exporting || self.active_filepanel || self.filtered_indices.is_empty() {
            return;
        }
        self.exporting = true;
        self.active_filepanel = true;
        let entries: Vec<LogEntry> = self
            .filtered_indices
            .iter()
            .filter_map(|&idx| self.buffer.get(idx).cloned())
            .collect();
        let default_name = match format {
            ExportFormat::Text => "console-export.log",
            ExportFormat::JsonLines => "console-export.jsonl",
        };
        let title = match format {
            ExportFormat::Text => self.catalog.tr("Export as Plain Text…").to_string(),
            ExportFormat::JsonLines => self.catalog.tr("Export Structured Log…").to_string(),
        };
        let unavailable_msg = self.catalog.tr("File dialog is unavailable").to_string();
        let fail_word = self.catalog.tr("Export failed").to_string();

        cx.spawn(async move |this, cx| {
            // Run BOTH filepanel AND streaming export + fsync on the background executor!
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    let Some(target) =
                        run_haiku_filepanel_save(&title, default_name, &unavailable_msg)?
                    else {
                        return Ok(None);
                    };
                    let refs: Vec<&LogEntry> = entries.iter().collect();
                    let count = export_entries(&target, &refs, format)?;
                    Ok::<Option<(PathBuf, usize)>, String>(Some((target, count)))
                })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.exporting = false;
                view.active_filepanel = false;
                match outcome {
                    Ok(Some((target, n))) => {
                        let count_str = n.to_string();
                        let path_str = target.display().to_string();
                        let msg = view.catalog.tr_fmt(
                            "Exported {count} entries to {path}",
                            &[
                                ("{count}", count_str.as_str()),
                                ("{path}", path_str.as_str()),
                            ],
                        );
                        view.set_toast(msg, cx);
                    }
                    Ok(None) => {}
                    Err(e) => view.set_toast(format!("{fail_word}: {e}"), cx),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn handle_page_setup(&mut self, cx: &mut Context<Self>) {
        if self.printing {
            return;
        }
        self.printing = true;
        let current = self.print_settings.clone();
        let title = self.source_title();
        let ok_msg = self.catalog.tr("Page Setup updated").to_string();
        let fail_prefix = self.catalog.tr("Print failed").to_string();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { print_page_setup(&title, current.as_deref()) })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.printing = false;
                match res {
                    Ok(Some(bytes)) => {
                        view.print_settings = Some(bytes);
                        view.set_toast(ok_msg, cx);
                    }
                    Ok(None) => {}
                    Err(e) => view.set_toast(format!("{fail_prefix}: {e}"), cx),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn handle_print(&mut self, cx: &mut Context<Self>) {
        if self.printing || self.filtered_indices.is_empty() {
            return;
        }
        self.printing = true;
        self.cancel_print.store(false, Ordering::SeqCst);
        let cancel = Arc::clone(&self.cancel_print);
        let current = self.print_settings.clone();
        let title = self.source_title();
        // Cap snapshot entries to MAX_PRINT_SNAPSHOT_ENTRIES (never clones 64 MiB on UI thread)
        let entries: Vec<LogEntry> = self
            .filtered_indices
            .iter()
            .take(MAX_PRINT_SNAPSHOT_ENTRIES)
            .filter_map(|&idx| self.buffer.get(idx).cloned())
            .collect();
        let fail_prefix = self.catalog.tr("Print failed").to_string();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    // Pass MAX_PRINT_PAGES so Landscape / custom paper sizes never truncate pages!
                    let configured =
                        PrintJob::configure(&title, current.as_deref(), MAX_PRINT_PAGES)?;
                    let Some((mut job, info, updated_settings)) = configured else {
                        return Ok(None);
                    };
                    if cancel.load(Ordering::SeqCst) {
                        return Ok(None);
                    }
                    // Paginate ONCE against the exact printer page bounds.
                    let doc = PrintDocument::build(
                        &title,
                        &entries,
                        info.printable_width_pt,
                        info.printable_height_pt,
                    );
                    let exact_total = doc.total_pages();
                    if info.first_page > exact_total {
                        return Err(format!(
                            "Selected start page {} exceeds document length ({exact_total})",
                            info.first_page
                        ));
                    }
                    let first = info.first_page.max(1);
                    let last = info.last_page.min(exact_total);
                    job.begin()?;
                    let mut spooled = 0usize;
                    for page_num in first..=last {
                        if cancel.load(Ordering::SeqCst) {
                            return Ok(None);
                        }
                        let rendered = doc.render_page(page_num);
                        job.spool_rgba_page(&rendered.rgba, rendered.width, rendered.height)?;
                        spooled += 1;
                    }
                    if cancel.load(Ordering::SeqCst) {
                        return Ok(None);
                    }
                    job.commit()?;
                    Ok::<Option<(usize, Vec<u8>)>, String>(Some((spooled, updated_settings)))
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.printing = false;
                match result {
                    Ok(Some((spooled, updated))) => {
                        view.print_settings = Some(updated);
                        let count_str = spooled.to_string();
                        let msg = view.catalog.tr_fmt(
                            "Printed {count} pages",
                            &[("{count}", count_str.as_str())],
                        );
                        view.set_toast(msg, cx);
                    }
                    Ok(None) => {}
                    Err(e) => view.set_toast(format!("{fail_prefix}: {e}"), cx),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn source_title(&self) -> String {
        match &self.source {
            LogSource::LiveSyslog => self.catalog.tr("Live System Log").to_string(),
            LogSource::KernelBoot => self.catalog.tr("Kernel & Boot Log").to_string(),
            LogSource::CrashReports => self.catalog.tr("Crash Reports").to_string(),
            LogSource::OldSyslog => self.catalog.tr("Previous System Log").to_string(),
            LogSource::CustomFile(p) => sanitize_log_text(
                &p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.display().to_string()),
            ),
        }
    }

    fn open_save_filter_dialog(&mut self) {
        let suggested = if !self.filter.query.trim().is_empty() {
            self.filter.query.trim().to_string()
        } else if let Some(ref t) = self.filter.team {
            format!("Team: {t}")
        } else if let Some(s) = self.filter.severities.to_preset_str() {
            format!("Level: {s}")
        } else {
            String::new()
        };
        self.save_dialog = Some(SaveFilterDialog {
            name: suggested,
            error: None,
        });
        self.dialog_caret.reset();
        self.set_search_focused(false);
        self.menu_bar.close();
        self.open_submenu = None;
    }

    fn confirm_save_filter_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(ref mut dlg) = self.save_dialog else {
            return;
        };
        let clean_name = sanitize_log_text(dlg.name.trim());
        if clean_name.is_empty() {
            dlg.error = Some(self.catalog.tr("Name cannot be empty").to_string());
            self.dialog_caret.reset();
            return;
        }
        let mut excluded: Vec<String> = self.filter.excluded_teams.iter().cloned().collect();
        excluded.sort();
        let sf = SavedFilter {
            name: clean_name,
            query: self.filter.query.clone(),
            use_regex: self.filter.use_regex,
            severity: self.filter.severities.to_preset_str(),
            team: self.filter.team.clone(),
            excluded_teams: excluded,
            built_in: false,
        };
        if self.saved_filters.len() >= MAX_SAVED_FILTERS {
            if let Some(pos) = self.saved_filters.iter().position(|f| !f.built_in) {
                self.saved_filters.remove(pos);
            } else {
                self.saved_filters.remove(0);
            }
        }
        self.saved_filters.push(sf);
        self.active_saved_filter = Some(self.saved_filters.len().saturating_sub(1));
        self.close_save_filter_dialog();

        if let Some(path) = self.settings_path.clone() {
            let snapshot = self.saved_filters.clone();
            let fail_prefix = self.catalog.tr("Save filter failed").to_string();
            let ok_msg = self.catalog.tr("Saved filter preset").to_string();
            cx.spawn(async move |this, cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move { save_saved_filters(&path, &snapshot) })
                    .await;
                let _ = this.update(cx, |view, cx| {
                    match res {
                        Ok(()) => view.set_toast(ok_msg, cx),
                        Err(e) => view.set_toast(format!("{fail_prefix}: {e}"), cx),
                    }
                    cx.notify();
                });
            })
            .detach();
        } else {
            self.set_toast(self.catalog.tr("Saved filter preset").to_string(), cx);
        }
    }

    fn delete_saved_filter(&mut self, index: usize, cx: &mut Context<Self>) {
        if index >= self.saved_filters.len() || self.saved_filters[index].built_in {
            return;
        }
        self.saved_filters.remove(index);
        if self.active_saved_filter == Some(index) {
            self.active_saved_filter = None;
        } else if let Some(active) = self.active_saved_filter
            && active > index
        {
            self.active_saved_filter = Some(active - 1);
        }
        if let Some(path) = self.settings_path.clone() {
            let snapshot = self.saved_filters.clone();
            cx.background_executor()
                .spawn(async move {
                    let _ = save_saved_filters(&path, &snapshot);
                })
                .detach();
        }
    }

    fn apply_saved_filter(&mut self, idx: usize) {
        let Some(sf) = self.saved_filters.get(idx).cloned() else {
            return;
        };
        self.active_saved_filter = Some(idx);
        self.filter.query = sf.query;
        self.filter.use_regex = sf.use_regex;
        self.filter.team = sf.team;
        self.filter.excluded_teams = sf
            .excluded_teams
            .into_iter()
            .map(|t| t.to_ascii_lowercase())
            .collect();
        self.filter.kernel_only = matches!(self.source, LogSource::KernelBoot);
        self.filter.severities = SeverityMask::from_preset_str(sf.severity.as_deref());
        self.rebuild_filtered();
    }

    fn dispatch_cmd(&mut self, cmd: ConsoleCmd, window: &mut Window, cx: &mut Context<Self>) {
        self.menu_bar.close();
        self.open_submenu = None;
        match cmd {
            ConsoleCmd::OpenFile => self.open_file_panel(cx),
            ConsoleCmd::OpenRecent(idx) => {
                if let Some(path) = self.recent_logs.entries().get(idx).cloned() {
                    if is_regular_file_nofollow(&path) {
                        self.load_source_async(LogSource::CustomFile(path), false, cx);
                    } else {
                        self.recent_logs.remove(&path);
                        self.persist_recent_logs(cx);
                        self.set_toast(self.catalog.tr("Failed to open log").to_string(), cx);
                    }
                }
            }
            ConsoleCmd::ClearRecent => {
                self.recent_logs.clear();
                self.persist_recent_logs(cx);
            }
            ConsoleCmd::ExportText => self.handle_export(ExportFormat::Text, cx),
            ConsoleCmd::ExportJsonLines => self.handle_export(ExportFormat::JsonLines, cx),
            ConsoleCmd::PageSetup => self.handle_page_setup(cx),
            ConsoleCmd::Print => self.handle_print(cx),
            ConsoleCmd::Quit => {
                self.cancel_print.store(true, Ordering::SeqCst);
                self.stop_tail_worker();
                window.remove_window();
            }
            ConsoleCmd::CopyEntry => {
                if let Some(e) = self.selected_entry() {
                    let payload = if e.crash_frames.is_empty() {
                        e.raw_line.clone()
                    } else {
                        format!("{}\n{}", e.message, e.crash_frames.join("\n"))
                    };
                    cx.write_to_clipboard(ClipboardItem::new_string(payload));
                    self.set_toast(self.catalog.tr("Copied entry to clipboard").to_string(), cx);
                }
            }
            ConsoleCmd::CopyRawLine => {
                if let Some(e) = self.selected_entry() {
                    cx.write_to_clipboard(ClipboardItem::new_string(e.raw_line.clone()));
                    self.set_toast(
                        self.catalog.tr("Copied raw line to clipboard").to_string(),
                        cx,
                    );
                }
            }
            ConsoleCmd::CopyAllFiltered => {
                let refs: Vec<&LogEntry> = self
                    .filtered_indices
                    .iter()
                    .filter_map(|&idx| self.buffer.get(idx))
                    .collect();
                if !refs.is_empty() {
                    let (text, count) = format_entries_text(&refs, MAX_CLIPBOARD_BYTES);
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                    self.set_toast(
                        format!(
                            "{} ({count})",
                            self.catalog.tr("Copied filtered entries to clipboard")
                        ),
                        cx,
                    );
                }
            }
            ConsoleCmd::FocusSearch => {
                self.set_search_focused(true);
                self.search_caret.reset();
            }
            ConsoleCmd::ClearFilters => self.clear_all_filters(),
            ConsoleCmd::ToggleSidebar => {
                self.show_sidebar = !self.show_sidebar;
            }
            ConsoleCmd::ToggleInspector => {
                self.show_inspector = !self.show_inspector;
            }
            ConsoleCmd::JumpToLive => self.jump_to_live_end(),
            ConsoleCmd::ToggleStreaming => self.toggle_streaming(cx),
            ConsoleCmd::InsertMarker => self.insert_marker(cx),
            ConsoleCmd::ReloadSource => {
                let src = self.source.clone();
                let demo = self.demo_mode;
                self.load_source_async(src, demo, cx);
            }
            ConsoleCmd::ClearBuffer => {
                self.buffer.clear();
                self.filtered_indices.clear();
                self.selected_entry_id = None;
                self.auto_scroll = true;
                self.table_scroll
                    .update_bounds(0, self.table_scroll.visible_items.max(1));
                self.inspector_scroll.offset = 0;
            }
        }
        cx.notify();
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let key_lower = event.keystroke.key.to_ascii_lowercase();
        let key = key_lower.as_str();
        let mods = event.keystroke.modifiers;
        #[cfg(target_os = "haiku")]
        let shortcut_mod = mods.platform || mods.control;
        #[cfg(not(target_os = "haiku"))]
        let shortcut_mod = mods.alt || mods.control || mods.platform;

        // Route keyboard input into the Save Filter modal dialog when open.
        if self.save_dialog.is_some() {
            match key {
                "escape" => {
                    self.close_save_filter_dialog();
                }
                "enter" | "return" => {
                    self.confirm_save_filter_dialog(cx);
                }
                "backspace" => {
                    if let Some(ref mut dlg) = self.save_dialog {
                        dlg.name.pop();
                        dlg.error = None;
                        self.dialog_caret.reset();
                    }
                }
                "v" if shortcut_mod => {
                    if let Some(txt) = cx.read_from_clipboard().and_then(|item| item.text())
                        && let Some(ref mut dlg) = self.save_dialog
                        && append_sanitized_input(&mut dlg.name, &txt, 48)
                    {
                        dlg.error = None;
                        self.dialog_caret.reset();
                    }
                }
                _ if !shortcut_mod => {
                    if let Some(ch) = event.keystroke.key_char.as_deref()
                        && let Some(ref mut dlg) = self.save_dialog
                        && append_sanitized_input(&mut dlg.name, ch, 48)
                    {
                        dlg.error = None;
                        self.dialog_caret.reset();
                    }
                }
                _ => {}
            }
            cx.notify();
            return;
        }

        if key == "escape" {
            if self.menu_bar.open_menu.is_some() {
                self.menu_bar.close();
                self.open_submenu = None;
            } else if self.search_focused {
                if !self.filter.query.is_empty() {
                    self.filter.query.clear();
                    self.active_saved_filter = None;
                    self.search_caret.reset();
                    self.rebuild_filtered();
                } else {
                    self.set_search_focused(false);
                }
            } else if !self.filter.query.is_empty() {
                self.filter.query.clear();
                self.active_saved_filter = None;
                self.rebuild_filtered();
            }
            cx.notify();
            return;
        }

        // Block table navigation, shortcuts, and search typing while a top menu dropdown is open.
        if self.menu_bar.open_menu.is_some() {
            return;
        }

        if shortcut_mod {
            if key == "v" && self.search_focused {
                if let Some(txt) = cx.read_from_clipboard().and_then(|item| item.text())
                    && append_sanitized_input(&mut self.filter.query, &txt, 128)
                {
                    self.active_saved_filter = None;
                    self.search_caret.reset();
                    self.rebuild_filtered();
                    cx.notify();
                }
                return;
            }
            let cmd = match key {
                "o" => Some(ConsoleCmd::OpenFile),
                "e" => Some(ConsoleCmd::ExportText),
                "p" => Some(ConsoleCmd::Print),
                "q" => Some(ConsoleCmd::Quit),
                "c" => Some(ConsoleCmd::CopyEntry),
                "f" => Some(ConsoleCmd::FocusSearch),
                "b" => Some(ConsoleCmd::ToggleSidebar),
                "i" => Some(ConsoleCmd::ToggleInspector),
                "l" => Some(ConsoleCmd::JumpToLive),
                "s" => Some(ConsoleCmd::ToggleStreaming),
                "m" => Some(ConsoleCmd::InsertMarker),
                "r" => Some(ConsoleCmd::ReloadSource),
                "k" => Some(ConsoleCmd::ClearBuffer),
                _ => None,
            };
            if let Some(c) = cmd {
                self.dispatch_cmd(c, window, cx);
                return;
            }
            // Do not type unmapped Alt+/Ctrl+ combinations into the search input.
            return;
        }

        if matches!(key, "up" | "down" | "pageup" | "pagedown" | "home" | "end") {
            if !self.filtered_indices.is_empty() {
                let len = self.filtered_indices.len();
                let page = self.table_scroll.visible_items.max(1);
                let cur_pos = self
                    .selected_entry_id
                    .and_then(|id| {
                        self.filtered_indices.iter().position(|&buf_idx| {
                            self.buffer.get(buf_idx).is_some_and(|e| e.id == id)
                        })
                    })
                    .unwrap_or(len.saturating_sub(1));
                let next_pos = match key {
                    "up" => cur_pos.saturating_sub(1),
                    "down" => (cur_pos + 1).min(len - 1),
                    "pageup" => cur_pos.saturating_sub(page),
                    "pagedown" => (cur_pos + page).min(len - 1),
                    "home" => 0,
                    "end" => len - 1,
                    _ => cur_pos,
                };
                if let Some(&buf_idx) = self.filtered_indices.get(next_pos)
                    && let Some(entry) = self.buffer.get(buf_idx)
                {
                    self.selected_entry_id = Some(entry.id);
                    self.inspector_scroll.offset = 0;
                    self.table_scroll.ensure_visible(next_pos);
                    self.auto_scroll = next_pos + 1 >= len;
                }
                cx.notify();
            }
            return;
        }

        if self.search_focused {
            if key == "backspace" {
                self.filter.query.pop();
                self.active_saved_filter = None;
                self.search_caret.reset();
                self.rebuild_filtered();
                cx.notify();
            } else if let Some(ch) = event.keystroke.key_char.as_deref()
                && append_sanitized_input(&mut self.filter.query, ch, 128)
            {
                self.active_saved_filter = None;
                self.search_caret.reset();
                self.rebuild_filtered();
                cx.notify();
            }
        }
    }

    fn on_mouse_move(&mut self, ev: &MouseMoveEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let Some((target, travel)) = self.active_drag else {
            return;
        };
        if ev.pressed_button != Some(MouseButton::Left) {
            self.active_drag = None;
            self.table_scroll.end_drag();
            self.sidebar_scroll.end_drag();
            self.inspector_scroll.end_drag();
            cx.notify();
            return;
        }
        let y = f32::from(ev.position.y);
        let changed = match target {
            DragTarget::Table => {
                let c = self.table_scroll.drag_to(y, travel);
                if c {
                    self.auto_scroll = self.table_scroll.offset >= self.table_scroll.max_offset();
                }
                c
            }
            DragTarget::Sidebar => self.sidebar_scroll.drag_to(y, travel),
            DragTarget::Inspector => self.inspector_scroll.drag_to(y, travel),
        };
        if changed {
            cx.notify();
        }
    }

    fn on_mouse_up(&mut self, _ev: &MouseUpEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if self.active_drag.take().is_some() {
            self.table_scroll.end_drag();
            self.sidebar_scroll.end_drag();
            self.inspector_scroll.end_drag();
            cx.notify();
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
                danger_bg: 0x4B2228,
                danger_fg: 0xFF8A94,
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
                danger_bg: 0xFDECEE,
                danger_fg: 0xB42318,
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
    danger_bg: u32,
    danger_fg: u32,
}

impl Drop for ConsoleView {
    fn drop(&mut self) {
        self.cancel_print.store(true, Ordering::SeqCst);
        self.stop_tail_worker();
    }
}

impl Render for ConsoleView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        flush_evicted_kit_images(window, cx);
        if !self.focus_handle.is_focused(window) {
            window.focus(&self.focus_handle, cx);
        }

        self.drain_tail();
        if let Some((_, ts)) = &self.status_toast
            && ts.elapsed() > Duration::from_secs(4)
        {
            self.status_toast = None;
            self.toast_task = None;
        }

        let search_caret_active =
            self.search_focused && self.save_dialog.is_none() && self.menu_bar.open_menu.is_none();
        self.search_caret.ensure(search_caret_active, cx);
        self.dialog_caret.ensure(self.save_dialog.is_some(), cx);

        let pal = self.colors();
        let s = self.ui_scale();
        let vp = window.viewport_size();
        let vp_h = f32::from(vp.height).max(400.0);
        let vp_w = f32::from(vp.width).max(600.0);

        let menu_bar_h = renku_menu_bar_height(&self.theme);
        let filter_bar_h = (42.0 * s).round();
        let table_header_h = (28.0 * s).round();
        let status_bar_h = (26.0 * s).round();
        let row_h = (28.0 * s).round();
        let sidebar_w = (240.0 * s).round();
        let body_h = (vp_h - menu_bar_h - filter_bar_h - status_bar_h).max(160.0);
        // Clamp inspector height to <= 35% of body so 2x HiDPI on short screens never crushes the table.
        let inspector_h = if self.show_inspector {
            (196.0 * s).round().min((body_h * 0.35).round()).max(96.0)
        } else {
            0.0
        };

        let table_view_h = (body_h - table_header_h - inspector_h).max(row_h * 3.0);
        let visible_rows = ((table_view_h / row_h).floor() as usize).max(1);
        let was_at_bottom = self.auto_scroll;
        self.table_scroll
            .update_bounds(self.filtered_indices.len(), visible_rows);
        if was_at_bottom && !self.filtered_indices.is_empty() {
            self.table_scroll.offset = self.table_scroll.max_offset();
        }

        let counts = self.buffer.counts();
        let top_teams = if self.show_sidebar {
            self.buffer.top_teams(8)
        } else {
            Vec::new()
        };
        let filtered_len = self.filtered_indices.len();
        let total_len = self.buffer.len();
        let total_bytes = self.buffer.total_bytes();
        let selected_entry = self.selected_entry().cloned();
        let can_stream = self.source.supports_live_tail();

        let menu_spec = build_console_menus(
            &self.catalog,
            &self.recent_logs,
            &ConsoleMenuState {
                has_selection: selected_entry.is_some(),
                has_filtered: filtered_len > 0,
                filter_active: self.filter.is_active(),
                show_sidebar: self.show_sidebar,
                show_inspector: self.show_inspector,
                streaming: self.streaming,
                can_stream,
                can_jump_live: filtered_len > 0,
                printing: self.printing,
            },
        );
        self.menu_bar.menus = menu_spec.menus;
        let item_cmds = menu_spec.item_cmds;
        let sub_cmds = menu_spec.sub_cmds;
        let menu_open = self.menu_bar.open_menu.is_some();

        let ent_toggle = cx.entity().clone();
        let ent_hover = cx.entity().clone();
        let ent_sub = cx.entity().clone();
        let ent_sel = cx.entity().clone();
        let ent_subsel = cx.entity().clone();
        let menu_bar_el = renku_menu_bar_with_submenus(
            &self.theme,
            &self.menu_bar,
            self.open_submenu,
            move |idx, _ev, _win, cx| {
                ent_toggle.update(cx, |this, cx| {
                    this.menu_bar.toggle(idx);
                    this.open_submenu = None;
                    cx.notify();
                });
            },
            move |idx, _win, cx| {
                ent_hover.update(cx, |this, cx| {
                    if this.menu_bar.open_menu != Some(idx) {
                        this.menu_bar.hover_switch(idx);
                        this.open_submenu = None;
                        cx.notify();
                    }
                });
            },
            move |sub_idx, _win, cx| {
                ent_sub.update(cx, |this, cx| {
                    if this.open_submenu != sub_idx {
                        this.open_submenu = sub_idx;
                        cx.notify();
                    }
                });
            },
            move |m_idx, i_idx, _ev, win, cx| {
                let cmd = item_cmds
                    .get(m_idx)
                    .and_then(|v| v.get(i_idx))
                    .and_then(|c| c.clone());
                ent_sel.update(cx, |this, cx| {
                    if let Some(c) = cmd {
                        this.dispatch_cmd(c, win, cx);
                    } else {
                        this.menu_bar.close();
                        this.open_submenu = None;
                        cx.notify();
                    }
                });
            },
            move |m_idx, i_idx, s_idx, _ev, win, cx| {
                let cmd = sub_cmds
                    .get(m_idx)
                    .and_then(|v| v.get(i_idx))
                    .and_then(|v| v.get(s_idx))
                    .and_then(|c| c.clone());
                ent_subsel.update(cx, |this, cx| {
                    if let Some(c) = cmd {
                        this.dispatch_cmd(c, win, cx);
                    } else {
                        this.menu_bar.close();
                        this.open_submenu = None;
                        cx.notify();
                    }
                });
            },
        );

        let inspector_w = if self.show_sidebar {
            (vp_w - sidebar_w).max(320.0)
        } else {
            vp_w
        };
        let filter_bar = self.render_filter_bar(
            pal,
            s,
            filter_bar_h,
            counts,
            can_stream,
            search_caret_active,
            cx,
        );
        let sidebar_el = self
            .show_sidebar
            .then(|| self.render_sidebar(pal, s, sidebar_w, body_h, &top_teams, cx));
        let table_el = self.render_log_table(
            pal,
            s,
            table_header_h,
            table_view_h,
            row_h,
            visible_rows,
            can_stream,
            cx,
        );
        let inspector_el = self.show_inspector.then(|| {
            self.render_inspector(pal, s, inspector_w, inspector_h, selected_entry.as_ref(), cx)
        });
        let status_bar =
            self.render_status_bar(pal, s, status_bar_h, filtered_len, total_len, total_bytes);

        let ent_bd = cx.entity().clone();
        let backdrop = renku_menu_bar_backdrop(&self.theme, menu_open, move |_ev, _win, cx| {
            ent_bd.update(cx, |this, cx| {
                this.menu_bar.close();
                this.open_submenu = None;
                cx.notify();
            });
        });

        let dialog_overlay = self.render_save_filter_dialog(pal, s, cx);

        div()
            .size_full()
            .relative()
            .track_focus(&self.focus_handle)
            .bg(rgb(pal.bg))
            .text_color(rgb(pal.text))
            .flex()
            .flex_col()
            .on_key_down(cx.listener(Self::on_key_down))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .child(menu_bar_el)
            .child(filter_bar)
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h(px(0.0))
                    .flex()
                    .overflow_hidden()
                    .children(sidebar_el)
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .h_full()
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(table_el)
                            .children(inspector_el),
                    ),
            )
            .child(status_bar)
            .children(backdrop)
            .children(dialog_overlay)
    }
}

impl ConsoleView {
    #[allow(clippy::too_many_arguments)]
    fn render_filter_bar(
        &self,
        pal: ConsolePalette,
        s: f32,
        bar_h: f32,
        counts: renku_console::model::SeverityCounts,
        can_stream: bool,
        search_caret_active: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let is_live = can_stream && self.streaming;
        let stream_label = if is_live {
            self.catalog.tr("Streaming")
        } else {
            self.catalog.tr("Paused")
        };
        let search_w = (264.0 * s).round();
        let ctrl_h = (28.0 * s).round();
        let search_caret_visible = search_caret_active && self.search_caret.is_visible();

        div()
            .w_full()
            .h(px(bar_h))
            .px(px((10.0 * s).round()))
            .bg(rgb(pal.toolbar_bg))
            .border_b_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .justify_between()
            .gap(px((8.0 * s).round()))
            .child(
                div()
                    .id("btn-stream")
                    .h(px(ctrl_h))
                    .px(px((10.0 * s).round()))
                    .rounded(px((6.0 * s).round()))
                    .when(can_stream, |d| d.cursor_pointer())
                    .flex()
                    .items_center()
                    .gap(px((6.0 * s).round()))
                    .text_xs()
                    .flex_shrink_0()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.set_search_focused(false);
                        this.toggle_streaming(cx);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px((8.0 * s).round()))
                            .h(px((8.0 * s).round()))
                            .rounded_full()
                            .bg(rgb(if is_live { 0x2EE57B } else { 0x8E95A0 })),
                    )
                    .child(
                        div()
                            .text_color(rgb(if is_live {
                                0xFFFFFF
                            } else if can_stream {
                                pal.text
                            } else {
                                pal.muted
                            }))
                            .child(stream_label.to_string()),
                    )
                    .animated("stream-btn", Motion::snappy())
                    .bg(if is_live { 0x1D5C3A } else { pal.surface }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px((4.0 * s).round()))
                    .child(self.severity_chip(None, self.catalog.tr("All"), counts.total(), pal, s, cx))
                    .child(self.severity_chip(
                        Some(Severity::Info),
                        self.catalog.tr("Info"),
                        counts.info,
                        pal,
                        s,
                        cx,
                    ))
                    .child(self.severity_chip(
                        Some(Severity::Warning),
                        self.catalog.tr("Warning"),
                        counts.warning,
                        pal,
                        s,
                        cx,
                    ))
                    .child(self.severity_chip(
                        Some(Severity::Error),
                        self.catalog.tr("Error"),
                        counts.error,
                        pal,
                        s,
                        cx,
                    ))
                    .child(self.severity_chip(
                        Some(Severity::Fault),
                        self.catalog.tr("Fault"),
                        counts.fault,
                        pal,
                        s,
                        cx,
                    )),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px((4.0 * s).round()))
                    .flex_shrink_0()
                    .child(
                        div()
                            .id("search-box")
                            .w(px(search_w))
                            .h(px(ctrl_h))
                            .px(px((8.0 * s).round()))
                            .rounded(px((6.0 * s).round()))
                            .bg(rgb(pal.input_bg))
                            .border_1()
                            .border_color(rgb(if self.regex_error.is_some() {
                                0xDC3545
                            } else if self.search_focused {
                                pal.accent
                            } else {
                                pal.border
                            }))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px((4.0 * s).round()))
                            .overflow_hidden()
                            .cursor_text()
                            .text_xs()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_search_focused(true);
                                this.search_caret.reset();
                                cx.notify();
                            }))
                            .child(render_text_input_content(
                                &self.filter.query,
                                self.catalog.tr("Filter logs (Alt+F, -exclude)…"),
                                search_caret_active,
                                search_caret_visible,
                                pal,
                                s,
                            ))
                            .children((!self.filter.query.is_empty()).then(|| {
                                div()
                                    .id("btn-clear-search")
                                    .px(px((4.0 * s).round()))
                                    .flex_shrink_0()
                                    .cursor_pointer()
                                    .text_color(rgb(pal.muted))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.filter.query.clear();
                                        this.active_saved_filter = None;
                                        this.search_caret.reset();
                                        this.rebuild_filtered();
                                        cx.notify();
                                    }))
                                    .child("×")
                            })),
                    )
                    .child(
                        div()
                            .id("btn-regex")
                            .px(px((8.0 * s).round()))
                            .h(px(ctrl_h))
                            .rounded(px((6.0 * s).round()))
                            .flex()
                            .items_center()
                            .flex_shrink_0()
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
                                this.active_saved_filter = None;
                                this.rebuild_filtered();
                                cx.notify();
                            }))
                            .child(self.catalog.tr("Regex").to_string())
                            .animated("regex-toggle", Motion::snappy())
                            .bg(if self.filter.use_regex {
                                pal.accent
                            } else {
                                pal.surface
                            }),
                    ),
            )
    }

    fn severity_chip(
        &self,
        target: Option<Severity>,
        label: &str,
        count: usize,
        pal: ConsolePalette,
        s: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let active = match target {
            None => self.filter.severities.is_all(),
            Some(sev) => !self.filter.severities.is_all() && self.filter.severities.contains(sev),
        };
        let bg_color = if active {
            target.map(Severity::color_rgb).unwrap_or(pal.accent)
        } else {
            pal.surface
        };
        let fg_color = if active { 0xFFFFFF } else { pal.text };
        let key_id = target.map(Severity::as_str).unwrap_or("all");

        div()
            .id(SharedString::from(format!("sev-{key_id}")))
            .h(px((28.0 * s).round()))
            .px(px((8.0 * s).round()))
            .rounded(px((6.0 * s).round()))
            .cursor_pointer()
            .border_1()
            .border_color(rgb(if active { bg_color } else { pal.border }))
            .flex()
            .items_center()
            .gap(px((5.0 * s).round()))
            .text_xs()
            .text_color(rgb(fg_color))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.set_search_focused(false);
                match target {
                    None => this.filter.severities = SeverityMask::ALL,
                    Some(sev) => this.filter.severities.toggle_chip(sev),
                }
                this.active_saved_filter = None;
                this.rebuild_filtered();
                cx.notify();
            }))
            .child(label.to_string())
            .child(
                div()
                    .px(px((5.0 * s).round()))
                    .rounded(px((4.0 * s).round()))
                    .bg(rgba(if active { 0xFFFFFF33 } else { 0x80808022 }))
                    .child(count.to_string()),
            )
            .animated(SharedString::from(format!("sev-anim-{key_id}")), Motion::snappy())
            .bg(bg_color)
    }

    fn render_sidebar(
        &mut self,
        pal: ConsolePalette,
        s: f32,
        sidebar_w: f32,
        body_h: f32,
        top_teams: &[(String, usize)],
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let item_h = (28.0 * s).round();
        #[derive(Clone)]
        enum SideRow {
            Heading(String),
            SaveHeading(String),
            CoreSource(&'static str, String, LogSource, Option<usize>),
            Discovered(usize, String, PathBuf),
            Team(usize, String, usize),
            Saved(usize, SavedFilter),
        }

        let mut rows = vec![
            SideRow::Heading(self.catalog.tr("SOURCES").to_string()),
            SideRow::CoreSource(
                "src-syslog",
                self.catalog.tr("Live System Log").to_string(),
                LogSource::LiveSyslog,
                None,
            ),
            SideRow::CoreSource(
                "src-kernel",
                self.catalog.tr("Kernel & Boot Log").to_string(),
                LogSource::KernelBoot,
                None,
            ),
            SideRow::CoreSource(
                "src-crashes",
                self.catalog.tr("Crash Reports").to_string(),
                LogSource::CrashReports,
                (self.crash_count > 0).then_some(self.crash_count),
            ),
            SideRow::CoreSource(
                "src-old",
                self.catalog.tr("Previous System Log").to_string(),
                LogSource::OldSyslog,
                None,
            ),
        ];

        if !self.discovered_logs.is_empty() {
            rows.push(SideRow::Heading(
                self.catalog.tr("SYSTEM & APP LOGS").to_string(),
            ));
            for (i, d) in self.discovered_logs.iter().enumerate() {
                rows.push(SideRow::Discovered(i, d.label.clone(), d.path.clone()));
            }
        }

        if !top_teams.is_empty() {
            rows.push(SideRow::Heading(
                self.catalog.tr("TEAMS & SERVICES").to_string(),
            ));
            for (i, (team, cnt)) in top_teams.iter().enumerate() {
                rows.push(SideRow::Team(i, team.clone(), *cnt));
            }
        }

        rows.push(SideRow::SaveHeading(
            self.catalog.tr("SAVED FILTERS").to_string(),
        ));
        for (i, sf) in self.saved_filters.iter().enumerate() {
            rows.push(SideRow::Saved(i, sf.clone()));
        }

        let inner_h = (body_h - (16.0 * s).round()).max(item_h * 4.0);
        let vis = ((inner_h / item_h).floor() as usize).max(1);
        self.sidebar_scroll.update_bounds(rows.len(), vis);
        let start = self.sidebar_scroll.offset;
        let end = (start + vis + 1).min(rows.len());

        let has_sb = self.sidebar_scroll.is_scrollable();
        let sb_breadth = if has_sb {
            self.theme.metrics().scrollbar_breadth
        } else {
            0.0
        };
        let list_w = (sidebar_w - sb_breadth).max(120.0);
        let pad_base = (8.0 * s).round();
        let pad_right = ((if has_sb { 12.0 } else { 8.0 }) * s).round();

        let mut list_col = div()
            .w(px(list_w))
            .flex_1()
            .min_w_0()
            .h_full()
            .pl(px(pad_base))
            .pr(px(pad_right))
            .py(px(pad_base))
            .flex()
            .flex_col()
            .overflow_hidden()
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _win, cx| {
                let dy = scroll_delta_lines(&ev.delta);
                if dy != 0 {
                    this.sidebar_scroll.scroll_by(dy);
                    cx.notify();
                }
            }));

        for row in &rows[start..end] {
            match row {
                SideRow::Heading(title) => {
                    list_col = list_col.child(
                        div()
                            .w_full()
                            .min_w_0()
                            .h(px(item_h))
                            .px(px((6.0 * s).round()))
                            .pt(px((6.0 * s).round()))
                            .flex()
                            .items_center()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(pal.muted))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .child(title.clone()),
                    );
                }
                SideRow::SaveHeading(title) => {
                    list_col = list_col.child(
                        div()
                            .w_full()
                            .min_w_0()
                            .h(px(item_h))
                            .px(px((6.0 * s).round()))
                            .pt(px((6.0 * s).round()))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px((4.0 * s).round()))
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(pal.muted))
                                    .child(title.clone()),
                            )
                            .child(
                                div()
                                    .id("btn-save-filter")
                                    .px(px((6.0 * s).round()))
                                    .py(px((2.0 * s).round()))
                                    .rounded(px((4.0 * s).round()))
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .cursor_pointer()
                                    .text_xs()
                                    .text_color(rgb(pal.accent))
                                    .hover(move |st| st.bg(rgb(pal.surface_hover)))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.open_save_filter_dialog();
                                        cx.notify();
                                    }))
                                    .child(format!("+ {}", self.catalog.tr("Save"))),
                            ),
                    );
                }
                SideRow::CoreSource(id, label, target, badge) => {
                    let active = self.source == *target;
                    let target_clone = target.clone();
                    list_col = list_col.child(
                        div()
                            .id(*id)
                            .w_full()
                            .min_w_0()
                            .h(px(item_h))
                            .px(px((8.0 * s).round()))
                            .rounded(px((6.0 * s).round()))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px((6.0 * s).round()))
                            .overflow_hidden()
                            .text_xs()
                            .bg(rgb(if active { pal.accent } else { pal.sidebar_bg }))
                            .text_color(rgb(if active { 0xFFFFFF } else { pal.text }))
                            .hover(move |st| {
                                if active {
                                    st
                                } else {
                                    st.bg(rgb(pal.surface_hover))
                                }
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.set_search_focused(false);
                                this.load_source_async(target_clone.clone(), false, cx);
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(label.clone()),
                            )
                            .children(badge.map(|n| {
                                div()
                                    .px(px((6.0 * s).round()))
                                    .py(px((1.0 * s).round()))
                                    .rounded_full()
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .bg(rgb(0xDC3545))
                                    .text_color(rgb(0xFFFFFF))
                                    .child(n.to_string())
                            })),
                    );
                }
                SideRow::Discovered(i, label, path) => {
                    let target = LogSource::CustomFile(path.clone());
                    let active = self.source == target;
                    list_col = list_col.child(
                        div()
                            .id(SharedString::from(format!("disc-{i}")))
                            .w_full()
                            .min_w_0()
                            .h(px(item_h))
                            .px(px((8.0 * s).round()))
                            .rounded(px((6.0 * s).round()))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .overflow_hidden()
                            .text_xs()
                            .bg(rgb(if active { pal.accent } else { pal.sidebar_bg }))
                            .text_color(rgb(if active { 0xFFFFFF } else { pal.text }))
                            .hover(move |st| {
                                if active {
                                    st
                                } else {
                                    st.bg(rgb(pal.surface_hover))
                                }
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.set_search_focused(false);
                                this.load_source_async(target.clone(), false, cx);
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(label.clone()),
                            ),
                    );
                }
                SideRow::Team(i, team, cnt) => {
                    let included = self
                        .filter
                        .team
                        .as_deref()
                        .is_some_and(|t| t.eq_ignore_ascii_case(team));
                    let excluded = self.filter.is_team_excluded(team);
                    let team_inc = team.clone();
                    let team_exc = team.clone();
                    let row_bg = if included {
                        pal.accent
                    } else if excluded {
                        pal.danger_bg
                    } else {
                        pal.sidebar_bg
                    };
                    let row_fg = if included {
                        0xFFFFFF
                    } else if excluded {
                        pal.danger_fg
                    } else {
                        pal.text
                    };

                    list_col = list_col.child(
                        div()
                            .id(SharedString::from(format!("team-{i}")))
                            .w_full()
                            .min_w_0()
                            .h(px(item_h))
                            .px(px((8.0 * s).round()))
                            .rounded(px((5.0 * s).round()))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px((6.0 * s).round()))
                            .overflow_hidden()
                            .text_xs()
                            .bg(rgb(row_bg))
                            .text_color(rgb(row_fg))
                            .child(
                                div()
                                    .id(SharedString::from(format!("team-inc-{i}")))
                                    .flex_1()
                                    .min_w_0()
                                    .cursor_pointer()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.set_search_focused(false);
                                        if this
                                            .filter
                                            .team
                                            .as_deref()
                                            .is_some_and(|t| t.eq_ignore_ascii_case(&team_inc))
                                        {
                                            this.filter.team = None;
                                        } else {
                                            this.filter
                                                .excluded_teams
                                                .remove(&team_inc.to_ascii_lowercase());
                                            this.filter.team = Some(team_inc.clone());
                                        }
                                        this.active_saved_filter = None;
                                        this.rebuild_filtered();
                                        cx.notify();
                                    }))
                                    .child(if excluded {
                                        format!("- {team}")
                                    } else {
                                        team.clone()
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px((4.0 * s).round()))
                                    .flex_shrink_0()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .text_color(rgb(if included {
                                                0xE6F0FF
                                            } else {
                                                pal.muted
                                            }))
                                            .child(cnt.to_string()),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("team-exc-{i}")))
                                            .px(px((5.0 * s).round()))
                                            .rounded(px((4.0 * s).round()))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .cursor_pointer()
                                            .text_color(rgb(if included {
                                                0xE6F0FF
                                            } else if excluded {
                                                pal.danger_fg
                                            } else {
                                                pal.muted
                                            }))
                                            .hover(move |st| st.bg(rgb(pal.surface_hover)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.set_search_focused(false);
                                                this.filter.toggle_exclude_team(&team_exc);
                                                this.active_saved_filter = None;
                                                this.rebuild_filtered();
                                                cx.notify();
                                            }))
                                            .child(if excluded { "+" } else { "-" }),
                                    ),
                            ),
                    );
                }
                SideRow::Saved(i, sf) => {
                    let idx = *i;
                    let active = self.active_saved_filter == Some(idx);
                    let display_name = if sf.built_in {
                        self.catalog.tr(&sf.name).to_string()
                    } else {
                        sf.name.clone()
                    };
                    let can_delete = !sf.built_in;
                    list_col = list_col.child(
                        div()
                            .id(SharedString::from(format!("sf-{idx}")))
                            .w_full()
                            .min_w_0()
                            .h(px(item_h))
                            .px(px((8.0 * s).round()))
                            .rounded(px((5.0 * s).round()))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px((4.0 * s).round()))
                            .overflow_hidden()
                            .text_xs()
                            .bg(rgb(if active { pal.accent } else { pal.sidebar_bg }))
                            .text_color(rgb(if active { 0xFFFFFF } else { pal.text }))
                            .hover(move |st| {
                                if active {
                                    st
                                } else {
                                    st.bg(rgb(pal.surface_hover))
                                }
                            })
                            .child(
                                div()
                                    .id(SharedString::from(format!("sf-apply-{idx}")))
                                    .flex_1()
                                    .min_w_0()
                                    .cursor_pointer()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.set_search_focused(false);
                                        this.apply_saved_filter(idx);
                                        cx.notify();
                                    }))
                                    .child(display_name),
                            )
                            .children(can_delete.then(|| {
                                div()
                                    .id(SharedString::from(format!("sf-del-{idx}")))
                                    .px(px((4.0 * s).round()))
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .cursor_pointer()
                                    .text_color(rgb(if active { 0xE6F0FF } else { pal.muted }))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.set_search_focused(false);
                                        this.delete_saved_filter(idx, cx);
                                        cx.notify();
                                    }))
                                    .child("×")
                            })),
                    );
                }
            }
        }

        let sb = has_sb.then(|| {
            let m = self.theme.metrics();
            let arrows = if self.theme.double_arrows { 4.0 } else { 2.0 };
            let track_h = (body_h - arrows * m.scrollbar_breadth).max(m.min_knob_size);
            let (_, _, travel) = self.sidebar_scroll.thumb_geometry(
                track_h,
                self.theme.proportional_scrollbar,
                m.min_knob_size,
            );
            let ent_s = cx.entity().clone();
            let ent_p = cx.entity().clone();
            renku_vertical_scrollbar(
                &self.theme,
                &self.sidebar_scroll,
                body_h,
                move |delta, _win, cx| {
                    ent_s.update(cx, |this, cx| {
                        this.sidebar_scroll.scroll_by(delta);
                        cx.notify();
                    });
                },
                move |delta, _win, cx| {
                    ent_p.update(cx, |this, cx| {
                        this.sidebar_scroll.scroll_by(delta);
                        cx.notify();
                    });
                },
                cx.listener(move |this, ev: &gpui::MouseDownEvent, _win, cx| {
                    this.sidebar_scroll.begin_drag(f32::from(ev.position.y));
                    this.active_drag = Some((DragTarget::Sidebar, travel));
                    cx.notify();
                }),
            )
            .flex_shrink_0()
        });

        div()
            .w(px(sidebar_w))
            .h_full()
            .flex_shrink_0()
            .bg(rgb(pal.sidebar_bg))
            .border_r_1()
            .border_color(rgb(pal.border))
            .flex()
            .overflow_hidden()
            .child(list_col)
            .children(sb)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_log_table(
        &self,
        pal: ConsolePalette,
        s: f32,
        header_h: f32,
        view_h: f32,
        row_h: f32,
        visible_rows: usize,
        can_stream: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let col_level = (76.0 * s).round();
        let col_time = (78.0 * s).round();
        let col_team = (178.0 * s).round();
        let col_gap = (10.0 * s).round();
        let pad_x = (10.0 * s).round();

        let table_header = div()
            .w_full()
            .h(px(header_h))
            .px(px(pad_x))
            .bg(rgb(pal.toolbar_bg))
            .border_b_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .gap(px(col_gap))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(pal.muted))
            .child(
                div()
                    .w(px(col_level))
                    .flex_shrink_0()
                    .child(self.catalog.tr("LEVEL").to_string()),
            )
            .child(
                div()
                    .w(px(col_time))
                    .flex_shrink_0()
                    .child(self.catalog.tr("TIME").to_string()),
            )
            .child(
                div()
                    .w(px(col_team))
                    .flex_shrink_0()
                    .child(self.catalog.tr("TEAM").to_string()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .child(self.catalog.tr("MESSAGE").to_string()),
            );

        let start = self.table_scroll.offset;
        let end = (start + visible_rows + 1).min(self.filtered_indices.len());

        let mut rows_col = div()
            .flex_1()
            .min_w(px(0.0))
            .h_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _win, cx| {
                let dy = scroll_delta_lines(&ev.delta);
                if dy != 0 {
                    this.table_scroll.scroll_by(dy);
                    this.auto_scroll = this.table_scroll.offset >= this.table_scroll.max_offset();
                    cx.notify();
                }
            }));

        if self.loading {
            rows_col = rows_col.child(
                div()
                    .size_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(rgb(pal.muted))
                    .child(self.catalog.tr("Loading logs…").to_string()),
            );
        } else if self.filtered_indices.is_empty() {
            let filter_active = self.filter.is_active();
            rows_col = rows_col.child(
                div()
                    .size_full()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px((10.0 * s).round()))
                    .text_xs()
                    .text_color(rgb(pal.muted))
                    .child(self.catalog.tr("No matching log entries").to_string())
                    .when(filter_active, |col| {
                        col.child(
                            div()
                                .id("btn-empty-clear-filters")
                                .px(px((12.0 * s).round()))
                                .py(px((6.0 * s).round()))
                                .rounded(px((6.0 * s).round()))
                                .bg(rgb(pal.accent))
                                .text_color(rgb(0xFFFFFF))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.set_search_focused(false);
                                    this.clear_all_filters();
                                    cx.notify();
                                }))
                                .child(self.catalog.tr("Clear Filters").to_string()),
                        )
                    }),
            );
        } else {
            for row_idx in start..end {
                let Some(&buf_idx) = self.filtered_indices.get(row_idx) else {
                    continue;
                };
                let Some(entry) = self.buffer.get(buf_idx) else {
                    continue;
                };
                let entry_id = entry.id;
                let selected = self.selected_entry_id == Some(entry_id);

                if entry.is_marker {
                    rows_col = rows_col.child(
                        div()
                            .id(SharedString::from(format!("row-{entry_id}")))
                            .w_full()
                            .h(px(row_h))
                            .px(px(pad_x))
                            .bg(rgb(if selected { pal.row_sel } else { pal.toolbar_bg }))
                            .flex()
                            .items_center()
                            .gap(px((8.0 * s).round()))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.set_search_focused(false);
                                this.selected_entry_id = Some(entry_id);
                                this.auto_scroll = false;
                                this.inspector_scroll.offset = 0;
                                cx.notify();
                            }))
                            .child(div().flex_1().h(px(1.0)).bg(rgb(pal.accent)))
                            .child(
                                div()
                                    .px(px((8.0 * s).round()))
                                    .py(px((2.0 * s).round()))
                                    .rounded(px((4.0 * s).round()))
                                    .bg(rgb(pal.accent))
                                    .text_color(rgb(0xFFFFFF))
                                    .text_xs()
                                    .child(format!("{}  •  {}", entry.message, entry.timestamp)),
                            )
                            .child(div().flex_1().h(px(1.0)).bg(rgb(pal.accent))),
                    );
                    continue;
                }

                let row_bg = if selected {
                    pal.row_sel
                } else if row_idx % 2 == 1 {
                    pal.row_alt
                } else {
                    pal.bg
                };
                let sev_color = entry.severity.color_rgb();
                let sev_label = self.catalog.tr(entry.severity.label()).to_string();
                let ts = entry.timestamp.clone();
                let team = match entry.pid {
                    Some(p) => format!("{}[{p}]", entry.team),
                    None => entry.team.clone(),
                };
                let msg = entry.message.clone();

                rows_col = rows_col.child(
                    div()
                        .id(SharedString::from(format!("row-{entry_id}")))
                        .w_full()
                        .h(px(row_h))
                        .px(px(pad_x))
                        .bg(rgb(row_bg))
                        .flex()
                        .items_center()
                        .gap(px(col_gap))
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.set_search_focused(false);
                            this.selected_entry_id = Some(entry_id);
                            this.auto_scroll = false;
                            this.inspector_scroll.offset = 0;
                            cx.notify();
                        }))
                        .child(
                            div()
                                .w(px(col_level))
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .overflow_hidden()
                                .child(
                                    div()
                                        .px(px((6.0 * s).round()))
                                        .py(px((2.0 * s).round()))
                                        .rounded(px((4.0 * s).round()))
                                        .whitespace_nowrap()
                                        .bg(rgb(sev_color))
                                        .text_color(rgb(0xFFFFFF))
                                        .child(sev_label),
                                ),
                        )
                        .child(
                            div()
                                .w(px(col_time))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_color(rgb(pal.muted))
                                .child(ts),
                        )
                        .child(
                            div()
                                .w(px(col_team))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_color(rgb(pal.text))
                                .child(team),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.0))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_color(rgb(pal.text))
                                .child(msg),
                        ),
                );
            }
        }

        let jump_pill = (can_stream
            && self.streaming
            && !self.auto_scroll
            && !self.filtered_indices.is_empty())
        .then(|| {
            div()
                .id("btn-jump-live")
                .absolute()
                .bottom(px((12.0 * s).round()))
                .right(px((26.0 * s).round()))
                .px(px((12.0 * s).round()))
                .py(px((6.0 * s).round()))
                .rounded_full()
                .bg(rgb(pal.accent))
                .text_color(rgb(0xFFFFFF))
                .text_xs()
                .flex()
                .items_center()
                .gap(px((6.0 * s).round()))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.set_search_focused(false);
                    this.jump_to_live_end();
                    cx.notify();
                }))
                .child(renku_arrow(ArrowDirection::Down, 0xFFFFFF))
                .child(self.catalog.tr("Jump to Live").to_string())
                .animated("jump-live-pill", Motion::snappy())
                .transition(
                    true,
                    Transition::move_edge(Edge::Bottom, 12.0)
                        .combined(Transition::opacity_from(0.5)),
                )
        });

        let sb = {
            let m = self.theme.metrics();
            let arrows = if self.theme.double_arrows { 4.0 } else { 2.0 };
            let track_h = (view_h - arrows * m.scrollbar_breadth).max(m.min_knob_size);
            let (_, _, travel) = self.table_scroll.thumb_geometry(
                track_h,
                self.theme.proportional_scrollbar,
                m.min_knob_size,
            );
            let ent_s = cx.entity().clone();
            let ent_p = cx.entity().clone();
            renku_vertical_scrollbar(
                &self.theme,
                &self.table_scroll,
                view_h,
                move |delta, _win, cx| {
                    ent_s.update(cx, |this, cx| {
                        this.table_scroll.scroll_by(delta);
                        this.auto_scroll =
                            this.table_scroll.offset >= this.table_scroll.max_offset();
                        cx.notify();
                    });
                },
                move |delta, _win, cx| {
                    ent_p.update(cx, |this, cx| {
                        this.table_scroll.scroll_by(delta);
                        this.auto_scroll =
                            this.table_scroll.offset >= this.table_scroll.max_offset();
                        cx.notify();
                    });
                },
                cx.listener(move |this, ev: &gpui::MouseDownEvent, _win, cx| {
                    this.table_scroll.begin_drag(f32::from(ev.position.y));
                    this.active_drag = Some((DragTarget::Table, travel));
                    cx.notify();
                }),
            )
            .flex_shrink_0()
        };

        div()
            .flex_1()
            .w_full()
            .min_h(px(0.0))
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(table_header)
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h(px(0.0))
                    .relative()
                    .flex()
                    .overflow_hidden()
                    .child(rows_col)
                    .child(sb)
                    .children(jump_pill),
            )
    }

    fn render_inspector(
        &mut self,
        pal: ConsolePalette,
        s: f32,
        inspector_w: f32,
        inspector_h: f32,
        selected: Option<&LogEntry>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let Some(entry) = selected else {
            return div()
                .w_full()
                .h(px(inspector_h))
                .flex_shrink_0()
                .bg(rgb(pal.surface))
                .border_t_1()
                .border_color(rgb(pal.border))
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(rgb(pal.muted))
                .child(
                    self.catalog
                        .tr("Select a log entry to inspect details")
                        .to_string(),
                )
                .into_any_element();
        };

        let sev_color = if entry.is_marker {
            pal.accent
        } else {
            entry.severity.color_rgb()
        };
        let sev_label = if entry.is_marker {
            self.catalog.tr("Marker").to_string()
        } else {
            self.catalog.tr(entry.severity.label()).to_string()
        };
        let pid_str = entry
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "—".to_string());

        // Dynamic wrap column count from live inspector width & font scale
        let char_w = (7.2 * s).max(7.0);
        let wrap_cols = (((inspector_w - (64.0 * s)) / char_w).floor() as usize).clamp(48, 220);

        let mut detail_lines: Vec<(String, bool)> = Vec::new();
        match self.inspector_mode {
            InspectorMode::Formatted => {
                for line in wrap_inspector_text(&entry.message, wrap_cols) {
                    detail_lines.push((line, false));
                }
                if !entry.crash_frames.is_empty() {
                    detail_lines.push((
                        format!(
                            "— {} ({}) —",
                            self.catalog.tr("Stack Trace"),
                            entry.crash_frames.len()
                        ),
                        true,
                    ));
                    for frame in &entry.crash_frames {
                        for chunk in wrap_inspector_text(frame, wrap_cols) {
                            detail_lines.push((chunk, true));
                        }
                    }
                }
            }
            InspectorMode::Raw => {
                for raw_l in entry.raw_line.lines() {
                    for chunk in wrap_inspector_text(raw_l, wrap_cols) {
                        detail_lines.push((chunk, false));
                    }
                }
            }
        }

        let header_h = (34.0 * s).round();
        let line_h = (20.0 * s).round();
        // Exact subtraction: outer py (12*s) + gap (6*s) + header (34*s) + inner py (16*s) = 68*s
        let inner_box_h = (inspector_h - header_h - (18.0 * s).round()).max(line_h * 2.0);
        let text_area_h = (inner_box_h - (16.0 * s).round()).max(line_h);
        let vis_lines = ((text_area_h / line_h).floor() as usize).max(1);
        self.inspector_scroll
            .update_bounds(detail_lines.len(), vis_lines);
        let start = self.inspector_scroll.offset;
        let end = (start + vis_lines + 1).min(detail_lines.len());

        let is_formatted = self.inspector_mode == InspectorMode::Formatted;
        let copy_label = if entry.crash_frames.is_empty() {
            self.catalog.tr("Copy Entry")
        } else {
            self.catalog.tr("Copy Stack")
        };

        let header = div()
            .w_full()
            .h(px(header_h))
            .flex()
            .items_center()
            .justify_between()
            .gap(px((8.0 * s).round()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px((8.0 * s).round()))
                    .min_w(px(0.0))
                    .overflow_hidden()
                    .text_xs()
                    .child(
                        div()
                            .px(px((6.0 * s).round()))
                            .py(px((2.0 * s).round()))
                            .rounded(px((4.0 * s).round()))
                            .flex_shrink_0()
                            .bg(rgb(sev_color))
                            .text_color(rgb(0xFFFFFF))
                            .child(sev_label),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_color(rgb(pal.text))
                            .child(if entry.is_marker {
                                entry.message.clone()
                            } else {
                                self.catalog.tr_fmt(
                                    "{team} (PID {pid})",
                                    &[("{team}", entry.team.as_str()), ("{pid}", pid_str.as_str())],
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(rgb(pal.muted))
                            .child(format!("{}  •  {}", entry.timestamp, entry.source_label)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px((6.0 * s).round()))
                    .flex_shrink_0()
                    .child(
                        div()
                            .id("btn-insp-fmt")
                            .px(px((8.0 * s).round()))
                            .py(px((3.0 * s).round()))
                            .rounded(px((5.0 * s).round()))
                            .cursor_pointer()
                            .text_xs()
                            .bg(rgb(if is_formatted {
                                pal.accent
                            } else {
                                pal.toolbar_bg
                            }))
                            .text_color(rgb(if is_formatted { 0xFFFFFF } else { pal.text }))
                            .border_1()
                            .border_color(rgb(if is_formatted {
                                pal.accent
                            } else {
                                pal.border
                            }))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_search_focused(false);
                                this.inspector_mode = InspectorMode::Formatted;
                                this.inspector_scroll.offset = 0;
                                cx.notify();
                            }))
                            .child(self.catalog.tr("Formatted").to_string()),
                    )
                    .child(
                        div()
                            .id("btn-insp-raw")
                            .px(px((8.0 * s).round()))
                            .py(px((3.0 * s).round()))
                            .rounded(px((5.0 * s).round()))
                            .cursor_pointer()
                            .text_xs()
                            .bg(rgb(if !is_formatted {
                                pal.accent
                            } else {
                                pal.toolbar_bg
                            }))
                            .text_color(rgb(if !is_formatted { 0xFFFFFF } else { pal.text }))
                            .border_1()
                            .border_color(rgb(if !is_formatted {
                                pal.accent
                            } else {
                                pal.border
                            }))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_search_focused(false);
                                this.inspector_mode = InspectorMode::Raw;
                                this.inspector_scroll.offset = 0;
                                cx.notify();
                            }))
                            .child(self.catalog.tr("Raw").to_string()),
                    )
                    .child(
                        div()
                            .id("btn-copy-entry")
                            .px(px((8.0 * s).round()))
                            .py(px((3.0 * s).round()))
                            .rounded(px((5.0 * s).round()))
                            .bg(rgb(pal.toolbar_bg))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .cursor_pointer()
                            .text_xs()
                            .text_color(rgb(pal.text))
                            .on_click(cx.listener(|this, _, win, cx| {
                                this.set_search_focused(false);
                                this.dispatch_cmd(ConsoleCmd::CopyEntry, win, cx);
                            }))
                            .child(copy_label.to_string()),
                    ),
            );

        let mut lines_box = div()
            .flex_1()
            .min_w(px(0.0))
            .h_full()
            .p(px((8.0 * s).round()))
            .flex()
            .flex_col()
            .overflow_hidden()
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _win, cx| {
                let dy = scroll_delta_lines(&ev.delta);
                if dy != 0 {
                    this.inspector_scroll.scroll_by(dy);
                    cx.notify();
                }
            }));

        for (text, muted) in &detail_lines[start..end] {
            lines_box = lines_box.child(
                div()
                    .h(px(line_h))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_xs()
                    .text_color(rgb(if *muted { pal.muted } else { pal.text }))
                    .child(text.clone()),
            );
        }

        let sb = self.inspector_scroll.is_scrollable().then(|| {
            let m = self.theme.metrics();
            let arrows = if self.theme.double_arrows { 4.0 } else { 2.0 };
            let track_h = (inner_box_h - arrows * m.scrollbar_breadth).max(m.min_knob_size);
            let (_, _, travel) = self.inspector_scroll.thumb_geometry(
                track_h,
                self.theme.proportional_scrollbar,
                m.min_knob_size,
            );
            let ent_s = cx.entity().clone();
            let ent_p = cx.entity().clone();
            renku_vertical_scrollbar(
                &self.theme,
                &self.inspector_scroll,
                inner_box_h,
                move |delta, _win, cx| {
                    ent_s.update(cx, |this, cx| {
                        this.inspector_scroll.scroll_by(delta);
                        cx.notify();
                    });
                },
                move |delta, _win, cx| {
                    ent_p.update(cx, |this, cx| {
                        this.inspector_scroll.scroll_by(delta);
                        cx.notify();
                    });
                },
                cx.listener(move |this, ev: &gpui::MouseDownEvent, _win, cx| {
                    this.inspector_scroll.begin_drag(f32::from(ev.position.y));
                    this.active_drag = Some((DragTarget::Inspector, travel));
                    cx.notify();
                }),
            )
            .flex_shrink_0()
        });

        div()
            .w_full()
            .h(px(inspector_h))
            .flex_shrink_0()
            .bg(rgb(pal.surface))
            .border_t_1()
            .border_color(rgb(pal.border))
            .px(px((12.0 * s).round()))
            .py(px((6.0 * s).round()))
            .flex()
            .flex_col()
            .gap(px((6.0 * s).round()))
            .child(header)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.0))
                    .rounded(px((6.0 * s).round()))
                    .bg(rgb(pal.input_bg))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .overflow_hidden()
                    .child(lines_box)
                    .children(sb),
            )
            .into_any_element()
    }

    fn render_status_bar(
        &self,
        pal: ConsolePalette,
        s: f32,
        bar_h: f32,
        filtered_len: usize,
        total_len: usize,
        total_bytes: usize,
    ) -> impl IntoElement + use<> {
        let is_err = self.regex_error.is_some();
        let left_text = self
            .regex_error
            .as_ref()
            .map(|e| format!("{}: {e}", self.catalog.tr("Invalid regex")))
            .or_else(|| self.status_toast.as_ref().map(|(msg, _)| msg.clone()))
            .unwrap_or_else(|| self.resolved_source_path.clone());

        let shown_str = filtered_len.to_string();
        let total_str = total_len.to_string();
        let size_str = format_memory_size(total_bytes);
        let right_text = self.catalog.tr_fmt(
            "Showing {shown} of {total} entries • {size} in memory",
            &[
                ("{shown}", shown_str.as_str()),
                ("{total}", total_str.as_str()),
                ("{size}", size_str.as_str()),
            ],
        );

        div()
            .w_full()
            .h(px(bar_h))
            .flex_shrink_0()
            .px(px((12.0 * s).round()))
            .bg(rgb(pal.toolbar_bg))
            .border_t_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .justify_between()
            .gap(px((12.0 * s).round()))
            .overflow_hidden()
            .text_xs()
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_color(rgb(if is_err { pal.danger_fg } else { pal.muted }))
                    .child(left_text),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .whitespace_nowrap()
                    .text_color(rgb(pal.muted))
                    .child(right_text),
            )
    }

    fn render_save_filter_dialog(
        &self,
        pal: ConsolePalette,
        s: f32,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement + use<>> {
        let dlg = self.save_dialog.as_ref()?;
        let spec = DialogSpec::new(self.catalog.tr("Save Filter Preset"))
            .subtitle(self.catalog.tr("Enter a name for this filter preset"))
            .error(dlg.error.clone())
            .width(360.0)
            .action(DialogAction::standard(self.catalog.tr("Cancel")))
            .action(DialogAction::default_action(self.catalog.tr("Save")));

        let body = div()
            .w_full()
            .h(px((32.0 * s).round()))
            .px(px((10.0 * s).round()))
            .rounded(px((6.0 * s).round()))
            .bg(rgb(pal.input_bg))
            .border_1()
            .border_color(rgb(pal.accent))
            .flex()
            .items_center()
            .overflow_hidden()
            .text_xs()
            .child(render_text_input_content(
                &dlg.name,
                self.catalog.tr("Filter name…"),
                true,
                self.dialog_caret.is_visible(),
                pal,
                s,
            ));

        let ent_dlg = cx.entity().clone();
        Some(renku_dialog_modal_animated(
            "save-filter-dialog",
            &self.theme,
            &spec,
            body,
            move |action_idx, _ev, _win, cx| {
                ent_dlg.update(cx, |this, cx| {
                    if action_idx == 1 {
                        this.confirm_save_filter_dialog(cx);
                    } else {
                        this.close_save_filter_dialog();
                    }
                    cx.notify();
                });
            },
        ))
    }
}

/// Shared single-line text input content with native 500ms blinking caret
/// (`CaretBlinkState`). When empty and focused, renders the blinking caret
/// BEFORE the placeholder text without hiding the hint.
fn render_text_input_content(
    text: &str,
    placeholder: &str,
    focused: bool,
    caret_visible: bool,
    pal: ConsolePalette,
    s: f32,
) -> gpui::Div {
    let caret_h = (14.0 * s).round();
    let caret_w = (1.5 * s).max(1.5);
    let make_caret = || {
        div()
            .flex_shrink_0()
            .w(px(caret_w))
            .h(px(caret_h))
            .when(caret_visible, |c| c.bg(rgb(pal.text)))
    };

    if text.is_empty() {
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .items_center()
            .overflow_hidden()
            .when(focused, |row| row.child(make_caret().mr(px(2.0))))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_color(rgb(pal.muted))
                    .child(placeholder.to_string()),
            )
    } else {
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .items_center()
            .overflow_hidden()
            .child(
                div()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_color(rgb(pal.text))
                    .child(text.to_string()),
            )
            .when(focused, |row| row.child(make_caret().ml(px(1.0))))
    }
}

/// Format log memory usage cleanly for desktop users without raw `KiB` jargon.
fn format_memory_size(bytes: usize) -> String {
    const KB: usize = 1024;
    const MB: usize = 1024 * 1024;
    if bytes == 0 {
        "0 KB".to_string()
    } else if bytes < KB {
        "< 1 KB".to_string()
    } else if bytes < MB {
        format!("{} KB", bytes / KB)
    } else {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    }
}

fn load_source_blocking(
    source: &LogSource,
    demo_mode: bool,
    can_tail: bool,
) -> LoadedSourcePayload {
    let home = user_home_dir("/boot/home");
    let crash_dirs = vec![
        PathBuf::from("/var/log/debug_reports"),
        home.join("Desktop"),
    ];
    let discovered = discover_log_files(Path::new("/var/log"), &home.join("config/cache"));

    let mut entries = Vec::new();
    let mut tail_reader = None;
    let mut loaded_custom_path = None;
    let mut error = None;
    let resolved_path;
    let mut crash_count;

    match source {
        LogSource::CrashReports => {
            resolved_path = "/var/log/debug_reports".to_string();
            let crashes = load_crash_reports(&crash_dirs);
            crash_count = crashes.len();
            entries = crashes;
            if entries.is_empty() && demo_mode {
                entries = demo_entries()
                    .into_iter()
                    .filter(|e| !e.crash_frames.is_empty())
                    .collect();
                crash_count = crash_count.max(entries.len());
            }
        }
        LogSource::LiveSyslog | LogSource::KernelBoot => {
            crash_count = count_crash_reports(&crash_dirs);
            let syslog = PathBuf::from("/var/log/syslog");
            resolved_path = "/var/log/syslog".to_string();
            if !demo_mode && is_regular_file_nofollow(&syslog) {
                let mut reader = TailReader::new(syslog);
                match reader.read_initial_entries("/var/log/syslog") {
                    Ok(loaded) => {
                        entries = loaded;
                        if can_tail {
                            tail_reader = Some((reader, "/var/log/syslog".to_string()));
                        }
                    }
                    Err(e) => {
                        error = Some(e);
                    }
                }
            } else {
                entries = demo_entries();
                crash_count = crash_count.max(1);
            }
        }
        LogSource::OldSyslog => {
            crash_count = count_crash_reports(&crash_dirs);
            let prev = resolve_previous_syslog_path(Path::new("/var/log"));
            let label = sanitize_log_text(&prev.display().to_string());
            resolved_path = label.clone();
            if is_regular_file_nofollow(&prev) {
                let mut reader = TailReader::new(prev);
                match reader.read_initial_entries(&label) {
                    Ok(loaded) => entries = loaded,
                    Err(e) => error = Some(e),
                }
            } else if demo_mode {
                entries = demo_entries();
            }
        }
        LogSource::CustomFile(path) => {
            crash_count = count_crash_reports(&crash_dirs);
            resolved_path = sanitize_log_text(&path.display().to_string());
            if is_report_path(path) {
                match load_single_crash_report(path) {
                    Ok(report_entry) => {
                        entries.push(report_entry);
                        loaded_custom_path = Some(path.clone());
                    }
                    Err(e) => error = Some(e),
                }
            } else {
                let label = sanitize_log_text(
                    &path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| path.display().to_string()),
                );
                let mut reader = TailReader::new(path.clone());
                match reader.read_initial_entries(&label) {
                    Ok(loaded) => {
                        entries = loaded;
                        loaded_custom_path = Some(path.clone());
                        if can_tail {
                            tail_reader = Some((reader, label));
                        }
                    }
                    Err(e) => error = Some(e),
                }
            }
        }
    }

    LoadedSourcePayload {
        entries,
        crash_count,
        discovered,
        resolved_path,
        loaded_custom_path,
        tail_reader,
        error,
    }
}

fn default_saved_filters_path() -> Option<PathBuf> {
    #[cfg(target_os = "haiku")]
    {
        Some(
            user_home_dir("/boot/home")
                .join("config")
                .join("settings")
                .join("RenkuConsole")
                .join("saved_filters.json"),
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
                .join("saved_filters.json"),
        )
    }
}

fn scroll_delta_lines(delta: &ScrollDelta) -> isize {
    match delta {
        ScrollDelta::Lines(pt) => {
            let y = -pt.y;
            if !y.is_finite() {
                return 0;
            }
            let clamped = y.clamp(-100.0, 100.0);
            if clamped > 0.0 {
                (clamped.ceil() as isize).max(1).saturating_mul(3)
            } else if clamped < 0.0 {
                (clamped.floor() as isize).min(-1).saturating_mul(3)
            } else {
                0
            }
        }
        ScrollDelta::Pixels(pt) => {
            let y = -f32::from(pt.y);
            if !y.is_finite() {
                return 0;
            }
            if y > 2.0 {
                3
            } else if y < -2.0 {
                -3
            } else {
                0
            }
        }
    }
}

/// Word-wrap text cleanly at whitespace boundaries for the Detail Inspector.
fn wrap_inspector_text(text: &str, max_chars: usize) -> Vec<String> {
    let max_chars = max_chars.max(16);
    if text.is_empty() {
        return vec![String::new()];
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < chars.len() {
        if chars.len() - idx <= max_chars {
            out.push(chars[idx..].iter().collect());
            break;
        }
        let limit = idx + max_chars;
        // Look backwards for a space within the last third of the line to avoid mid-word splits
        let min_break = idx + (max_chars / 2);
        let split_at = (min_break..limit)
            .rev()
            .find(|&pos| chars[pos].is_whitespace());
        if let Some(pos) = split_at {
            out.push(chars[idx..pos].iter().collect());
            idx = pos + 1;
        } else {
            out.push(chars[idx..limit].iter().collect());
            idx = limit;
        }
    }
    out
}

/// Format current local `HH:MM:SS` in-process via `jiff::Zoned::now()` matching
/// Haiku `/var/log/syslog` timestamps without spawning a `/bin/date` subprocess.
fn current_local_hms() -> String {
    let now = jiff::Zoned::now();
    format!("{:02}:{:02}:{:02}", now.hour(), now.minute(), now.second())
}

fn sanitize_dialog_title(title: &str) -> String {
    let cleaned = sanitize_log_text(title);
    let trimmed = cleaned.trim().trim_start_matches('-').trim();
    if trimmed.is_empty() {
        "Console".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn append_sanitized_input(target: &mut String, text: &str, max_chars: usize) -> bool {
    let mut cur_len = target.chars().count();
    let mut changed = false;
    for ch in text.chars().take(4096) {
        if cur_len >= max_chars {
            break;
        }
        if is_unsafe_display_char(ch) {
            continue;
        }
        target.push(ch);
        cur_len += 1;
        changed = true;
    }
    changed
}

fn validate_filepanel_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4096
        || trimmed.chars().any(is_unsafe_display_char)
    {
        return None;
    }
    let p = Path::new(trimmed);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some(p.to_path_buf())
}

/// Parse `/boot/system/bin/filepanel` result from its exit status code and stdout.
///
/// Haiku's `filepanel` routinely exits with code `1` even after printing the chosen
/// path to stdout (`BFilePanel` posts `B_CANCEL` while hiding right after `RefsReceived`).
/// Accept exit codes `0` and `1` and rely on non-empty validated stdout to distinguish
/// selection from cancellation.
fn parse_filepanel_output(exit_code: Option<i32>, stdout: &[u8]) -> Option<PathBuf> {
    if !matches!(exit_code, Some(0 | 1)) {
        return None;
    }
    let text = String::from_utf8_lossy(stdout);
    let line = text.lines().next()?;
    validate_filepanel_path(line)
}

fn run_haiku_filepanel_open(title: &str) -> Option<PathBuf> {
    let bin = Path::new("/boot/system/bin/filepanel");
    if !is_regular_file_nofollow(bin) {
        return None;
    }
    let safe_title = sanitize_dialog_title(title);
    let mut cmd = std::process::Command::new(bin);
    cmd.arg("-l")
        .arg("-1")
        .arg("-k")
        .arg("f")
        .arg("-t")
        .arg(&safe_title)
        .arg("-d")
        .arg("/var/log")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let mut buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        use std::io::Read;
        let _ = stdout.take(4096).read_to_end(&mut buf);
    }
    let status = child.wait().ok()?;
    let code = if status.success() {
        Some(0)
    } else {
        status.code()
    };
    parse_filepanel_output(code, &buf)
}

fn run_haiku_filepanel_save(
    title: &str,
    default_name: &str,
    unavailable_msg: &str,
) -> Result<Option<PathBuf>, String> {
    let bin = Path::new("/boot/system/bin/filepanel");
    if !is_regular_file_nofollow(bin) {
        return Err(unavailable_msg.to_string());
    }
    let safe_title = sanitize_dialog_title(title);
    let mut cmd = std::process::Command::new(bin);
    cmd.arg("-s")
        .arg("-t")
        .arg(&safe_title)
        .arg("-n")
        .arg(default_name)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let desktop = user_home_dir("/boot/home").join("Desktop");
    if desktop.symlink_metadata().is_ok_and(|m| m.file_type().is_dir()) {
        cmd.arg("-d").arg(&desktop);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to launch filepanel: {e}"))?;
    let mut buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        use std::io::Read;
        let _ = stdout.take(4096).read_to_end(&mut buf);
    }
    let status = child
        .wait()
        .map_err(|e| format!("filepanel wait failed: {e}"))?;
    let code = if status.success() {
        Some(0)
    } else {
        status.code()
    };
    Ok(parse_filepanel_output(code, &buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{AppContext, point};

    #[test]
    fn scroll_delta_handles_non_finite_and_extreme_values_without_overflow() {
        assert_eq!(scroll_delta_lines(&ScrollDelta::Lines(point(0.0, f32::NAN))), 0);
        assert_eq!(
            scroll_delta_lines(&ScrollDelta::Lines(point(0.0, f32::INFINITY))),
            0
        );
        assert_eq!(
            scroll_delta_lines(&ScrollDelta::Lines(point(0.0, -1e20))),
            300
        );
        assert_eq!(
            scroll_delta_lines(&ScrollDelta::Lines(point(0.0, 1e20))),
            -300
        );
        assert_eq!(
            scroll_delta_lines(&ScrollDelta::Pixels(point(px(0.0), px(f32::NAN)))),
            0
        );
    }

    #[test]
    fn wrap_inspector_text_prefers_word_boundaries() {
        let lines = wrap_inspector_text("alpha beta gamma delta epsilon", 16);
        assert_eq!(lines, vec!["alpha beta", "gamma delta", "epsilon"]);
    }

    #[test]
    fn filepanel_path_and_title_validation_reject_traversal_and_flags() {
        assert_eq!(sanitize_dialog_title("---Export…\0"), "Export…");
        assert!(validate_filepanel_path("/var/log/syslog").is_some());
        assert!(validate_filepanel_path("relative.log").is_none());
        assert!(validate_filepanel_path("/var/../etc/passwd").is_none());
        assert!(validate_filepanel_path("/var/log/\u{202E}bad.log").is_none());
    }

    #[test]
    fn parse_filepanel_output_accepts_exit_0_and_1_with_path_and_rejects_cancel_or_error() {
        assert_eq!(
            parse_filepanel_output(Some(0), b"/var/log/syslog\n"),
            Some(PathBuf::from("/var/log/syslog"))
        );
        // Haiku filepanel commonly exits 1 even after printing the chosen path
        assert_eq!(
            parse_filepanel_output(Some(1), b"/boot/home/Desktop/out.log\n"),
            Some(PathBuf::from("/boot/home/Desktop/out.log"))
        );
        // Exit code 1 with empty/whitespace stdout means genuine user Cancel
        assert_eq!(parse_filepanel_output(Some(1), b""), None);
        assert_eq!(parse_filepanel_output(Some(1), b"   \n"), None);
        // Exit code 2 or signal termination must be rejected even if stdout had text
        assert_eq!(parse_filepanel_output(Some(2), b"/var/log/syslog\n"), None);
        assert_eq!(parse_filepanel_output(None, b"/var/log/syslog\n"), None);
        // Unsafe paths still rejected on exit 0 or 1
        assert_eq!(parse_filepanel_output(Some(1), b"relative.log\n"), None);
        assert_eq!(
            parse_filepanel_output(Some(1), b"/var/../etc/passwd\n"),
            None
        );
    }

    fn key_down(
        key: &str,
        key_char: Option<&str>,
        modifiers: gpui::Modifiers,
    ) -> gpui::PlatformInput {
        gpui::PlatformInput::KeyDown(KeyDownEvent {
            keystroke: gpui::Keystroke {
                modifiers,
                key: key.to_string(),
                key_char: key_char.map(str::to_string),
            },
            is_held: false,
            prefer_character_input: false,
        })
    }

    fn plain_key(key: &str, key_char: Option<&str>) -> gpui::PlatformInput {
        key_down(key, key_char, gpui::Modifiers::default())
    }

    fn alt_mod() -> gpui::Modifiers {
        gpui::Modifiers {
            alt: true,
            ..Default::default()
        }
    }

    fn ctrl_mod() -> gpui::Modifiers {
        gpui::Modifiers {
            control: true,
            ..Default::default()
        }
    }

    fn click_at(x: f32, y: f32) -> [gpui::PlatformInput; 2] {
        let pos = gpui::Point::new(px(x), px(y));
        [
            gpui::PlatformInput::MouseDown(gpui::MouseDownEvent {
                button: MouseButton::Left,
                position: pos,
                modifiers: gpui::Modifiers::default(),
                click_count: 1,
                first_mouse: false,
            }),
            gpui::PlatformInput::MouseUp(MouseUpEvent {
                button: MouseButton::Left,
                position: pos,
                modifiers: gpui::Modifiers::default(),
                click_count: 1,
            }),
        ]
    }

    fn init_demo_state_sync(
        view: &mut ConsoleView,
        settings_path: Option<PathBuf>,
        recent_logs_path: Option<PathBuf>,
    ) {
        // Cancel initial async load and hydrate deterministic demo entries synchronously.
        view.load_gen = view.load_gen.wrapping_add(1);
        view.stop_tail_worker();
        view.loading = false;
        view.demo_mode = true;
        view.source = LogSource::LiveSyslog;
        view.resolved_source_path = "/var/log/syslog".to_string();
        view.discovered_logs.clear();
        view.settings_path = settings_path;
        view.saved_filters = SavedFilter::built_in_presets();
        view.recent_logs_path = recent_logs_path;
        view.recent_logs.clear();
        view.buffer.clear();
        for entry in demo_entries() {
            view.buffer.push(entry);
        }
        view.crash_count = 1;
        view.rebuild_filtered();
        view.jump_to_live_end();
    }

    #[test]
    fn headless_severity_search_paste_regex_and_blur_interactions() {
        let platform = gpui_renku::RenkuPlatform::new_headless_software(10);
        let passed = std::rc::Rc::new(std::cell::Cell::new(false));
        let passed_app = passed.clone();

        gpui::Application::with_platform(platform).run(move |cx| {
            let bounds = gpui::Bounds::centered(None, gpui::size(px(1140.0), px(720.0)), cx);
            let passed_win = passed_app.clone();
            let open_task = cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        let mut v =
                            ConsoleView::new(theme, catalog, LogSource::LiveSyslog, true, window, cx);
                        init_demo_state_sync(&mut v, None, None);
                        v
                    })
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: gpui::PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    for ev in click_at(x, y) {
                        dispatch(cx, ev);
                    }
                };

                draw(cx);

                // 1. Severity chips multi-select (Error + Fault -> All)
                // Filter bar y = 22..64 (center y = 43.0). Click search-box first to verify chips blur search.
                click(cx, 920.0, 43.0);
                assert!(handle.update(cx, |v, _, _| v.search_focused).unwrap());

                // Locate severity chips across filter bar (y = 43.0) without letting earlier
                // multi-select clicks accumulate across probes on different Linux font metrics.
                let mut error_x = None;
                let mut fault_x = None;
                let mut all_x = None;
                for x in (200..820).step_by(12) {
                    handle
                        .update(cx, |v, _, cx| {
                            v.filter.severities = SeverityMask::ALL;
                            v.search_focused = true;
                            v.rebuild_filtered();
                            cx.notify();
                        })
                        .unwrap();
                    draw(cx);
                    click(cx, x as f32, 43.0);
                    let (mask, search_focused) = handle
                        .update(cx, |v, _, _| (v.filter.severities, v.search_focused))
                        .unwrap();
                    if error_x.is_none()
                        && !mask.is_all()
                        && mask.contains(Severity::Error)
                        && !mask.contains(Severity::Info)
                        && !mask.contains(Severity::Fault)
                    {
                        error_x = Some(x as f32);
                        assert!(!search_focused, "clicking Error chip must blur search_focused");
                    } else if fault_x.is_none()
                        && !mask.is_all()
                        && mask.contains(Severity::Fault)
                        && !mask.contains(Severity::Error)
                    {
                        fault_x = Some(x as f32);
                    }
                }
                let error_x = error_x.expect("must locate Error severity chip");
                let fault_x = fault_x.expect("must locate Fault severity chip");

                // Reset to All + focused search, then click Error -> multi-select Fault -> click All
                handle
                    .update(cx, |v, _, cx| {
                        v.filter.severities = SeverityMask::ALL;
                        v.search_focused = true;
                        v.rebuild_filtered();
                        cx.notify();
                    })
                    .unwrap();
                draw(cx);
                click(cx, error_x, 43.0);
                assert!(!handle.update(cx, |v, _, _| v.search_focused).unwrap());
                assert!(handle
                    .update(cx, |v, _, _| {
                        !v.filter.severities.is_all()
                            && v.filter.severities.contains(Severity::Error)
                            && !v.filter.severities.contains(Severity::Info)
                    })
                    .unwrap());
                let err_count = handle.update(cx, |v, _, _| v.filtered_indices.len()).unwrap();
                assert_eq!(err_count, 1);

                // Click Fault chip to multi-select Error + Fault
                click(cx, fault_x, 43.0);
                assert!(handle
                    .update(cx, |v, _, _| {
                        v.filter.severities.contains(Severity::Error)
                            && v.filter.severities.contains(Severity::Fault)
                            && !v.filter.severities.contains(Severity::Info)
                    })
                    .unwrap());
                assert_eq!(
                    handle.update(cx, |v, _, _| v.filtered_indices.len()).unwrap(),
                    2
                );

                // Locate and click All chip to reset severity mask
                for x in (180..error_x as i32).step_by(12) {
                    click(cx, x as f32, 43.0);
                    if handle
                        .update(cx, |v, _, _| v.filter.severities.is_all())
                        .unwrap()
                    {
                        all_x = Some(x as f32);
                        break;
                    }
                }
                assert!(all_x.is_some(), "must reset to All via All chip");
                assert_eq!(
                    handle.update(cx, |v, _, _| v.filtered_indices.len()).unwrap(),
                    13
                );

                // 2. Search focus via uppercase Alt+F (CapsLock), typing, Alt+V & Ctrl+V paste with sanitization
                dispatch(cx, key_down("F", None, alt_mod()));
                assert!(handle.update(cx, |v, _, _| v.search_focused).unwrap());

                dispatch(cx, plain_key("i", Some("I")));
                dispatch(cx, plain_key("m", Some("M")));
                dispatch(cx, plain_key("a", Some("A")));
                dispatch(cx, plain_key("p", Some("P")));
                assert_eq!(
                    handle.update(cx, |v, _, _| v.filter.query.clone()).unwrap(),
                    "IMAP"
                );
                assert_eq!(
                    handle.update(cx, |v, _, _| v.filtered_indices.len()).unwrap(),
                    1
                );

                // Click btn-clear-search ("×" on right edge of search-box)
                draw(cx);
                let mut cleared = false;
                for x in (1030..1085).step_by(6) {
                    click(cx, x as f32, 43.0);
                    if handle
                        .update(cx, |v, _, _| v.filter.query.is_empty())
                        .unwrap()
                    {
                        cleared = true;
                        break;
                    }
                }
                assert!(cleared, "clicking btn-clear-search must clear query");

                // Paste via Alt+V (with uppercase "V") & unsafe BiDi/control chars stripped
                cx.update(|cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string("mail\u{202E}\0_".into()));
                });
                dispatch(cx, key_down("V", None, alt_mod()));
                assert_eq!(
                    handle.update(cx, |v, _, _| v.filter.query.clone()).unwrap(),
                    "mail_"
                );
                // Paste via Ctrl+V
                cx.update(|cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string("daemon\n".into()));
                });
                dispatch(cx, key_down("v", None, ctrl_mod()));
                assert_eq!(
                    handle.update(cx, |v, _, _| v.filter.query.clone()).unwrap(),
                    "mail_daemon"
                );
                assert_eq!(
                    handle.update(cx, |v, _, _| v.filtered_indices.len()).unwrap(),
                    1
                );

                // 3. Escape two-step in search: first clears query, second blurs search_focused
                dispatch(cx, plain_key("escape", None));
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.filter.query.is_empty(), "first Escape must clear search query");
                    assert!(v.search_focused, "first Escape with query keeps search focused");
                });
                dispatch(cx, plain_key("escape", None));
                assert!(
                    !handle.update(cx, |v, _, _| v.search_focused).unwrap(),
                    "second Escape with empty query must blur search_focused"
                );

                // 4. Regex toggle via btn-regex + invalid regex error banner + Clear Filters
                click(cx, 1104.0, 43.0);
                assert!(handle.update(cx, |v, _, _| v.filter.use_regex).unwrap());
                dispatch(cx, key_down("f", None, alt_mod()));
                for ch in ["[", "u", "n", "c", "l", "o", "s", "e", "d"] {
                    dispatch(cx, plain_key(ch, Some(ch)));
                }
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.regex_error.is_some(), "invalid regex must set regex_error banner");
                });
                let _ = handle.update(cx, |v, w, cx| {
                    v.dispatch_cmd(ConsoleCmd::ClearFilters, w, cx);
                });
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.filter.query.is_empty());
                    assert!(!v.filter.use_regex);
                    assert!(v.regex_error.is_none());
                    assert_eq!(v.filtered_indices.len(), 13);
                });

                // 5. Outside clicks blur search_focused: log row, sidebar item, inspector button
                draw(cx);
                dispatch(cx, key_down("f", None, alt_mod()));
                assert!(handle.update(cx, |v, _, _| v.search_focused).unwrap());
                click(cx, 500.0, 110.0); // log row
                assert!(
                    !handle.update(cx, |v, _, _| v.search_focused).unwrap(),
                    "clicking log row must blur search_focused"
                );

                dispatch(cx, key_down("f", None, alt_mod()));
                click(cx, 80.0, 114.0); // sidebar CoreSource item
                assert!(
                    !handle.update(cx, |v, _, _| v.search_focused).unwrap(),
                    "clicking sidebar item must blur search_focused"
                );
                // Re-hydrate sync after clicking sidebar source
                let _ = handle.update(cx, |v, _, _| init_demo_state_sync(v, None, None));
                draw(cx);

                dispatch(cx, key_down("f", None, alt_mod()));
                // Inspector header is at y ~ 521, right side has btn-insp-raw
                let mut clicked_insp = false;
                for x in (960..1080).step_by(15) {
                    click(cx, x as f32, 521.0);
                    if handle
                        .update(cx, |v, _, _| v.inspector_mode == InspectorMode::Raw)
                        .unwrap()
                    {
                        clicked_insp = true;
                        assert!(
                            !handle.update(cx, |v, _, _| v.search_focused).unwrap(),
                            "clicking inspector button must blur search_focused"
                        );
                        break;
                    }
                }
                assert!(clicked_insp, "must click inspector Raw button");

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless severity/search/regex/blur test must finish");
    }

    #[test]
    fn headless_sidebar_sources_teams_and_saved_filters_modal() {
        let tmp = std::env::temp_dir().join(format!(
            "renku_console_sidebar_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let saved_filters_path = tmp.join("saved_filters.json");

        let platform = gpui_renku::RenkuPlatform::new_headless_software(60);
        let passed = std::rc::Rc::new(std::cell::Cell::new(false));
        let passed_app = passed.clone();
        let sf_path_win = saved_filters_path.clone();

        gpui::Application::with_platform(platform).run(move |cx| {
            let bounds = gpui::Bounds::centered(None, gpui::size(px(1140.0), px(720.0)), cx);
            let passed_win = passed_app.clone();
            let sf_path_init = sf_path_win.clone();
            let open_task = cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        let mut v =
                            ConsoleView::new(theme, catalog, LogSource::LiveSyslog, true, window, cx);
                        init_demo_state_sync(&mut v, Some(sf_path_init), None);
                        v
                    })
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: gpui::PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    for ev in click_at(x, y) {
                        dispatch(cx, ev);
                    }
                };

                draw(cx);

                // 1. Switch core sources via sidebar clicks (y: 114=syslog, 142=kernel, 170=crashes, 198=old)
                click(cx, 80.0, 142.0);
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(v.source, LogSource::KernelBoot);
                    assert!(v.filter.kernel_only);
                });
                click(cx, 80.0, 170.0);
                assert_eq!(
                    handle.update(cx, |v, _, _| v.source.clone()).unwrap(),
                    LogSource::CrashReports
                );
                click(cx, 80.0, 198.0);
                assert_eq!(
                    handle.update(cx, |v, _, _| v.source.clone()).unwrap(),
                    LogSource::OldSyslog
                );
                click(cx, 80.0, 114.0);
                assert_eq!(
                    handle.update(cx, |v, _, _| v.source.clone()).unwrap(),
                    LogSource::LiveSyslog
                );

                // Restore deterministic demo buffer (no discovered_logs so sidebar rows are fixed)
                let sf_for_reset = sf_path_win.clone();
                let _ = handle.update(cx, |v, _, _| {
                    init_demo_state_sync(v, Some(sf_for_reset), None);
                });
                draw(cx);

                // 2. Team include/exclude via sidebar clicks
                // Row 0: SOURCES (72..100), 1..4: core (100..212), 5: TEAMS heading (212..240), 6: team-0 (240..268 -> y=254)
                click(cx, 80.0, 254.0); // team-inc-0 ("kernel")
                let included_team = handle.update(cx, |v, _, _| v.filter.team.clone()).unwrap();
                assert_eq!(included_team.as_deref(), Some("kernel"));
                assert_eq!(
                    handle.update(cx, |v, _, _| v.filtered_indices.len()).unwrap(),
                    3
                );
                // Clicking again toggles team include off
                click(cx, 80.0, 254.0);
                assert!(handle.update(cx, |v, _, _| v.filter.team.is_none()).unwrap());

                // Click team-exc-0 ("-" button on right side of team-0 row)
                let mut excluded = false;
                for x in (195..232).step_by(5) {
                    click(cx, x as f32, 254.0);
                    if handle
                        .update(cx, |v, _, _| !v.filter.excluded_teams.is_empty())
                        .unwrap()
                    {
                        excluded = true;
                        break;
                    }
                }
                assert!(excluded, "clicking team-exc-0 must exclude team");
                assert_eq!(
                    handle.update(cx, |v, _, _| v.filtered_indices.len()).unwrap(),
                    10
                );
                // Clear exclusion
                let _ = handle.update(cx, |v, w, cx| {
                    v.dispatch_cmd(ConsoleCmd::ClearFilters, w, cx);
                });
                draw(cx);

                // 3. Apply built-in saved filter ("Errors & Faults")
                // 8 top teams (rows 6..13 -> y=240..464), row 14: SAVED FILTERS + "+ Save" (464..492 -> y=478),
                // row 15: sf-0 "Errors & Faults" (492..520 -> y=506)
                click(cx, 80.0, 506.0);
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(v.active_saved_filter, Some(0));
                    assert_eq!(v.filtered_indices.len(), 2);
                });

                // 4. Open Save Filter modal via btn-save-filter (row 14 right side, y=478)
                let mut modal_opened = false;
                for x in (165..228).step_by(8) {
                    click(cx, x as f32, 478.0);
                    if handle.update(cx, |v, _, _| v.save_dialog.is_some()).unwrap() {
                        modal_opened = true;
                        break;
                    }
                }
                assert!(modal_opened, "clicking btn-save-filter must open modal");

                // Empty-name validation on "return" key
                let _ = handle.update(cx, |v, _, _| {
                    if let Some(ref mut dlg) = v.save_dialog {
                        dlg.name.clear();
                    }
                });
                dispatch(cx, plain_key("return", None));
                let _ = handle.update(cx, |v, _, _| {
                    let dlg = v.save_dialog.as_ref().expect("modal must stay open on empty name");
                    assert!(dlg.error.is_some(), "empty name must set validation error");
                });

                // Typing with unsafe char filtered + Alt+V paste with sanitization + confirm via "return"
                dispatch(cx, plain_key("n", Some("Net\u{202E}Ops")));
                cx.update(|cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(" \x00Alert\n".into()));
                });
                dispatch(cx, key_down("v", None, alt_mod()));
                let typed_name = handle
                    .update(cx, |v, _, _| v.save_dialog.as_ref().unwrap().name.clone())
                    .unwrap();
                assert_eq!(typed_name, "NetOps Alert");

                let count_before = handle.update(cx, |v, _, _| v.saved_filters.len()).unwrap();
                dispatch(cx, plain_key("return", None));
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.save_dialog.is_none(), "return must confirm and close modal");
                    assert_eq!(v.saved_filters.len(), count_before + 1);
                    assert_eq!(v.saved_filters.last().unwrap().name, "NetOps Alert");
                    assert!(!v.saved_filters.last().unwrap().built_in);
                });
                draw(cx);

                // Wait briefly for background persistence of saved_filters.json
                for _ in 0..50 {
                    if sf_path_win.exists() {
                        break;
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(10))
                        .await;
                }
                let reloaded = load_saved_filters(&sf_path_win);
                assert!(
                    reloaded.iter().any(|f| !f.built_in && f.name == "NetOps Alert"),
                    "custom saved filter must persist to saved_filters.json"
                );

                // 5. Built-in saved filter cannot be deleted; custom filter can be deleted via sf-del-*
                let len_with_custom = handle.update(cx, |v, _, _| v.saved_filters.len()).unwrap();
                let _ = handle.update(cx, |v, _, cx| {
                    v.delete_saved_filter(0, cx);
                    assert_eq!(
                        v.saved_filters.len(),
                        len_with_custom,
                        "built-in saved filter must not be deletable"
                    );
                });

                // Scroll sidebar down if needed so the custom saved filter row is visible and click sf-del-*
                let _ = handle.update(cx, |v, _, cx| {
                    v.sidebar_scroll.scroll_by(10);
                    cx.notify();
                });
                draw(cx);
                let mut deleted_custom = false;
                for y in (450..680).step_by(14) {
                    for x in (195..228).step_by(8) {
                        click(cx, x as f32, y as f32);
                        if handle.update(cx, |v, _, _| v.saved_filters.len()).unwrap()
                            == count_before
                        {
                            deleted_custom = true;
                            break;
                        }
                    }
                    if deleted_custom {
                        break;
                    }
                }
                assert!(deleted_custom, "clicking sf-del-* must delete custom saved filter");

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless sidebar & saved filters test must finish");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn headless_table_nav_streaming_jump_live_shortcuts_and_scrollbar_drag() {
        let platform = gpui_renku::RenkuPlatform::new_headless_software(20);
        let passed = std::rc::Rc::new(std::cell::Cell::new(false));
        let passed_app = passed.clone();

        gpui::Application::with_platform(platform).run(move |cx| {
            let bounds = gpui::Bounds::centered(None, gpui::size(px(1140.0), px(720.0)), cx);
            let passed_win = passed_app.clone();
            let open_task = cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        let mut v =
                            ConsoleView::new(theme, catalog, LogSource::LiveSyslog, true, window, cx);
                        init_demo_state_sync(&mut v, None, None);
                        v
                    })
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: gpui::PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    for ev in click_at(x, y) {
                        dispatch(cx, ev);
                    }
                };

                draw(cx);

                // 1. Row click pauses auto_scroll and shows btn-jump-live; clicking btn-jump-live resumes
                let last_id = handle
                    .update(cx, |v, _, _| v.buffer.get(v.buffer.len() - 1).unwrap().id)
                    .unwrap();
                let first_id = handle
                    .update(cx, |v, _, _| v.buffer.get(0).unwrap().id)
                    .unwrap();
                assert_eq!(handle.update(cx, |v, _, _| v.selected_entry_id).unwrap(), Some(last_id));

                click(cx, 500.0, 106.0); // row 0 (y=92..120)
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(v.selected_entry_id, Some(first_id));
                    assert!(!v.auto_scroll, "row click must pause auto_scroll");
                });
                draw(cx);

                // Click btn-jump-live pill (bottom-right of table area: y ~ 472, x ~ 1050)
                let mut jumped = false;
                for x in (990..1110).step_by(20) {
                    click(cx, x as f32, 472.0);
                    if handle.update(cx, |v, _, _| v.auto_scroll).unwrap() {
                        jumped = true;
                        break;
                    }
                }
                assert!(jumped, "clicking btn-jump-live must resume auto_scroll");
                assert_eq!(handle.update(cx, |v, _, _| v.selected_entry_id).unwrap(), Some(last_id));

                // 2. Row click again + Alt+L resumes live tail
                click(cx, 500.0, 106.0);
                assert!(!handle.update(cx, |v, _, _| v.auto_scroll).unwrap());
                dispatch(cx, key_down("L", None, alt_mod()));
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.auto_scroll);
                    assert_eq!(v.selected_entry_id, Some(last_id));
                });

                // 3. Live tail drain_tail auto-selects when auto_scroll=true, preserves selection when false
                let (tx, rx) = mpsc::sync_channel::<Vec<LogEntry>>(4);
                let _ = handle.update(cx, |v, _, _| {
                    v.tail_rx = Some(rx);
                });
                let tail_entry_1 = LogEntry {
                    id: 0,
                    timestamp: "12:00:01".into(),
                    severity: Severity::Info,
                    team: "e2e_tail".into(),
                    pid: Some(777),
                    message: "LIVE_TAIL_APPEND_OK".into(),
                    raw_line: "USER 'e2e_tail'[777]: LIVE_TAIL_APPEND_OK".into(),
                    source_label: "syslog".into(),
                    is_kernel: false,
                    is_marker: false,
                    crash_frames: Vec::new(),
                };
                tx.send(vec![tail_entry_1]).unwrap();
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.drain_tail());
                    assert_eq!(
                        v.selected_entry().map(|e| e.message.as_str()),
                        Some("LIVE_TAIL_APPEND_OK"),
                        "drain_tail must auto-select newest entry when auto_scroll is true"
                    );
                    // Now pause auto_scroll and verify next appended entry does NOT hijack selection
                    v.auto_scroll = false;
                });
                let tail_entry_2 = LogEntry {
                    id: 0,
                    timestamp: "12:00:02".into(),
                    severity: Severity::Info,
                    team: "e2e_tail".into(),
                    pid: Some(778),
                    message: "SECOND_TAIL_LINE".into(),
                    raw_line: "USER 'e2e_tail'[778]: SECOND_TAIL_LINE".into(),
                    source_label: "syslog".into(),
                    is_kernel: false,
                    is_marker: false,
                    crash_frames: Vec::new(),
                };
                tx.send(vec![tail_entry_2]).unwrap();
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.drain_tail());
                    assert_eq!(
                        v.selected_entry().map(|e| e.message.as_str()),
                        Some("LIVE_TAIL_APPEND_OK"),
                        "drain_tail must keep pinned selection when auto_scroll is false"
                    );
                    v.tail_rx = None;
                });

                // 4. Keyboard navigation: Home, Down, PageDown, Up, PageUp, End
                dispatch(cx, plain_key("home", None));
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(v.selected_entry_id, Some(first_id));
                    assert!(!v.auto_scroll);
                });
                dispatch(cx, plain_key("down", None));
                let second_id = handle.update(cx, |v, _, _| v.buffer.get(1).unwrap().id).unwrap();
                assert_eq!(handle.update(cx, |v, _, _| v.selected_entry_id).unwrap(), Some(second_id));
                dispatch(cx, plain_key("up", None));
                assert_eq!(handle.update(cx, |v, _, _| v.selected_entry_id).unwrap(), Some(first_id));
                dispatch(cx, plain_key("pagedown", None));
                let after_pgdn = handle.update(cx, |v, _, _| v.selected_entry_id).unwrap();
                assert_ne!(after_pgdn, Some(first_id));
                dispatch(cx, plain_key("pageup", None));
                assert_eq!(handle.update(cx, |v, _, _| v.selected_entry_id).unwrap(), Some(first_id));
                dispatch(cx, plain_key("end", None));
                let newest_id = handle
                    .update(cx, |v, _, _| v.buffer.get(v.buffer.len() - 1).unwrap().id)
                    .unwrap();
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(v.selected_entry_id, Some(newest_id));
                    assert!(v.auto_scroll);
                });

                // 5. Streaming toggle (btn-stream & Alt+S), Alt+M marker, Alt+B sidebar, Alt+I inspector, Alt+K clear, Alt+R reload
                click(cx, 50.0, 43.0); // btn-stream
                assert!(!handle.update(cx, |v, _, _| v.streaming).unwrap());
                dispatch(cx, key_down("s", None, alt_mod()));
                assert!(handle.update(cx, |v, _, _| v.streaming).unwrap());

                let len_before_marker = handle.update(cx, |v, _, _| v.buffer.len()).unwrap();
                dispatch(cx, key_down("m", None, alt_mod()));
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(v.buffer.len(), len_before_marker + 1);
                    assert!(v.selected_entry().is_some_and(|e| e.is_marker));
                });

                dispatch(cx, key_down("B", None, alt_mod()));
                assert!(!handle.update(cx, |v, _, _| v.show_sidebar).unwrap());
                dispatch(cx, key_down("b", None, alt_mod()));
                assert!(handle.update(cx, |v, _, _| v.show_sidebar).unwrap());

                dispatch(cx, key_down("I", None, alt_mod()));
                assert!(!handle.update(cx, |v, _, _| v.show_inspector).unwrap());
                dispatch(cx, key_down("i", None, alt_mod()));
                assert!(handle.update(cx, |v, _, _| v.show_inspector).unwrap());

                // 6. Scrollbar drag cleared on mouse-up outside window (on_mouse_up_out)
                draw(cx);
                let _ = handle.update(cx, |v, _, _| {
                    v.table_scroll.begin_drag(150.0);
                    v.active_drag = Some((DragTarget::Table, 200.0));
                });
                dispatch(
                    cx,
                    gpui::PlatformInput::MouseUp(MouseUpEvent {
                        button: MouseButton::Left,
                        position: gpui::Point::new(px(-50.0), px(-50.0)),
                        modifiers: gpui::Modifiers::default(),
                        click_count: 1,
                    }),
                );
                assert!(
                    handle.update(cx, |v, _, _| v.active_drag.is_none()).unwrap(),
                    "MouseUp outside window must clear active_drag via on_mouse_up_out"
                );

                // Alt+K clears buffer, Alt+R starts reload
                dispatch(cx, key_down("k", None, alt_mod()));
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.buffer.is_empty());
                    assert!(v.filtered_indices.is_empty());
                    assert!(v.selected_entry_id.is_none());
                });
                dispatch(cx, key_down("r", None, alt_mod()));
                assert!(handle.update(cx, |v, _, _| v.loading).unwrap());

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(
            passed.get(),
            "headless table/streaming/shortcuts/drag test must finish"
        );
    }

    #[test]
    fn headless_inspector_clipboard_recent_logs_and_menu_blocking() {
        let tmp = std::env::temp_dir().join(format!(
            "renku_console_inspector_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let recent_path = tmp.join("recent_logs.txt");
        let sample_log = tmp.join("recent_sample.log");
        std::fs::write(&sample_log, "USER 'recent_app'[42]: Loaded from recent\n").unwrap();

        let platform = gpui_renku::RenkuPlatform::new_headless_software(60);
        let passed = std::rc::Rc::new(std::cell::Cell::new(false));
        let passed_app = passed.clone();
        let rec_path_win = recent_path.clone();
        let sample_log_win = sample_log.clone();

        gpui::Application::with_platform(platform).run(move |cx| {
            let bounds = gpui::Bounds::centered(None, gpui::size(px(1140.0), px(720.0)), cx);
            let passed_win = passed_app.clone();
            let rec_init = rec_path_win.clone();
            let open_task = cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        let mut v =
                            ConsoleView::new(theme, catalog, LogSource::LiveSyslog, true, window, cx);
                        init_demo_state_sync(&mut v, None, Some(rec_init));
                        v
                    })
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: gpui::PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    for ev in click_at(x, y) {
                        dispatch(cx, ev);
                    }
                };

                draw(cx);

                // 1. Inspector Formatted / Raw toggle via clicks
                assert_eq!(
                    handle.update(cx, |v, _, _| v.inspector_mode).unwrap(),
                    InspectorMode::Formatted
                );
                let mut switched_raw = false;
                for x in (960..1080).step_by(12) {
                    click(cx, x as f32, 521.0);
                    if handle
                        .update(cx, |v, _, _| v.inspector_mode == InspectorMode::Raw)
                        .unwrap()
                    {
                        switched_raw = true;
                        break;
                    }
                }
                assert!(switched_raw, "clicking btn-insp-raw must switch to Raw");

                let mut switched_fmt = false;
                for x in (880..1010).step_by(12) {
                    click(cx, x as f32, 521.0);
                    if handle
                        .update(cx, |v, _, _| v.inspector_mode == InspectorMode::Formatted)
                        .unwrap()
                    {
                        switched_fmt = true;
                        break;
                    }
                }
                assert!(switched_fmt, "clicking btn-insp-fmt must switch back to Formatted");

                // 2. Copy Entry on crash report (last demo entry is WebPositive crash with stack frames)
                // Click btn-copy-entry on far right of inspector header (x ~ 1095, y = 521)
                let mut copied_stack = false;
                for x in (1040..1125).step_by(10) {
                    click(cx, x as f32, 521.0);
                    let clip = cx
                        .update(|cx| cx.read_from_clipboard().and_then(|i| i.text()))
                        .unwrap_or_default();
                    if clip.contains("libWebKitLegacy.so") {
                        copied_stack = true;
                        break;
                    }
                }
                assert!(
                    copied_stack,
                    "btn-copy-entry on crash report must copy stack frames"
                );

                // Copy Entry on regular entry (first demo entry)
                dispatch(cx, plain_key("home", None));
                draw(cx);
                let expected_raw = handle
                    .update(cx, |v, _, _| v.selected_entry().unwrap().raw_line.clone())
                    .unwrap();
                click(cx, 1090.0, 521.0);
                let clip_reg = cx
                    .update(|cx| cx.read_from_clipboard().and_then(|i| i.text()))
                    .unwrap_or_default();
                assert_eq!(clip_reg, expected_raw);

                // Copy Raw Line & Copy All Filtered
                let _ = handle.update(cx, |v, w, cx| {
                    v.dispatch_cmd(ConsoleCmd::CopyRawLine, w, cx);
                });
                let clip_raw = cx
                    .update(|cx| cx.read_from_clipboard().and_then(|i| i.text()))
                    .unwrap_or_default();
                assert_eq!(clip_raw, expected_raw);

                let _ = handle.update(cx, |v, w, cx| {
                    v.dispatch_cmd(ConsoleCmd::CopyAllFiltered, w, cx);
                });
                let clip_all = cx
                    .update(|cx| cx.read_from_clipboard().and_then(|i| i.text()))
                    .unwrap_or_default();
                assert!(clip_all.contains("RenkuOS kernel_x86_64 booted"));
                assert!(clip_all.contains("mail_daemon"));

                // 3. Menu open blocks table nav & search typing; Escape closes menu BEFORE search
                dispatch(cx, key_down("f", None, alt_mod()));
                dispatch(cx, plain_key("k", Some("k")));
                let sel_before = handle.update(cx, |v, _, _| v.selected_entry_id).unwrap();
                // Click top menu bar "File" (x = 18, y = 10)
                dispatch(
                    cx,
                    gpui::PlatformInput::MouseDown(gpui::MouseDownEvent {
                        button: MouseButton::Left,
                        position: gpui::Point::new(px(18.0), px(10.0)),
                        modifiers: gpui::Modifiers::default(),
                        click_count: 1,
                        first_mouse: false,
                    }),
                );
                draw(cx);
                assert_eq!(
                    handle.update(cx, |v, _, _| v.menu_bar.open_menu).unwrap(),
                    Some(0),
                    "clicking File menu must open menu 0"
                );
                for nav in ["up", "down", "pageup", "pagedown", "home", "end"] {
                    dispatch(cx, plain_key(nav, None));
                }
                dispatch(cx, plain_key("z", Some("z")));
                dispatch(cx, plain_key("backspace", None));
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(
                        v.selected_entry_id, sel_before,
                        "menu open must block all table nav keys"
                    );
                    assert_eq!(
                        v.filter.query, "k",
                        "menu open must block search typing and backspace"
                    );
                });

                // Escape closes menu first without modifying search query or search_focused
                dispatch(cx, plain_key("escape", None));
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.menu_bar.open_menu.is_none(), "Escape must close menu");
                    assert_eq!(v.filter.query, "k", "Escape must close menu BEFORE search");
                    assert!(v.search_focused, "Escape closing menu must preserve search_focused");
                });

                // 4. Open Recent & Clear Recent (clear search filter first so loaded entry is visible)
                let _ = handle.update(cx, |v, w, cx| {
                    v.dispatch_cmd(ConsoleCmd::ClearFilters, w, cx);
                    v.recent_logs.record(sample_log_win.clone());
                    v.dispatch_cmd(ConsoleCmd::OpenRecent(0), w, cx);
                });
                assert_eq!(
                    handle.update(cx, |v, _, _| v.source.clone()).unwrap(),
                    LogSource::CustomFile(sample_log_win.clone())
                );
                // Wait for OpenRecent async load + recent_logs.txt persistence to complete
                for _ in 0..100 {
                    let loaded = handle.update(cx, |v, _, _| !v.loading).unwrap();
                    if loaded && !RecentLogs::load_from_file(&rec_path_win).is_empty() {
                        break;
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(10))
                        .await;
                }
                let loaded_msg = handle
                    .update(cx, |v, _, _| {
                        v.selected_entry().map(|e| e.message.clone())
                    })
                    .unwrap();
                assert_eq!(loaded_msg.as_deref(), Some("Loaded from recent"));
                assert_eq!(
                    RecentLogs::load_from_file(&rec_path_win).entries(),
                    std::slice::from_ref(&sample_log_win)
                );

                // Clear Recent must empty both in-memory list and persisted recent_logs.txt
                let _ = handle.update(cx, |v, w, cx| {
                    v.dispatch_cmd(ConsoleCmd::ClearRecent, w, cx);
                    assert!(v.recent_logs.is_empty());
                });
                for _ in 0..100 {
                    if RecentLogs::load_from_file(&rec_path_win).is_empty() {
                        break;
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(10))
                        .await;
                }
                assert!(RecentLogs::load_from_file(&rec_path_win).is_empty());

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(
            passed.get(),
            "headless inspector/clipboard/recent/menu test must finish"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn current_local_hms_and_memory_size_format_cleanly() {
        let hms = current_local_hms();
        let parts: Vec<&str> = hms.split(':').collect();
        assert_eq!(parts.len(), 3, "expected HH:MM:SS, got {hms}");
        assert!(parts.iter().all(|p| p.len() == 2));
        let h: u32 = parts[0].parse().expect("valid hour");
        let m: u32 = parts[1].parse().expect("valid minute");
        let s: u32 = parts[2].parse().expect("valid second");
        assert!(h < 24 && m < 60 && s < 60);

        assert_eq!(format_memory_size(0), "0 KB");
        assert_eq!(format_memory_size(512), "< 1 KB");
        assert_eq!(format_memory_size(4096), "4 KB");
        assert_eq!(format_memory_size(2 * 1024 * 1024 + 512 * 1024), "2.5 MB");
        assert!(!format_memory_size(4096).contains("KiB"));
    }

    #[test]
    fn headless_caret_blink_arm_disarm_and_empty_clear_filters() {
        let platform = gpui_renku::RenkuPlatform::new_headless_software(20);
        let passed = std::rc::Rc::new(std::cell::Cell::new(false));
        let passed_app = passed.clone();

        gpui::Application::with_platform(platform).run(move |cx| {
            let bounds = gpui::Bounds::centered(None, gpui::size(px(1140.0), px(720.0)), cx);
            let passed_win = passed_app.clone();
            let open_task = cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        let mut v =
                            ConsoleView::new(theme, catalog, LogSource::LiveSyslog, true, window, cx);
                        init_demo_state_sync(&mut v, None, None);
                        v
                    })
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: gpui::PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    for ev in click_at(x, y) {
                        dispatch(cx, ev);
                    }
                };

                // 1. Both carets start disarmed (0 Hz idle) when unfocused
                draw(cx);
                let _ = handle.update(cx, |v, _, _| {
                    assert!(
                        !v.search_caret.is_timer_armed(),
                        "unfocused search caret must be disarmed (0 Hz)"
                    );
                    assert!(
                        !v.dialog_caret.is_timer_armed(),
                        "closed modal caret must be disarmed (0 Hz)"
                    );
                });

                // 2. Focusing search via Alt+F arms search_caret; Escape blurs & disarms to 0 Hz
                dispatch(cx, key_down("f", None, alt_mod()));
                draw(cx);
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.search_focused);
                    assert!(
                        v.search_caret.is_timer_armed(),
                        "focused search caret must be armed"
                    );
                    assert!(!v.dialog_caret.is_timer_armed());
                });

                dispatch(cx, plain_key("escape", None));
                draw(cx);
                let _ = handle.update(cx, |v, _, _| {
                    assert!(!v.search_focused);
                    assert!(
                        !v.search_caret.is_timer_armed(),
                        "blurred search caret must disarm to 0 Hz"
                    );
                });

                // 3. Opening Save Filter modal arms dialog_caret & disarms search_caret; Escape disarms
                dispatch(cx, key_down("f", None, alt_mod()));
                draw(cx);
                let _ = handle.update(cx, |v, _, cx| {
                    v.open_save_filter_dialog();
                    cx.notify();
                });
                draw(cx);
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.save_dialog.is_some());
                    assert!(
                        !v.search_caret.is_timer_armed(),
                        "opening modal must disarm search caret"
                    );
                    assert!(
                        v.dialog_caret.is_timer_armed(),
                        "open Save Filter modal must arm dialog caret"
                    );
                });

                dispatch(cx, plain_key("escape", None));
                draw(cx);
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.save_dialog.is_none());
                    assert!(
                        !v.dialog_caret.is_timer_armed(),
                        "closing modal must disarm dialog caret to 0 Hz"
                    );
                });

                // 4. Empty results state shows Clear Filters button when filters are active
                let _ = handle.update(cx, |v, _, cx| {
                    v.filter.query = "zzzz_guaranteed_no_match_999".to_string();
                    v.rebuild_filtered();
                    assert!(v.filtered_indices.is_empty());
                    assert!(v.filter.is_active());
                    cx.notify();
                });
                draw(cx);

                // Table center is around x = 240 + (900 / 2) = 690, y ~ 290..350
                let mut cleared = false;
                for y in (260..360).step_by(10) {
                    click(cx, 690.0, y as f32);
                    if handle
                        .update(cx, |v, _, _| !v.filter.is_active() && v.filtered_indices.len() == 13)
                        .unwrap()
                    {
                        cleared = true;
                        break;
                    }
                }
                assert!(
                    cleared,
                    "clicking empty-state Clear Filters button must clear active filters and restore rows"
                );

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(
            passed.get(),
            "headless caret blink and empty-state Clear Filters test must finish"
        );
    }

    #[test]
    fn headless_idle_polling_suppressed_when_demo_static_or_paused() {
        let tmp = std::env::temp_dir().join(format!(
            "renku_console_idle_poll_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let live_log = tmp.join("live_tail.log");
        std::fs::write(&live_log, "USER 'tail_test'[11]: Initial live line\n").unwrap();

        let platform = gpui_renku::RenkuPlatform::new_headless_software(300);
        let passed = std::rc::Rc::new(std::cell::Cell::new(false));
        let passed_app = passed.clone();
        let live_log_win = live_log.clone();

        gpui::Application::with_platform(platform).run(move |cx| {
            let bounds = gpui::Bounds::centered(None, gpui::size(px(1140.0), px(720.0)), cx);
            let passed_win = passed_app.clone();
            let open_task = cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        let mut v =
                            ConsoleView::new(theme, catalog, LogSource::LiveSyslog, true, window, cx);
                        init_demo_state_sync(&mut v, None, None);
                        v
                    })
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();

                // 1. --demo mode must have 0 Hz polling (no GPUI poll task, no tail thread)
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.tail_poll_task.is_none(), "--demo must not poll");
                    assert!(v.tail_ctrl.is_none(), "--demo must not spawn tail worker");
                });

                // 2. Static sources (CrashReports & OldSyslog) must have 0 Hz polling
                for static_src in [LogSource::CrashReports, LogSource::OldSyslog] {
                    let _ = handle.update(cx, |v, _, cx| {
                        v.load_source_async(static_src, false, cx);
                    });
                    for _ in 0..100 {
                        if handle.update(cx, |v, _, _| !v.loading).unwrap() {
                            break;
                        }
                        cx.background_executor()
                            .timer(Duration::from_millis(10))
                            .await;
                    }
                    let _ = handle.update(cx, |v, _, _| {
                        assert!(
                            v.tail_poll_task.is_none(),
                            "static source {:?} must not run GPUI poll timer",
                            v.source
                        );
                        assert!(
                            v.tail_ctrl.is_none(),
                            "static source {:?} must not run tail thread",
                            v.source
                        );
                    });
                }

                // 3. Live custom log starts polling; pausing suppresses GPUI poll & parks worker at 0 Hz
                let _ = handle.update(cx, |v, _, cx| {
                    v.load_source_async(LogSource::CustomFile(live_log_win.clone()), false, cx);
                });
                for _ in 0..100 {
                    if handle.update(cx, |v, _, _| !v.loading).unwrap() {
                        break;
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(10))
                        .await;
                }
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.is_live_tailing());
                    assert!(v.tail_poll_task.is_some(), "live source must poll while streaming");
                    let ctrl = v.tail_ctrl.as_ref().expect("live source must have tail worker");
                    assert_eq!(*ctrl.0.lock().unwrap(), TailControl::Running);
                });

                // Pause streaming -> 0 Hz GPUI poll + worker parked in TailControl::Paused
                let _ = handle.update(cx, |v, _, cx| {
                    v.toggle_streaming(cx);
                    assert!(!v.streaming);
                    assert!(
                        v.tail_poll_task.is_none(),
                        "paused streaming must drop GPUI poll timer (0 Hz)"
                    );
                    let ctrl = v.tail_ctrl.as_ref().expect("worker stays parked for instant resume");
                    assert_eq!(*ctrl.0.lock().unwrap(), TailControl::Paused);
                });

                // Resume streaming -> GPUI poll re-armed & worker wakes immediately
                let _ = handle.update(cx, |v, _, cx| {
                    v.toggle_streaming(cx);
                    assert!(v.streaming);
                    assert!(
                        v.tail_poll_task.is_some(),
                        "resumed streaming must re-arm GPUI poll timer"
                    );
                    let ctrl = v.tail_ctrl.as_ref().unwrap();
                    assert_eq!(*ctrl.0.lock().unwrap(), TailControl::Running);
                });

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless idle polling test must finish");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn headless_sidebar_scrollbar_clearance_at_hidpi_2880x1800() {
        let platform = gpui_renku::RenkuPlatform::new_headless_software(20);
        let passed = std::rc::Rc::new(std::cell::Cell::new(false));
        let passed_app = passed.clone();

        gpui::Application::with_platform(platform).run(move |cx| {
            let bounds = gpui::Bounds::centered(None, gpui::size(px(2880.0), px(1800.0)), cx);
            let passed_win = passed_app.clone();
            let open_task = cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let mut theme = HaikuTheme::light();
                    theme.plain_font_size = 24.0; // s = 2.0 HiDPI
                    theme.bold_font_size = 24.0;
                    window.set_rem_size(px(32.0));
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        let mut v =
                            ConsoleView::new(theme, catalog, LogSource::LiveSyslog, true, window, cx);
                        init_demo_state_sync(&mut v, None, None);
                        // Add long team name + enough discovered logs to force sidebar scrollbar visible
                        v.buffer.push(LogEntry {
                            id: 0,
                            timestamp: "12:01:00".into(),
                            severity: Severity::Info,
                            team: "RenkuControlCenterLongServiceName".into(),
                            pid: Some(404),
                            message: "Status update".into(),
                            raw_line: "Status update".into(),
                            source_label: "syslog".into(),
                            is_kernel: false,
                            is_marker: false,
                            crash_frames: Vec::new(),
                        });
                        for i in 0..24 {
                            v.discovered_logs.push(DiscoveredLog {
                                label: format!("service_with_long_name_{i:02}.log"),
                                path: PathBuf::from(format!("/var/log/service_{i:02}.log")),
                            });
                        }
                        v.rebuild_filtered();
                        v
                    })
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: gpui::PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    for ev in click_at(x, y) {
                        dispatch(cx, ev);
                    }
                };

                draw(cx);
                let (sb_visible, sb_breadth, sidebar_w) = handle
                    .update(cx, |v, _, _| {
                        let s = v.ui_scale();
                        (
                            v.sidebar_scroll.is_scrollable(),
                            v.theme.metrics().scrollbar_breadth,
                            (240.0 * s).round(),
                        )
                    })
                    .unwrap();
                assert!(
                    sb_visible,
                    "sidebar must have active scrollbar to verify scrollbar gutter clearance"
                );
                // Scroll sidebar down so TEAMS & SERVICES rows are visible in the viewport
                let _ = handle.update(cx, |v, _, cx| {
                    v.sidebar_scroll.offset = 25;
                    cx.notify();
                });
                draw(cx);

                // Click strictly to the LEFT of the scrollbar (x < sidebar_w - sb_breadth)
                // to verify the "-" exclude button on team rows is completely unclipped by the scrollbar.
                let max_safe_x = (sidebar_w - sb_breadth - 8.0) as i32;
                let min_probe_x = (sidebar_w - sb_breadth - 90.0) as i32;
                let mut excluded_team = false;
                for y in (140..1700).step_by(28) {
                    for x in (min_probe_x..=max_safe_x).step_by(10) {
                        click(cx, x as f32, y as f32);
                        if handle
                            .update(cx, |v, _, _| !v.filter.excluded_teams.is_empty())
                            .unwrap()
                        {
                            excluded_team = true;
                            break;
                        }
                    }
                    if excluded_team {
                        break;
                    }
                }
                assert!(
                    excluded_team,
                    "team '-' exclude button must remain clickable inside list_w (left of scrollbar at x <= {max_safe_x})"
                );

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(
            passed.get(),
            "headless HiDPI 2880x1800 sidebar scrollbar clearance test must finish"
        );
    }
}
