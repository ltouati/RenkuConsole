// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

mod ui;

use crate::ui::ConsoleView;
use gpui::{AppContext, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use gpui_renku::RenkuPlatform;
use renku_console::filter::LogFilter;
use renku_console::i18n::{APP_SIGNATURE, Catalog};
use renku_console::model::{LogSource, safe_ui_scale};
use renku_console::source::{
    ExportFormat, TailReader, demo_entries, export_entries, load_crash_reports,
    load_single_crash_report, resolve_previous_syslog_path,
};
use renku_kit::HaikuTheme;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!("Console — Log Viewer & System Console for RenkuOS");
    println!();
    println!("Usage: renku-console [options] [path]");
    println!("  --source <syslog|kernel|crashes|old>   Initial log source");
    println!("  --file <path>                          Open a specific log or .report file");
    println!("  --query <expr>                         Filter expression (with --export-*)");
    println!("  --regex                                Treat --query as regex");
    println!("  --export-text <path>                   Headlessly filter & export plain text");
    println!("  --export-jsonl <path>                  Headlessly filter & export JSONL");
    println!("  --demo                                 Load realistic sample logs");
    println!("  --dark / --light                       Force Dark or Light theme");
    println!("  --locale <locale>                      Override locale (en, de, es, fr, ja)");
    println!("  -h, --help                             Show this help message");
}

fn parse_source_arg(val: &str) -> Result<LogSource, String> {
    match val {
        "syslog" => Ok(LogSource::LiveSyslog),
        "kernel" => Ok(LogSource::KernelBoot),
        "crashes" => Ok(LogSource::CrashReports),
        "old" | "previous" => Ok(LogSource::OldSyslog),
        other => Err(format!(
            "Unknown --source value '{other}' (expected: syslog, kernel, crashes, old)"
        )),
    }
}

fn load_entries_for_export(source: &LogSource, demo: bool) -> Result<Vec<renku_console::model::LogEntry>, String> {
    if demo {
        return Ok(demo_entries());
    }
    match source {
        LogSource::LiveSyslog => {
            let mut tr = TailReader::new(PathBuf::from("/var/log/syslog"));
            tr.read_initial_entries("syslog")
        }
        LogSource::KernelBoot => {
            let mut tr = TailReader::new(PathBuf::from("/var/log/syslog"));
            Ok(tr
                .read_initial_entries("syslog")?
                .into_iter()
                .filter(|e| e.is_kernel)
                .collect())
        }
        LogSource::OldSyslog => {
            let p = resolve_previous_syslog_path(std::path::Path::new("/var/log"));
            let mut tr = TailReader::new(p);
            tr.read_initial_entries("syslog.old")
        }
        LogSource::CrashReports => {
            let dirs = vec![
                PathBuf::from("/var/log/debug_reports"),
                PathBuf::from("/boot/home/Desktop"),
            ];
            Ok(load_crash_reports(&dirs))
        }
        LogSource::CustomFile(p) => {
            if p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("report"))
            {
                Ok(vec![load_single_crash_report(p)?])
            } else {
                let mut tr = TailReader::new(p.clone());
                let label = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("custom");
                tr.read_initial_entries(label)
            }
        }
    }
}

fn main() -> ExitCode {
    let mut initial_source = LogSource::LiveSyslog;
    let mut demo_mode = false;
    let mut force_dark: Option<bool> = None;
    let mut locale_override: Option<String> = None;
    let mut query_arg: Option<String> = None;
    let mut use_regex = false;
    let mut export_text_out: Option<PathBuf> = None;
    let mut export_jsonl_out: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--demo" => demo_mode = true,
            "--dark" => force_dark = Some(true),
            "--light" => force_dark = Some(false),
            "--regex" => use_regex = true,
            "--locale" => locale_override = args.next(),
            "--query" => query_arg = args.next(),
            "--export-text" => match args.next() {
                Some(p) => export_text_out = Some(PathBuf::from(p)),
                None => {
                    eprintln!("Error: --export-text requires a path");
                    return ExitCode::FAILURE;
                }
            },
            "--export-jsonl" => match args.next() {
                Some(p) => export_jsonl_out = Some(PathBuf::from(p)),
                None => {
                    eprintln!("Error: --export-jsonl requires a path");
                    return ExitCode::FAILURE;
                }
            },
            "--source" => match args.next() {
                Some(val) => match parse_source_arg(&val) {
                    Ok(src) => initial_source = src,
                    Err(e) => {
                        eprintln!("Error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => {
                    eprintln!("Error: --source requires a value (syslog, kernel, crashes, old)");
                    return ExitCode::FAILURE;
                }
            },
            "--file" => {
                if let Some(p) = args.next() {
                    initial_source = LogSource::CustomFile(PathBuf::from(p));
                }
            }
            other if !other.starts_with('-') => {
                initial_source = LogSource::CustomFile(PathBuf::from(other));
            }
            _ => {}
        }
    }

    if export_text_out.is_some() || export_jsonl_out.is_some() {
        let entries = match load_entries_for_export(&initial_source, demo_mode) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] load entries failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut filter = LogFilter::default();
        if let Some(q) = query_arg {
            filter.query = q;
        }
        filter.use_regex = use_regex;
        let compiled = filter.compile();
        if let renku_console::filter::CompiledQuery::InvalidRegex(err) = &compiled {
            eprintln!("[ERROR] invalid regex: {err}");
            return ExitCode::FAILURE;
        }
        let matched: Vec<&renku_console::model::LogEntry> = entries
            .iter()
            .filter(|e| filter.matches(e, &compiled))
            .collect();
        if let Some(out) = export_text_out {
            match export_entries(&out, &matched, ExportFormat::Text) {
                Ok(n) => println!("[OK] exported {n} entries (text) -> {}", out.display()),
                Err(e) => {
                    eprintln!("[ERROR] export text failed: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        if let Some(out) = export_jsonl_out {
            match export_entries(&out, &matched, ExportFormat::JsonLines) {
                Ok(n) => println!("[OK] exported {n} entries (jsonl) -> {}", out.display()),
                Err(e) => {
                    eprintln!("[ERROR] export jsonl failed: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    let catalog = Catalog::load_for_locale(locale_override.as_deref());
    let platform = match RenkuPlatform::new(APP_SIGNATURE) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to initialize RenkuPlatform: {e}");
            return ExitCode::FAILURE;
        }
    };

    Application::with_platform(platform).run(move |cx| {
        let mut theme = HaikuTheme::from_system();
        let sys_plain = theme.plain_font_size;
        let sys_bold = theme.bold_font_size;
        if let Some(dark) = force_dark {
            theme = if dark {
                HaikuTheme::dark()
            } else {
                HaikuTheme::light()
            };
            theme.plain_font_size = sys_plain;
            theme.bold_font_size = sys_bold;
        }
        let ui_scale = safe_ui_scale(theme.plain_font_size);
        let (max_w, max_h) = cx
            .primary_display()
            .map(|d| {
                let b = d.bounds();
                (
                    (f32::from(b.size.width) - 48.0).max(760.0),
                    (f32::from(b.size.height) - 96.0).max(520.0),
                )
            })
            .unwrap_or((1000.0, 680.0));
        let win_w = (1140.0 * ui_scale).round().min(max_w);
        let win_h = (720.0 * ui_scale).round().min(max_h);
        let bounds = Bounds::centered(None, size(px(win_w), px(win_h)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Console".into()),
                ..Default::default()
            }),
            focus: true,
            show: true,
            ..Default::default()
        };
        cx.open_window(options, move |window, cx| {
            window.set_rem_size(px(16.0 * ui_scale));
            cx.new(|cx| ConsoleView::new(theme, catalog, initial_source, demo_mode, window, cx))
        })
        .detach();
    });

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_source_arg_accepts_known_and_rejects_unknown() {
        assert_eq!(parse_source_arg("syslog"), Ok(LogSource::LiveSyslog));
        assert_eq!(parse_source_arg("kernel"), Ok(LogSource::KernelBoot));
        assert_eq!(parse_source_arg("crashes"), Ok(LogSource::CrashReports));
        assert_eq!(parse_source_arg("old"), Ok(LogSource::OldSyslog));
        assert_eq!(parse_source_arg("previous"), Ok(LogSource::OldSyslog));
        assert!(parse_source_arg("bogus").is_err());
        assert!(parse_source_arg("").is_err());
    }
}
