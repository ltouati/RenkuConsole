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

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    initial_source: LogSource,
    demo_mode: bool,
    force_dark: Option<bool>,
    locale_override: Option<String>,
    query_arg: Option<String>,
    use_regex: bool,
    export_text_out: Option<PathBuf>,
    export_jsonl_out: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliAction {
    Help,
    Run(CliOptions),
}

fn print_help() {
    println!("Console — Log Viewer & System Console for RenkuOS");
    println!();
    println!("Usage: renku-console [options] [path]");
    println!("  --source <syslog|kernel|crashes|old>   Initial log source");
    println!("  --file <path>                          Open a specific log or .report file");
    println!("  --query <expr>                         Filter expression (with --export-*)");
    println!("  --regex                                Treat --query as regex");
    println!("  --export-text <path>                   Headlessly filter & export plain text");
    println!("  --export-jsonl <path>                  Headlessly filter & export JSON Lines");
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

fn parse_cli_args<I, S>(iter: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut opts = CliOptions {
        initial_source: LogSource::LiveSyslog,
        demo_mode: false,
        force_dark: None,
        locale_override: None,
        query_arg: None,
        use_regex: false,
        export_text_out: None,
        export_jsonl_out: None,
    };

    let mut args = iter.into_iter().map(Into::into);
    let mut positional_only = false;
    while let Some(arg) = args.next() {
        if positional_only {
            opts.initial_source = LogSource::CustomFile(PathBuf::from(arg));
            continue;
        }
        match arg.as_str() {
            "--" => positional_only = true,
            "-h" | "--help" => return Ok(CliAction::Help),
            "--demo" => opts.demo_mode = true,
            "--dark" => opts.force_dark = Some(true),
            "--light" => opts.force_dark = Some(false),
            "--regex" => opts.use_regex = true,
            "--locale" => match args.next() {
                Some(v) if !v.is_empty() => opts.locale_override = Some(v),
                _ => return Err("--locale requires a value (en, de, es, fr, ja)".to_string()),
            },
            "--query" => match args.next() {
                Some(v) => opts.query_arg = Some(v),
                None => return Err("--query requires an expression".to_string()),
            },
            "--export-text" => match args.next() {
                Some(p) if !p.is_empty() => opts.export_text_out = Some(PathBuf::from(p)),
                _ => return Err("--export-text requires a path".to_string()),
            },
            "--export-jsonl" => match args.next() {
                Some(p) if !p.is_empty() => opts.export_jsonl_out = Some(PathBuf::from(p)),
                _ => return Err("--export-jsonl requires a path".to_string()),
            },
            "--source" => match args.next() {
                Some(val) => opts.initial_source = parse_source_arg(&val)?,
                None => {
                    return Err(
                        "--source requires a value (syslog, kernel, crashes, old)".to_string()
                    );
                }
            },
            "--file" => match args.next() {
                Some(p) if !p.is_empty() => {
                    opts.initial_source = LogSource::CustomFile(PathBuf::from(p));
                }
                _ => return Err("--file requires a path".to_string()),
            },
            other if !other.starts_with('-') => {
                opts.initial_source = LogSource::CustomFile(PathBuf::from(other));
            }
            unknown => {
                return Err(format!(
                    "Unknown option '{unknown}'. Run with --help for usage."
                ));
            }
        }
    }

    Ok(CliAction::Run(opts))
}

fn load_entries_for_export(
    source: &LogSource,
    demo: bool,
) -> Result<Vec<renku_console::model::LogEntry>, String> {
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
    let opts = match parse_cli_args(std::env::args().skip(1)) {
        Ok(CliAction::Help) => {
            print_help();
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Run(o)) => o,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };

    if opts.export_text_out.is_some() || opts.export_jsonl_out.is_some() {
        let entries = match load_entries_for_export(&opts.initial_source, opts.demo_mode) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[ERROR] load entries failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut filter = LogFilter::default();
        if let Some(q) = opts.query_arg {
            filter.query = q;
        }
        filter.use_regex = opts.use_regex;
        let compiled = filter.compile();
        if let renku_console::filter::CompiledQuery::InvalidRegex(err) = &compiled {
            eprintln!("[ERROR] invalid regex: {err}");
            return ExitCode::FAILURE;
        }
        let matched: Vec<&renku_console::model::LogEntry> = entries
            .iter()
            .filter(|e| filter.matches(e, &compiled))
            .collect();
        if let Some(out) = opts.export_text_out {
            match export_entries(&out, &matched, ExportFormat::Text) {
                Ok(n) => println!("[OK] exported {n} entries (text) -> {}", out.display()),
                Err(e) => {
                    eprintln!("[ERROR] export text failed: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        if let Some(out) = opts.export_jsonl_out {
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

    let catalog = Catalog::load_for_locale(opts.locale_override.as_deref());
    let platform = match RenkuPlatform::new(APP_SIGNATURE) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to initialize RenkuPlatform: {e}");
            return ExitCode::FAILURE;
        }
    };

    let force_dark = opts.force_dark;
    let initial_source = opts.initial_source;
    let demo_mode = opts.demo_mode;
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
        let window_title = catalog.tr("Console").to_string();
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some(window_title.into()),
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

    #[test]
    fn parse_cli_args_rejects_unknown_flags_and_missing_values() {
        assert!(parse_cli_args(["--unknown-flag"]).is_err());
        assert!(parse_cli_args(["-x"]).is_err());
        assert!(parse_cli_args(["--demo", "--bogus=1"]).is_err());
        assert!(parse_cli_args(["--locale"]).is_err());
        assert!(parse_cli_args(["--query"]).is_err());
        assert!(parse_cli_args(["--file"]).is_err());
        assert!(parse_cli_args(["--source"]).is_err());
        assert!(parse_cli_args(["--export-text"]).is_err());
        assert!(parse_cli_args(["--export-jsonl"]).is_err());

        assert_eq!(parse_cli_args(["--help"]), Ok(CliAction::Help));
        let parsed = parse_cli_args(["--demo", "--dark", "--locale", "fr", "--", "-odd.log"])
            .expect("valid CLI args must succeed");
        match parsed {
            CliAction::Run(o) => {
                assert!(o.demo_mode);
                assert_eq!(o.force_dark, Some(true));
                assert_eq!(o.locale_override.as_deref(), Some("fr"));
                assert_eq!(o.initial_source, LogSource::CustomFile(PathBuf::from("-odd.log")));
            }
            CliAction::Help => panic!("expected Run"),
        }
    }
}
