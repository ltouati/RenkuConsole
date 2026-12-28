// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

mod ui;

use crate::ui::ConsoleView;
use gpui::{AppContext, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use gpui_renku::RenkuPlatform;
use renku_console::i18n::{APP_SIGNATURE, Catalog};
use renku_console::model::{LogSource, safe_ui_scale};
use renku_kit::HaikuTheme;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!("Console — Log Viewer & System Console for RenkuOS");
    println!();
    println!("Usage: renku-console [options] [path]");
    println!("  --source <syslog|kernel|crashes|old>   Initial log source");
    println!("  --file <path>                          Open a specific log or .report file");
    println!("  --demo                                 Load realistic sample logs");
    println!("  --dark / --light                       Force Dark or Light theme");
    println!("  --locale <locale>                      Override locale (en, de, es, fr, ja)");
    println!("  -h, --help                             Show this help message");
}

fn main() -> ExitCode {
    let mut initial_source = LogSource::LiveSyslog;
    let mut demo_mode = false;
    let mut force_dark: Option<bool> = None;
    let mut locale_override: Option<String> = None;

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
            "--locale" => locale_override = args.next(),
            "--source" => {
                if let Some(val) = args.next() {
                    initial_source = match val.as_str() {
                        "kernel" => LogSource::KernelBoot,
                        "crashes" => LogSource::CrashReports,
                        "old" | "previous" => LogSource::OldSyslog,
                        _ => LogSource::LiveSyslog,
                    };
                }
            }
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
