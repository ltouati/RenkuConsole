# RenkuConsole (`Console`)

[![CI](https://github.com/ltouati/RenkuConsole/actions/workflows/ci.yml/badge.svg)](https://github.com/ltouati/RenkuConsole/actions/workflows/ci.yml)

Watch live system logs, filter noisy services, and inspect crash stack traces on RenkuOS.

![Console — Live System Log and Stack Trace Inspector (Dark mode)](docs/screenshots/console-dark.png)

| Crash Reports Inspector — Light mode | Custom Log File — Light mode (French) |
| :---: | :---: |
| ![Console Crash Reports Light](docs/screenshots/console-crashes-light.png) | ![Console File French](docs/screenshots/console-file-fr.png) |

## What it does

- **All system logs in one place:** Stream the live system log (`/var/log/syslog`), focus on kernel and boot messages, browse crash reports (`/var/log/debug_reports` and Desktop), read the previous session's log, or open any `.log` or `.report` file.
- **Fast filtering, regex & saved presets:** Narrow entries by severity (`Info`, `Warning`, `Error`, `Fault`), include or exclude teams and services from the sidebar, search with plain text, `-exclude` terms, or regular expressions, and save frequent filters as one-click presets.
- **Stack trace & entry inspector:** Inspect crash stack traces and full log entries in formatted or raw view, and copy a single entry, raw line, stack trace, or all matching rows in one click.
- **Zero-CPU pause & responsive input:** Paused streams and static files park the background tail thread on a condition variable at 0 Hz; search and dialog inputs use blinking carets that disarm to 0 Hz when unfocused.
- **Export, markers & printing:** Insert visual timeline markers while troubleshooting, print filtered logs, or export matching entries as plain text or structured JSON Lines from the UI or CLI.
- **5 languages out of the box:** Built-in English, French, German, Spanish, and Japanese translations matching your Haiku Locale settings in Light or Dark mode.

## Quick Start

Install the package on RenkuOS (`x86_64`):

```sh
pkgman install renku_console
```

Open **Applications → Console**, double-click any `.report` crash file in Tracker, or launch from Terminal:

```sh
renku-console                    # Stream live system log
renku-console --source crashes   # Open crash reports
renku-console /path/to/app.log   # Open a specific log or .report file
```

## Keyboard Shortcuts

All `Alt+` shortcuts also accept `Ctrl` / `Cmd`.

| Action | Shortcut |
| :--- | :--- |
| Focus search filter | `Alt+F` |
| Open log or crash report file | `Alt+O` |
| Pause / Resume live streaming | `Alt+S` |
| Jump to live tail | `Alt+L` |
| Insert timeline marker | `Alt+M` |
| Reload source / Clear buffer | `Alt+R` / `Alt+K` |
| Copy selected entry | `Alt+C` |
| Export plain text / Print | `Alt+E` / `Alt+P` |
| Show or hide Sidebar / Inspector | `Alt+B` / `Alt+I` |
| Navigate entries | `Up` / `Down` / `PageUp` / `PageDown` / `Home` / `End` |
| Clear search or close modal/menu | `Esc` |
| Quit | `Alt+Q` |

<details>
<summary><strong>Command-Line Options</strong></summary>

```sh
renku-console [options] [path]

# Display & source options
  --source <syslog|kernel|crashes|old>   Initial log source
  --file <path>                          Open a specific log or .report file
  --demo                                 Load sample log entries
  --dark / --light                       Force Dark or Light theme
  --locale <en|de|es|fr|ja>              Override UI language

# Headless filter & export
  --query <expr>                         Filter expression (used with --export-*)
  --regex                                Treat --query as a regular expression
  --export-text <path>                   Filter and export matching entries as plain text
  --export-jsonl <path>                  Filter and export matching entries as JSON Lines
  -h, --help                             Show help message
```

</details>

<details>
<summary><strong>Building from Source</strong></summary>

Run host unit tests and lints on Linux:

```sh
cargo test --locked --target x86_64-unknown-linux-gnu
cargo clippy --locked --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
```

Cross-compile and build the `.hpkg` archive for RenkuOS (`x86_64`):

```sh
cargo build --locked -Z build-std=std,panic_unwind --release --target x86_64-unknown-haiku
./scripts/build-hpkg.sh
```

</details>

<details>
<summary><strong>Architecture &amp; Privacy/Security</strong></summary>

- **Memory-safe Rust UI & core (`#![forbid(unsafe_code)]`):** Bounded ring-buffer log storage prevents unbounded RAM growth during long streaming sessions.
- **ReDoS-safe search & 0 Hz idle:** Uses Rust's linear-time `regex` crate for search filtering, `jiff` for in-process timestamps (no subprocess forks), and a `Condvar`-parked tail reader that consumes 0 Hz when paused or viewing static files.
- **Safe exports & desktop registration:** Exports write atomically to disk, translations are embedded in the binary with optional disk `.catkeys` overlay, and post-install registers the `text/x-debug-report` MIME sniffer so crash reports open directly in Console.

</details>

## License

MIT — see [LICENSE](LICENSE).
