#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test suite for RenkuConsole with per-case ✓/✗ reporting.

set -euo pipefail

SIG="application/x-vnd.RenkuOS-Console"
OUT_DIR="/boot/system/cache/tmp/e2e_console"
rm -rf "$OUT_DIR" && mkdir -p "$OUT_DIR"
LOG_FIX="$OUT_DIR/e2e_sample.log"
REPORT_FIX="/boot/home/Desktop/E2EApp-999.report"
CFG_DIR="/boot/home/config/settings/RenkuConsole"
RECENT="$CFG_DIR/recent_logs.txt"
SAVED_FILTERS="$CFG_DIR/saved_filters.json"
mkdir -p "$CFG_DIR"

case_setup_fixtures() {
  test -x /boot/system/apps/Console
  /boot/system/apps/Console --help
  cat > "$LOG_FIX" <<'EOF'
KERN: [12345] RenkuOS kernel booted cleanly in QEMU
USER 'app_server'[101]: Display initialized at 1024x768
USER 'net_server'[202]: DHCP lease acquired 10.0.2.15
USER 'e2e_app'[303]: WARN simulated warning message
USER 'e2e_app'[303]: ERROR critical disk failure detected
USER 'e2e_app'[303]: ERROR ignored synthetic noise
EOF
  cat > "$REPORT_FIX" <<'EOF'
Debug information for team /boot/system/apps/E2EApp (999):
CPU(s): 4x Intel Core
State: Debugged
Thread 999 "main" running on CPU 0:
  0x00007f0012345678  libroot.so + 0x1234
  0x00007f0099990000  E2EApp::CrashNow() + 0x42
EOF
}

case_filter_regex_and_export() {
  /boot/system/apps/Console --file "$LOG_FIX" --query "ERROR -ignored" \
    --export-text "$OUT_DIR/console_filtered.txt" \
    --export-jsonl "$OUT_DIR/console_filtered.jsonl"
  grep -q "critical disk failure detected" "$OUT_DIR/console_filtered.txt"
  ! grep -q "ignored synthetic noise" "$OUT_DIR/console_filtered.txt"
  grep -q '"message":' "$OUT_DIR/console_filtered.jsonl"
  grep -q "critical disk failure detected" "$OUT_DIR/console_filtered.jsonl"

  /boot/system/apps/Console --file "$LOG_FIX" --query "DHCP|10\.0\.2\.15" --regex \
    --export-text "$OUT_DIR/console_regex.txt"
  grep -q "DHCP lease acquired" "$OUT_DIR/console_regex.txt"
  ! grep -q "critical disk failure" "$OUT_DIR/console_regex.txt"

  ! /boot/system/apps/Console --file "$LOG_FIX" --query "[unclosed" --regex --export-text "$OUT_DIR/console_bad.txt" 2>/dev/null
}

case_crash_report_and_symlink_refusal() {
  /boot/system/apps/Console --file "$REPORT_FIX" --export-jsonl "$OUT_DIR/console_crash.jsonl"
  grep -q "E2EApp" "$OUT_DIR/console_crash.jsonl"
  grep -q "CrashNow" "$OUT_DIR/console_crash.jsonl"

  printf 'do-not-overwrite\n' > "$OUT_DIR/e2e_symlink_target.txt"
  ln -sf "$OUT_DIR/e2e_symlink_target.txt" "$OUT_DIR/e2e_export_symlink.txt"
  ! /boot/system/apps/Console --file "$LOG_FIX" --export-text "$OUT_DIR/e2e_export_symlink.txt" 2>/dev/null
  grep -qx "do-not-overwrite" "$OUT_DIR/e2e_symlink_target.txt"
}

case_all_four_sources_and_malformed_saved_filters() {
  printf '{not-valid-json' > "$SAVED_FILTERS"
  for src in syslog kernel crashes old; do
    /boot/system/apps/Console --source "$src" --light < /dev/null > "/tmp/console_src_${src}.log" 2>&1 &
    PID=$!
    e2e_wait_proc "apps/Console" 15
    sleep 2
    kill -0 "$PID"
    [ "$src" = "crashes" ] && e2e_screenshot console_crashes_light
    hey "$SIG" quit >/dev/null 2>&1 || e2e_kill_app "apps/Console"
    wait "$PID" 2>/dev/null || true
  done
  rm -f "$SAVED_FILTERS" "$REPORT_FIX"
}

case_live_tail_bcopy_and_recent_logs() {
  rm -f "$RECENT"
  /boot/system/apps/Console --file "$LOG_FIX" --light --locale fr < /dev/null > /tmp/console_file.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Console" 15
  sleep 2
  printf "USER 'e2e_tail'[777]: LIVE_TAIL_APPEND_OK\n" >> "$LOG_FIX"
  sleep 1.5
  e2e_screenshot console_file_fr
  clipboard -c >/dev/null 2>&1 || true
  hey "$SIG" let View 0 of Window 0 do COPY >/dev/null 2>&1 || true
  sleep 0.5
  CLIP_TXT="$(clipboard -p 2>/dev/null || true)"
  test -n "$CLIP_TXT"
  kill -0 "$PID"
  hey "$SIG" quit >/dev/null 2>&1 || e2e_kill_app "apps/Console"
  wait "$PID" 2>/dev/null || true
  test -f "$RECENT"
  grep -q "$LOG_FIX" "$RECENT"
}

case_demo_dark_en() {
  /boot/system/apps/Console --demo --dark --locale en < /dev/null > /tmp/console_demo.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Console" 15
  sleep 2.5
  e2e_screenshot console_demo_dark
  kill -0 "$PID"
  hey "$SIG" quit >/dev/null 2>&1 || e2e_kill_app "apps/Console"
  wait "$PID" 2>/dev/null || true
}

e2e_run "CLI --help and log/crash-report fixture setup" case_setup_fixtures
e2e_run "Term+negation & regex filtering with Plain Text / JSONL export" case_filter_regex_and_export
e2e_run "Crash .report stack-frame parsing and symlink export refusal" case_crash_report_and_symlink_refusal
e2e_run "All 4 --source modes (syslog/kernel/crashes/old) + malformed saved_filters.json" case_all_four_sources_and_malformed_saved_filters
e2e_run "Live TailReader append, B_COPY clipboard, recent_logs.txt & Light FR GUI" case_live_tail_bcopy_and_recent_logs
e2e_run "Dark EN --demo GUI" case_demo_dark_en
