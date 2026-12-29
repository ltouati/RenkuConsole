#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Live QEMU E2E suite for RenkuConsole:
#   1. Verifies Console installation & --help.
#   2. Creates a synthetic multi-severity system log file and opens it in
#      Console (--file --light --locale fr) to verify parsing and rendering.
#   3. Launches Console in --demo --dark mode and captures screenshots of both.

set -euo pipefail

echo "=== [RenkuConsole E2E] Starting ==="
test -x /boot/system/apps/Console
/boot/system/apps/Console --help >/dev/null

LOG_FIX="/tmp/console_e2e.log"
cat > "$LOG_FIX" <<'LOG'
KERN: RenkuOS kernel initialized cleanly
USER 'app_server'[124]: Desktop compositor ready (software mode)
DAEMON 'net_server'[48]: virtio_net link up 10.0.2.15
USER 'Drop'[310]: WARN peer discovery timeout, retrying
USER 'AirPrint'[311]: ERROR mock printer offline test line
LOG

# 1. Open synthetic log file in Light French mode
/boot/system/apps/Console --file "$LOG_FIX" --light --locale fr </dev/null >/tmp/console_file.log 2>&1 &
sleep 3
e2e_wait_proc "/boot/system/apps/Console" 10
e2e_screenshot console_file_fr
e2e_kill_app "/boot/system/apps/Console"
sleep 1

# 2. Launch demo stream in Dark mode
/boot/system/apps/Console --demo --dark </dev/null >/tmp/console_demo.log 2>&1 &
sleep 3
e2e_wait_proc "/boot/system/apps/Console" 10
e2e_screenshot console_demo_dark
e2e_kill_app "/boot/system/apps/Console"

rm -f "$LOG_FIX"
echo "=== [RenkuConsole E2E] PASS ==="
