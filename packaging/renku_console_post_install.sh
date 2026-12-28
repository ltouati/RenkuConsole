#!/bin/sh
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT

set -eu
for HELPER in \
  "/boot/system/bin/renku-console-register-mime" \
  "/boot/home/config/bin/renku-console-register-mime"; do
  if [ -f "$HELPER" ] && [ -x "$HELPER" ] && [ ! -L "$HELPER" ]; then
    "$HELPER" >/dev/null 2>&1 || true
    break
  fi
done
exit 0
