#!/data/data/com.termux/files/usr/bin/bash
# Termux:Widget one-tap launcher for Crate Pro on Android
set -euo pipefail

PORT="${CRATE_PRO_PORT:-8765}"
TARGET_DIR="${1:-/sdcard/Download}"

echo "Launching Crate Pro on http://127.0.0.1:${PORT}/ ..."
if command -v termux-open-url >/dev/null 2>&1; then
  (sleep 1 && termux-open-url "http://127.0.0.1:${PORT}/") &
fi

exec crate-pro serve --path "$TARGET_DIR" --port "$PORT" --no-browser
