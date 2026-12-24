#!/data/data/com.termux/files/usr/bin/bash
# Crate Pro Termux Installer (Zero pydantic-core / Zero Rust compile traps)
set -euo pipefail

echo "[Crate Pro] Updating Termux packages..."
pkg update -y
pkg install -y python python-pillow python-numpy

echo "[Crate Pro] Installing pure-Python dependencies..."
pip install --no-deps pypdf send2trash
pip install --no-deps -e "$(dirname "$0")/../.."

mkdir -p "$HOME/.shortcuts"
cp "$(dirname "$0")/crate-pro-widget.sh" "$HOME/.shortcuts/CratePro.sh"
chmod +x "$HOME/.shortcuts/CratePro.sh"

echo "[Crate Pro] Installed! Tap 'CratePro.sh' in Termux:Widget or run:"
echo "  crate-pro serve --path /sdcard/Download --port 8765"
