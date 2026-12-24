<p align="center"><img src="assets/logo/crate-pro-logo.svg" alt="Crate Pro logo" width="128" height="128"></p>

# Crate Pro

[![Build Windows Portable Release](https://github.com/aarush-ships/crate-pro/actions/workflows/build-windows.yml/badge.svg)](https://github.com/aarush-ships/crate-pro/actions/workflows/build-windows.yml)
[![Latest release](https://img.shields.io/github/v/release/aarush-ships/crate-pro)](https://github.com/aarush-ships/crate-pro/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Hybrid Local-First PC File X-Ray, Visual Comparator, Unused-File Cleaner & BYOK Smart Renamer** — engineered to run smoothly under **150 MB RAM** on 4 GB RAM Windows laptops.

## Why Crate Pro?

Heavy local VLMs (2B–7B) OOM or thrash Windows swap on 4 GB RAM machines, while naive AI file organizers risk silent deletions, cloud-placeholder hydration storms, or prompt-injection filename spoofing. Crate Pro solves this with a **3-Layer Hybrid Architecture**:

1. **Instant Local File X-Ray (100% Offline, `$0`):**
   - Renders PDF page-1 thumbnails (`pypdfium2`) and extracts native PDF/DOCX/XLSX/CSV/ZIP/code text (`pypdf`, `python-calamine`, stdlib `zipfile`/`xml`) so every cryptic file becomes immediately understandable.
   - Computes 64-bit `dHash` perceptual hashes and 3×3 Laplacian sharpness scores using **Pillow + NumPy only** (zero OpenCV / zero SciPy bloat) to group visually similar screenshots/photos and automatically highlight the sharpest copy.
2. **BYOK Vision & Plain-English Renaming (User API Key):**
   - Encrypted local key vault (**Windows DPAPI `ctypes`**, zero external deps) supporting **Google Gemini (`gemini-3.1-flash-lite` default, `~$0.29–$0.36` per 1,000 image renames)**, **Groq (`qwen/qwen3.8-27b` with self-serve ZDR)**, **OpenRouter (`provider.zdr: true`)**, and **Local Ollama / `llama-server` (`SmolVLM-256M-Instruct`)**.
   - Extracts native text first (15–25× cheaper than Vision), caches every analysis by SHA-256 in SQLite WAL, and includes a **Sensitive Docs Shield** that blocks cloud upload for IDs, tax, banking, and medical filenames.
3. **Zero-Regret Windows Safety & Loopback Hardening:**
   - **Never silently deletes:** Routes removals to the **Windows Recycle Bin** (`send2trash` + `pywin32` `IFileOperation`) or reversible Quarantine with **1-Click Undo**.
   - **OneDrive & NTFS Guards:** Skips cloud-only placeholders (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`), reparse points/junctions, and protected OS/dev trees (`.git`, `node_modules`, `.venv`, `Windows`, `AppData`).
   - **Hardened `127.0.0.1` Workbench:** Enforces strict `Host` header allowlisting (`421` against DNS rebinding), per-session CSPRNG `X-Crate-Token` + `Origin` checks (`403` against CSRF), zero `innerHTML` DOM XSS sinks, and strict OWASP `LLM01:2026` JSON schema validation.

## Download

1. Grab `CratePro-win64-portable.zip` from the [latest release](https://github.com/aarush-ships/crate-pro/releases/latest).
2. Verify it (PowerShell): `(Get-FileHash .\CratePro-win64-portable.zip -Algorithm SHA256).Hash` should match the attached `.sha256` file.
3. Unzip anywhere and run `CratePro.exe serve --path "$env:USERPROFILE\Downloads"`.

Android: the debug APK (`CratePro-android-debug.apk`) is attached to the [latest release](https://github.com/aarush-ships/crate-pro/releases/latest) for sideloading.

## Quick Start (from source)

```bash
pip install -e .
crate-pro serve --path "C:\Users\You\Downloads"
```

Or run an offline X-Ray & duplicate scan from the CLI:

```bash
crate-pro scan "C:\Users\You\Downloads"
```

## Windows Portable Build

GitHub Actions (`.github/workflows/build-windows.yml`) automatically runs the full functional & red-team security test suite and builds a `--onedir --noupx` portable Windows ZIP (`CratePro-win64-portable.zip`) with a SHA-256 checksum. Pushing a `v*` tag also attaches both files to the matching GitHub Release.

> **Windows SmartScreen Note:** Unsigned open-source Windows binaries may show a SmartScreen warning on first launch. Verify the release `.sha256` checksum or build directly from source via GitHub Actions.

## License

MIT License — see `LICENSE` and `THIRD_PARTY_NOTICES.md`.

## Android & Mobile Support

Crate Pro ships with two mobile-ready paths:

1. **Native Android App (`android/` — Kotlin + Jetpack Compose):**
   - Uses Android's built-in `PdfRenderer` for PDF page-1 thumbnails, native `BitmapFactory` 64-bit `dHash` + 3×3 Laplacian sharpness ranking, Storage Access Framework (`OpenDocumentTree`), and **Android Keystore (`EncryptedSharedPreferences`)** for BYOK keys (Gemini `3.1-flash-lite`, Groq, OpenRouter, or local `127.0.0.1` Local AI Studio).
   - Built automatically via `.github/workflows/build-android.yml` (`CratePro-android-debug.apk` + `.sha256`).
2. **Termux + `Termux:Widget` (`mobile/termux/`):**
   - Run `bash mobile/termux/install-termux.sh` on Android Termux for a zero-Rust-compile setup and one-tap home screen launcher (`CratePro.sh`) opening the responsive PWA workbench.
