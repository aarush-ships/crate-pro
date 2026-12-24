"""Hardened 127.0.0.1 loopback HTTP workbench server for Crate Pro.

Security controls:
- Strict 127.0.0.1 bind (never 0.0.0.0).
- Exact Host header allowlist on every route -> HTTP 421 Misdirected Request (blocks DNS rebinding).
- Per-session CSPRNG X-Crate-Token verified via hmac.compare_digest + Origin validation -> HTTP 403.
- Strict Content-Security-Policy and X-Content-Type-Options: nosniff on all responses.
- Root-containment enforcement on every file operation.
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from crate_pro import __version__
from crate_pro.ai_providers import PROVIDER_CATALOG, AIProviderError, analyze_file_with_byok, validate_provider_base_url
from crate_pro.comparator import compare_two_files, find_comparison_groups
from crate_pro.config import AppConfig, default_scan_presets
from crate_pro.db import CrateDB
from crate_pro.executor import (
    ExecutionSafetyError,
    execute_rename_or_move,
    execute_safe_trash,
    undo_transaction,
)
from crate_pro.sanitizer import PathSecurityError, ensure_within_root
from crate_pro.scanner import ScannedFile, scan_directory
from crate_pro.vault import KeyVault
from crate_pro.xray import build_local_xray

WEB_DIR = Path(__file__).parent / "web"
MAX_JSON_BODY = 256 * 1024  # 256 KB


class WorkbenchState:
    """In-memory session state for the active loopback workbench."""

    def __init__(self, cfg: AppConfig, initial_root: Path | None = None) -> None:
        self.cfg = cfg
        self.cfg.ensure_dirs()
        self.db = CrateDB(cfg.db_path)
        self.vault = KeyVault(cfg.vault_path)
        self.session_token = secrets.token_urlsafe(32)
        self.lock = threading.Lock()
        self.active_root: Path | None = initial_root.resolve() if initial_root else None
        self.last_files: dict[str, ScannedFile] = {}
        self.last_scan_meta: dict[str, Any] = {}
        self.last_comparisons: dict[str, Any] = {
            "exact_duplicates": [],
            "near_duplicates": [],
            "version_pairs": [],
            "total_groups": 0,
        }

    def run_scan(self, folder_path: Path, recursive: bool = True) -> dict[str, Any]:
        result = scan_directory(folder_path, self.cfg, recursive=recursive)
        files: list[ScannedFile] = result["files"]
        for item in files:
            item.xray = build_local_xray(item, self.cfg.thumb_dir)
        comparisons = find_comparison_groups(files, self.cfg.near_dupe_hamming_threshold)
        with self.lock:
            self.active_root = Path(result["root"])
            self.last_files = {f.path: f for f in files}
            self.last_scan_meta = {
                "root": result["root"],
                "scanned_count": result["scanned_count"],
                "skipped_count": result["skipped_count"],
                "skipped": result["skipped"][:50],
            }
            self.last_comparisons = comparisons
        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            files_list = [f.to_dict() for f in self.last_files.values()]
            return {
                "version": __version__,
                "root": str(self.active_root) if self.active_root else "",
                "presets": default_scan_presets(),
                "scan_meta": self.last_scan_meta,
                "files": files_list,
                "comparisons": self.last_comparisons,
                "providers": PROVIDER_CATALOG,
                "vault": self.vault.masked_status(),
                "settings": {
                    "default_provider": self.cfg.default_provider,
                    "default_model": self.cfg.default_model,
                    "sensitive_shield_enabled": self.cfg.sensitive_shield_enabled,
                    "stale_days_threshold": self.cfg.stale_days_threshold,
                    "gemini_media_resolution": self.cfg.gemini_media_resolution,
                    "openrouter_zdr_only": self.cfg.openrouter_zdr_only,
                    "local_openai_base_url": self.cfg.local_openai_base_url,
                },
            }


def create_server(
    state: WorkbenchState,
    port: int = 0,
) -> ThreadingHTTPServer:
    """Create a hardened ThreadingHTTPServer bound strictly to 127.0.0.1."""

    class CrateHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return  # Keep terminal output clean

        def _allowed_hosts(self) -> set[str]:
            p = self.server.server_port
            return {f"127.0.0.1:{p}", f"localhost:{p}", f"[::1]:{p}"}

        def _check_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if host not in self._allowed_hosts():
                self._send_json(
                    {"error": "Misdirected Host header (DNS rebinding blocked)"},
                    status=HTTPStatus.MISDIRECTED_REQUEST,
                )
                return False
            return True

        def _check_csrf_and_origin(self) -> bool:
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin:
                allowed_origins = {f"http://{h}" for h in self._allowed_hosts()}
                if origin not in allowed_origins:
                    self._send_json({"error": "Forbidden Origin"}, status=HTTPStatus.FORBIDDEN)
                    return False
            token = (self.headers.get("X-Crate-Token") or "").strip()
            if not token or not hmac.compare_digest(token, state.session_token):
                self._send_json({"error": "Invalid or missing X-Crate-Token"}, status=HTTPStatus.FORBIDDEN)
                return False
            return True

        def _send_security_headers(self, content_type: str, length: int) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none';",
            )

        def _send_json(self, data: Any, status: int = 200) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self._send_security_headers("application/json; charset=utf-8", len(body))
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, body: bytes, content_type: str, status: int = 200) -> None:
            self.send_response(status)
            self._send_security_headers(content_type, len(body))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            if length > MAX_JSON_BODY:
                raise ValueError("Request body exceeds 256 KB limit")
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON payload must be an object")
            return parsed

        def do_GET(self) -> None:
            if not self._check_host():
                return
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
                # Inject session token strictly into a safe meta tag (never executable inline JS)
                html = html.replace("__CRATE_TOKEN__", state.session_token)
                self._send_bytes(html.encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/styles.css":
                self._send_bytes((WEB_DIR / "styles.css").read_bytes(), "text/css; charset=utf-8")
                return
            if path == "/manifest.json":
                self._send_bytes((WEB_DIR / "manifest.json").read_bytes(), "application/manifest+json; charset=utf-8")
                return
            if path in ("/logo.svg", "/favicon.ico"):
                self._send_bytes((WEB_DIR / "logo.svg").read_bytes(), "image/svg+xml")
                return
            if path in ("/icon-192.png", "/icon-512.png"):
                self._send_bytes((WEB_DIR / path.lstrip("/")).read_bytes(), "image/png")
                return
            if path == "/app.js":
                self._send_bytes((WEB_DIR / "app.js").read_bytes(), "application/javascript; charset=utf-8")
                return
            if path.startswith("/thumbs/"):
                name = Path(path).name
                if not name.endswith(".jpg") or "/" in name or "\\" in name or ".." in name:
                    self._send_json({"error": "Invalid thumbnail name"}, status=400)
                    return
                thumb_file = ensure_within_root(state.cfg.thumb_dir / name, state.cfg.thumb_dir)
                if not thumb_file.exists():
                    self._send_json({"error": "Thumbnail not found"}, status=404)
                    return
                self._send_bytes(thumb_file.read_bytes(), "image/jpeg")
                return
            if path == "/api/state":
                self._send_json(state.snapshot())
                return
            if path == "/api/history":
                self._send_json({"history": state.db.list_history(limit=120)})
                return
            self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:
            if not self._check_host():
                return
            if not self._check_csrf_and_origin():
                return
            path = urlparse(self.path).path
            try:
                body = self._read_json_body()
                if path == "/api/scan":
                    folder = Path(str(body.get("path", "")).strip())
                    recursive = bool(body.get("recursive", True))
                    self._send_json(state.run_scan(folder, recursive=recursive))
                    return
                if path == "/api/compare":
                    fa = state.last_files.get(str(body.get("path_a", "")))
                    fb = state.last_files.get(str(body.get("path_b", "")))
                    if not fa or not fb:
                        self._send_json({"error": "Select two scanned files to compare"}, status=400)
                        return
                    self._send_json(compare_two_files(fa, fb))
                    return
                if path == "/api/ai/explain":
                    file_path = str(body.get("path", ""))
                    item = state.last_files.get(file_path)
                    if not item:
                        self._send_json({"error": "File not found in active scan"}, status=404)
                        return
                    res = analyze_file_with_byok(
                        item,
                        state.cfg,
                        state.vault,
                        state.db,
                        provider=body.get("provider"),
                        model=body.get("model"),
                    )
                    self._send_json(res)
                    return
                if path == "/api/execute/rename":
                    if not state.active_root:
                        self._send_json({"error": "No active scan root"}, status=400)
                        return
                    src = Path(str(body.get("path", "")))
                    new_name = str(body.get("new_name", ""))
                    subfolder = str(body.get("subfolder", ""))
                    item = state.last_files.get(str(src))
                    res = execute_rename_or_move(
                        src,
                        new_name,
                        state.active_root,
                        state.db,
                        target_subfolder=subfolder,
                        expected_size=item.size_bytes if item else None,
                        expected_mtime=item.mtime_epoch if item else None,
                    )
                    self._send_json(res)
                    return
                if path == "/api/execute/trash":
                    if not state.active_root:
                        self._send_json({"error": "No active scan root"}, status=400)
                        return
                    target = Path(str(body.get("path", "")))
                    survivor_raw = str(body.get("survivor_path", "")).strip()
                    survivor = Path(survivor_raw) if survivor_raw else None
                    item = state.last_files.get(str(target))
                    res = execute_safe_trash(
                        target,
                        state.active_root,
                        state.cfg,
                        state.db,
                        survivor_path=survivor,
                        expected_size=item.size_bytes if item else None,
                        expected_mtime=item.mtime_epoch if item else None,
                    )
                    self._send_json(res)
                    return
                if path == "/api/undo":
                    if not state.active_root:
                        self._send_json({"error": "No active scan root"}, status=400)
                        return
                    tx_id = int(body.get("tx_id", 0))
                    self._send_json(undo_transaction(tx_id, state.active_root, state.db))
                    return
                if path == "/api/vault/save":
                    provider = str(body.get("provider", "")).strip().lower()
                    api_key = str(body.get("api_key", ""))
                    state.vault.save_key(provider, api_key)
                    self._send_json({"status": "saved", "vault": state.vault.masked_status()})
                    return
                if path == "/api/settings":
                    if "default_provider" in body:
                        state.cfg.default_provider = str(body["default_provider"]).strip().lower()
                    if "default_model" in body:
                        state.cfg.default_model = str(body["default_model"]).strip()
                    if "sensitive_shield_enabled" in body:
                        state.cfg.sensitive_shield_enabled = bool(body["sensitive_shield_enabled"])
                    if "stale_days_threshold" in body:
                        state.cfg.stale_days_threshold = max(1, min(3650, int(body["stale_days_threshold"])))
                    if "gemini_media_resolution" in body:
                        val = str(body["gemini_media_resolution"]).strip().lower()
                        if val in {"low", "medium", "high"}:
                            state.cfg.gemini_media_resolution = val
                    if "local_openai_base_url" in body:
                        state.cfg.local_openai_base_url = validate_provider_base_url(str(body["local_openai_base_url"]))
                    self._send_json({"status": "updated", "settings": state.snapshot()["settings"]})
                    return
                self._send_json({"error": "Not found"}, status=404)
            except (PathSecurityError, ExecutionSafetyError, AIProviderError, ValueError, FileNotFoundError) as exc:
                self._send_json({"error": str(exc)}, status=400)

    return ThreadingHTTPServer(("127.0.0.1", port), CrateHandler)
