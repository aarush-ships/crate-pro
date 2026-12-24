"""Configuration defaults, protected paths, and naming templates for Crate Pro."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# Hard-excluded system, OS, and active developer directories (case-insensitive on Windows)
PROTECTED_DIR_NAMES: frozenset[str] = frozenset({
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "appdata",
    "$recycle.bin",
    "system volume information",
    "recovery",
    "perflogs",
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".idea",
    ".vscode",
    ".crate-pro",
})

# Extensions that may never be written/spoofed by an AI rename suggestion
BLOCKED_TARGET_EXTENSIONS: frozenset[str] = frozenset({
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".msi", ".msp", ".scr", ".lnk", ".pif", ".com",
    ".cpl", ".reg", ".hta", ".dll", ".sys", ".drv",
})

# File categories used for deterministic local sorting & unused-file heuristics
IMAGE_EXTENSIONS: frozenset[str] = frozenset({
    ".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif", ".tif", ".tiff", ".heic", ".heif",
})

DOCUMENT_EXTENSIONS: frozenset[str] = frozenset({
    ".pdf", ".docx", ".doc", ".xlsx", ".xls", ".ods", ".pptx", ".ppt",
    ".txt", ".md", ".rtf", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml",
})

CODE_EXTENSIONS: frozenset[str] = frozenset({
    ".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".css", ".java", ".kt",
    ".c", ".cpp", ".h", ".rs", ".go", ".sh", ".sql", ".toml", ".ini",
})

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({
    ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar",
})

INSTALLER_EXTENSIONS: frozenset[str] = frozenset({
    ".exe", ".msi", ".msix", ".dmg", ".pkg", ".deb", ".appimage", ".iso",
})

TEMP_CLUTTER_EXTENSIONS: frozenset[str] = frozenset({
    ".tmp", ".temp", ".bak", ".old", ".crdownload", ".part", ".download", ".log",
})

# Keywords blocked from cloud upload when Sensitive Docs Shield is enabled
SENSITIVE_FILENAME_KEYWORDS: tuple[str, ...] = (
    "aadhaar", "aadhar", "pan_card", "pancard", "passport", "voter",
    "driving_license", "ssn", "tax", "itr", "bank", "statement",
    "salary", "payslip", "medical", "prescription", "diagnosis",
    "insurance", "password", "secret", "private_key", "recovery",
)

# Windows File Attribute constants (MS-FSCC)
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_PINNED = 0x00080000
FILE_ATTRIBUTE_UNPINNED = 0x00100000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

CLOUD_PLACEHOLDER_MASK = (
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_OFFLINE
)


def default_data_dir() -> Path:
    """Return per-user Crate Pro state directory (%LOCALAPPDATA%\\CratePro on Windows)."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "CratePro"
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "crate-pro"
    return Path.home() / ".local" / "share" / "crate-pro"


def default_scan_presets() -> list[dict[str, str]]:
    """Return user-friendly folder presets existing on the current PC."""
    home = Path.home()
    candidates = [
        ("Downloads", home / "Downloads"),
        ("Documents", home / "Documents"),
        ("Desktop", home / "Desktop"),
        ("Pictures", home / "Pictures"),
    ]
    presets: list[dict[str, str]] = []
    for label, path in candidates:
        if path.exists() and path.is_dir():
            presets.append({"label": label, "path": str(path)})
    return presets


@dataclass
class AppConfig:
    """Runtime configuration for Crate Pro."""

    data_dir: Path = field(default_factory=default_data_dir)
    naming_template: str = "{date}_{category}_{title}"
    stale_days_threshold: int = 60
    max_path_length: int = 240
    near_dupe_hamming_threshold: int = 8
    sensitive_shield_enabled: bool = True
    default_provider: str = "gemini"
    default_model: str = "gemini-3.1-flash-lite"
    gemini_media_resolution: str = "medium"
    openrouter_zdr_only: bool = True
    local_openai_base_url: str = "http://127.0.0.1:11434/v1"
    local_openai_model: str = "smolvlm-256m"
    max_file_bytes_for_hash: int = 250 * 1024 * 1024  # 250 MB safety cap for 4 GB RAM laptops

    @property
    def db_path(self) -> Path:
        return self.data_dir / "crate_pro.db"

    @property
    def vault_path(self) -> Path:
        return self.data_dir / "vault.bin"

    @property
    def thumb_dir(self) -> Path:
        return self.data_dir / "thumbs"

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.thumb_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
