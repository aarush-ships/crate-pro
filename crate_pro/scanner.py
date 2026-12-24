"""Safe filesystem scanner with OneDrive cloud-placeholder, reparse-point, and system-tree guards."""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crate_pro.config import (
    ARCHIVE_EXTENSIONS,
    CLOUD_PLACEHOLDER_MASK,
    CODE_EXTENSIONS,
    DOCUMENT_EXTENSIONS,
    FILE_ATTRIBUTE_REPARSE_POINT,
    IMAGE_EXTENSIONS,
    INSTALLER_EXTENSIONS,
    PROTECTED_DIR_NAMES,
    SENSITIVE_FILENAME_KEYWORDS,
    TEMP_CLUTTER_EXTENSIONS,
    AppConfig,
)


@dataclass
class ScannedFile:
    """Metadata and safety flags for a scanned file."""

    path: str
    rel_path: str
    name: str
    stem: str
    ext: str
    size_bytes: int
    mtime_epoch: float
    mtime_iso: str
    age_days: int
    kind: str
    sha256: str = ""
    cloud_placeholder: bool = False
    is_sensitive: bool = False
    unused_score: int = 0
    unused_reasons: list[str] = field(default_factory=list)
    xray: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_kind(ext: str) -> str:
    ext_l = ext.lower()
    if ext_l in IMAGE_EXTENSIONS:
        return "image"
    if ext_l == ".pdf":
        return "pdf"
    if ext_l in DOCUMENT_EXTENSIONS:
        return "document"
    if ext_l in CODE_EXTENSIONS:
        return "code"
    if ext_l in ARCHIVE_EXTENSIONS:
        return "archive"
    if ext_l in INSTALLER_EXTENSIONS:
        return "installer"
    if ext_l in TEMP_CLUTTER_EXTENSIONS:
        return "temp"
    return "other"


def is_sensitive_filename(name: str) -> bool:
    lowered = name.lower()
    return any(kw in lowered for kw in SENSITIVE_FILENAME_KEYWORDS)


def _is_cloud_placeholder(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & CLOUD_PLACEHOLDER_MASK)


def _is_reparse_point(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def compute_sha256(path: Path, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def score_unused(
    name: str,
    ext: str,
    size_bytes: int,
    age_days: int,
    stale_days_threshold: int,
) -> tuple[int, list[str]]:
    """Score how likely a file is unused clutter without relying on unreliable NTFS atime."""
    score = 0
    reasons: list[str] = []
    ext_l = ext.lower()
    lower_name = name.lower()

    if size_bytes == 0:
        score += 45
        reasons.append("Empty 0-byte file")

    if ext_l in TEMP_CLUTTER_EXTENSIONS:
        score += 55
        reasons.append(f"Temporary/partial file ({ext_l})")

    if ext_l in INSTALLER_EXTENSIONS and age_days >= 14:
        score += 40
        reasons.append(f"Old installer untouched for {age_days} days")

    if age_days >= stale_days_threshold:
        score += 30
        reasons.append(f"Unmodified for {age_days} days (>= {stale_days_threshold}d threshold)")

    if any(tok in lower_name for tok in (" (1)", " (2)", " (3)", " - copy", "_copy", "untitled")):
        score += 20
        reasons.append("Looks like a browser duplicate or untitled draft")

    return min(score, 100), reasons


def scan_directory(
    root: Path,
    cfg: AppConfig,
    max_files: int = 1000,
    recursive: bool = True,
) -> dict[str, Any]:
    """Scan root directory safely, skipping protected dirs, reparse points, and cloud hydration."""
    root_resolved = root.resolve()
    if not root_resolved.exists() or not root_resolved.is_dir():
        raise FileNotFoundError(f"Scan directory does not exist: {root}")

    now = time.time()
    scanned: list[ScannedFile] = []
    skipped: list[dict[str, str]] = []

    stack: list[Path] = [root_resolved]
    while stack and len(scanned) < max_files:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as exc:
            skipped.append({"path": str(current), "reason": f"Unreadable directory: {exc.strerror or exc}"})
            continue

        entries.sort(key=lambda e: e.name.lower())
        for entry in entries:
            if len(scanned) >= max_files:
                break
            entry_path = Path(entry.path)
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                skipped.append({"path": entry.path, "reason": f"Stat failed: {exc.strerror or exc}"})
                continue

            # Never follow symlinks, NTFS junctions, or reparse points
            if entry.is_symlink() or _is_reparse_point(st):
                skipped.append({"path": entry.path, "reason": "Reparse point / symlink skipped for safety"})
                continue

            if entry.is_dir(follow_symlinks=False):
                if entry.name.lower() in PROTECTED_DIR_NAMES:
                    skipped.append({"path": entry.path, "reason": "Protected system/dev directory"})
                    continue
                if recursive:
                    stack.append(entry_path)
                continue

            if not entry.is_file(follow_symlinks=False):
                continue

            cloud_only = _is_cloud_placeholder(st)
            ext = entry_path.suffix.lower()
            age_days = max(0, int((now - st.st_mtime) / 86400))
            mtime_iso = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d")

            sha = ""
            if not cloud_only and 0 < st.st_size <= cfg.max_file_bytes_for_hash:
                try:
                    sha = compute_sha256(entry_path)
                except OSError as exc:
                    skipped.append({"path": entry.path, "reason": f"Locked/unreadable: {exc.strerror or exc}"})
                    continue

            unused_score, unused_reasons = score_unused(
                entry.name, ext, st.st_size, age_days, cfg.stale_days_threshold
            )
            if cloud_only:
                unused_reasons.append("Cloud-only placeholder (not downloaded)")

            rel_str = str(entry_path.relative_to(root_resolved)).replace("\\", "/")
            scanned.append(
                ScannedFile(
                    path=str(entry_path),
                    rel_path=rel_str,
                    name=entry.name,
                    stem=entry_path.stem,
                    ext=ext,
                    size_bytes=st.st_size,
                    mtime_epoch=st.st_mtime,
                    mtime_iso=mtime_iso,
                    age_days=age_days,
                    kind=classify_kind(ext),
                    sha256=sha,
                    cloud_placeholder=cloud_only,
                    is_sensitive=is_sensitive_filename(entry.name),
                    unused_score=unused_score,
                    unused_reasons=unused_reasons,
                )
            )

    return {
        "root": str(root_resolved),
        "scanned_count": len(scanned),
        "skipped_count": len(skipped),
        "files": scanned,
        "skipped": skipped,
    }
