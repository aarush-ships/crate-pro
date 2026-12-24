"""Strict Windows NTFS filename sanitization, containment checks, and AI JSON validation."""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any

from crate_pro.config import BLOCKED_TARGET_EXTENSIONS

# Windows reserved DOS device names (case-insensitive, with or without extension)
RESERVED_DEVICE_STEMS: frozenset[str] = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
    "com\u00b9", "com\u00b2", "com\u00b3",
    "lpt\u00b9", "lpt\u00b2", "lpt\u00b3",
})

# Characters illegal in Windows NTFS filenames plus control chars 0x00-0x1F
_ILLEGAL_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_MULTI_SEP_RE = re.compile(r"[\s_-]{2,}")
_SAFE_CATEGORY_RE = re.compile(r"[^A-Za-z0-9_-]+")


class PathSecurityError(ValueError):
    """Raised when a path escapes its allowed root or violates safety invariants."""


def ensure_within_root(target: Path, allowed_root: Path) -> Path:
    """Resolve both paths and enforce strict containment inside allowed_root."""
    root_resolved = allowed_root.resolve(strict=False)
    target_resolved = target.resolve(strict=False)
    if not target_resolved.is_relative_to(root_resolved):
        raise PathSecurityError(
            f"Path traversal blocked: '{target}' escapes root '{allowed_root}'"
        )
    return target_resolved


def sanitize_stem(raw_stem: str, max_len: int = 80) -> str:
    """Sanitize an untrusted or LLM-generated filename stem for Windows NTFS safety.

    - Strips path separators, traversal tokens, control chars, and NTFS-forbidden chars.
    - Strips trailing spaces and trailing dots.
    - Prefixes Windows reserved device names (CON, NUL, COM1..9, LPT1..9, superscripts).
    - Clamps length cleanly without leaving trailing dots or spaces.
    """
    if not raw_stem or not isinstance(raw_stem, str):
        return "Untitled-File"

    # Normalize Unicode compatibility forms while preserving readable scripts
    cleaned = unicodedata.normalize("NFC", raw_stem).strip()
    # Prevent any path component injection or alternate data streams
    cleaned = cleaned.replace("..", "-")
    cleaned = _ILLEGAL_CHARS_RE.sub("-", cleaned)
    cleaned = cleaned.replace(" ", "-")
    cleaned = _MULTI_SEP_RE.sub("-", cleaned)
    # Windows forbids trailing spaces and trailing periods
    cleaned = cleaned.strip(" .-_")

    if not cleaned:
        return "Untitled-File"

    # Check reserved DOS device names (applies to stem before first dot)
    first_segment = cleaned.split(".", 1)[0].lower()
    if first_segment in RESERVED_DEVICE_STEMS:
        cleaned = f"_{cleaned}"

    if max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip(" .-_")
        if not cleaned:
            cleaned = "Untitled-File"

    return cleaned


def build_safe_filename(
    parent_dir: Path,
    original_ext: str,
    suggested_stem: str,
    date_prefix: str = "",
    category: str = "",
    max_full_path: int = 240,
) -> str:
    """Build a deterministic, Windows-safe filename preserving the original extension.

    Never allows an LLM to change or spoof the file extension.
    Dynamically clamps stem length so full path stays <= max_full_path (<=240 chars).
    """
    ext = original_ext.lower()
    if ext and not ext.startswith("."):
        ext = f".{ext}"
    # Strip any illegal chars from extension just in case
    ext = _ILLEGAL_CHARS_RE.sub("", ext).rstrip(" .")

    parts: list[str] = []
    if date_prefix and re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_prefix):
        parts.append(date_prefix)
    if category:
        cat_clean = _SAFE_CATEGORY_RE.sub("-", category.strip()).strip("-_")[:24]
        if cat_clean:
            parts.append(cat_clean)

    # Calculate remaining length budget so len(parent_dir) + 1 + len(filename) <= max_full_path
    prefix = "_".join(parts) + ("_" if parts else "")
    dir_overhead = len(str(parent_dir)) + 1  # +1 for path separator
    available_for_stem = max(12, max_full_path - dir_overhead - len(prefix) - len(ext))
    stem_budget = min(72, available_for_stem)

    clean_stem = sanitize_stem(suggested_stem, max_len=stem_budget)
    candidate_stem = f"{prefix}{clean_stem}" if prefix else clean_stem

    # Final reserved-name guard on complete stem
    if candidate_stem.split(".", 1)[0].lower() in RESERVED_DEVICE_STEMS:
        candidate_stem = f"_{candidate_stem}"

    return f"{candidate_stem}{ext}"


def resolve_ntfs_collision(target_path: Path, existing_lower_names: set[str] | None = None) -> Path:
    """Return a non-colliding path using case-insensitive NTFS name comparison."""
    parent = target_path.parent
    stem = target_path.stem
    ext = target_path.suffix

    if existing_lower_names is None:
        if parent.exists():
            existing_lower_names = {p.name.lower() for p in parent.iterdir()}
        else:
            existing_lower_names = set()

    if target_path.name.lower() not in existing_lower_names:
        return target_path

    counter = 2
    while True:
        candidate_name = f"{stem}_{counter}{ext}"
        if candidate_name.lower() not in existing_lower_names:
            return parent / candidate_name
        counter += 1


def validate_ai_rename_payload(payload: dict[str, Any], original_ext: str) -> dict[str, Any]:
    """Strictly validate untrusted LLM JSON output (OWASP LLM01:2026 defense).

    Discards any unexpected fields (such as 'delete', 'command', 'path', or 'extension')
    and strips any attempted executable extension spoofing from suggested_stem.
    """
    if not isinstance(payload, dict):
        raise ValueError("AI response must be a JSON object")

    raw_stem = str(payload.get("suggested_stem", "")).strip()
    # Strip if LLM accidentally appended an extension (especially executable extensions)
    if "." in raw_stem:
        possible_ext = "." + raw_stem.rsplit(".", 1)[-1].lower()
        if possible_ext in BLOCKED_TARGET_EXTENSIONS or possible_ext == original_ext.lower():
            raw_stem = raw_stem.rsplit(".", 1)[0]

    clean_stem = sanitize_stem(raw_stem, max_len=72)
    raw_category = str(payload.get("category", "General")).strip()
    clean_category = _SAFE_CATEGORY_RE.sub("-", raw_category).strip("-_")[:24] or "General"

    summary = str(payload.get("plain_summary", "")).strip()
    summary = re.sub(r"[\x00-\x1f]+", " ", summary)[:280]
    if not summary:
        summary = "No plain-English summary returned."

    raw_facts = payload.get("key_facts", [])
    key_facts: list[str] = []
    if isinstance(raw_facts, list):
        for item in raw_facts[:5]:
            text = re.sub(r"[\x00-\x1f]+", " ", str(item)).strip()[:64]
            if text:
                key_facts.append(text)

    compare_note = re.sub(r"[\x00-\x1f]+", " ", str(payload.get("compare_note", ""))).strip()[:280]

    return {
        "suggested_stem": clean_stem,
        "category": clean_category,
        "plain_summary": summary,
        "key_facts": key_facts,
        "compare_note": compare_note,
    }
