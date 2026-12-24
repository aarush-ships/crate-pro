"""Safe file execution engine: atomic same/cross-drive moves, Recycle Bin deletion, TOCTOU guards, and 1-click Undo."""

from __future__ import annotations

import os
import shutil
import time
import uuid
from pathlib import Path
from typing import Any

from crate_pro.config import AppConfig
from crate_pro.db import CrateDB
from crate_pro.sanitizer import (
    PathSecurityError,
    ensure_within_root,
    resolve_ntfs_collision,
    sanitize_stem,
)
from crate_pro.scanner import compute_sha256

try:
    from send2trash import send2trash as _send2trash

    HAS_SEND2TRASH = True
except ImportError:  # pragma: no cover
    HAS_SEND2TRASH = False


class ExecutionSafetyError(RuntimeError):
    """Raised when a pre-action TOCTOU, survivor, or volume safety check fails."""


def _is_unc_or_network_path(path: Path) -> bool:
    s = str(path)
    return s.startswith("\\\\") or s.startswith("//")


def _retry_on_win_lock(fn, attempts: int = 3, delay: float = 0.25):
    """Bounded retry for transient Windows sharing locks (WinError 32)."""
    for idx in range(attempts):
        try:
            return fn()
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            if winerr == 32 and idx + 1 < attempts:
                time.sleep(delay * (idx + 1))
                continue
            raise


def atomic_move_file(src: Path, dst: Path) -> None:
    """Move a file safely across same-volume or cross-volume (C: <-> D:) drives."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_stat = src.stat()
    dst_parent_stat = dst.parent.stat()

    if src_stat.st_dev == dst_parent_stat.st_dev:
        _retry_on_win_lock(lambda: os.replace(src, dst))
        return

    # Cross-volume: copy to .crate_tmp -> fsync -> SHA-256 verify -> atomic rename -> unlink src
    src_hash = compute_sha256(src)
    tmp_dst = dst.with_name(f".{dst.name}.crate_tmp_{uuid.uuid4().hex[:8]}")
    try:
        shutil.copy2(src, tmp_dst)
        with tmp_dst.open("rb") as fh:
            os.fsync(fh.fileno())
        if compute_sha256(tmp_dst) != src_hash:
            raise ExecutionSafetyError("Cross-drive copy checksum mismatch; source preserved")
        os.replace(tmp_dst, dst)
        _retry_on_win_lock(lambda: src.unlink())
    except Exception:
        if tmp_dst.exists():
            try:
                tmp_dst.unlink()
            except OSError:
                pass
        raise


def execute_rename_or_move(
    src_path: Path,
    new_filename: str,
    allowed_root: Path,
    db: CrateDB,
    target_subfolder: str = "",
    expected_size: int | None = None,
    expected_mtime: float | None = None,
    batch_id: str | None = None,
) -> dict[str, Any]:
    """Rename or sort a file inside allowed_root with TOCTOU verification and Undo journaling."""
    src_resolved = ensure_within_root(src_path, allowed_root)
    if not src_resolved.exists() or not src_resolved.is_file():
        raise ExecutionSafetyError(f"Source file no longer exists: {src_resolved}")
    if src_resolved.is_symlink():
        raise ExecutionSafetyError("Refusing to rename/move a symlink")

    st = src_resolved.stat()
    if expected_size is not None and st.st_size != expected_size:
        raise ExecutionSafetyError("TOCTOU abort: file size changed since scan")
    if expected_mtime is not None and abs(st.st_mtime - expected_mtime) > 1.0:
        raise ExecutionSafetyError("TOCTOU abort: file modified since scan")

    dest_dir = src_resolved.parent
    if target_subfolder:
        safe_folder = sanitize_stem(target_subfolder, max_len=40)
        dest_dir = ensure_within_root(allowed_root / safe_folder, allowed_root)

    # Preserve original extension strictly
    proposed = Path(new_filename)
    safe_stem = sanitize_stem(proposed.stem, max_len=120)
    final_name = f"{safe_stem}{src_resolved.suffix.lower()}"
    raw_dst = ensure_within_root(dest_dir / final_name, allowed_root)

    if raw_dst == src_resolved:
        return {"status": "unchanged", "src": str(src_resolved), "dst": str(raw_dst)}

    dst_resolved = resolve_ntfs_collision(raw_dst)
    sha = compute_sha256(src_resolved) if st.st_size > 0 else ""
    atomic_move_file(src_resolved, dst_resolved)

    tx_id = db.record_tx(
        batch_id=batch_id or uuid.uuid4().hex[:12],
        action="rename_move",
        src_path=str(src_resolved),
        dst_path=str(dst_resolved),
        sha256=sha,
        size_bytes=st.st_size,
        status="completed",
        note=f"{src_resolved.name} -> {dst_resolved.name}",
    )
    return {"status": "completed", "tx_id": tx_id, "src": str(src_resolved), "dst": str(dst_resolved)}


def execute_safe_trash(
    target_path: Path,
    allowed_root: Path,
    cfg: AppConfig,
    db: CrateDB,
    survivor_path: Path | None = None,
    expected_size: int | None = None,
    expected_mtime: float | None = None,
    batch_id: str | None = None,
) -> dict[str, Any]:
    """Safely move a file to Windows Recycle Bin (or reversible Quarantine), never silently wiping."""
    target_resolved = ensure_within_root(target_path, allowed_root)
    if not target_resolved.exists() or not target_resolved.is_file():
        raise ExecutionSafetyError(f"File no longer exists: {target_resolved}")
    if target_resolved.is_symlink():
        raise ExecutionSafetyError("Refusing to trash a symlink")

    # Lesson from Czkawka #1656: verify canonical survivor exists & is readable before deleting dupe
    if survivor_path is not None:
        surv_resolved = ensure_within_root(survivor_path, allowed_root)
        if surv_resolved == target_resolved:
            raise ExecutionSafetyError("Refusing to delete the canonical survivor copy")
        if not surv_resolved.exists() or not surv_resolved.is_file() or surv_resolved.stat().st_size == 0:
            raise ExecutionSafetyError("Survivor verification failed; duplicate deletion aborted")

    st = target_resolved.stat()
    if expected_size is not None and st.st_size != expected_size:
        raise ExecutionSafetyError("TOCTOU abort: file size changed since scan")
    if expected_mtime is not None and abs(st.st_mtime - expected_mtime) > 1.0:
        raise ExecutionSafetyError("TOCTOU abort: file modified since scan")

    sha = compute_sha256(target_resolved) if st.st_size > 0 else ""

    # Never silently permanently delete on UNC/network volumes (Czkawka #1897 lesson)
    use_quarantine = _is_unc_or_network_path(target_resolved) or not HAS_SEND2TRASH
    q_dst: Path | None = None

    if not use_quarantine:
        try:
            _retry_on_win_lock(lambda: _send2trash(str(target_resolved)))
            action = "recycle_bin"
            note = f"Moved {target_resolved.name} to OS Recycle Bin"
        except Exception:
            use_quarantine = True

    if use_quarantine:
        cfg.quarantine_dir.mkdir(parents=True, exist_ok=True)
        q_name = f"{uuid.uuid4().hex[:8]}_{target_resolved.name}"
        q_dst = cfg.quarantine_dir / q_name
        atomic_move_file(target_resolved, q_dst)
        action = "quarantine"
        note = f"Moved {target_resolved.name} to reversible Quarantine (1-click Undo)"

    tx_id = db.record_tx(
        batch_id=batch_id or uuid.uuid4().hex[:12],
        action=action,
        src_path=str(target_resolved),
        dst_path=str(q_dst) if q_dst else None,
        sha256=sha,
        size_bytes=st.st_size,
        status="completed",
        note=note,
    )
    return {
        "status": "completed",
        "tx_id": tx_id,
        "action": action,
        "src": str(target_resolved),
        "quarantine_path": str(q_dst) if q_dst else None,
    }


def undo_transaction(tx_id: int, allowed_root: Path, db: CrateDB) -> dict[str, Any]:
    """Reverse a rename/move or Quarantine deletion transaction by ID."""
    tx = db.get_tx(tx_id)
    if not tx:
        raise ExecutionSafetyError(f"Transaction #{tx_id} not found")
    if tx["undone"]:
        return {"status": "already_undone", "tx_id": tx_id}

    action = tx["action"]
    src = Path(tx["src_path"])
    dst = Path(tx["dst_path"]) if tx.get("dst_path") else None

    if action == "recycle_bin":
        raise ExecutionSafetyError(
            "OS Recycle Bin items must be restored from Windows Recycle Bin directly."
        )

    if not dst or not dst.exists():
        raise ExecutionSafetyError(f"Cannot undo #{tx_id}: target file is missing ({dst})")

    # Verify original destination is inside allowed_root
    ensure_within_root(src, allowed_root)
    restore_target = resolve_ntfs_collision(src)
    atomic_move_file(dst, restore_target)
    db.mark_tx_undone(tx_id, note=f"Restored to {restore_target.name}")
    return {"status": "undone", "tx_id": tx_id, "restored_path": str(restore_target)}
