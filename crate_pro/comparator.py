"""Visual & document comparator: exact duplicates, near-duplicate image clusters, version pairs, and side-by-side diffs."""

from __future__ import annotations

import difflib
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from crate_pro.scanner import ScannedFile
from crate_pro.xray import dhash_distance, format_bytes

_VERSION_SUFFIX_RE = re.compile(
    r"(?:\s*\(\d+\)|\s*[-_ ]?(?:v\d+|final|copy|draft|old|new|backup|edited|rev\d*))$",
    re.IGNORECASE,
)


def normalize_version_stem(stem: str) -> str:
    """Strip common duplicate/version suffixes to detect related document drafts."""
    cur = stem.strip().lower()
    for _ in range(3):
        nxt = _VERSION_SUFFIX_RE.sub("", cur).strip(" _-")
        if nxt == cur:
            break
        cur = nxt
    return cur


def find_comparison_groups(
    files: list[ScannedFile],
    hamming_threshold: int = 8,
) -> dict[str, Any]:
    """Group files into exact duplicates, near-duplicate images, and version pairs."""
    exact_groups: list[dict[str, Any]] = []
    near_dupe_groups: list[dict[str, Any]] = []
    version_groups: list[dict[str, Any]] = []

    # 1. Exact SHA-256 duplicates (never auto-group 0-byte or cloud placeholders)
    by_hash: dict[str, list[ScannedFile]] = defaultdict(list)
    for f in files:
        if f.sha256 and f.size_bytes > 0 and not f.cloud_placeholder:
            by_hash[f.sha256].append(f)

    exact_paths: set[str] = set()
    for sha, group in by_hash.items():
        if len(group) < 2:
            continue
        # Recommend keeping the cleanest/shortest path (newest mtime tie-breaker)
        ordered = sorted(group, key=lambda x: (len(x.name), -x.mtime_epoch))
        keep = ordered[0]
        reclaim = sum(x.size_bytes for x in ordered[1:])
        for item in ordered[1:]:
            exact_paths.add(item.path)
            if "Exact byte-for-byte duplicate" not in item.unused_reasons:
                item.unused_reasons.append(f"Exact duplicate of {keep.name}")
                item.unused_score = min(100, item.unused_score + 60)
        exact_groups.append(
            {
                "id": f"exact-{sha[:10]}",
                "type": "exact_duplicate",
                "reason": f"{len(ordered)} identical copies (SHA-256 match)",
                "recommended_keep": keep.path,
                "reclaim_bytes": reclaim,
                "reclaim_human": format_bytes(reclaim),
                "files": [x.to_dict() for x in ordered],
            }
        )

    # 2. Near-duplicate images (dHash Hamming distance <= threshold)
    images = [
        f for f in files
        if f.kind == "image" and f.xray.get("dhash") and f.path not in exact_paths
    ]
    visited: set[str] = set()
    for i, base in enumerate(images):
        if base.path in visited:
            continue
        cluster = [base]
        for other in images[i + 1 :]:
            if other.path in visited:
                continue
            dist = dhash_distance(base.xray["dhash"], other.xray["dhash"])
            if dist <= hamming_threshold:
                cluster.append(other)
        if len(cluster) >= 2:
            for c in cluster:
                visited.add(c.path)
            # Winner = highest (sharpness * pixel_area)
            ordered = sorted(
                cluster,
                key=lambda x: (
                    float(x.xray.get("sharpness", 0.0)),
                    int(x.xray.get("width", 0)) * int(x.xray.get("height", 0)),
                    x.size_bytes,
                ),
                reverse=True,
            )
            keep = ordered[0]
            reclaim = sum(x.size_bytes for x in ordered[1:])
            for loser in ordered[1:]:
                loser.unused_reasons.append(
                    f"Visually similar to {keep.name} (lower sharpness/resolution)"
                )
                loser.unused_score = min(100, loser.unused_score + 40)
            near_dupe_groups.append(
                {
                    "id": f"visual-{keep.sha256[:10] or i}",
                    "type": "near_duplicate_image",
                    "reason": f"Visually similar images — {keep.name} is sharpest",
                    "recommended_keep": keep.path,
                    "reclaim_bytes": reclaim,
                    "reclaim_human": format_bytes(reclaim),
                    "files": [x.to_dict() for x in ordered],
                }
            )

    # 3. Document / PDF / code version pairs (same normalized stem + extension, different content)
    by_norm: dict[tuple[str, str], list[ScannedFile]] = defaultdict(list)
    for f in files:
        if f.path in exact_paths or f.kind == "image":
            continue
        norm = normalize_version_stem(f.stem)
        if len(norm) >= 3:
            by_norm[(norm, f.ext)].append(f)

    for (norm, ext), group in by_norm.items():
        if len(group) < 2:
            continue
        # Only flag if at least 2 distinct hashes exist
        distinct_hashes = {x.sha256 for x in group if x.sha256}
        if len(distinct_hashes) < 2:
            continue
        ordered = sorted(group, key=lambda x: (x.mtime_epoch, x.size_bytes), reverse=True)
        keep = ordered[0]
        version_groups.append(
            {
                "id": f"ver-{norm[:16]}-{ext.lstrip('.')}",
                "type": "version_pair",
                "reason": f"Multiple versions of '{norm}{ext}' — {keep.name} is newest",
                "recommended_keep": keep.path,
                "reclaim_bytes": sum(x.size_bytes for x in ordered[1:]),
                "reclaim_human": format_bytes(sum(x.size_bytes for x in ordered[1:])),
                "files": [x.to_dict() for x in ordered],
            }
        )

    return {
        "exact_duplicates": exact_groups,
        "near_duplicates": near_dupe_groups,
        "version_pairs": version_groups,
        "total_groups": len(exact_groups) + len(near_dupe_groups) + len(version_groups),
    }


def compare_two_files(file_a: ScannedFile, file_b: ScannedFile) -> dict[str, Any]:
    """Produce a side-by-side local comparison verdict between two files."""
    same_hash = bool(file_a.sha256 and file_a.sha256 == file_b.sha256)
    visual_distance: int | None = None
    if file_a.xray.get("dhash") and file_b.xray.get("dhash"):
        visual_distance = dhash_distance(file_a.xray["dhash"], file_b.xray["dhash"])

    diff_lines: list[str] = []
    text_a = file_a.xray.get("text_excerpt", "")
    text_b = file_b.xray.get("text_excerpt", "")
    if text_a or text_b:
        diff_iter = difflib.unified_diff(
            text_a.splitlines(),
            text_b.splitlines(),
            fromfile=file_a.name,
            tofile=file_b.name,
            n=2,
            lineterm="",
        )
        diff_lines = list(diff_iter)[:120]

    # Determine clear recommendation
    if same_hash:
        keep = file_a if len(file_a.name) <= len(file_b.name) else file_b
        verdict = f"Byte-for-byte identical. Keep {keep.name} and recycle the duplicate."
    elif file_a.kind == "image" and file_b.kind == "image":
        sa = float(file_a.xray.get("sharpness", 0.0))
        sb = float(file_b.xray.get("sharpness", 0.0))
        keep = file_a if sa >= sb else file_b
        verdict = (
            f"Visual distance {visual_distance}/64. {keep.name} is sharper "
            f"(score {max(sa, sb):.0f} vs {min(sa, sb):.0f})."
        )
    else:
        keep = file_a if file_a.mtime_epoch >= file_b.mtime_epoch else file_b
        verdict = f"{keep.name} is newer ({keep.mtime_iso}) and {format_bytes(keep.size_bytes)}."

    return {
        "file_a": file_a.to_dict(),
        "file_b": file_b.to_dict(),
        "identical_bytes": same_hash,
        "visual_distance": visual_distance,
        "recommended_keep": keep.path,
        "verdict": verdict,
        "text_diff": diff_lines,
    }
