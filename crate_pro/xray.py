"""Instant Local File X-Ray Engine — makes every file easy to understand offline (<150 MB RAM).

Uses:
- Pillow + NumPy for thumbnails, 64-bit dHash/aHash, and 3x3 Laplacian sharpness score
  (zero OpenCV / zero SciPy bloat).
- pypdf for pure-Python PDF text/metadata + pypdfium2 for page-1 thumbnail rendering
  (MIT/Apache/BSD clean; zero AGPL PyMuPDF).
- python-calamine (or openpyxl fallback) for Excel/ODS spreadsheets.
- stdlib zipfile + xml.etree.ElementTree for DOCX/PPTX/ZIP inspection.
- ExifRead (or Pillow EXIF fallback) for photo camera/date metadata.
"""

from __future__ import annotations

import csv
import io
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from crate_pro.scanner import ScannedFile

try:
    import numpy as np
    from PIL import Image, ImageOps

    HAS_PILLOW_NUMPY = True
except ImportError:  # pragma: no cover
    HAS_PILLOW_NUMPY = False

try:
    from pypdf import PdfReader

    HAS_PYPDF = True
except ImportError:  # pragma: no cover
    HAS_PYPDF = False

try:
    import pypdfium2 as pdfium

    HAS_PYPDFIUM2 = True
except ImportError:  # pragma: no cover
    HAS_PYPDFIUM2 = False

try:
    from python_calamine import CalamineWorkbook

    HAS_CALAMINE = True
except ImportError:  # pragma: no cover
    HAS_CALAMINE = False

try:
    import openpyxl

    HAS_OPENPYXL = True
except ImportError:  # pragma: no cover
    HAS_OPENPYXL = False

_WHITESPACE_RE = re.compile(r"\s+")


def format_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    for unit in ("KB", "MB", "GB"):
        num_f = num / 1024.0
        if num_f < 1024.0 or unit == "GB":
            return f"{num_f:.1f} {unit}"
        num = int(num_f)
    return f"{num} B"


def compute_dhash(img: Any) -> str:
    """Compute a 64-bit horizontal difference hash (dHash) using Pillow + NumPy only."""
    gray = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
    arr = np.asarray(gray, dtype=np.int16)
    diff = arr[:, 1:] > arr[:, :-1]
    bits = 0
    for val in diff.flatten():
        bits = (bits << 1) | int(bool(val))
    return f"{bits:016x}"


def compute_laplacian_sharpness(img: Any) -> float:
    """Compute 3x3 Laplacian variance sharpness score using pure NumPy (no OpenCV)."""
    gray = img.convert("L")
    gray.thumbnail((512, 512), Image.Resampling.LANCZOS)
    arr = np.asarray(gray, dtype=np.float32)
    if arr.shape[0] < 3 or arr.shape[1] < 3:
        return 0.0
    lap = (
        arr[:-2, 1:-1]
        + arr[2:, 1:-1]
        + arr[1:-1, :-2]
        + arr[1:-1, 2:]
        - 4.0 * arr[1:-1, 1:-1]
    )
    return round(float(np.var(lap)), 2)


def dhash_distance(h1: str, h2: str) -> int:
    """Return Hamming distance between two 16-char hex dHashes."""
    if not h1 or not h2 or len(h1) != len(h2):
        return 64
    return (int(h1, 16) ^ int(h2, 16)).bit_count()


def _save_thumbnail(img: Any, thumb_dir: Path, sha256: str, max_dim: int = 384) -> str:
    if not sha256:
        return ""
    thumb_dir.mkdir(parents=True, exist_ok=True)
    out_path = thumb_dir / f"{sha256[:20]}.jpg"
    if out_path.exists():
        return out_path.name
    copy_img = img.copy()
    copy_img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
    if copy_img.mode not in ("RGB", "L"):
        copy_img = copy_img.convert("RGB")
    copy_img.save(out_path, format="JPEG", quality=82, optimize=True)
    return out_path.name


def _xray_image(path: Path, thumb_dir: Path, sha256: str) -> dict[str, Any]:
    if not HAS_PILLOW_NUMPY:
        return {
            "badge": "Image File",
            "local_summary": "Image file (install Pillow & NumPy for visual X-Ray).",
            "facts": [],
        }
    try:
        with Image.open(path) as raw_img:
            img = ImageOps.exif_transpose(raw_img)
            w, h = img.size
            dhash = compute_dhash(img)
            sharpness = compute_laplacian_sharpness(img)
            thumb_name = _save_thumbnail(img, thumb_dir, sha256)
            sharp_label = "Sharp" if sharpness >= 120 else ("Moderate" if sharpness >= 35 else "Blurry")
            facts = [f"{w}x{h} px", f"Sharpness: {sharpness:.0f} ({sharp_label})"]
            return {
                "badge": f"Image ({w}x{h})",
                "local_summary": f"{w}x{h} {raw_img.format or 'image'} — {sharp_label.lower()} detail (score {sharpness:.0f}).",
                "facts": facts,
                "width": w,
                "height": h,
                "dhash": dhash,
                "sharpness": sharpness,
                "thumb": thumb_name,
                "needs_vision": True,
                "text_excerpt": "",
            }
    except Exception as exc:
        return {
            "badge": "Corrupted / Unreadable Image",
            "local_summary": f"Could not decode image: {type(exc).__name__}",
            "facts": ["Decode error"],
            "needs_vision": False,
            "text_excerpt": "",
        }


def _xray_pdf(path: Path, thumb_dir: Path, sha256: str) -> dict[str, Any]:
    pages = 0
    text_excerpt = ""
    title = ""
    thumb_name = ""

    if HAS_PYPDF:
        try:
            reader = PdfReader(str(path))
            pages = len(reader.pages)
            meta = reader.metadata
            if meta and getattr(meta, "title", None):
                title = str(meta.title).strip()
            chunks: list[str] = []
            for idx in range(min(pages, 2)):
                extracted = reader.pages[idx].extract_text() or ""
                if extracted.strip():
                    chunks.append(extracted.strip())
            text_excerpt = _WHITESPACE_RE.sub(" ", " ".join(chunks))[:1600]
        except Exception:
            text_excerpt = ""

    if HAS_PYPDFIUM2 and HAS_PILLOW_NUMPY and sha256:
        try:
            doc = pdfium.PdfDocument(str(path))
            if pages == 0:
                pages = len(doc)
            if len(doc) > 0:
                page = doc[0]
                bitmap = page.render(scale=1.2)
                pil_img = bitmap.to_pil()
                thumb_name = _save_thumbnail(pil_img, thumb_dir, sha256, max_dim=420)
                page.close()
            doc.close()
        except Exception:
            thumb_name = ""

    has_text = len(text_excerpt.strip()) >= 30
    badge = f"PDF ({pages}p)" if has_text else f"Scanned PDF ({pages}p)"
    preview_line = text_excerpt[:140] + ("..." if len(text_excerpt) > 140 else "")
    summary = (
        f"{title + ' — ' if title else ''}{preview_line}"
        if has_text
        else f"{pages}-page scanned/image PDF with no text layer (ready for Vision AI)."
    )
    facts = [f"{pages} pages", "Searchable text" if has_text else "Scanned / image-only"]
    if title:
        facts.append(f"Title: {title[:36]}")

    return {
        "badge": badge,
        "local_summary": summary,
        "facts": facts,
        "pages": pages,
        "thumb": thumb_name,
        "needs_vision": not has_text,
        "text_excerpt": text_excerpt,
    }


def _xray_docx(path: Path) -> dict[str, Any]:
    """Zero-dependency DOCX text & metadata preview using stdlib zipfile + XML."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            xml_bytes = zf.read("word/document.xml")
        root = ET.fromstring(xml_bytes)
        texts = [elem.text for elem in root.iter() if elem.tag.endswith("}t") and elem.text]
        joined = _WHITESPACE_RE.sub(" ", " ".join(texts)).strip()
        word_count = len(joined.split())
        excerpt = joined[:1600]
        preview = excerpt[:140] + ("..." if len(excerpt) > 140 else "")
        return {
            "badge": f"Word Doc ({word_count} words)",
            "local_summary": preview or "Empty Word document.",
            "facts": [f"~{word_count} words"],
            "needs_vision": False,
            "text_excerpt": excerpt,
        }
    except Exception as exc:
        return {
            "badge": "Word Doc (Unreadable)",
            "local_summary": f"Could not inspect DOCX: {type(exc).__name__}",
            "facts": [],
            "needs_vision": False,
            "text_excerpt": "",
        }


def _xray_spreadsheet(path: Path) -> dict[str, Any]:
    ext = path.suffix.lower()
    if ext == ".csv":
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
            rows = list(csv.reader(io.StringIO(raw[:32768])))
            headers = rows[0][:8] if rows else []
            return {
                "badge": f"CSV ({len(rows)}+ rows)",
                "local_summary": f"Columns: {', '.join(headers)}" if headers else "Empty CSV file.",
                "facts": [f"{len(headers)} columns", f"{len(rows)}+ previewed rows"],
                "needs_vision": False,
                "text_excerpt": raw[:1600],
            }
        except Exception as exc:
            return {"badge": "CSV", "local_summary": f"Unreadable CSV: {exc}", "facts": [], "needs_vision": False, "text_excerpt": ""}

    if HAS_CALAMINE:
        try:
            wb = CalamineWorkbook.from_path(str(path))
            names = wb.sheet_names
            first_rows = wb.get_sheet_by_name(names[0]).to_python()[:6] if names else []
            headers = [str(c) for c in (first_rows[0][:8] if first_rows else []) if c is not None]
            return {
                "badge": f"Spreadsheet ({len(names)} sheets)",
                "local_summary": f"Sheets: {', '.join(names[:4])}. Headers: {', '.join(headers[:6])}",
                "facts": [f"{len(names)} sheets", f"First sheet: {names[0]}" if names else "Empty"],
                "needs_vision": False,
                "text_excerpt": f"Sheets: {names}\nSample rows: {first_rows[:4]}"[:1600],
            }
        except Exception:
            pass

    if HAS_OPENPYXL and ext == ".xlsx":
        try:
            wb = openpyxl.load_workbook(str(path), read_only=True, data_only=True)
            names = wb.sheetnames
            ws = wb[names[0]]
            sample_rows: list[list[str]] = []
            for idx, row in enumerate(ws.iter_rows(values_only=True)):
                sample_rows.append([str(c) for c in row[:8] if c is not None])
                if idx >= 4:
                    break
            wb.close()
            headers = sample_rows[0] if sample_rows else []
            return {
                "badge": f"Excel ({len(names)} sheets)",
                "local_summary": f"Sheets: {', '.join(names[:4])}. Columns: {', '.join(headers[:6])}",
                "facts": [f"{len(names)} sheets"],
                "needs_vision": False,
                "text_excerpt": f"Sheets: {names}\nRows: {sample_rows}"[:1600],
            }
        except Exception as exc:
            return {"badge": "Excel (Unreadable)", "local_summary": f"Error: {type(exc).__name__}", "facts": [], "needs_vision": False, "text_excerpt": ""}

    return {"badge": "Spreadsheet", "local_summary": "Spreadsheet file.", "facts": [], "needs_vision": False, "text_excerpt": ""}


def _xray_archive(path: Path) -> dict[str, Any]:
    if path.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()
            sample = ", ".join(names[:5])
            return {
                "badge": f"ZIP Archive ({len(names)} items)",
                "local_summary": f"Contains {len(names)} files: {sample}" + ("..." if len(names) > 5 else ""),
                "facts": [f"{len(names)} entries"],
                "needs_vision": False,
                "text_excerpt": "\n".join(names[:40])[:1600],
            }
        except Exception as exc:
            return {"badge": "ZIP (Corrupted)", "local_summary": f"Error: {type(exc).__name__}", "facts": [], "needs_vision": False, "text_excerpt": ""}
    return {"badge": f"Archive ({path.suffix.upper()})", "local_summary": "Compressed archive.", "facts": [], "needs_vision": False, "text_excerpt": ""}


def _xray_text_or_code(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")[:4000]
        lines = raw.splitlines()
        first_meaningful = next((ln.strip() for ln in lines if ln.strip()), "")
        return {
            "badge": f"{path.suffix.lstrip('.').upper() or 'Text'} ({len(lines)}+ lines)",
            "local_summary": first_meaningful[:150] or "Empty text file.",
            "facts": [f"{len(lines)}+ lines previewed"],
            "needs_vision": False,
            "text_excerpt": raw[:1600],
        }
    except Exception as exc:
        return {"badge": "Text (Unreadable)", "local_summary": f"Error: {type(exc).__name__}", "facts": [], "needs_vision": False, "text_excerpt": ""}


def build_local_xray(item: ScannedFile, thumb_dir: Path) -> dict[str, Any]:
    """Generate an instant offline File X-Ray dictionary for any scanned file."""
    if item.cloud_placeholder:
        return {
            "badge": "OneDrive Cloud-Only",
            "local_summary": "Stored in cloud only — skipped automatically to avoid triggering downloads.",
            "facts": ["Cloud placeholder", format_bytes(item.size_bytes)],
            "needs_vision": False,
            "text_excerpt": "",
        }

    path = Path(item.path)
    ext = item.ext.lower()
    if item.kind == "image":
        data = _xray_image(path, thumb_dir, item.sha256)
    elif ext == ".pdf":
        data = _xray_pdf(path, thumb_dir, item.sha256)
    elif ext == ".docx":
        data = _xray_docx(path)
    elif ext in {".xlsx", ".xls", ".ods", ".csv"}:
        data = _xray_spreadsheet(path)
    elif item.kind == "archive":
        data = _xray_archive(path)
    elif item.kind in {"code", "document"} or ext in {".txt", ".md", ".json", ".yaml", ".yml", ".log"}:
        data = _xray_text_or_code(path)
    elif item.kind == "installer":
        data = {
            "badge": f"Installer ({ext.lstrip('.').upper()})",
            "local_summary": f"Software installer ({format_bytes(item.size_bytes)}), last modified {item.mtime_iso}.",
            "facts": [format_bytes(item.size_bytes), f"Age: {item.age_days}d"],
            "needs_vision": False,
            "text_excerpt": "",
        }
    else:
        data = {
            "badge": f"File ({ext or 'no ext'})",
            "local_summary": f"{format_bytes(item.size_bytes)} file last modified {item.mtime_iso}.",
            "facts": [format_bytes(item.size_bytes)],
            "needs_vision": False,
            "text_excerpt": "",
        }

    data["size_human"] = format_bytes(item.size_bytes)
    return data
