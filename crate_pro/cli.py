"""CLI entrypoint for Crate Pro."""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path

from crate_pro import __version__
from crate_pro.comparator import find_comparison_groups
from crate_pro.config import AppConfig
from crate_pro.scanner import scan_directory
from crate_pro.server import WorkbenchState, create_server
from crate_pro.xray import build_local_xray


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="crate-pro",
        description="Crate Pro — Hybrid PC File X-Ray, Visual Comparator & BYOK Smart Renamer",
    )
    parser.add_argument("--version", action="version", version=f"Crate Pro {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", help="Launch the local 127.0.0.1 workbench UI")
    p_serve.add_argument("--path", type=str, default="", help="Optional folder to scan on startup")
    p_serve.add_argument("--port", type=int, default=8765, help="Local loopback port (default: 8765)")
    p_serve.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")

    p_scan = sub.add_parser("scan", help="Run an offline X-Ray & duplicate scan and print JSON")
    p_scan.add_argument("path", type=str, help="Folder to scan")
    p_scan.add_argument("--no-recursive", action="store_true", help="Scan top-level directory only")

    args = parser.parse_args(argv)
    cfg = AppConfig()
    cfg.ensure_dirs()

    if args.command == "scan":
        target = Path(args.path)
        res = scan_directory(target, cfg, recursive=not args.no_recursive)
        for item in res["files"]:
            item.xray = build_local_xray(item, cfg.thumb_dir)
        comps = find_comparison_groups(res["files"], cfg.near_dupe_hamming_threshold)
        out = {
            "root": res["root"],
            "scanned_count": res["scanned_count"],
            "skipped_count": res["skipped_count"],
            "comparison_groups": comps["total_groups"],
            "files": [f.to_dict() for f in res["files"]],
        }
        print(json.dumps(out, indent=2))
        return 0

    # Default action: launch workbench
    port = getattr(args, "port", 8765)
    start_path = Path(args.path) if getattr(args, "path", "") else None
    state = WorkbenchState(cfg, initial_root=start_path)
    if start_path and start_path.exists():
        state.run_scan(start_path)

    httpd = create_server(state, port=port)
    url = f"http://127.0.0.1:{httpd.server_port}/"
    print(f"Crate Pro {__version__} running at {url} (Press Ctrl+C to stop)")
    if not getattr(args, "no_browser", False):
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Crate Pro...")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
