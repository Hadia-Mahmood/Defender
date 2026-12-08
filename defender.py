#!/usr/bin/env python3
"""
Defender - lightweight host-based file integrity monitor.

Detects added / modified / deleted files by comparing SHA-256 hashes
against a stored baseline. Supports one-shot scans and a watch loop.

Usage:
    python defender.py baseline ./target
    python defender.py scan     ./target
    python defender.py watch    ./target -i 3

Educational use only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime
from pathlib import Path

BASELINE_NAME = ".defender_baseline.json"
LOG_NAME = "defender.log"
SKIP = {BASELINE_NAME, LOG_NAME}


# ---------------------------------------------------------------- helpers
class C:
    """ANSI colors, disabled when output is not a terminal."""
    _on = sys.stdout.isatty()
    RED = "\033[31m" if _on else ""
    GRN = "\033[32m" if _on else ""
    YEL = "\033[33m" if _on else ""
    CYN = "\033[36m" if _on else ""
    RST = "\033[0m" if _on else ""


def ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(root: Path, msg: str) -> None:
    with (root / LOG_NAME).open("a", encoding="utf-8") as f:
        f.write(f"[{ts()}] {msg}\n")


def sha256_file(path: Path, chunk: int = 65536) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def iter_files(root: Path):
    for p in root.rglob("*"):
        try:
            if p.is_file() and not p.is_symlink() and p.name not in SKIP:
                yield p
        except OSError:
            continue


def snapshot(root: Path) -> dict:
    """Map relative path -> {sha256, size, mode}."""
    snap = {}
    for p in iter_files(root):
        try:
            st = p.stat()
            snap[str(p.relative_to(root))] = {
                "sha256": sha256_file(p),
                "size": st.st_size,
                "mode": oct(st.st_mode)[-3:],
            }
        except OSError:          # permission denied, file vanished, etc.
            continue
    return snap


def load_baseline(root: Path) -> dict:
    path = root / BASELINE_NAME
    if not path.exists():
        sys.exit(f"error: no baseline in {root}\n"
                 f"       run: defender baseline {root}")
    return json.loads(path.read_text(encoding="utf-8"))


def compare(root: Path, base: dict):
    old = base["files"]
    cur = snapshot(root)
    added = sorted(cur.keys() - old.keys())
    removed = sorted(old.keys() - cur.keys())
    modified = sorted(k for k in cur.keys() & old.keys()
                      if cur[k]["sha256"] != old[k]["sha256"])
    return added, removed, modified, cur


def report(root: Path, added, removed, modified) -> int:
    total = len(added) + len(removed) + len(modified)
    if total == 0:
        print(f"{C.GRN}[OK]{C.RST} no changes since baseline")
        return 0

    for f in added:
        print(f"{C.YEL}[!]{C.RST} ADDED    {f}")
        log(root, f"ADDED    {f}")
    for f in modified:
        print(f"{C.RED}[!]{C.RST} MODIFIED {f}")
        log(root, f"MODIFIED {f}")
    for f in removed:
        print(f"{C.CYN}[!]{C.RST} DELETED  {f}")
        log(root, f"DELETED  {f}")

    summary = f"{len(added)} added, {len(modified)} modified, {len(removed)} deleted"
    print(f"\n{C.RED}{summary}{C.RST}")
    log(root, summary)
    return total


# ---------------------------------------------------------------- commands
def cmd_baseline(args) -> int:
    root = Path(args.path).resolve()
    if not root.is_dir():
        sys.exit(f"error: {root} is not a directory")
    snap = snapshot(root)
    (root / BASELINE_NAME).write_text(
        json.dumps({"created": ts(), "root": str(root), "files": snap}, indent=2),
        encoding="utf-8",
    )
    print(f"{C.GRN}[+]{C.RST} baseline saved: {len(snap)} files "
          f"-> {root / BASELINE_NAME}")
    return 0


def cmd_scan(args) -> int:
    root = Path(args.path).resolve()
    base = load_baseline(root)
    added, removed, modified, _ = compare(root, base)
    return 1 if report(root, added, removed, modified) else 0


def cmd_watch(args) -> int:
    root = Path(args.path).resolve()
    base = load_baseline(root)
    print(f"{C.CYN}[*]{C.RST} watching {root} every {args.interval}s "
          f"(Ctrl-C to stop)")
    try:
        while True:
            added, removed, modified, cur = compare(root, base)
            if added or removed or modified:
                report(root, added, removed, modified)
                base = {"files": cur}      # in-memory re-baseline, file untouched
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


# ---------------------------------------------------------------- entry
def main() -> int:
    ap = argparse.ArgumentParser(prog="defender", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("baseline", help="create / refresh the baseline")
    b.add_argument("path")
    b.set_defaults(func=cmd_baseline)

    s = sub.add_parser("scan", help="compare once against the baseline")
    s.add_argument("path")
    s.set_defaults(func=cmd_scan)

    w = sub.add_parser("watch", help="monitor continuously")
    w.add_argument("path")
    w.add_argument("-i", "--interval", type=float, default=5.0,
                   help="seconds between scans (default 5)")
    w.set_defaults(func=cmd_watch)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
