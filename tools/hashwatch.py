"""hashwatch - a tiny file integrity monitor.

Usage:
    python -m tools.hashwatch baseline <dir> -o baseline.json
    python -m tools.hashwatch verify   <dir> -b baseline.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

CHUNK = 64 * 1024


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def scan(root: Path) -> dict[str, str]:
    """Map each file's path (relative, POSIX-style) to its SHA-256."""
    hashes: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            hashes[path.relative_to(root).as_posix()] = sha256_file(path)
    return hashes


def compare(old: dict[str, str], new: dict[str, str]) -> dict[str, list[str]]:
    old_keys, new_keys = set(old), set(new)
    return {
        "added": sorted(new_keys - old_keys),
        "removed": sorted(old_keys - new_keys),
        "modified": sorted(k for k in old_keys & new_keys if old[k] != new[k]),
    }


def cmd_baseline(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    data = {
        "root": str(root.resolve()),
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files": scan(root),
    }
    Path(args.output).write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Recorded {len(data['files'])} files to {args.output}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    diff = compare(baseline["files"], scan(Path(args.directory)))
    changed = any(diff.values())

    if not changed:
        print(f"OK - no changes since {baseline.get('created', 'baseline')}")
        return 0

    symbols = {"added": "+", "removed": "-", "modified": "~"}
    for kind, files in diff.items():
        for f in files:
            print(f"  {symbols[kind]} {kind:<8} {f}")
    total = sum(len(v) for v in diff.values())
    print(f"ALERT - {total} change(s) detected")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="File integrity monitor.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_base = sub.add_parser("baseline", help="record file hashes")
    p_base.add_argument("directory")
    p_base.add_argument("-o", "--output", default="baseline.json")
    p_base.set_defaults(func=cmd_baseline)

    p_ver = sub.add_parser("verify", help="compare against a baseline")
    p_ver.add_argument("directory")
    p_ver.add_argument("-b", "--baseline", default="baseline.json")
    p_ver.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
