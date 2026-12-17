"""logsentry - spot brute-force attempts in SSH auth logs.

Usage:
    python -m tools.logsentry /var/log/auth.log --threshold 5
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path

FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
ACCEPTED = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")


@dataclass
class SourceStats:
    ip: str
    failures: int = 0
    users: set[str] = field(default_factory=set)
    successes: int = 0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["users"] = sorted(self.users)
        return d


def analyze(lines: Iterable[str]) -> dict[str, SourceStats]:
    stats: dict[str, SourceStats] = {}

    def get(ip: str) -> SourceStats:
        if ip not in stats:
            stats[ip] = SourceStats(ip)
        return stats[ip]

    for line in lines:
        if m := FAILED.search(line):
            s = get(m["ip"])
            s.failures += 1
            s.users.add(m["user"])
        elif m := INVALID.search(line):
            get(m["ip"]).users.add(m["user"])
        elif m := ACCEPTED.search(line):
            get(m["ip"]).successes += 1
    return stats


def suspicious(stats: dict[str, SourceStats], threshold: int) -> list[SourceStats]:
    hits = [s for s in stats.values() if s.failures >= threshold]
    return sorted(hits, key=lambda s: s.failures, reverse=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect SSH brute-force attempts.")
    parser.add_argument("logfile")
    parser.add_argument(
        "-t",
        "--threshold",
        type=int,
        default=5,
        help="failed attempts before an IP is flagged (default 5)",
    )
    parser.add_argument("--json", action="store_true", help="output JSON")
    args = parser.parse_args(argv)

    with Path(args.logfile).open(encoding="utf-8", errors="replace") as fh:
        stats = analyze(fh)
    hits = suspicious(stats, args.threshold)

    if args.json:
        print(json.dumps([h.to_dict() for h in hits], indent=2))
    elif not hits:
        print(f"No sources with >= {args.threshold} failed attempts.")
    else:
        print(f"Suspicious sources (>= {args.threshold} failed attempts):")
        for h in hits:
            note = "  ⚠ later succeeded!" if h.successes else ""
            print(
                f"  {h.ip:<16} {h.failures:>4} failures  users: {', '.join(sorted(h.users))}{note}"
            )
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
