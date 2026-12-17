"""pwcheck - estimate password strength.

Usage:
    python -m tools.pwcheck "my password"
    python -m tools.pwcheck --json "my password"
"""

from __future__ import annotations

import argparse
import json
import math
import string
import sys
from dataclasses import asdict, dataclass, field

COMMON_WORDS = {
    "password",
    "passw0rd",
    "qwerty",
    "letmein",
    "welcome",
    "admin",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "sunshine",
    "princess",
    "master",
    "shadow",
    "hunter",
    "trustno1",
    "abc123",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]

LABELS = ["very weak", "weak", "fair", "good", "strong", "very strong"]


@dataclass
class Result:
    score: int
    label: str
    entropy_bits: float
    issues: list[str] = field(default_factory=list)


def charset_size(pw: str) -> int:
    size = 0
    if any(c in string.ascii_lowercase for c in pw):
        size += 26
    if any(c in string.ascii_uppercase for c in pw):
        size += 26
    if any(c in string.digits for c in pw):
        size += 10
    if any(c in string.punctuation for c in pw):
        size += len(string.punctuation)
    if any(c not in string.printable for c in pw):
        size += 100  # rough allowance for unicode
    return size


def entropy(pw: str) -> float:
    size = charset_size(pw)
    return round(len(pw) * math.log2(size), 1) if size else 0.0


def find_sequence(pw: str, min_len: int = 3) -> str | None:
    """Return the first run of >= min_len ascending/descending chars or keyboard neighbours."""
    low = pw.lower()
    for i in range(len(low) - min_len + 1):
        chunk = low[i : i + min_len]
        if all(ord(chunk[j + 1]) - ord(chunk[j]) == 1 for j in range(min_len - 1)):
            return chunk
        if all(ord(chunk[j]) - ord(chunk[j + 1]) == 1 for j in range(min_len - 1)):
            return chunk
        if any(chunk in row for row in KEYBOARD_ROWS):
            return chunk
    return None


def find_repeat(pw: str, min_len: int = 3) -> str | None:
    for i in range(len(pw) - min_len + 1):
        if len(set(pw[i : i + min_len])) == 1:
            return pw[i : i + min_len]
    return None


def deleet(pw: str) -> str:
    table = str.maketrans("@4310$!7", "aaeiosit")
    return pw.lower().translate(table)


def check(pw: str) -> Result:
    issues: list[str] = []
    bits = entropy(pw)

    if len(pw) < 8:
        issues.append(f"Too short ({len(pw)} chars); use at least 12")
    elif len(pw) < 12:
        issues.append(f"Fairly short ({len(pw)} chars); 12+ is recommended")

    normalized = deleet(pw)
    for word in sorted(COMMON_WORDS, key=len, reverse=True):
        if word in pw.lower() or word in normalized:
            issues.append(f"Contains a common password or pattern: '{word}'")
            bits = min(bits, 20.0)
            break

    seq = find_sequence(pw)
    if seq:
        issues.append(f"Contains a sequential run: '{seq}'")
        bits -= 10

    rep = find_repeat(pw)
    if rep:
        issues.append(f"Contains repeated characters: '{rep}'")
        bits -= 10

    bits = max(bits, 0.0)
    if bits < 28:
        score = 0 if len(pw) < 6 else 1
    elif bits < 36:
        score = 2
    elif bits < 60:
        score = 3
    elif bits < 80:
        score = 4
    else:
        score = 5
    if issues and score > 3:
        score -= 1

    return Result(score=score, label=LABELS[score], entropy_bits=round(bits, 1), issues=issues)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Estimate password strength.")
    parser.add_argument("password", help="password to check (quote it!)")
    parser.add_argument("--json", action="store_true", help="output JSON")
    args = parser.parse_args(argv)

    result = check(args.password)
    if args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        print(f"Password score: {result.score}/5 ({result.label})")
        print(f"Estimated entropy: {result.entropy_bits} bits")
        for issue in result.issues:
            print(f"  - {issue}")
    return 0 if result.score >= 3 else 1


if __name__ == "__main__":
    sys.exit(main())
