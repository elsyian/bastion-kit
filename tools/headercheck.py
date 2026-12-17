"""headercheck - audit HTTP security headers.

Usage:
    python -m tools.headercheck https://example.com
    python -m tools.headercheck --file samples/headers.txt
"""

from __future__ import annotations

import argparse
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Finding:
    level: str  # "ok", "warn", "fail"
    header: str
    message: str


def parse_raw(text: str) -> dict[str, str]:
    """Parse raw 'Name: value' lines (status line and blanks ignored)."""
    headers: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line and not line.upper().startswith("HTTP/"):
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
    return headers


def fetch(url: str, timeout: float = 10.0) -> dict[str, str]:
    """Fetch response headers from an http(s) URL; other schemes (file:, ftp:) are refused."""
    if urllib.parse.urlsplit(url).scheme.lower() not in {"http", "https"}:
        raise ValueError(f"only http:// and https:// URLs are supported, got {url!r}")
    req = urllib.request.Request(  # noqa: S310 - scheme validated above
        url, method="GET", headers={"User-Agent": "bastion-kit-headercheck/0.2"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme validated
        return {k.lower(): v for k, v in resp.headers.items()}


def audit(h: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []

    hsts = h.get("strict-transport-security")
    if not hsts:
        out.append(Finding("fail", "Strict-Transport-Security", "missing"))
    else:
        try:
            max_age = int(hsts.lower().split("max-age=")[1].split(";")[0])
        except (IndexError, ValueError):
            max_age = 0
        if max_age < 15552000:
            out.append(
                Finding("warn", "Strict-Transport-Security", f"max-age {max_age} is below 180 days")
            )
        else:
            out.append(Finding("ok", "Strict-Transport-Security", hsts))

    csp = h.get("content-security-policy")
    if not csp:
        out.append(Finding("fail", "Content-Security-Policy", "missing"))
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        out.append(
            Finding("warn", "Content-Security-Policy", "allows 'unsafe-inline' or 'unsafe-eval'")
        )
    else:
        out.append(Finding("ok", "Content-Security-Policy", "present"))

    if h.get("x-content-type-options", "").lower() == "nosniff":
        out.append(Finding("ok", "X-Content-Type-Options", "nosniff"))
    else:
        out.append(Finding("fail", "X-Content-Type-Options", "should be 'nosniff'"))

    if "frame-ancestors" in (csp or "") or h.get("x-frame-options", "").upper() in {
        "DENY",
        "SAMEORIGIN",
    }:
        out.append(Finding("ok", "X-Frame-Options", "clickjacking protection present"))
    else:
        out.append(Finding("fail", "X-Frame-Options", "missing (or set CSP frame-ancestors)"))

    out.append(
        Finding("ok", "Referrer-Policy", h["referrer-policy"])
        if "referrer-policy" in h
        else Finding("warn", "Referrer-Policy", "missing")
    )
    out.append(
        Finding("ok", "Permissions-Policy", "present")
        if "permissions-policy" in h
        else Finding("warn", "Permissions-Policy", "missing")
    )

    for leaky in ("server", "x-powered-by", "x-aspnet-version"):
        value = h.get(leaky)
        if not value:
            continue
        # A bare "Server: nginx" is fine; a version number or stack header is not.
        if leaky != "server" or any(ch.isdigit() for ch in value):
            out.append(Finding("warn", leaky.title(), f"leaks version/stack info: '{value}'"))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit HTTP security headers.")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("url", nargs="?", help="URL to fetch")
    src.add_argument("--file", help="file containing raw response headers")
    args = parser.parse_args(argv)

    headers = (
        parse_raw(Path(args.file).read_text(encoding="utf-8")) if args.file else fetch(args.url)
    )
    findings = audit(headers)

    icons = {"ok": "[ OK ]", "warn": "[WARN]", "fail": "[FAIL]"}
    for f in findings:
        print(f"{icons[f.level]} {f.header:<26} {f.message}")
    fails = sum(f.level == "fail" for f in findings)
    warns = sum(f.level == "warn" for f in findings)
    print(f"\n{fails} failing, {warns} warnings")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
