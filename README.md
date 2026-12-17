# 🛡️ bastion-kit

A small collection of **example defensive security tools**, written in plain Python 3 (standard library only).
These are made-up teaching/demo tools: readable, dependency-free, and meant to be a starting point, not production software.

| Tool | What it does |
|------|--------------|
| [`pwcheck`](tools/pwcheck.py) | Scores password strength (length, character classes, entropy, common patterns). |
| [`hashwatch`](tools/hashwatch.py) | File integrity monitor: records SHA-256 baselines and reports added / changed / removed files. |
| [`logsentry`](tools/logsentry.py) | Scans SSH auth logs for brute-force patterns (failed logins per IP, invalid usernames). |
| [`headercheck`](tools/headercheck.py) | Audits HTTP response headers for missing or weak security headers. |

## Quick start

```bash
git clone https://github.com/elsyian/bastion-kit.git
cd bastion-kit
python -m tools.pwcheck "correct horse battery staple"
```

No installation needed — Python 3.9+ is all you need.

## Usage

### pwcheck

```bash
python -m tools.pwcheck "P@ssw0rd123"
python -m tools.pwcheck --json "hunter2"
```

```
Password score: 1/5 (weak)
Estimated entropy: 10.0 bits
  - Fairly short (11 chars); 12+ is recommended
  - Contains a common password or pattern: 'password'
  - Contains a sequential run: '123'
```

### hashwatch

```bash
python -m tools.hashwatch baseline ./config  -o baseline.json
# ... later ...
python -m tools.hashwatch verify   ./config  -b baseline.json
```

Exit code is `0` if nothing changed and `1` if any file was added, modified or removed — handy in cron jobs or CI.

### logsentry

```bash
python -m tools.logsentry samples/auth.log --threshold 5
```

```
Suspicious sources (>= 5 failed attempts):
  203.0.113.45       12 failures  users: admin, root, test
  198.51.100.7        5 failures  users: deploy  ⚠ later succeeded!
```

### headercheck

```bash
python -m tools.headercheck https://example.com
python -m tools.headercheck --file samples/headers.txt
```

Checks for `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`,
`X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, and flags
information-leaking headers like `Server` and `X-Powered-By`.

## Running tests

```bash
python -m unittest discover -s tests -v
```

## Project layout

```
bastion-kit/
├── tools/          # the tools (each is runnable with python -m tools.<name>)
├── tests/          # unittest suite
├── samples/        # sample log + header files for demos
└── .github/        # CI workflow
```

## Disclaimer

Only run these tools against systems and files you own or are authorised to test.

## License

MIT — see [LICENSE](LICENSE).
