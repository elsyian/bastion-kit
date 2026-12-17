import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools import hashwatch, headercheck, logsentry, pwcheck  # noqa: E402

SAMPLES = ROOT / "samples"


class PwCheckTests(unittest.TestCase):
    def test_common_password_is_weak(self):
        self.assertLessEqual(pwcheck.check("password123").score, 1)

    def test_leetspeak_is_caught(self):
        r = pwcheck.check("P@ssw0rd")
        self.assertTrue(any("common" in i for i in r.issues))

    def test_long_passphrase_is_strong(self):
        self.assertGreaterEqual(pwcheck.check("Glacier-Violin-Tundra-42!").score, 4)

    def test_sequence_detected(self):
        self.assertEqual(pwcheck.find_sequence("xxabcxx"), "abc")
        self.assertEqual(pwcheck.find_sequence("zzqwezz"), "qwe")
        self.assertIsNone(pwcheck.find_sequence("a1b2c3"))


class HashWatchTests(unittest.TestCase):
    def test_detects_add_modify_remove(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.txt").write_text("one")
            (root / "b.txt").write_text("two")
            before = hashwatch.scan(root)

            (root / "a.txt").write_text("changed")
            (root / "b.txt").unlink()
            (root / "sub").mkdir()
            (root / "sub" / "c.txt").write_text("new")

            diff = hashwatch.compare(before, hashwatch.scan(root))
            self.assertEqual(
                diff, {"added": ["sub/c.txt"], "removed": ["b.txt"], "modified": ["a.txt"]}
            )

    def test_cli_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "data"
            root.mkdir()
            (root / "x").write_text("x")
            base = str(Path(d) / "base.json")
            self.assertEqual(hashwatch.main(["baseline", str(root), "-o", base]), 0)
            self.assertEqual(hashwatch.main(["verify", str(root), "-b", base]), 0)
            (root / "x").write_text("y")
            self.assertEqual(hashwatch.main(["verify", str(root), "-b", base]), 1)


class LogSentryTests(unittest.TestCase):
    def setUp(self):
        with open(SAMPLES / "auth.log", encoding="utf-8") as fh:
            self.stats = logsentry.analyze(fh)

    def test_counts_failures(self):
        self.assertEqual(self.stats["203.0.113.45"].failures, 12)
        self.assertEqual(self.stats["203.0.113.45"].users, {"admin", "root", "test"})

    def test_threshold(self):
        ips = [s.ip for s in logsentry.suspicious(self.stats, 5)]
        self.assertEqual(ips, ["203.0.113.45", "198.51.100.7"])

    def test_success_after_failures_tracked(self):
        self.assertEqual(self.stats["198.51.100.7"].successes, 1)


class HeaderCheckTests(unittest.TestCase):
    def test_fetch_refuses_non_http_schemes(self):
        for url in ("file:///etc/passwd", "ftp://example.com/", "gopher://x"):
            with self.assertRaises(ValueError):
                headercheck.fetch(url)

    def test_sample_headers(self):
        h = headercheck.parse_raw((SAMPLES / "headers.txt").read_text(encoding="utf-8"))
        findings = {f.header: f for f in headercheck.audit(h)}
        self.assertEqual(findings["Strict-Transport-Security"].level, "warn")
        self.assertEqual(findings["Content-Security-Policy"].level, "warn")
        self.assertEqual(findings["X-Content-Type-Options"].level, "ok")
        self.assertEqual(findings["X-Frame-Options"].level, "fail")
        self.assertIn("Server", findings)
        self.assertIn("X-Powered-By", findings)

    def test_good_headers(self):
        h = {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "camera=()",
            "server": "nginx",
        }
        self.assertTrue(all(f.level == "ok" for f in headercheck.audit(h)))


if __name__ == "__main__":
    unittest.main()
