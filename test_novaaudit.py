import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from novaaudit import config_audit, integrity_audit, local_bytes, log_audit, response_headers


class Audits(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def sample(self, content):
        path = self.root / "data"
        path.write_bytes(content)
        return path

    def test_integrity_and_bound(self):
        path = self.sample(b"synthetic")
        self.assertTrue(integrity_audit(path, hashlib.sha256(b"synthetic").hexdigest())["matches"])
        self.assertFalse(integrity_audit(path, "0" * 64)["matches"])
        with self.assertRaises(ValueError):
            local_bytes(path, limit=3)

    def test_links_not_read(self):
        path = self.sample(b"synthetic")
        link = self.root / "alias"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            local_bytes(link)

    def test_config_checks_and_redaction(self):
        doc = {"debug": True, "require_mfa": 1, "audit_logging": True, "secret": "synthetic-hidden"}
        out = config_audit(self.sample(json.dumps(doc).encode()))
        self.assertEqual([c["state"] for c in out["checks"]], ["review", "unknown", "pass", "unknown"])
        self.assertNotIn("synthetic-hidden", json.dumps(out))

    def test_logs_counts_and_redaction(self):
        p = self.sample(b'{"severity":"INFO","message":"synthetic-hidden"}\n{"severity":"trace"}\n[]\nnot-json\n\n')
        out = log_audit(p)
        self.assertEqual((out["total"], out["invalid"], out["counts"]["info"], out["counts"]["other"]), (4,2,1,1))
        self.assertNotIn("synthetic-hidden", json.dumps(out))

    def test_saved_response_headers(self):
        raw = {"https": True, "headers": {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
               "X-Content-Type-Options": "nosniff", "Strict-Transport-Security": "max-age=3600",
               "Set-Cookie": "synthetic-secret"}}
        out = response_headers(self.sample(json.dumps(raw).encode()))
        states = {check["check"]: check["state"] for check in out["checks"]}
        self.assertEqual(states["Content Security Policy"], "pass")
        self.assertEqual(states["HTTPS persistence"], "pass")
        self.assertEqual(states["Referrer privacy"], "review")
        self.assertNotIn("synthetic-secret", json.dumps(out))

    def test_report_only_and_duplicate_header(self):
        path = self.sample(b'{"https":false,"headers":{"Content-Security-Policy-Report-Only":"default-src self"}}')
        states = {c["check"]:c["state"] for c in response_headers(path)["checks"]}
        self.assertEqual(states["Content Security Policy"],"review")
        self.assertEqual(states["HTTPS persistence"],"not_applicable")
        path = self.sample(b'{"https":true,"headers":{"Foo":"a","foo":"b"}}')
        with self.assertRaises(ValueError): response_headers(path)

    def test_cli_exit_codes(self):
        p = self.sample(b"synthetic")
        c = [sys.executable, str(Path(__file__).with_name("novaaudit.py")), "integrity", str(p), "--expect-sha256"]
        self.assertEqual(subprocess.run(c+["0"*64],capture_output=True).returncode,1)
        self.assertEqual(subprocess.run(c+["invalid"],capture_output=True).returncode,2)

if __name__ == "__main__":
    unittest.main()
