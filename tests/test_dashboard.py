#!/usr/bin/env python3
"""Stage 11: dashboard delivery and its security properties (no browser needed)."""
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from redline.api import create_app  # noqa: E402
from redline.db import connect  # noqa: E402
from redline.store import Store  # noqa: E402

DASH = ROOT / "redline" / "dashboard"


class StaticSafetyTests(unittest.TestCase):
    """Values from the API can carry payloads from systems under test; the UI must never parse them as HTML."""

    def test_no_html_sinks_in_script(self):
        js = (DASH / "app.js").read_text()
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                     "setTimeout(\"", "setInterval(\"", "localStorage"):
            self.assertNotIn(sink, js, sink)

    def test_no_inline_script_style_or_handlers(self):
        html = (DASH / "index.html").read_text()
        self.assertEqual(re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", html), [])
        self.assertNotRegex(html, r"\sstyle=")
        self.assertNotRegex(html, r"\son[a-z]+=")
        self.assertNotIn("<style", html)

    def test_hidden_attribute_wins_over_display_rules(self):
        self.assertRegex((DASH / "style.css").read_text(), r"\[hidden\]\s*\{\s*display:\s*none\s*!important")

    def test_no_external_resources(self):
        for f in DASH.iterdir():
            self.assertNotRegex(f.read_text(), r"https?://", f.name)


class ServingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "cp.db")
        store = Store(connect(self.db))
        self.admin = store.create_operator("alice", "admin", "t")
        self.oper = store.create_operator("gina", "operator", "t")
        store.create_customer("globex", "Globex", "t")
        store.conn.execute("INSERT INTO operator_customers VALUES ('gina', 'globex')")
        self.client = TestClient(create_app(self.db))

    def tearDown(self):
        self.client.close()
        self.tmp.cleanup()

    def test_files_and_headers(self):
        r = self.client.get("/", follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (307, "/dashboard/"))
        for path, ctype in (("/dashboard/", "text/html"), ("/dashboard/app.js", "text/javascript"),
                            ("/dashboard/style.css", "text/css")):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, path)
            self.assertTrue(r.headers["content-type"].startswith(ctype), path)
            csp = r.headers["content-security-policy"]
            self.assertIn("script-src 'self'", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertNotIn("unsafe-inline", csp)
            self.assertEqual(r.headers["x-frame-options"], "DENY")
            self.assertEqual(r.headers["x-content-type-options"], "nosniff")
        self.assertIn("no-store", self.client.get("/customers", headers={"Authorization": "Bearer x"})
                      .headers["cache-control"])

    def test_only_allowlisted_files(self):
        for path in ("/dashboard/../db.py", "/dashboard/%2e%2e/db.py", "/dashboard/__init__.py", "/dashboard/x.js"):
            self.assertEqual(self.client.get(path).status_code, 404, path)

    def test_me(self):
        self.assertEqual(self.client.get("/me").status_code, 401)
        me = self.client.get("/me", headers={"Authorization": f"Bearer {self.admin}"}).json()
        self.assertEqual(me, {"username": "alice", "role": "admin", "customers": []})
        me = self.client.get("/me", headers={"Authorization": f"Bearer {self.oper}"}).json()
        self.assertEqual(me, {"username": "gina", "role": "operator", "customers": ["globex"]})


if __name__ == "__main__":
    unittest.main()
