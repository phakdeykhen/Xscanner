"""Web interface: login, CSRF, throttling, scope, a full scan, report access."""
import http.client
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from xscanner import web
from xscanner.tools import REGISTRY

FAKE = Path(__file__).with_name("fake_tool.py").resolve()
PASSWORD = "correct horse battery"


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        bin_dir = Path(cls.tmp) / "bin"
        bin_dir.mkdir()
        for tool in REGISTRY.values():
            shim = bin_dir / tool.binary
            shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE}" {tool.binary} "$@"\n')
            shim.chmod(shim.stat().st_mode | stat.S_IEXEC)
        cfg = Path(cls.tmp) / "x.toml"
        cfg.write_text('[scope]\nallow = ["127.0.0.1"]\n')
        cls.env = mock.patch.dict(os.environ, {
            "PATH": f"{bin_dir}{os.pathsep}/usr/bin:/bin",
            "XSCANNER_BASE_PATH": "/xscanner", "XSCANNER_DATA": str(Path(cls.tmp) / "data"),
            "XSCANNER_CONFIG": str(cfg), "XSCANNER_USER": "admin",
            "XSCANNER_PASSWORD_HASH": web.hash_password(PASSWORD, iterations=1000),
            "XSCANNER_NO_PROBE": "1"})  # no real catch-all probe in tests
        cls.env.start()
        cls.app = web.App()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(cls.app))
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.env.stop()
        shutil.rmtree(cls.tmp)

    def req(self, method, path, form=None, cookie=None, ip="10.0.0.1"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"X-Forwarded-For": ip}
        body = None
        if form is not None:
            body = urlencode(form, doseq=True)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            headers["Cookie"] = f"xs_session={cookie}"
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        return r.status, dict(r.getheaders()), r.read().decode(errors="replace")

    def login(self, ip="10.0.0.1"):
        status, headers, _ = self.req("POST", "/xscanner/login", {"username": "admin", "password": PASSWORD}, ip=ip)
        self.assertEqual(status, 303)
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])
        token = re.search(r"xs_session=([^;]+)", headers["Set-Cookie"]).group(1)
        _, _, html = self.req("GET", "/xscanner/", cookie=token)
        csrf = re.search(r'name="csrf" value="([^"]+)"', html).group(1)
        return token, csrf

    def test_password_hashing(self):
        h = web.hash_password("abc123456789xyz", iterations=1000)
        self.assertTrue(web.verify_password("abc123456789xyz", h))
        self.assertFalse(web.verify_password("wrong", h))
        self.assertFalse(web.verify_password("x", "garbage"))

    def test_requires_login(self):
        for path in ("/xscanner/", "/xscanner/scans/20260101-000000-abcdef"):
            status, headers, _ = self.req("GET", path)
            self.assertEqual((status, headers["Location"]), (303, "/xscanner/login"))
        self.assertEqual(self.req("GET", "/xscanner/healthz")[0], 200)
        self.assertEqual(self.req("GET", "/other-app")[0], 404)  # only answers under its prefix

    def test_security_headers(self):
        _, headers, _ = self.req("GET", "/xscanner/login")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_wrong_password_and_throttle(self):
        ip = "10.9.9.9"
        for _ in range(5):
            self.assertEqual(self.req("POST", "/xscanner/login", {"username": "admin", "password": "nope"}, ip=ip)[0], 401)
        status, _, _ = self.req("POST", "/xscanner/login", {"username": "admin", "password": PASSWORD}, ip=ip)
        self.assertEqual(status, 429)  # locked out even with the right password
        self.login(ip="10.8.8.8")  # other clients unaffected

    def test_csrf_required(self):
        token, _ = self.login()
        status, _, _ = self.req("POST", "/xscanner/scans", {"targets": "127.0.0.1", "csrf": "forged"}, cookie=token)
        self.assertEqual(status, 403)

    def test_scope_enforced(self):
        token, csrf = self.login()
        status, _, html = self.req("POST", "/xscanner/scans",
                                   {"targets": "8.8.8.8", "profile": "quick", "csrf": csrf}, cookie=token)
        self.assertEqual(status, 400)
        self.assertIn("outside the authorized scope", html)
        self.assertNotIn('http-equiv="refresh"', html)  # the error must stay on screen
        status, headers, _ = self.req("GET", "/xscanner/scans", cookie=token)
        self.assertEqual((status, headers["Location"]), (303, "/xscanner/"))

    def test_scope_add_remove_and_scan(self):
        token, csrf = self.login()
        # adding without the confirmation box is refused
        status, _, html = self.req("POST", "/xscanner/scope/add",
                                   {"value": "example.com", "csrf": csrf}, cookie=token)
        self.assertEqual(status, 400)
        self.assertIn("Tick the box", html)
        # an invalid entry is refused
        status, _, html = self.req("POST", "/xscanner/scope/add",
                                   {"value": "not a domain!!", "confirm": "1", "csrf": csrf}, cookie=token)
        self.assertEqual(status, 400)
        # a valid add, given as a pasted URL, is normalised and stored
        status, _, _ = self.req("POST", "/xscanner/scope/add",
                                {"value": "https://新.example.com/path".replace("新", "sub"),
                                 "confirm": "1", "note": "client ACME", "csrf": csrf}, cookie=token)
        self.assertEqual(status, 303)
        _, _, page = self.req("GET", "/xscanner/scope", cookie=token)
        self.assertIn("sub.example.com", page)
        self.assertIn("client ACME", page)
        self.assertIn("127.0.0.1", page)  # fixed entry shown
        # it is now scannable
        status, headers, _ = self.req("POST", "/xscanner/scans",
                                      {"targets": "sub.example.com", "tools": ["ffuf"], "csrf": csrf}, cookie=token)
        self.assertEqual(status, 303)
        # a fixed (toml) entry cannot be removed via the UI
        self.req("POST", "/xscanner/scope/remove", {"value": "127.0.0.1", "csrf": csrf}, cookie=token)
        _, _, page = self.req("GET", "/xscanner/scope", cookie=token)
        self.assertIn("127.0.0.1", page)
        # a user entry can be removed
        self.req("POST", "/xscanner/scope/remove", {"value": "sub.example.com", "csrf": csrf}, cookie=token)
        _, _, page = self.req("GET", "/xscanner/scope", cookie=token)
        self.assertNotIn("sub.example.com", page)

    def test_new_profiles_offered(self):
        token, _ = self.login()
        _, _, html = self.req("GET", "/xscanner/", cookie=token)
        for p in ("api", "owasp", "secrets", "database"):
            self.assertIn(f'value="{p}"', html)
        self.assertIn("Auth headers", html)
        for sp in ("gentle", "normal", "fast"):
            self.assertIn(f'value="{sp}"', html)

    def test_speed_recorded_on_job(self):
        token, csrf = self.login()
        status, headers, _ = self.req("POST", "/xscanner/scans", {
            "targets": "127.0.0.1", "tools": ["ffuf"], "speed": "gentle", "csrf": csrf}, cookie=token)
        self.assertEqual(status, 303)
        _, _, html = self.req("GET", headers["Location"], cookie=token)
        self.assertIn("gentle", html)

    def test_bad_speed_rejected(self):
        token, csrf = self.login()
        status, _, _ = self.req("POST", "/xscanner/scans", {
            "targets": "127.0.0.1", "tools": ["ffuf"], "speed": "warp9", "csrf": csrf}, cookie=token)
        self.assertEqual(status, 400)

    def test_scan_with_auth_header_runs_and_token_not_on_disk(self):
        token, csrf = self.login()
        secret = "Bearer zzTOPSECRETtoken999"
        status, headers, _ = self.req("POST", "/xscanner/scans", {
            "targets": "127.0.0.1", "tools": ["ffuf"], "headers": f"Authorization: {secret}",
            "csrf": csrf}, cookie=token)
        self.assertEqual(status, 303)
        job_id = headers["Location"].rsplit("/", 1)[1]
        deadline = time.time() + 30
        while time.time() < deadline:
            _, _, html = self.req("GET", headers["Location"], cookie=token)
            if 'class="st st-done"' in html:
                break
            time.sleep(0.3)
        self.assertIn('class="st st-done"', html)
        # the raw token must never be written to the job file on disk
        job_file = (Path(self.tmp) / "data" / "jobs" / f"{job_id}.json").read_text()
        self.assertNotIn("TOPSECRET", job_file)
        self.assertIn('"auth": true', job_file)

    def test_header_must_have_colon(self):
        token, csrf = self.login()
        status, _, html = self.req("POST", "/xscanner/scans",
                                   {"targets": "127.0.0.1", "tools": ["ffuf"],
                                    "headers": "not-a-header", "csrf": csrf}, cookie=token)
        self.assertEqual(status, 400)
        self.assertIn("Name: value", html)

    def test_scope_persists_to_disk(self):
        token, csrf = self.login()
        self.req("POST", "/xscanner/scope/add",
                 {"value": "persisted.example.org", "confirm": "1", "csrf": csrf}, cookie=token)
        store = Path(self.tmp) / "data" / "scope.json"
        self.assertIn("persisted.example.org", store.read_text())

    def test_scope_entry_validation(self):
        for good in ("example.com", "*.example.com", "10.0.0.0/24", "203.0.113.5", "a.b.c.example.io"):
            self.assertTrue(web.valid_scope_entry(good))
        for bad in ("", "no_dot", "exa mple.com", "http://", "*.*", "a..b.com"):
            with self.assertRaises(ValueError):
                web.valid_scope_entry(bad)

    def test_bad_job_ids(self):
        token, _ = self.login()
        for path in ("/xscanner/scans/../../etc/passwd", "/xscanner/scans/..%2f..%2fetc", "/xscanner/scans/nope/report"):
            self.assertEqual(self.req("GET", path, cookie=token)[0], 404)

    def test_full_scan_through_web(self):
        token, csrf = self.login()
        status, headers, _ = self.req("POST", "/xscanner/scans", {
            "targets": "127.0.0.1", "tools": ["nmap", "nuclei", "ffuf"], "csrf": csrf}, cookie=token)
        self.assertEqual(status, 303)
        job_path = headers["Location"]
        deadline = time.time() + 30
        while time.time() < deadline:
            _, _, html = self.req("GET", job_path, cookie=token)
            if 'class="st st-done"' in html or 'class="st st-failed"' in html:
                break
            time.sleep(0.3)
        self.assertIn('class="st st-done"', html)
        self.assertIn("Open report", html)
        status, headers, report = self.req("GET", job_path + "/report", cookie=token)
        self.assertEqual(status, 200)
        self.assertIn("Git Config File Exposure", report)
        status, headers, data = self.req("GET", job_path + "/findings.json", cookie=token)
        self.assertEqual(headers["Content-Type"], "application/json")
        # listed on the dashboard with severity counts
        _, _, dash = self.req("GET", "/xscanner/", cookie=token)
        self.assertIn(job_path, dash)

    def test_logout(self):
        token, csrf = self.login()
        self.req("POST", "/xscanner/logout", {"csrf": csrf}, cookie=token)
        self.assertEqual(self.req("GET", "/xscanner/", cookie=token)[0], 303)


if __name__ == "__main__":
    unittest.main()
