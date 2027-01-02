"""Browser QA (Agent 8, independent): real Chromium against the real
HTTP server with a seeded demo database.

Why this exists: the rest of the suite drives SOCApplication.handle()
in-process, on the test thread. That cannot see defects that only
appear over real HTTP on ThreadingHTTPServer worker threads (the SOAR
page returned HTTP 500 in a browser while every in-process test
passed: src/soc/soar.py opened its SQLite connection without
check_same_thread=False, unlike every other store).

Method: seed a throwaway demo DB, serve it with `python -m soc serve`,
log in with the documented demo admin, and put a cookie-injecting
proxy in front so headless Chromium can load authenticated pages.
The session token stays inside this process and is never printed.

Skips cleanly when no Chromium is available. Set SOC_CHROME to point
at a specific binary. Screenshots go to a temp directory (set
SOC_QA_SCREENSHOTS to keep them somewhere durable).

Defects D1/D3/D4 found by this QA pass were fixed by the integration
lead; their tests are now plain regression tests. See
docs/qa-browser-report.md for the original defect list and fix status.
"""

import glob
import http.client
import http.server
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PAGES = (
    "overview assets vms network events alerts incidents redteam "
    "blueteam sandbox topology health detection intel coverage "
    "forensics reconstruction replay reports twin posture "
    "validation research automation soar adaptive ai exercises "
    "exerciserun training faculty settings"
).split()

# Pages whose rendered text contained raw JSON objects ({"key": ...})
# outside any intentional JSON editor, 2027-01-02 QA pass.
RAW_JSON_PAGES = ("coverage", "adaptive", "replay")
# Pages whose rendered text contained raw ISO-8601 timestamps in
# operator-facing lines (source/freshness/generated-at/evidence).
ISO_PAGES = (
    "network", "forensics", "twin", "reconstruction", "posture",
    "replay", "validation", "health",
)


def find_chrome():
    env = os.environ.get("SOC_CHROME")
    if env:  # explicit override wins, including "none" to force a skip
        return env if Path(env).is_file() else None
    for name in ("chromium", "chromium-browser", "google-chrome",
                 "google-chrome-stable", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    patterns = (
        "~/.cache/ms-playwright/chromium-*/chrome-linux64/chrome",
        "~/.cache/ms-playwright/chromium-*/chrome-linux/chrome",
        "~/.cache/puppeteer/chrome/*/chrome-linux64/chrome",
    )
    for pattern in patterns:
        hits = sorted(glob.glob(os.path.expanduser(pattern)))
        if hits:
            return hits[-1]
    return None


CHROME = find_chrome()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class _Proxy(http.server.BaseHTTPRequestHandler):
    app_port = None
    token = ""

    def _forward(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        conn = http.client.HTTPConnection("127.0.0.1", self.app_port,
                                          timeout=30)
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "cookie",
                                        "content-length")}
        headers["Cookie"] = "soc_session=" + self.token
        if body is not None:
            headers["Content-Length"] = str(len(body))
        conn.request(self.command, self.path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        self.send_response(resp.status)
        for key, value in resp.getheaders():
            if key.lower() not in ("transfer-encoding", "content-length",
                                   "set-cookie", "connection"):
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        conn.close()

    do_GET = _forward
    do_POST = _forward
    do_PUT = _forward
    do_DELETE = _forward

    def log_message(self, *args):
        pass


@unittest.skipUnless(CHROME, "no Chromium available (set SOC_CHROME)")
class BrowserQaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="soc-browser-qa-")
        cls.db = os.path.join(cls.tmp, "demo.db")
        cls.shots = os.environ.get("SOC_QA_SCREENSHOTS") or os.path.join(
            cls.tmp, "screenshots")
        os.makedirs(cls.shots, exist_ok=True)
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        seed = subprocess.run(
            [sys.executable, "-m", "soc", "seed-demo", "--db", cls.db],
            cwd=ROOT, env=env, capture_output=True, text=True,
            timeout=180)
        if seed.returncode != 0:
            raise unittest.SkipTest(
                "seed-demo failed: " + (seed.stderr or seed.stdout)[-400:])
        cls.app_port = free_port()
        cls.proxy_port = free_port()
        cls.server = subprocess.Popen(
            [sys.executable, "-m", "soc", "serve", "--db", cls.db,
             "--host", "127.0.0.1", "--port", str(cls.app_port)],
            cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    urllib.request.urlopen(
                        "http://127.0.0.1:%d/" % cls.app_port, timeout=2)
                    break
                except Exception:
                    time.sleep(0.2)
            req = urllib.request.Request(
                "http://127.0.0.1:%d/api/login" % cls.app_port,
                data=json.dumps(
                    {"username": "admin",
                     "password": "demo-admin-change-me"}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                cookie = resp.headers.get("Set-Cookie", "")
            token = cookie.split("soc_session=")[1].split(";")[0]
        except Exception:
            cls.server.terminate()
            raise
        _Proxy.app_port = cls.app_port
        _Proxy.token = token
        cls.proxy = http.server.ThreadingHTTPServer(
            ("127.0.0.1", cls.proxy_port), _Proxy)
        threading.Thread(target=cls.proxy.serve_forever,
                         daemon=True).start()
        cls._dom_cache = {}

    @classmethod
    def tearDownClass(cls):
        cls.proxy.shutdown()
        cls.server.terminate()
        try:
            cls.server.wait(timeout=5)
        except Exception:
            cls.server.kill()
        if not os.environ.get("SOC_QA_SCREENSHOTS"):
            shutil.rmtree(cls.tmp, ignore_errors=True)

    def dom(self, page):
        if page not in self._dom_cache:
            result = subprocess.run(
                [CHROME, "--headless=new", "--no-sandbox",
                 "--disable-gpu", "--hide-scrollbars",
                 "--window-size=1920,1080",
                 "--virtual-time-budget=8000", "--dump-dom",
                 "http://127.0.0.1:%d/#%s" % (self.proxy_port, page)],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0,
                             page + ": " + result.stderr[-400:])
            self._dom_cache[page] = result.stdout
        return self._dom_cache[page]

    def content_text(self, page):
        dom = self.dom(page)
        match = re.search(r'id="content"[^>]*>(.*?)</main>', dom, re.S)
        html = match.group(1) if match else dom
        return re.sub(r"<[^>]+>", " ", html)

    def test_all_pages_render_with_training_banner(self):
        for page in PAGES:
            with self.subTest(page=page):
                dom = self.dom(page)
                self.assertIn("Training mode", dom)
                self.assertIn(
                    "records shown are for training, not real lab "
                    "evidence", dom)
                self.assertIn('data-page="%s"' % page, dom)

    def test_pages_load_without_error_banner(self):
        for page in PAGES:
            if page == "soar":
                continue  # covered by the dedicated SOAR test below
            with self.subTest(page=page):
                self.assertNotIn("Could not load this page",
                                 self.dom(page))

    def test_soar_page_loads_over_real_http(self):
        # Regression D1: SOAR returned HTTP 500 over real HTTP
        # (SQLite connection not usable from worker threads).
        self.assertNotIn("Could not load this page", self.dom("soar"))

    def test_twin_nodes_have_human_readable_names_and_controls(self):
        dom = self.dom("twin")
        for name in ("Attacker Workstation", "Windows Workstation",
                     "Monitoring Server", "Blue Team Workstation"):
            self.assertIn(name, dom)
        for control in ('data-twin-zoom="in"', 'data-twin-zoom="out"',
                        'data-twin-zoom="fit"',
                        'data-twin-zoom="reset"',
                        'id="twin-fullscreen"', 'id="twin-search"'):
            self.assertIn(control, dom)

    def test_no_raw_json_in_operator_text(self):
        # Regression D3: coverage/adaptive/replay must not render
        # raw JSON objects in operator cells.
        for page in RAW_JSON_PAGES:
            with self.subTest(page=page):
                self.assertIsNone(
                    re.search(r'\{"[a-z_]+":', self.content_text(page)),
                    page + " renders raw JSON")

    def test_no_raw_iso_timestamps_in_operator_text(self):
        # Regression D4: operator text shows human local times,
        # never raw ISO timestamps.
        for page in ISO_PAGES:
            with self.subTest(page=page):
                self.assertIsNone(
                    re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}",
                              self.content_text(page)),
                    page + " renders a raw ISO timestamp")

    def test_screenshots_at_three_resolutions(self):
        for page in ("overview", "twin", "events", "validation",
                     "research"):
            for width, height in ((1366, 768), (1920, 1080),
                                  (2560, 1440)):
                with self.subTest(page=page, size=(width, height)):
                    out = os.path.join(
                        self.shots, "%s-%dx%d.png" % (page, width, height))
                    result = subprocess.run(
                        [CHROME, "--headless=new", "--no-sandbox",
                         "--disable-gpu", "--hide-scrollbars",
                         "--window-size=%d,%d" % (width, height),
                         "--virtual-time-budget=8000",
                         "--screenshot=" + out,
                         "http://127.0.0.1:%d/#%s"
                         % (self.proxy_port, page)],
                        capture_output=True, text=True, timeout=120)
                    self.assertEqual(result.returncode, 0,
                                     result.stderr[-400:])
                    with open(out, "rb") as handle:
                        header = handle.read(24)
                    self.assertEqual(header[:8], b"\x89PNG\r\n\x1a\n")
                    png_w, png_h = struct.unpack(">II", header[16:24])
                    self.assertEqual((png_w, png_h), (width, height))
                    self.assertGreater(os.path.getsize(out), 10000)


if __name__ == "__main__":
    unittest.main()
