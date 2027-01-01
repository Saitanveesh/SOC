"""Static checks for the web console. No backend imports, no network.

These tests read web/index.html, web/app.js and web/styles.css as text and
pin the contract: twenty-seven pages, API routes referenced, XSS escaping,
no external assets, no gradient/decorative CSS, demo/mock labelling.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"

NAV_PAGES = [
    "Overview", "Assets", "Virtual Machines", "Network", "Events",
    "Alerts", "Incidents", "Exercises", "Sandbox", "Automation",
    "AI Analysis", "Reports", "System Health", "Settings",
    "Detection", "Forensics", "Threat Intel", "Topology", "SOAR",
    "Faculty", "Digital Twin", "Reconstruction", "Coverage",
    "Posture", "Adaptive Defense", "Replay", "Validation",
]

API_ROUTES = [
    "/api/login", "/api/logout", "/api/me", "/api/overview",
    "/api/assets", "/api/vms", "/api/vm-templates", "/api/network",
    "/api/events", "/api/import", "/api/alerts", "/api/incidents",
    "/api/exercises", "/api/scenarios", "/api/sandbox",
    "/api/automation", "/api/automation/responses",
    "/api/ai/analyse", "/api/ai/evaluate", "/api/ai/simulations",
    "/api/reports/", "/api/health", "/api/settings", "/api/audit",
    "/api/evidence", "/api/users",
    "/api/detection/rules", "/api/detection/evaluate",
    "/api/forensics/timeline", "/api/forensics/report",
    "/api/threat-intel/iocs", "/api/threat-intel/match",
    "/api/topology", "/api/soar/playbooks", "/api/soar/runs",
    "/api/faculty/students", "/api/faculty/assignments",
    "/api/faculty/report", "/api/ai/evaluate-full",
    "/api/twin", "/api/twin/snapshots", "/api/reconstruction",
    "/api/coverage", "/api/detection/validate",
    "/api/detection/validation-runs", "/api/posture",
    "/api/adaptive/recommendations", "/api/replay",
    "/api/validation/campaigns", "/api/validation/controls",
    "/api/validation/gaps", "/api/validation/simulations",
    "/api/validation/assessment", "/api/detection/lifecycle",
    "/api/autonomous/catalogue", "/api/autonomous/requests",
    "/api/replay/annotations",
    # action sub-routes (some built as "/" + verb in runAction)
    '"/" + verb', '"vm-start"', '"vm-stop"', '"vm-snapshot"', '"vm-restore"',
    '"/delete"', '"/isolation"', '"/ack"', '"/close"',
    '"exercise-start"', '"exercise-stop"', '"exercise-complete"',
    '"exercise-retest"', '"/responses"', '"/approve"', '"/reject"', '"/result"', 
]


class FrontendFilesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (WEB / "index.html").read_text(encoding="utf-8")
        cls.js = (WEB / "app.js").read_text(encoding="utf-8")
        cls.css = (WEB / "styles.css").read_text(encoding="utf-8")

    def test_files_exist_and_are_linked(self):
        for name in ("index.html", "app.js", "styles.css"):
            self.assertTrue((WEB / name).is_file(), name)
        self.assertIn('href="styles.css"', self.html)
        self.assertIn('src="app.js"', self.html)

    def test_twentyseven_nav_pages(self):
        nav = re.findall(r'data-page="([a-z]+)"', self.html)
        self.assertEqual(len(nav), 27, nav)
        self.assertEqual(len(set(nav)), 27)
        for title in NAV_PAGES:
            self.assertIn(title, self.html)
            self.assertIn(title, self.js)  # PAGES map keeps titles in sync

    def test_login_view_and_demo_banner(self):
        self.assertIn('id="login-form"', self.html)
        self.assertIn('id="demo-banner"', self.html)
        self.assertIn("Demo data", self.html)
        self.assertIn("synthetic", self.html.lower())
        self.assertIn("demo_data", self.js)

    def test_api_routes_referenced(self):
        for route in API_ROUTES:
            self.assertIn(route, self.js, route)

    def test_list_normalisation_helper(self):
        self.assertIn("function items(", self.js)
        self.assertIn(".items", self.js)

    def test_escape_html_defined_and_used(self):
        self.assertIn("function escapeHtml(", self.js)
        for entity in ("&amp;", "&lt;", "&gt;", "&quot;", "&#39;"):
            self.assertIn(entity, self.js)
        self.assertGreaterEqual(self.js.count("esc("), 30)

    def test_no_unescaped_innerhtml_interpolation(self):
        # Every template-style interpolation is banned outright; HTML is
        # built by concatenation through esc()/chip()/table() helpers.
        self.assertNotIn("${", self.js)
        # innerHTML assignments must not concatenate a bare data variable:
        # they receive helper output, escaped text, or fixed strings.
        for line in self.js.splitlines():
            if "function content(html)" in line:
                continue  # the single sink; callers pass helper-built HTML
            if "innerHTML =" in line or "innerHTML +=" in line:
                self.assertNotRegex(
                    line, r"innerHTML \+?= [a-zA-Z_$][\w.]*\s*;",
                    f"suspicious raw innerHTML assignment: {line.strip()}",
                )

    def test_no_external_assets(self):
        for text, name in ((self.html, "html"), (self.js, "js"), (self.css, "css")):
            self.assertNotRegex(text, r"https?://", f"external URL in {name}")
            self.assertNotIn("@import", text)
            self.assertNotIn("url(", text)
        self.assertNotIn("cdn", (self.html + self.js + self.css).lower())

    def test_no_gradient_or_animation_css(self):
        self.assertNotIn("gradient", self.css.lower())
        self.assertNotIn("@keyframes", self.css)
        self.assertNotIn("animation", self.css)

    def test_dense_enterprise_styling(self):
        self.assertIn("tabular-nums", self.css)
        self.assertRegex(self.css, r"font-size:\s*1[234]px")
        self.assertIn(".sidebar", self.css)
        self.assertIn(".chip", self.css)

    def test_mock_and_synthetic_labelling(self):
        combined = (self.html + self.js).lower()
        self.assertIn("mock", combined)
        self.assertIn("not connected", combined)
        self.assertIn("synthetic", combined)
        self.assertIn("mock_services", self.js)

    def test_honest_empty_states(self):
        self.assertGreaterEqual(self.js.count("No "), 10)
        self.assertIn("empty", self.css)


if __name__ == "__main__":
    unittest.main()
