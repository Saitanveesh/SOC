"""UI contract tests: every page, endpoint, form and role.

Static half parses web/index.html + web/app.js + src/soc/server.py
routes and cross-checks them. Live half drives SOCApplication.handle
(no sockets) as each role and checks the status code of every
page's primary API calls, so a page that only works for admin is
caught here rather than in the lab.
"""

import json
import re
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.demo import seed_demo
from soc.server import SOCApplication

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
JS = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
SERVER = (ROOT / "src" / "soc" / "server.py").read_text(encoding="utf-8")

# Grouped navigation order (docs/ui-standards.md): Operations,
# Infrastructure, Security Monitoring, Investigations, Digital
# Twin, Validation, Automation, Training, Administration.
EXPECTED_PAGES = [
    "overview", "assets", "vms", "network", "events", "alerts",
    "incidents", "redteam", "blueteam", "sandbox", "topology",
    "health", "detection",
    "intel", "coverage", "forensics", "reconstruction", "replay",
    "reports", "twin", "posture", "validation", "research",
    "automation", "soar", "adaptive", "ai", "exercises",
    "exerciserun", "training", "faculty", "settings",
]

# Primary GET calls each page makes on load (from app.js renderers).
PAGE_ENDPOINTS = {
    "overview": ["/api/overview"],
    "assets": ["/api/assets"],
    "vms": ["/api/vms", "/api/vm-templates"],
    "network": ["/api/network"],
    "events": ["/api/events?limit=100&offset=0"],
    "alerts": ["/api/alerts"],
    "incidents": ["/api/incidents"],
    "exercises": ["/api/exercises", "/api/scenarios"],
    "sandbox": ["/api/sandbox"],
    "automation": ["/api/automation", "/api/automation/responses"],
    "detection": ["/api/detection/rules", "/api/detection/mitre",
                  "/api/detection/lifecycle"],
    "forensics": ["/api/forensics/timeline", "/api/forensics/report"],
    "intel": ["/api/threat-intel/iocs"],
    "topology": ["/api/topology"],
    "twin": ["/api/twin", "/api/twin/snapshots"],
    "reconstruction": ["/api/reconstruction"],
    "coverage": ["/api/coverage", "/api/detection/validation-runs"],
    "posture": ["/api/posture"],
    "adaptive": ["/api/adaptive/recommendations"],
    "replay": ["/api/replay"],
    "soar": ["/api/soar/playbooks", "/api/soar/runs"],
    "faculty": ["/api/faculty/assignments", "/api/faculty/report"],
    "redteam": ["/api/redteam"],
    "blueteam": ["/api/blueteam"],
    "exerciserun": ["/api/exercise-runs"],
    "training": ["/api/training"],
    "research": ["/api/research/workspace"],
    "ai": ["/api/ai/evaluate", "/api/ai/evaluate-full",
           "/api/ai/simulations"],
    "reports": ["/api/exercises", "/api/evidence"],
    "health": ["/api/health"],
    "validation": ["/api/validation/campaigns",
                   "/api/validation/controls",
                   "/api/validation/gaps",
                   "/api/validation/simulations",
                   "/api/autonomous/catalogue",
                   "/api/autonomous/requests"],
    "settings": ["/api/mfa/status", "/api/sessions"],
}

PASSWORDS = {
    "admin": "demo-admin-change-me",
    "analyst": "demo-analyst-change-me",
    "viewer": "demo-viewer-change-me",
    "faculty1": "Faculty-Pass-123!",
    "student1": "Student-Pass-123!",
}
ROLES = {
    "admin": "admin", "analyst": "analyst", "viewer": "viewer",
    "faculty1": "faculty", "student1": "student",
}


def server_routes():
    """(method, path-template) pairs parsed from server.py add() calls."""
    routes = set()
    for method, pattern in re.findall(
        r'add\("([A-Z]+)",\s*r"([^"]+)"', SERVER
    ):
        template = re.sub(r"\(\?P<\w+>\[\^/\]\+\)", "{id}", pattern)
        routes.add((method, template))
    # Loop-registered action routes: expand with the action tuples
    # that appear in server.py for each prefix.
    loop_actions = {
        "/api/vms/{id}/": ("start", "stop", "snapshot", "restore",
                           "delete"),
        "/api/exercises/{id}/": ("start", "stop", "complete", "retest"),
        "/api/automation/responses/{id}/": ("approve", "reject",
                                            "result"),
        "/api/adaptive/recommendations/{id}/": (
            "approve", "reject", "remediate", "evaluate"),
        "/api/detection/lifecycle/{id}/": (
            "validate", "approve", "prepare-deployment",
            "rollback", "retire"),
    }
    for method, pattern in re.findall(
        r'add\("([A-Z]+)",\s*rf"([^"]+)"', SERVER
    ):
        template = re.sub(r"\(\?P<\w+>\[\^/\]\+\)", "{id}", pattern)
        for prefix, actions in loop_actions.items():
            if template.startswith(prefix):
                for action in actions:
                    routes.add(
                        (method, template.replace("{action}", action))
                    )
    return routes


def js_endpoints():
    """API path literals referenced by app.js, query strings stripped."""
    found = set()
    for literal in re.findall(r'["\'](/api/[^"\']*)["\']', JS):
        found.add(literal.split("?")[0])
    return found


class StaticContractTests(unittest.TestCase):
    def test_thirtytwo_pages_nav_render_and_titles(self):
        nav = re.findall(r'data-page="([a-z]+)"', HTML)
        self.assertEqual(nav, EXPECTED_PAGES)
        pages_block = re.search(r"const PAGES = \{(.*?)\};", JS, re.S)
        self.assertIsNotNone(pages_block)
        titled = re.findall(r"(\w+):", pages_block.group(1))
        self.assertEqual(sorted(titled), sorted(EXPECTED_PAGES))
        render_block = re.search(r"const RENDER = \{(.*?)\};", JS, re.S)
        self.assertIsNotNone(render_block)
        rendered = dict(re.findall(
            r"(\w+):\s*(page\w+)", render_block.group(1)
        ))
        self.assertEqual(sorted(rendered), sorted(EXPECTED_PAGES))
        for page, function in rendered.items():
            self.assertIn(f"async function {function}(", JS, page)

    def test_every_page_has_empty_state_text(self):
        bodies = re.split(r"async function (page\w+)\(", JS)
        # bodies: [pre, name, body, name, body, ...]
        page_bodies = {
            bodies[i]: bodies[i + 1] for i in range(1, len(bodies) - 1, 2)
        }
        self.assertEqual(len(page_bodies), 32, sorted(page_bodies))
        for name, body in page_bodies.items():
            self.assertIn("No ", body, f"{name} has no empty-state text")

    # Endpoints the UI calls defensively before the backend lands:
    # the twin what-if section posts {changes: [...]} and renders a
    # graceful unavailable state on 404. Remove from this set once
    # POST /api/twin/whatif is registered in server.py.
    PENDING_ENDPOINTS = set()  # whatif route registered

    def test_every_js_endpoint_exists_in_server_routes(self):
        routes = server_routes()
        templates = {template for _, template in routes}
        for endpoint in sorted(js_endpoints()):
            if endpoint in templates:
                continue
            if endpoint in self.PENDING_ENDPOINTS:
                self.assertIn("What-if prediction unavailable", JS)
                continue
            # Dynamic suffix: "/api/reports/" + encodeURIComponent(id)
            if endpoint.endswith("/") and any(
                template.startswith(endpoint) for template in templates
            ):
                continue
            # "/api/events?" style literals were stripped to the base.
            self.fail(f"app.js calls {endpoint} but server.py has no "
                      f"such route (routes: {sorted(templates)})")

    def test_page_primary_endpoints_are_real_routes(self):
        routes = server_routes()
        for page, endpoints in PAGE_ENDPOINTS.items():
            for endpoint in endpoints:
                path = endpoint.split("?")[0]
                self.assertIn(("GET", path), routes, (page, path))

    def test_every_form_has_a_handler(self):
        form_ids = set(re.findall(r'id="([\w-]+-form)"', HTML + JS))
        self.assertGreaterEqual(len(form_ids), 15, form_ids)
        for form_id in sorted(form_ids):
            self.assertTrue(
                f'getElementById("{form_id}")' in JS
                or f'wireForm("{form_id}"' in JS,
                f"form {form_id} has no submit handler",
            )
        self.assertIn('getElementById("report-download")', JS)
        self.assertIn('getElementById("logout-btn")', JS)
        self.assertIn('getElementById("refresh-btn")', JS)

    def test_every_row_action_has_a_case(self):
        actions = set(re.findall(r'actionBtn\("([\w-]+)"', JS))
        self.assertGreaterEqual(len(actions), 15, actions)
        for action in sorted(actions):
            self.assertIn(f'case "{action}"', JS, action)

    def test_get_element_by_id_targets_exist(self):
        referenced = set(re.findall(r'getElementById\("([\w-]+)"\)', JS))
        defined = set(re.findall(r'id="([\w-]+)"', HTML + JS))
        self.assertEqual(referenced - defined, set())

    def test_xss_escaping_contract(self):
        self.assertIn("function escapeHtml(", JS)
        self.assertNotIn("${", JS)  # no template interpolation at all
        self.assertGreaterEqual(JS.count("esc("), 30)
        for line in JS.splitlines():
            if 'el.innerHTML = html' in line:
                continue  # central renderer; callers build escaped HTML
            if "innerHTML =" in line or "innerHTML +=" in line:
                self.assertNotRegex(
                    line, r"innerHTML \+?= [a-zA-Z_$][\w.]*\s*;",
                    line.strip(),
                )

    def test_form_field_contracts_fixed_in_this_pass(self):
        # Incidents: server requires summary/alert_id/exercise/instance.
        self.assertIn('name="summary" required', JS)
        self.assertIn('name="alert_id" required', JS)
        # Evidence: platform requires a SHA-256.
        self.assertIn('name="sha256" required', JS)
        # Import: real formats only, exercise_id required.
        self.assertIn('"wazuh", "suricata", "sysmon", "zeek", "linux"', JS)
        self.assertNotIn('"json", "generic"', JS)
        # Assets/VMs: only real role names.
        self.assertNotIn('"network", "other"', JS)
        self.assertNotIn('"blue-team", "other"', JS)
        # Alerts act on alert_id, not a missing id field.
        self.assertIn("r.alert_id || r.id", JS)
        # Exercise start confirms the clean snapshot.
        self.assertIn("snapshot_confirmed: true", JS)
        # SOAR approval is two-phase: a second signed-in person
        # records approval via the approve endpoint, never typed in.
        self.assertNotIn('prompt("Approver', JS)
        self.assertIn('"/approve"', JS)
        self.assertNotIn("approved_by: needsApproval", JS)
        # Students are kept on faculty/settings plus own replay.
        self.assertIn(
            'STUDENT_PAGES = ["faculty", "settings", "replay", "training"]', JS)
        # String rows (mock_services) cannot crash table().
        self.assertIn("{ value: r }", JS)


class RolePageStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = str(Path(cls.tmp.name) / "soc.db")
        seed_demo(cls.db)
        cls.app = SOCApplication(cls.db)
        platform = cls.app.domain.platform
        platform.create_user("faculty1", PASSWORDS["faculty1"], "faculty")
        platform.create_user("student1", PASSWORDS["student1"], "student")
        cls.app.domain.faculty.create_student(
            "student1", "Student One", "class-a"
        )
        cls.cookies = {}
        for username in PASSWORDS:
            status, headers, body = cls.call(
                None, "POST", "/api/login",
                {"username": username, "password": PASSWORDS[username]},
            )
            assert status == 200, (username, body)
            cls.cookies[username] = headers["Set-Cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def call(cls, username, method, path, body=None):
        headers = {"Content-Type": "application/json"}
        if username:
            headers["Cookie"] = cls.cookies[username]
        data = json.dumps(body).encode() if body is not None else b""
        status, response_headers, payload = cls.app.handle(
            method, path, headers, data
        )
        try:
            parsed = json.loads(payload) if payload else {}
        except json.JSONDecodeError:
            parsed = payload.decode(errors="replace")
        return status, response_headers, parsed

    def expected_status(self, role, page, endpoint):
        if page == "faculty":
            return 200 if role in ("admin", "faculty", "student") else 403
        if page == "training":
            return 200  # tracks visible to every role incl. student
        if page == "settings":
            return 200  # own MFA status + sessions, every role
        if role == "student":
            return 403  # viewer-rank pages
        return 200

    def test_page_endpoints_per_role(self):
        failures = []
        for username, role in ROLES.items():
            for page, endpoints in PAGE_ENDPOINTS.items():
                for endpoint in endpoints:
                    status, _, body = self.call(username, "GET", endpoint)
                    expected = self.expected_status(role, page, endpoint)
                    if status != expected:
                        failures.append(
                            f"{role} {page} {endpoint}: "
                            f"{status} != {expected} ({body})"
                        )
        self.assertEqual(failures, [])

    def test_settings_admin_endpoints_per_role(self):
        for username, role in ROLES.items():
            for endpoint in ("/api/settings", "/api/users", "/api/audit"):
                status, _, _ = self.call(username, "GET", endpoint)
                self.assertEqual(
                    status, 200 if role == "admin" else 403,
                    (role, endpoint),
                )
            status, _, _ = self.call(username, "GET", "/api/security")
            self.assertEqual(
                status, 403 if role == "student" else 200, role
            )

    def test_static_files_and_login_page(self):
        for path, marker in (
            ("/", 'data-page="overview"'),
            ("/", 'id="inspector"'),
            ("/", 'id="status-bar"'),
            ("/index.html", 'id="login-form"'),
            ("/app.js", "const PAGES"),
            ("/styles.css", ".sidebar"),
        ):
            status, headers, payload = self.app.handle("GET", path, {}, b"")
            self.assertEqual(status, 200, path)
            self.assertIn(marker, payload.decode(errors="replace"), path)
        status, _, _ = self.app.handle("GET", "/api/overview", {}, b"")
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
