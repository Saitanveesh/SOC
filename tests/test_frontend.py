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
    "/api/twin", "/api/twin/snapshots", "/api/twin/whatif",
    "/api/reconstruction",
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

    def test_thirtytwo_nav_pages(self):
        nav = re.findall(r'data-page="([a-z]+)"', self.html)
        self.assertEqual(len(nav), 32, nav)
        self.assertEqual(len(set(nav)), 32)
        for title in NAV_PAGES:
            self.assertIn(title, self.html)
            self.assertIn(title, self.js)  # PAGES map keeps titles in sync

    def test_login_view_and_demo_banner(self):
        self.assertIn('id="login-form"', self.html)
        self.assertIn('id="demo-banner"', self.html)
        self.assertIn("Training mode", self.html)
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


class ShellAndLayoutTokenTest(unittest.TestCase):
    """Enterprise shell + docs/ui-standards.md layout tokens."""

    @classmethod
    def setUpClass(cls):
        cls.html = (WEB / "index.html").read_text(encoding="utf-8")
        cls.js = (WEB / "app.js").read_text(encoding="utf-8")
        cls.css = (WEB / "styles.css").read_text(encoding="utf-8")

    def test_app_shell_regions(self):
        for marker in ('class="command-bar"', 'id="page-title"',
                       'id="mode-badge"', 'id="health-badge"',
                       'id="refresh-btn"', 'id="user-box"',
                       'id="logout-btn"', 'id="global-search"',
                       'id="main-nav"', 'id="content"',
                       'id="inspector"', 'id="inspector-title"',
                       'id="inspector-body"', 'id="inspector-close"',
                       'id="status-bar"', 'id="status-mode"',
                       'id="status-health"', 'id="status-freshness"',
                       'id="status-connection"'):
            self.assertIn(marker, self.html, marker)

    def test_grouped_collapsible_navigation(self):
        groups = re.findall(r'data-nav-group="([a-z-]+)"', self.html)
        self.assertEqual(groups, [
            "operations", "infrastructure", "security-monitoring",
            "investigations", "digital-twin", "validation",
            "automation", "training", "administration"])
        for title in ("Operations", "Infrastructure",
                      "Security Monitoring", "Investigations",
                      "Digital Twin", "Validation", "Automation",
                      "Training", "Administration"):
            self.assertIn(title, self.html)
        self.assertIn('aria-expanded="true"', self.html)
        self.assertIn("data-nav-items=", self.html)
        self.assertIn("data-nav-group", self.js)  # toggle handler

    def test_design_tokens(self):
        self.assertIn(":root", self.css)
        for token in ("--charcoal", "--graphite", "--grey",
                      "--critical", "--warning", "--verified",
                      "--unknown", "--border", "--radius"):
            self.assertIn(token, self.css, token)
        # Body 13px, tables 13px, page title within 20-24px.
        self.assertRegex(self.css, r"body \{[^}]*font-size:\s*13px")
        self.assertRegex(self.css, r"table \{[^}]*font-size:\s*13px")
        title = re.search(r"h1 \{ font-size: (\d+)px", self.css)
        self.assertIsNotNone(title)
        self.assertTrue(20 <= int(title.group(1)) <= 24)
        # Monospace technical text, system font stack, offline.
        self.assertIn("Consolas", self.css)
        self.assertIn("-apple-system", self.css)
        # Rectangular controls: no radius above 3px anywhere.
        for radius in re.findall(r"border-radius:\s*(\d+)px", self.css):
            self.assertLessEqual(int(radius), 3)
        self.assertNotRegex(self.js, r'rx="([4-9]|\d\d+)"')

    def test_no_decorative_css_or_emoji(self):
        css = self.css.lower()
        for banned in ("gradient", "box-shadow", "text-shadow",
                       "backdrop-filter", "@keyframes", "animation",
                       "glow", "neon"):
            self.assertNotIn(banned, css, banned)
        combined = self.html + self.js + self.css
        emoji = re.findall(
            "[\U0001F300-\U0001FAFF\u2600-\u27BF\uFE0F]", combined)
        self.assertEqual(emoji, [])
        # No purple/blue decorative palette left in web files.
        for hexcode in ("#7d3c98", "#4d9de0", "#14509e", "#2e6da4",
                        "#c9b8e4", "#f0eaf8"):
            self.assertNotIn(hexcode, combined.lower(), hexcode)

    def test_responsive_breakpoints_and_table_scroll(self):
        for width in ("2200px", "1500px", "1100px", "760px"):
            self.assertIn(width, self.css, width)
        self.assertRegex(self.css,
                         r"\.table-wrap \{ overflow-x: auto")
        self.assertIn("min-width: 0", self.css)  # no horizontal overlap

    def test_keyboard_and_states(self):
        self.assertIn('e.key === "/"', self.js)       # search focus
        self.assertIn('e.key === "Escape"', self.js)  # close inspector
        self.assertIn("closeInspector", self.js)
        self.assertIn(":focus-visible", self.css)
        for kind in ("loading", "empty", "disconnected", "stale",
                     "permission"):
            self.assertIn(".state-" + kind, self.css, kind)
            self.assertIn('"' + kind + '"', self.js, kind)
        self.assertIn("disabled title=", self.js)  # disabled + reason

    def test_in_memory_context_no_web_storage(self):
        self.assertIn("const appState = {", self.js)
        self.assertIn("selectedAssetId", self.js)
        self.assertNotIn("localStorage", self.js)
        self.assertNotIn("sessionStorage", self.js)


class DenseTableHelperTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = (WEB / "app.js").read_text(encoding="utf-8")
        cls.css = (WEB / "styles.css").read_text(encoding="utf-8")

    def test_generic_helper_features(self):
        for marker in ("function table(", "function denseTableInner(",
                       "function mountTable(", "function mountTables(",
                       "function filterRows(", "function sortRows(",
                       "function paginateRows(",
                       "data-dt-search", "data-dt-sort",
                       "data-dt-prev", "data-dt-next",
                       "data-dt-pagesize", "data-dt-expand",
                       "data-dt-from", "data-dt-to",
                       "aria-sort", "inspectRecord"):
            self.assertIn(marker, self.js, marker)
        for cls in (".dense-toolbar", ".dense-pagination",
                    ".detail-row", ".selected-row"):
            self.assertIn(cls, self.css, cls)

    def test_helper_applied_to_major_list_pages(self):
        for table_id in ("events-table", "alerts-table",
                         "assets-table", "incidents-table",
                         "validation-campaigns", "validation-controls",
                         "validation-gaps", "faculty-students",
                         "faculty-assignments"):
            self.assertIn('id: "' + table_id + '"', self.js, table_id)
        # Time-range filters on the time-based lists.
        self.assertGreaterEqual(self.js.count('timeField: "timestamp"'), 2)
        self.assertIn('timeField: "created_at"', self.js)


class TwinWorkspaceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = (WEB / "app.js").read_text(encoding="utf-8")
        cls.css = (WEB / "styles.css").read_text(encoding="utf-8")

    def test_workspace_regions_and_toolbar(self):
        for marker in ('id="twin-workspace"', 'id="twin-toolbar"',
                       'id="twin-search"', 'data-twin-view="physical"',
                       'data-twin-view="logical"', 'id="twin-group"',
                       'id="twin-snapshot-select"',
                       'id="twin-sync-status"',
                       'id="twin-left-panel"', 'id="twin-hierarchy"',
                       'id="twin-provenance-filters"',
                       'id="twin-type-filter"',
                       'id="twin-canvas-wrap"', 'id="twin-legend"',
                       'id="twin-timeline"', 'id="twin-left-toggle"',
                       'id="twin-timeline-toggle"',
                       'data-twin-zoom="in"', 'data-twin-zoom="out"',
                       'data-twin-zoom="reset"'):
            self.assertIn(marker, self.js, marker)

    def test_graph_interactions_and_symbols(self):
        for marker in ("function renderTwinGraph(",
                       "function twinLayout(",
                       "function nodeSymbol(",
                       "function twinNodeType(",
                       "function selectTwinNode(",
                       '"wheel"', "pointerdown", "pointermove",
                       "search-hit", "dimmed"):
            self.assertIn(marker, self.js, marker)
        for node_type in ("server", "endpoint", "vm", "switch",
                          "firewall", "segment", "agent", "service"):
            self.assertIn(node_type + ":", self.js, node_type)
        # Deterministic layout, large-graph guard at 500 nodes.
        self.assertNotIn("Math.random", self.js)
        self.assertIn("TWIN_NODE_CAP = 500", self.js)
        self.assertIn("Large graph guard", self.js)

    def test_edge_styles_and_legend(self):
        for cls in ("edge-observed", "edge-configured",
                    "edge-inferred", "edge-stale", "edge-incident"):
            self.assertIn("." + cls, self.css, cls)
            self.assertIn(cls, self.js, cls)
        self.assertIn("stroke-dasharray", self.css)

    def test_whatif_prediction_ui(self):
        for marker in ('id="twin-whatif-form"',
                       'id="twin-whatif-action"',
                       'id="twin-whatif-target"',
                       'id="twin-whatif-add"',
                       'id="twin-whatif-run"',
                       '"/api/twin/whatif"',
                       "{ changes: changes }",
                       "Prediction", "not observed state",
                       "What-if prediction unavailable"):
            self.assertIn(marker, self.js, marker)


if __name__ == "__main__":
    unittest.main()


class PresentationLayerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")

    def test_human_readable_mapping(self):
        for text in ("Training document modified",
                     "Network connection recorded",
                     "Failed login attempt", "Windows Workstation",
                     "Monitoring Server", "Registered — not yet connected",
                     "Last update overdue", "Unconfirmed",
                     "function displayName(", "function displayText(",
                     "function fmtTime("):
            self.assertIn(text, self.js, text)

    def test_twin_node_minimal_no_iso(self):
        self.assertIn("function twinNodeWidth(", self.js)
        self.assertIn('data-twin-zoom="fit"', self.js)
        self.assertIn('id="twin-fullscreen"', self.js)
        # Node body must not interpolate the raw ISO timestamp.
        node = self.js.split("const name = displayName", 1)[1][:1600]
        self.assertNotIn('esc(prov + (n.last_seen', node)
        self.assertIn("truncateText(name, 28)", self.js)

    def test_timeline_investigation_table(self):
        self.assertIn('id: "twin-timeline-table"', self.js)
        for col in ('"timestamp"', '"title"', '"severity"', '"system"',
                    '"category"', '"source"', '"status"'):
            self.assertIn(col, self.js, col)

    def test_no_raw_json_validation_summary(self):
        self.assertNotIn("gaps_by_severity: JSON.stringify", self.js)


class ResearchWorkspaceTest(unittest.TestCase):
    """Research workspace page: contract routes, sections, honesty."""

    @classmethod
    def setUpClass(cls):
        cls.js = (WEB / "app.js").read_text(encoding="utf-8")
        cls.css = (WEB / "styles.css").read_text(encoding="utf-8")
        start = cls.js.index("async function pageResearch()")
        end = cls.js.index("async function pageExerciseRun()")
        cls.page = cls.js[start:end]

    def test_workspace_api_contract(self):
        for route in ('loadPageData("/api/research/workspace")',
                      '"/api/research/experiments"',
                      "/api/research/export?format=json",
                      "/api/research/export?format=csv",
                      "/api/research/plots/"):
            self.assertIn(route, self.js, route)
        # The old overview endpoint is no longer the research page.
        self.assertNotIn('loadPageData("/api/research")', self.js)

    def test_workspace_sections_in_order(self):
        sections = [
            "Experiment management",
            "Configuration A/B comparison",
            "Live measurement status",
            "Baseline comparison",
            "Historical experiments",
            "Statistical analysis summary",
            "Evidence inspection",
            "Research graphs",
            "Dataset export",
        ]
        positions = [self.page.index('section("' + name + '"')
                     for name in sections]
        self.assertEqual(positions, sorted(positions), sections)
        self.assertIn("Metric definitions", self.page)

    def test_create_experiment_form(self):
        self.assertIn('id="research-experiment-form"', self.page)
        for field in ("objective", "hypothesis", "configuration",
                      "scenario"):
            self.assertIn('name="' + field + '"', self.page, field)
        self.assertIn('wireForm("research-experiment-form", "research"',
                      self.page)

    def test_fairness_and_unavailable_honesty(self):
        self.assertIn("fairness_status", self.page)
        self.assertIn("function researchFairness(", self.js)
        self.assertIn('"Unavailable"', self.js)
        self.assertIn("not zero", self.page)
        self.assertIn("Development ", self.page)
        self.assertIn("fixture data.", self.page)
        self.assertIn("data_origin", self.page)
        self.assertIn("not measured laboratory evidence", self.page)

    def test_graphs_rendered_as_img_from_plot_endpoint(self):
        self.assertIn("function researchPlotUrl(", self.js)
        self.assertIn("<img src=", self.page)
        self.assertIn("Research graph: ", self.page)
        self.assertIn(".research-plot img", self.css)
        self.assertIn(".chip.not_fair", self.css)
        self.assertIn(".chip.development_fixture", self.css)
