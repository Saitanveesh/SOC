"""Offline-compatibility and CLI tests.

The offline test is a source check: foundation code must not import
network or shell facilities at all. It proves the code cannot make
external calls, not that a future lab is isolated (that is a lab
acceptance test).

Precise relaxations exist for local/lab services: ``http.server``
only by ``src/soc/server.py`` (loopback by default) and
``http.client`` only by ``ai_service.py`` (local model, refuses
non-local endpoints), ``proxmox.py`` and ``wazuh.py`` (real lab
API clients, HTTPS + private/allowlisted hosts only), and
``urllib.parse`` (text parsing only, no network) in ``mfa.py`` and
``threat_intel.py``. Everything
else network- or shell-shaped stays banned everywhere.
"""

import ast
import unittest

import helpers
from soc.cli import main

BANNED_MODULES = {
    "socket",
    "urllib",
    "requests",
    "subprocess",
    "ftplib",
    "smtplib",
    "telnetlib",
}
# The only allowed http imports, keyed by the one file allowed each.
ALLOWED_HTTP_IMPORTS = {
    "server.py": {"http.server"},
    "ai_service.py": {"http.client"},
    "proxmox.py": {"http.client"},
    "wazuh.py": {"http.client"},
}
BANNED_CALLS = {"system", "popen", "eval", "exec"}


ALLOWED_URLLIB_PARSE = {"mfa.py", "threat_intel.py"}
# doctor.py may bind-and-close a local port to check availability;
# it never connects out.
ALLOWED_SOCKET = {"doctor.py"}


def _import_problems(path, module_name):
    top = module_name.split(".")[0]
    if module_name == "urllib.parse" and path.name in ALLOWED_URLLIB_PARSE:
        return []
    if module_name == "socket" and path.name in ALLOWED_SOCKET:
        return []
    if top in BANNED_MODULES:
        return [f"{path.name}: imports {module_name}"]
    if top == "http" and module_name not in ALLOWED_HTTP_IMPORTS.get(
        path.name, set()
    ):
        return [f"{path.name}: imports {module_name}"]
    return []


class OfflineCompatibilityTests(unittest.TestCase):
    def test_foundation_code_has_no_network_or_shell_access(self):
        source_files = sorted((helpers.ROOT / "src").rglob("*.py"))
        self.assertTrue(source_files)
        problems = []
        for path in source_files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        problems.extend(_import_problems(path, alias.name))
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        problems.extend(_import_problems(path, node.module))
                elif isinstance(node, ast.Call) and isinstance(
                    node.func, ast.Attribute
                ):
                    if node.func.attr in BANNED_CALLS:
                        problems.append(f"{path.name}: calls .{node.func.attr}()")
        self.assertEqual(problems, [])

    def test_model_client_refuses_public_endpoint(self):
        from soc.ai_service import LocalHTTPModelClient

        for endpoint in (
            "http://8.8.8.8:11434/analyse",
            "http://example.com/analyse",
            # Audit fix: plain HTTP off loopback is refused;
            # HTTPS on loopback/private is the secure path.
            "http://192.168.1.50:11434/analyse",
        ):
            with self.assertRaises(ValueError, msg=endpoint):
                LocalHTTPModelClient(endpoint)
        # Loopback and private lab addresses are accepted.
        LocalHTTPModelClient("http://127.0.0.1:11434/analyse")
        LocalHTTPModelClient("http://localhost:11434/analyse")
        LocalHTTPModelClient("https://127.0.0.1/analyse")
        LocalHTTPModelClient("https://192.168.1.50:11434/analyse")

    def test_server_default_host_is_loopback(self):
        import inspect

        from soc import server

        self.assertEqual(server.DEFAULT_HOST, "127.0.0.1")
        default = inspect.signature(server.make_server).parameters["host"].default
        self.assertEqual(default, "127.0.0.1")

    def test_no_runtime_dependencies_declared(self):
        pyproject = (helpers.ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", pyproject)


class CliTests(unittest.TestCase):
    def test_validate_fictional_example_succeeds(self):
        code = main(
            ["validate-config", str(helpers.ROOT / "config/lab.fictional.example.json")]
        )
        self.assertEqual(code, 0)

    def test_validate_template_example(self):
        path = str(helpers.ROOT / "config/lab.example.json")
        self.assertEqual(main(["validate-config", "--template", path]), 0)
        self.assertEqual(main(["validate-config", path]), 1)

    def test_missing_file_exit_code(self):
        code = main(["validate-config", str(helpers.ROOT / "config/nope.json")])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
