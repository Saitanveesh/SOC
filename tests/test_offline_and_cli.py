"""Offline-compatibility and CLI tests.

The offline test is a source check: foundation code must not import
network or shell facilities at all. It proves the code cannot make
external calls, not that a future lab is isolated (that is a lab
acceptance test).
"""

import ast
import unittest

import helpers
from soc.cli import main

BANNED_MODULES = {
    "socket",
    "urllib",
    "http",
    "requests",
    "subprocess",
    "ftplib",
    "smtplib",
    "telnetlib",
}
BANNED_CALLS = {"system", "popen", "eval", "exec"}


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
                        if alias.name.split(".")[0] in BANNED_MODULES:
                            problems.append(f"{path.name}: imports {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    if (node.module or "").split(".")[0] in BANNED_MODULES:
                        problems.append(f"{path.name}: imports {node.module}")
                elif isinstance(node, ast.Call) and isinstance(
                    node.func, ast.Attribute
                ):
                    if node.func.attr in BANNED_CALLS:
                        problems.append(f"{path.name}: calls .{node.func.attr}()")
        self.assertEqual(problems, [])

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
