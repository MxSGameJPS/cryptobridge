# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Saulo Pavanello
"""Bounded synthetic contract tests, not scanner parity or full MCP validation."""
import asyncio
from importlib import metadata
from itertools import product
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from semgrep.target_manager import TargetManager


class SemgrepContracts(unittest.TestCase):
    def test_rule_path_matching(self):
        cases = [
            ("*.js", "/src/main.js", True),
            ("*.js", "/src/.hidden.js", True),
            ("*.js", "/src/main.ts", False),
            ("src/*.js", "/src/main.js", True),
            ("src/*.js", "/src/deep/main.js", False),
            ("src/*.js", "/other/src/main.js", False),
            ("src/**", "/src/deep/main.js", True),
            ("src/**", "/src2/deep/main.js", False),
            ("vendor/", "/src/vendor/main.js", True),
            ("vendor/", "/src/vendor2/main.js", False),
            ("/src/main.js", "/src/main.js", True),
            ("/src/main.js", "/other/src/main.js", False),
        ]
        for pattern, path, expected in cases:
            with self.subTest(pattern=pattern,path=path):
                compiled = TargetManager.preprocess_path_patterns([pattern])
                self.assertEqual(any(TargetManager._globmatch(path, p) for p in compiled), expected)

    def test_mcp_import_contract(self):
        import semgrep.commands.mcp
        import semgrep.mcp.server
        import semgrep.mcp.semgrep_context
        import semgrep.mcp.utilities.utils
        import semgrep.mcp.utilities.tracing
        import semgrep.mcp.utilities.token_verifier

        for module in (semgrep.commands.mcp, semgrep.mcp.server, semgrep.mcp.semgrep_context,
                       semgrep.mcp.utilities.utils, semgrep.mcp.utilities.tracing,
                       semgrep.mcp.utilities.token_verifier):
            with self.subTest(module=module.__name__):
                self.assertIsNotNone(module)

    def test_variant_mcp_command_fails_closed(self):
        if metadata.version("semgrep") != "1.189.0+cryptobridge.1":
            self.fail("Expected the identified local scan-only variant")
        with tempfile.TemporaryDirectory(prefix="cb-mcp-disabled-") as directory:
            options = {"cwd": directory, "env": {"PATH": "/usr/bin:/bin", "HOME": directory,
                       "LANG": "C.UTF-8", "SEMGREP_SEND_METRICS": "off"},
                       "capture_output": True, "text": True, "timeout": 20, "check": False,
                       "shell": False}
            results = (
                subprocess.run(["semgrep", "mcp", "--transport", "stdio"],
                               executable=self.entrypoint("semgrep"), **options),
                subprocess.run(["pysemgrep", "mcp", "--transport", "stdio"],
                               executable=self.entrypoint("pysemgrep"), **options),
            )
            for result in results:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("CryptoBridge experimental scan-only wheel", result.stderr)

    def entrypoint(self, name):
        self.assertIn(name, ("semgrep", "pysemgrep"))
        path = Path(sys.prefix) / "bin" / name
        self.assertTrue(path.is_absolute() and path.is_file() and not path.is_symlink())
        return str(path)

    def test_mcp_registration_with_mocked_oauth_metadata(self):
        from semgrep.commands.mcp import setup_mcp_server
        from semgrep.mcp.server import deregister_tools, register
        metadata = {"issuer": "https://fixture.invalid", "jwks_uri": "https://fixture.invalid/jwks",
                    "introspection_endpoint": "https://fixture.invalid/introspect"}
        with patch("semgrep.mcp.utilities.utils.get_oauth_authorization_server_metadata",
                   return_value=metadata):
            server = setup_mcp_server("localhost", 8000)
            register(server)
            deregister_tools(server, "stdio")
            names = sorted(tool.name for tool in asyncio.run(server.list_tools()))
        self.assertEqual(names, ["get_abstract_syntax_tree", "get_supported_languages",
                                "semgrep_findings", "semgrep_rule_schema", "semgrep_scan",
                                "semgrep_scan_supply_chain", "semgrep_scan_with_custom_rule"])

    def test_scanner_respects_rule_path_boundaries(self):
        with tempfile.TemporaryDirectory(prefix="cb-scanner-fixture-") as directory:
            root = Path(directory)
            rules = {"rules": [{"id": "candidate-path-control", "languages": ["javascript"],
                     "pattern": "eval($X)", "message": "synthetic positive",
                     "severity": "ERROR", "paths": {"include": ["src/**"],
                                                "exclude": ["src/vendor/**"]}}]}
            (root / "rules.json").write_text(json.dumps(rules))
            for relative, source in {
                "src/positive.js": "eval(input);",
                "src/negative.js": "JSON.parse(input);",
                "src/vendor/excluded.js": "eval(input);",
                "outside/excluded.js": "eval(input);",
            }.items():
                file = root / relative
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(source + "\n")
            result = subprocess.run(
                ["semgrep", "scan", "--config", "rules.json", "--metrics=off",
                 "--no-git-ignore", "--json", "--error", "--strict", "."],
                executable=self.entrypoint("semgrep"), shell=False,
                cwd=root, env={"PATH": "/usr/bin:/bin", "HOME": str(root),
                               "LANG": "C.UTF-8", "SEMGREP_SEND_METRICS": "off"},
                capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(result.returncode, 1, result.stderr[-2000:])
            report = json.loads(result.stdout)
            self.assertEqual(report["errors"], [])
            self.assertEqual([(item["path"], item["start"]["line"]) for item in report["results"]],
                             [("src/positive.js", 1)])

    def test_path_matrix(self):
        patterns = ["*.js", "*.ts", "src/**", "/src/**", "vendor/", "**/test?.js",
                    "src/[ab].js", "src/*/test.js", "**/.hidden", "src/{a,b}.js",
                    "/src/a.js", "nested/path/", "**/*", "/"]
        paths = ["/src/a.js", "/src/b.js", "/src/c.ts", "/src/deep/test.js",
                 "/src/deep/test1.js", "/src/.hidden", "/test1.js", "/vendor/lib.js",
                 "/other/vendor/lib.js", "/other/src/a.js", "/nested/path/a",
                 "/src/[ab].js", "/src/{a,b}.js", "/src2/a.js", "/.hidden"]
        result = [[pattern,path,any(TargetManager._globmatch(path,p)
                 for p in TargetManager.preprocess_path_patterns([pattern]))]
                  for pattern,path in product(patterns,paths)]
        encoded = json.dumps(result, separators=(",", ":")).encode()
        self.assertEqual(hashlib.sha256(encoded).hexdigest(), "25a13eba5226f70bfaec9c89355a07520fc99a4cf6d513b580cb8ce9dccf8a49")
        print(f"Matched {len(result)} baseline path decisions")


if __name__ == "__main__":
    unittest.main()
