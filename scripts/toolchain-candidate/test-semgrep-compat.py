# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Saulo Pavanello
"""Bounded synthetic contract tests, not scanner parity or full MCP validation."""
from importlib import import_module
from itertools import product
import hashlib
import json
import unittest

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
        modules = [
            "semgrep.commands.mcp",
            "semgrep.mcp.server",
            "semgrep.mcp.semgrep_context",
            "semgrep.mcp.utilities.utils",
            "semgrep.mcp.utilities.tracing",
            "semgrep.mcp.utilities.token_verifier",
        ]
        for name in modules:
            with self.subTest(module=name):
                self.assertIsNotNone(import_module(name))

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
