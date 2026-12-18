# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Saulo Pavanello
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


npm = load("build_npm", "build-npm.py")
semgrep = load("prepare_semgrep", "prepare-semgrep.py")
wheel = load("build_semgrep", "build-semgrep.py")


class CandidateTests(unittest.TestCase):
    def test_reject_corrupt_archive(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            digest = hashlib.sha512(b"expected").hexdigest()
            (root / (digest + ".tgz")).write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "integrity mismatch"):
                npm.artifact(root, "https://registry.npmjs.org/x/-/x-1.tgz", digest, False)

    def test_reject_archive_escape_and_symlink(self):
        for name, link in [("package/../escape", False), ("package/link", True)]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                root = Path(root)
                archive = root / "test.tgz"
                with tarfile.open(archive, "w:gz") as tar:
                    member = tarfile.TarInfo(name)
                    if link:
                        member.type = tarfile.SYMTYPE
                        member.linkname = "/tmp"
                        tar.addfile(member)
                    else:
                        member.size = 1
                        tar.addfile(member, io.BytesIO(b"x"))
                with self.assertRaises(ValueError):
                    npm.extract(archive, root / "output")
                self.assertFalse((root / "escape").exists())

    def test_reject_patch_input(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            (root / "file").write_text("unexpected")
            with self.assertRaisesRegex(ValueError, "patch input"):
                npm.apply_edits(root, {"path": "file", "beforeSha256": "0" * 64})

    def test_reject_modified_semgrep_wheel(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / wheel.UPSTREAM_FILE
            source.write_bytes(b"not the reviewed wheel")
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                wheel.build(source, root / wheel.VARIANT_FILE)
            self.assertFalse((root / wheel.VARIANT_FILE).exists())

    def test_reject_unsafe_wheel_paths(self):
        for name in ("../escape", "/absolute", "package/../escape", "package\\escape", "package//file"):
            with self.subTest(name=name):
                self.assertFalse(wheel.safe_name(name))

    def test_record_encoding_rejects_ambiguous_fields(self):
        record = "pkg.dist-info/RECORD"
        digest = "sha256=" + "A" * 43
        self.assertEqual(wheel.encode_record([["pkg/file.py", digest, "12"], [record, "", ""]], record),
                         f"{record},,\npkg/file.py,{digest},12\n".encode())
        for row in (["=formula", digest, "12"], ["+formula", digest, "12"],
                    ["-formula", digest, "12"], ["@formula", digest, "12"],
                    ["pkg/file,extra", digest, "12"], ["pkg/a\nfile", digest, "12"],
                    ["pkg/../escape", digest, "12"], ["pkg/file", "=formula", "12"],
                    ["pkg/file", digest, "-1"], [record, digest, "12"]):
            with self.subTest(row=row), self.assertRaises(ValueError):
                wheel.encode_record([row], record)

    def test_reject_changed_baseline(self):
        with self.assertRaisesRegex(ValueError, "baseline lock"):
            semgrep.prepare(b"changed")

    def test_reject_unreviewed_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "node_modules" / "fixture"
            path.mkdir(parents=True)
            (path / "file").write_text("reviewed")
            summary = npm.tree_inventory(path)[0]
            (path / "file").write_text("changed")
            with self.assertRaisesRegex(ValueError, "Unexpected obsolete subtree"):
                npm.remove_obsolete(root, {"path": "node_modules/fixture", "tree": summary})
            self.assertTrue(path.exists())
            with self.assertRaisesRegex(ValueError, "Unexpected removal path"):
                npm.remove_obsolete(root, {"path": "node_modules/..", "tree": summary})
            (path / "file").write_text("reviewed")
            npm.remove_obsolete(root, {"path": "node_modules/fixture", "tree": summary})
            self.assertFalse(path.exists())

    def test_reject_reused_output_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "must not exist"):
                npm.build(root, root, False)


if __name__ == "__main__":
    unittest.main()
