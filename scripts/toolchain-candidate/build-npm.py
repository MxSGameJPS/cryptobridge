# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Saulo Pavanello
"""Reconstruct the experimental npm tree without executing upstream npm."""
import argparse
import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parent
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_EXPANDED = 128 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def artifact(cache, url, digest, download):
    require(re.fullmatch(r"https://registry\.npmjs\.org/[A-Za-z0-9@._/-]+\.tgz", url),
            "Unexpected registry URL")
    require(re.fullmatch(r"[a-f0-9]{128}", digest), "Invalid SHA-512")
    path = cache / (digest + ".tgz")
    if download and not path.exists():
        temp = path.with_suffix(".partial")
        require(not temp.exists(), "Unexpected partial archive")
        subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                        "--proto", "=https", "--proto-redir", "=https",
                        "--max-time", "90", "--max-filesize", str(MAX_ARCHIVE),
                        url, "-o", str(temp)], check=True)
        require(temp.stat().st_size <= MAX_ARCHIVE and
                hashlib.sha512(temp.read_bytes()).hexdigest() == digest,
                "Archive integrity mismatch")
        temp.rename(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_ARCHIVE,
            "Missing or invalid archive")
    require(hashlib.sha512(path.read_bytes()).hexdigest() == digest, "Archive integrity mismatch")
    return path


def extract(archive, target):
    target.mkdir(parents=True, exist_ok=False)
    total = 0
    seen = set()
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            parts = PurePosixPath(member.name).parts
            require(len(parts) > 1 and parts[0] == "package" and
                    all(p not in ("", ".", "..") for p in parts) and
                    "\\" not in member.name, "Unexpected archive path")
            relative = PurePosixPath(*parts[1:])
            require(relative not in seen, "Duplicate archive path")
            seen.add(relative)
            require(len(seen) <= 10000, "File budget exceeded")
            require(member.isfile(), "Only regular files are accepted")
            total += member.size
            require(total <= MAX_EXPANDED, "Expanded archive budget exceeded")
            path = target.joinpath(*relative.parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as source, path.open("xb") as output:
                shutil.copyfileobj(source, output)
            path.chmod(0o755 if member.mode & 0o111 else 0o644)


def apply_edits(tree, patch):
    path = tree / patch["path"]
    data = path.read_bytes()
    require(sha256(data) == patch["beforeSha256"], "Unexpected patch input")
    lines = data.decode("utf-8").splitlines(keepends=True)
    end = len(lines)
    for edit in reversed(patch["edits"]):
        start, stop = edit["start"], edit["end"]
        require(0 <= start <= stop <= end, "Overlapping or invalid patch")
        lines[start:stop] = [edit["replacement"]]
        end = start
    result = "".join(lines).encode("utf-8")
    require(sha256(result) == patch["afterSha256"], "Unexpected patch output")
    path.write_bytes(result)


def tree_inventory(tree):
    records = []
    identities = []
    for path in sorted(tree.rglob("*"), key=lambda p: p.relative_to(tree).as_posix()):
        mode = path.lstat().st_mode
        require(not path.is_symlink(), "Unexpected symbolic link")
        if stat.S_ISDIR(mode):
            continue
        require(stat.S_ISREG(mode), "Unexpected non-regular file")
        relative = path.relative_to(tree).as_posix()
        data = path.read_bytes()
        records.append([relative, "file", stat.S_IMODE(mode), sha256(data)])
        if re.fullmatch(r"(?:node_modules/(?:@[^/]+/)?[^/]+/)*package\.json", relative):
            manifest = json.loads(data)
            identities.append({"name": manifest["name"], "version": manifest["version"],
                               "path": relative, "manifestSha256": sha256(data)})
    digest = sha256(json.dumps(records, separators=(",", ":")).encode())
    return {"files": len(records), "sha256": digest}, identities


def remove_obsolete(tree, item):
    relative = item["path"]
    require(re.fullmatch(r"node_modules/(?:@[^/]+/)?[^/]+", relative) and
            all(part not in (".", "..") for part in PurePosixPath(relative).parts),
            "Unexpected removal path")
    path = tree / relative
    require(path.is_dir() and not path.is_symlink() and
            tree_inventory(path)[0] == item["tree"], "Unexpected obsolete subtree")
    shutil.rmtree(path)


def build(cache, output, download):
    config = json.loads((ROOT / "npm-inputs.json").read_text())
    require(config["status"] == "experimental-only", "Unexpected candidate status")
    require(not output.exists(), "Output directory must not exist")
    output.mkdir(mode=0o700)
    tree = output / "package"
    try:
        npm = config["npm"]
        extract(artifact(cache, npm["url"], npm["sha512"], download), tree)
        for root in config["roots"]:
            shutil.rmtree(tree / root)
        for path, item in config["packages"].items():
            digest = base64.b64decode(item["integrity"].removeprefix("sha512-"),
                                      validate=True).hex()
            extract(artifact(cache, item["resolved"], digest, download), tree / path)
        for patch in config["patches"]:
            apply_edits(tree, patch)
        for item in config["removedRoots"]:
            remove_obsolete(tree, item)
        summary, identities = tree_inventory(tree)
        require(summary == config["expectedTree"], "Candidate tree does not match reviewed bytes")
        report = {"status": "experimental-only", "tree": summary, "identities": identities}
        (output / "inventory.json").write_text(json.dumps(report, indent=2) + "\n")
        return report
    except BaseException:
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    args.cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not args.cache.is_symlink(), "Cache must not be a symbolic link")
    report = build(args.cache.resolve(), args.output.absolute(), args.download)
    print(json.dumps({"status": report["status"], "tree": report["tree"],
                      "identities": len(report["identities"])}))


if __name__ == "__main__":
    main()
