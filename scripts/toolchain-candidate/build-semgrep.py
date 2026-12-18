# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Saulo Pavanello
"""Construct an internal, scan-only Semgrep wheel from a pinned upstream input."""
import argparse
import base64
import csv
import hashlib
import io
import json
import re
from pathlib import Path, PurePosixPath
import stat
import zipfile

UPSTREAM = "1.189.0"
VARIANT = "1.189.0+cryptobridge.1"
TAGS = "cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-manylinux_2_34_x86_64"
STEM = "semgrep-" + UPSTREAM
CANDIDATE = "semgrep-" + VARIANT
UPSTREAM_FILE = STEM + "-" + TAGS + ".whl"
VARIANT_FILE = CANDIDATE + "-" + TAGS + ".whl"
UPSTREAM_SHA256 = "9e811f0c93b0ca03a3c7400aa9ba9626ff665ca077172070a0d0f97c45f88739"
METADATA = STEM + ".dist-info/METADATA"
RECORD = STEM + ".dist-info/RECORD"
MCP = STEM + ".data/purelib/semgrep/commands/mcp.py"
LICENSE_FILE = Path(__file__).resolve().parents[2] / "LICENSES/LGPL-2.1-or-later.txt"
EXPECTED_SHA256 = "3fb2be175043eb6ceb1711bbac96c2e3ac6719665e5172668135b1c1d8552c29"
LICENSE_SHA256 = "20e50fe7aae3e56378ebf0417d9de904f55a0e61e4df315333e632a4d3555d95"
MAX_EXPANDED = 325 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def record_digest(digest):
    return "sha256=" + base64.urlsafe_b64encode(digest.digest()).decode().rstrip("=")


def replace_exact(data, old, new):
    require(data.count(old) == 1, "Unexpected patch context")
    return data.replace(old, new, 1)


def patch_metadata(data):
    require(hashlib.sha256(data).hexdigest() ==
            "fd99c96896ab9a6b5f6484dc457db7d68e5dd97562ab43ca9336c49ddb4a2cdc", "Metadata input mismatch")
    # SPDX-SnippetBegin
    # SPDX-SnippetCopyrightText: Semgrep Inc.
    # SPDX-License-Identifier: LGPL-2.1-or-later
    data = replace_exact(data, b"Version: 1.189.0\n", b"Version: 1.189.0+cryptobridge.1\n")
    data = replace_exact(data, b"Requires-Dist: mcp==1.29.0\n", b"Requires-Dist: mcp==1.30.0\n")
    data = replace_exact(data, b"Requires-Dist: wcmatch~=8.3\n", b"Requires-Dist: wcmatch==13.0.1\n")
    return replace_exact(data, b"Description-Content-Type: text/markdown\n",
                         b"License-File: licenses/LICENSE\nDescription-Content-Type: text/markdown\n")
    # SPDX-SnippetEnd


def patch_mcp(data):
    require(hashlib.sha256(data).hexdigest() ==
            "d0c68d73aa3824cba3576fc4f3ae4b7e26350d3ab47b3b57e0e723404ee3f36b", "MCP input mismatch")
    # SPDX-SnippetBegin
    # SPDX-SnippetCopyrightText: 2025 Semgrep Inc.
    # SPDX-License-Identifier: LGPL-2.1-only
    return replace_exact(data, b'    os.environ["SEMGREP_MCP"] = "true"\n',
                         b'    raise click.ClickException("CryptoBridge experimental scan-only wheel: MCP server and hooks are disabled")\n')
    # SPDX-SnippetEnd


def safe_name(name):
    parts = PurePosixPath(name).parts
    return (parts and not name.startswith("/") and "\\" not in name
            and all(part not in ("", ".", "..") for part in parts)
            and name == "/".join(parts))


def new_name(name):
    if name.startswith(STEM + ".dist-info/") or name.startswith(STEM + ".data/"):
        return CANDIDATE + name[len(STEM):]
    return name


def wheel_info(name, mode=0o644):
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | mode) << 16
    info.compress_type = zipfile.ZIP_STORED
    return info


def encode_record(rows, record_path):
    lines = []
    for path, digest, size in sorted(rows):
        require(safe_name(path) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./+@-]*", path),
                "Unsafe RECORD path")
        if path == record_path:
            require(digest == size == "", "Invalid RECORD self entry")
        else:
            require(re.fullmatch(r"sha256=[A-Za-z0-9_-]{43}", digest) and
                    re.fullmatch(r"(?:0|[1-9][0-9]*)", size), "Invalid RECORD fields")
        lines.append(f"{path},{digest},{size}\n")
    return "".join(lines).encode("ascii")


def build(source, output):
    require(source.name == UPSTREAM_FILE and source.is_file() and not source.is_symlink(),
            "Unexpected upstream wheel")
    require(source.stat().st_size <= 85000000 and sha256_file(source) == UPSTREAM_SHA256,
            "Upstream wheel hash mismatch")
    require(output.name == VARIANT_FILE and not output.exists(), "Output name or state mismatch")
    output.parent.mkdir(parents=True, exist_ok=True)
    license_data = LICENSE_FILE.read_bytes()
    require(hashlib.sha256(license_data).hexdigest() == LICENSE_SHA256, "License text mismatch")
    rows = []
    provenance = {"status": "experimental-scan-only", "upstreamName": "semgrep",
                  "upstreamVersion": UPSTREAM, "upstreamWheelSha256": UPSTREAM_SHA256,
                  "variantVersion": VARIANT, "changes": ["exact mcp and wcmatch pins",
                  "disable MCP command including hooks before external discovery",
                  "preserve upstream engine version and record license"]}
    try:
        with zipfile.ZipFile(source) as incoming, zipfile.ZipFile(output, "x", allowZip64=True) as outgoing:
            infos = incoming.infolist()
            names = [info.filename for info in infos]
            require(len(names) == len(set(names)) <= 1000 and all(safe_name(n) for n in names),
                    "Invalid or duplicate wheel paths")
            require(sum(info.file_size for info in infos) <= MAX_EXPANDED, "Wheel expansion limit")
            original_rows = list(csv.reader(io.StringIO(incoming.read(RECORD).decode("utf-8"))))
            require(all(len(row) == 3 for row in original_rows), "Invalid RECORD format")
            original = {row[0]: row[1:] for row in original_rows}
            require(len(original) == len(original_rows) and set(original) == set(names), "RECORD coverage mismatch")
            require(original[RECORD] == ["", ""], "Invalid RECORD entry")
            for entry in sorted(infos, key=lambda item: item.filename):
                name = entry.filename
                mode = (entry.external_attr >> 16)
                require(not entry.is_dir() and stat.S_ISREG(mode), "Unexpected wheel entry type")
                if name == RECORD:
                    continue
                target = new_name(name)
                previous = hashlib.sha256()
                current = hashlib.sha256()
                size = 0
                if name in (METADATA, MCP):
                    data = incoming.read(entry)
                    previous.update(data)
                    changed = patch_metadata(data) if name == METADATA else patch_mcp(data)
                    outgoing.writestr(wheel_info(target, stat.S_IMODE(mode)), changed)
                    current.update(changed)
                    size = len(changed)
                    provenance[name] = {"before": previous.hexdigest(), "after": current.hexdigest()}
                else:
                    with incoming.open(entry) as reader, outgoing.open(wheel_info(target, stat.S_IMODE(mode)), "w") as writer:
                        while chunk := reader.read(1024 * 1024):
                            previous.update(chunk)
                            current.update(chunk)
                            writer.write(chunk)
                            size += len(chunk)
                require(original[name] == [record_digest(previous), str(entry.file_size)],
                        "Upstream RECORD mismatch")
                rows.append([target, record_digest(current), str(size)])
            for target, data in [
                (CANDIDATE + ".dist-info/licenses/LICENSE", license_data),
                (CANDIDATE + ".dist-info/cryptobridge-provenance.json",
                 (json.dumps(provenance, sort_keys=True, indent=2) + "\n").encode()),
            ]:
                require(target not in map(new_name, names), "Unexpected preexisting provenance")
                outgoing.writestr(wheel_info(target), data)
                rows.append([target, record_digest(hashlib.sha256(data)), str(len(data))])
            target = new_name(RECORD)
            outgoing.writestr(wheel_info(target), encode_record(rows + [[target, "", ""]], target))
        digest = sha256_file(output)
        require(digest == EXPECTED_SHA256, "Candidate wheel hash mismatch")
        return digest
    except BaseException:
        output.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(build(args.source, args.output))


if __name__ == "__main__":
    main()
