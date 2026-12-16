import hashlib
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter

from PIL import Image

MAX_BLOB = 16 * 1024 * 1024
MAX_TOTAL = 2 * 1024 * 1024 * 1024
MAX_OBJECTS = 100000
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_MEMBERS = 1024
MAX_DEPTH = 3
MAX_PAGES = 100
MAX_PIXELS = 16000000
SHA = re.compile(r"^[0-9a-f]{40}$")
EXE = (b"\x7fELF", b"MZ", b"\0asm", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce",
       b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
ACTIVE = {"/JavaScript", "/JS", "/Launch", "/EmbeddedFile", "/EmbeddedFiles",
          "/RichMedia", "/Movie", "/Sound", "/SubmitForm", "/ImportData",
          "/GoToR", "/GoToE", "/XFA", "/AA"}
Image.MAX_IMAGE_PIXELS = MAX_PIXELS

def command(args, *, data=None, timeout=60):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} exited {result.returncode}")
    if len(result.stdout) > 64 * 1024 * 1024:
        raise ValueError("Tool output budget exceeded")
    return result.stdout

def git(*args, data=None):
    return command(["git", "--no-replace-objects", *args], data=data, timeout=180)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def pdf_tokens(obj):
    found = set()
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key in ACTIVE:
                found.add(key)
            found.update(pdf_tokens(val))
    elif isinstance(obj, list):
        for val in obj:
            found.update(pdf_tokens(val))
    elif isinstance(obj, str) and obj in ACTIVE:
        found.add(obj)
    return found

def inspect_pdf(data):
    with tempfile.TemporaryDirectory(prefix="cb-pdf-") as folder:
        path = pathlib.Path(folder) / "document.pdf"
        path.write_bytes(data)
        command(["qpdf", "--check", str(path)])
        metadata = command(["pdfinfo", str(path)]).decode("utf-8", "replace")
        pages = re.search(r"^Pages:\s+(\d+)\s*$", metadata, re.M)
        if not pages or not 1 <= int(pages.group(1)) <= MAX_PAGES:
            raise ValueError("Unsupported PDF page count")
        if not re.search(r"^Encrypted:\s+no\b", metadata, re.M):
            raise ValueError("PDF encrypted or unknown encryption state")
        if not re.search(r"^JavaScript:\s+no\b", metadata, re.M):
            raise ValueError("PDF JavaScript state not clear")
        embeds = command(["pdfdetach", "-list", str(path)]).decode("utf-8", "replace")
        if not re.match(r"^0 embedded files\b", embeds.strip()):
            raise ValueError("PDF has embedded files or unknown attachment state")
        structure = json.loads(command(["qpdf", "--json", "--json-stream-data=none", str(path)]))
        active = sorted(pdf_tokens(structure))
        if active:
            raise ValueError("PDF has active-content indicators: " + ", ".join(active))
        text = command(["pdftotext", "-layout", str(path), "-"])
        prefix = pathlib.Path(folder) / "page"
        command(["pdftoppm", "-r", "48", "-scale-to", "1000", "-png", str(path), str(prefix)], timeout=120)
        rendered = sorted(pathlib.Path(folder).glob("page-*.png"))
        if len(rendered) != int(pages.group(1)):
            raise ValueError("PDF render did not cover every page")
        for page in rendered:
            with Image.open(page) as im:
                im.load()
        return {"kind": "reviewable-pdf", "pages": int(pages.group(1)),
                "renderedPages": len(rendered), "extractedTextBytes": len(text),
                "encrypted": False, "embeddedFiles": 0, "activeIndicators": []}

def inspect_image(data):
    with Image.open(io.BytesIO(data)) as im:
        if im.format not in {"PNG", "JPEG", "GIF", "WEBP", "BMP", "ICO"}:
            raise ValueError("Unapproved graphic format")
        fmt, size, frames = im.format, im.size, getattr(im, "n_frames", 1)
        if frames > 100 or size[0] * size[1] * frames > MAX_PIXELS:
            raise ValueError("Graphic decoding budget exceeded")
        im.verify()
    with Image.open(io.BytesIO(data)) as im:
        for frame in range(frames):
            im.seek(frame)
            im.load()
    return {"kind": "reviewable-graphic", "format": fmt, "width": size[0],
            "height": size[1], "frames": frames}

def inspect_archive(data, depth):
    if depth >= MAX_DEPTH:
        raise ValueError("Nested archive limit exceeded")
    entries, seen = [], set()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        if len(members) > MAX_MEMBERS or sum(m.file_size for m in members) > MAX_ARCHIVE:
            raise ValueError("Archive expansion limit exceeded")
        for m in members:
            name = m.filename
            parts = pathlib.PurePosixPath(name).parts
            mode = m.external_attr >> 16
            if (not parts or name.startswith("/") or "\\" in name or ":" in name
                    or ".." in parts or name.casefold() in seen or m.flag_bits & 1
                    or stat.S_ISLNK(mode) or "\x00" in name):
                raise ValueError("Unreviewable archive entry")
            seen.add(name.casefold())
            if m.is_dir():
                continue
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG) or m.file_size > MAX_BLOB:
                raise ValueError("Unsupported archive file")
            raw = archive.read(m)
            if len(raw) != m.file_size:
                raise ValueError("Incomplete archive entry")
            result = inspect(raw, depth + 1)
            entries.append({"path": name, "sha256": digest(raw), "bytes": len(raw),
                            "executableMode": bool(mode & 0o111), **result})
    if any(e["kind"] in {"unresolved", "executable", "external-pointer"} for e in entries):
        raise ValueError("Archive contains unreviewable content")
    return {"kind": "reviewable-zip", "members": len(entries),
            "memberKinds": dict(Counter(e["kind"] for e in entries)), "entries": entries}

def inspect(data, depth=0):
    try:
        if data.startswith(EXE):
            return {"kind": "executable"}
        if data.startswith(b"%PDF-"):
            return inspect_pdf(data)
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            return inspect_archive(data, depth)
        if data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a",
                            b"BM", b"\x00\x00\x01\x00")) or (data.startswith(b"RIFF") and data[8:12] == b"WEBP"):
            return inspect_image(data)
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = data.decode("utf-16", errors="strict")
            if not text or not all(c.isprintable() or c in "\r\n\t" for c in text):
                return {"kind": "unresolved", "reason": "UTF-16 contains non-text code points"}
            if text.startswith("version https://git-lfs.github.com/spec/v1"):
                return {"kind": "external-pointer"}
            encoding = "UTF-16LE" if data.startswith(b"\xff\xfe") else "UTF-16BE"
            return {"kind": "reviewable-utf16-text", "encoding": encoding, "characters": len(text)}
        if b"\0" not in data:
            text = data.decode("utf-8")
            if text.startswith("version https://git-lfs.github.com/spec/v1"):
                return {"kind": "external-pointer"}
            return {"kind": "utf8-text"}
        return {"kind": "unresolved", "reason": "Unrecognized binary format"}
    except (ValueError, OSError, subprocess.TimeoutExpired, zipfile.BadZipFile, RuntimeError) as exc:
        return {"kind": "unresolved", "reason": str(exc)[:300]}

def self_test():
    assert inspect(b"const x = 1;")["kind"] == "utf8-text"
    assert inspect(b"\x7fELF123")["kind"] == "executable"
    assert inspect(b"\x00opaque")["kind"] == "unresolved"
    assert inspect(b"version https://git-lfs.github.com/spec/v1\n")["kind"] == "external-pointer"
    for name, data, expected in [("report.json", b"{}", "reviewable-zip"),
                                 ("../outside", b"{}", "unresolved"),
                                 ("renamed.txt", b"\x7fELF", "unresolved")]:
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr(name, data)
        assert inspect(output.getvalue())["kind"] == expected
    output = io.BytesIO()
    Image.new("RGB", (4, 4)).save(output, format="PNG")
    assert inspect(output.getvalue())["kind"] == "reviewable-graphic"
    for bom, encoding in [(b"\xff\xfe", "utf-16le"), (b"\xfe\xff", "utf-16be")]:
        assert inspect(bom + "# teste\r\n".encode(encoding))["kind"] == "reviewable-utf16-text"
        assert inspect(bom + "\x00".encode(encoding))["kind"] == "unresolved"
        assert inspect(bom + b"\x00")["kind"] == "unresolved"
    print("14 synthetic classification cases passed")

def main():
    if len(sys.argv) != 4:
        raise ValueError("Expected main SHA, candidate SHA and report path")
    main_sha, candidate_sha, output = sys.argv[1:]
    if not SHA.fullmatch(main_sha) or not SHA.fullmatch(candidate_sha):
        raise ValueError("Expected exact commit identities")
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ValueError("Shallow history is not accepted")
    refs = git("for-each-ref", "--format=%(objectname) %(refname)",
               "refs/heads", "refs/remotes/origin", "refs/tags").decode().splitlines()
    tips = {main_sha, candidate_sha}
    for row in refs:
        oid, ref = row.split(" ", 1)
        if not SHA.fullmatch(oid):
            raise ValueError("Invalid ref object identity")
        tips.add(oid)
    listing = git("rev-list", "--objects", *sorted(tips)).decode("utf-8", "replace").splitlines()
    if len(listing) > MAX_OBJECTS:
        raise ValueError("History object budget exceeded")
    objects = {}
    for row in listing:
        oid, _, name = row.partition(" ")
        if not SHA.fullmatch(oid):
            raise ValueError("Unexpected history object identity")
        objects[oid] = name
    ids = list(objects)
    checked = git("cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                  data=("\n".join(ids) + "\n").encode()).decode().splitlines()
    if len(checked) != len(ids):
        raise ValueError("Incomplete Git object metadata")
    blobs = []
    for expected, row in zip(ids, checked):
        oid, kind, size = row.split()
        if oid != expected:
            raise ValueError("Unexpected Git object identity")
        if kind == "blob":
            blobs.append((oid, int(size)))
    if sum(size for _, size in blobs) > MAX_TOTAL:
        raise ValueError("History byte budget exceeded")
    counts = Counter()
    binary = []
    main_tree = set(git("ls-tree", "-r", "--full-tree", main_sha).decode().splitlines())
    candidate_tree = set(git("ls-tree", "-r", "--full-tree", candidate_sha).decode().splitlines())
    def tree_ids(tree):
        return {line.split("\t", 1)[0].split()[2] for line in tree if "\t" in line}
    main_ids, candidate_ids = tree_ids(main_tree), tree_ids(candidate_tree)
    with tempfile.TemporaryFile() as requests:
        requests.write(("\n".join(oid for oid, size in blobs if size <= MAX_BLOB) + "\n").encode())
        requests.seek(0)
        process = subprocess.Popen(["git", "--no-replace-objects", "cat-file", "--batch"],
                                   stdin=requests, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            for oid, size in blobs:
                if size > MAX_BLOB:
                    result = {"kind": "unresolved", "reason": "Blob size limit exceeded"}
                    sha256 = None
                else:
                    header = process.stdout.readline().decode().strip()
                    if header != f"{oid} blob {size}":
                        raise ValueError("Unexpected Git blob header")
                    raw = process.stdout.read(size)
                    if len(raw) != size or process.stdout.read(1) != b"\n":
                        raise ValueError("Incomplete Git blob")
                    result = inspect(raw)
                    sha256 = digest(raw) if result["kind"] != "utf8-text" else None
                    if oid == "97e59cbdee12b8679be94ad95d3334ee1ed2d9fc":
                        if raw != b"\xff\xfe" + "# teste\r\n".encode("utf-16le"):
                            raise ValueError("Historical README byte hypothesis mismatch")
                        if sha256 != "3cc8f8cd0874ed2b46aa2e652f4c6d5636aa73c6a24d3c0eda1695bfd89b6a58":
                            raise ValueError("Historical README digest mismatch")
                        result["confirmedHistoricalText"] = raw.decode("utf-16")
                        result["bytesHex"] = raw.hex()
                        print("Historical README verified from actual Git bytes:", repr(raw.decode("utf-16")))
                counts[result["kind"]] += 1
                if result["kind"] != "utf8-text":
                    binary.append({"oid": oid, "pathExample": objects[oid], "bytes": size,
                                   "sha256": sha256, "inMainTree": oid in main_ids,
                                   "inCandidateTree": oid in candidate_ids, **result})
            if process.stdout.read(1) != b"" or process.wait(timeout=20):
                raise ValueError("Incomplete Git blob scan")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    unresolved = [b for b in binary if b["kind"] not in
                  {"reviewable-pdf", "reviewable-zip", "reviewable-graphic", "reviewable-utf16-text"}]
    report = {
        "control": "OSPS-QA-05.02", "main": main_sha, "candidate": candidate_sha,
        "scope": "All unique blobs reachable from fetched heads, remote branches and tags plus pinned revisions; excludes unreachable objects and server-only hidden refs",
        "refs": refs, "reachableObjects": len(ids), "blobs": len(blobs),
        "bytesInspectedOrAccounted": sum(size for _, size in blobs),
        "counts": dict(counts), "nonTextObjects": binary,
        "unresolvedCount": len(unresolved),
        "limitations": ["Reviewability inspection, not malware analysis or human review of every rendered page.",
                        "No executable archive member was executed.",
                        "Unreachable or server-only hidden refs are not covered.",
                        "Binary signatures are heuristic; this is not certification."]
    }
    pathlib.Path(output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("main", "candidate", "reachableObjects", "blobs", "counts", "unresolvedCount")}, indent=2))
    return 1 if unresolved else 0

if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        sys.exit(main())
