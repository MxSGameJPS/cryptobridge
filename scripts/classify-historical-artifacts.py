import hashlib
import io
import json
import pathlib
import stat
import subprocess
import zipfile

OBJECTS = {
    "reviews/claude-opus-fase1-r5.pdf": "5d8b4a8b3ced80681e44cfcdc3d7970d7f99595d",
    "reviews/codex-astra-evidence/repeticao.zip": "12fc27ae591229f4b19c24666cad2ca5053044b8",
    "reviews/codex-fase1/avaliacao-cryptobridge-7e8502a.zip": "b4200eb80945e3eb089ec1cb0cc7685e3e0b4557",
    "reviews/codex-fase1/avaliacao-fase-1/parecer.pdf": "ea051aa10254d1336908cd49df8a1380076d4e55",
    "website/public/share-card.png": "9c356ffcb880bfbfca976d9fabaa2f03747e604c",
}
LIMIT = 16 * 1024 * 1024


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], timeout=15)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def classify(data):
    if data.startswith(b"%PDF-"):
        return "pdf-document"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png-image"
    if data.startswith((b"\x7fELF", b"MZ", b"\x00asm", b"\xca\xfe\xba\xbe",
                        b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                        b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")):
        return "binary-executable-signature"
    if b"\0" not in data:
        try:
            data.decode("utf-8")
            return "utf8-text"
        except UnicodeDecodeError:
            pass
    return "other-binary"


def archive_entries(data, reference_pdf):
    result = []
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) > 512 or sum(item.file_size for item in entries) > LIMIT:
            raise ValueError("Archive budget exceeded")
        seen = set()
        for item in entries:
            name = item.filename
            parts = pathlib.PurePosixPath(name).parts
            mode = item.external_attr >> 16
            if (not parts or name.startswith("/") or "\\" in name or ":" in name
                    or ".." in parts or name.casefold() in seen
                    or item.flag_bits & 1 or stat.S_ISLNK(mode)):
                raise ValueError("Unsupported archive entry")
            seen.add(name.casefold())
            if item.is_dir():
                continue
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                raise ValueError("Unsupported archive mode")
            contents = archive.read(item)
            if len(contents) != item.file_size:
                raise ValueError("Unexpected decompressed size")
            category = classify(contents)
            result.append({
                "path": name, "bytes": len(contents), "sha256": digest(contents),
                "classification": category, "executableMode": bool(mode & 0o111),
                "matchesStandalonePdf": contents == reference_pdf if category == "pdf-document" else None,
            })
    return result


def main():
    artifacts = []
    data_by_path = {}
    for path, expected in OBJECTS.items():
        oid = git("rev-parse", "HEAD:" + path).decode().strip()
        if oid != expected:
            raise ValueError("Historical object identity mismatch")
        size = int(git("cat-file", "-s", oid))
        if size > LIMIT:
            raise ValueError("Historical object budget exceeded")
        data = git("cat-file", "blob", oid)
        if len(data) != size:
            raise ValueError("Unexpected historical object size")
        data_by_path[path] = data
    reference_pdf = data_by_path["reviews/codex-fase1/avaliacao-fase-1/parecer.pdf"]
    for path, data in data_by_path.items():
        item = {"path": path, "gitBlob": OBJECTS[path], "bytes": len(data), "sha256": digest(data)}
        if path.endswith(".zip"):
            item["classification"] = "zip-evidence-archive"
            item["entries"] = archive_entries(data, reference_pdf)
        else:
            item["classification"] = classify(data)
        artifacts.append(item)
    print(json.dumps({
        "revision": git("rev-parse", "HEAD").decode().strip(),
        "scope": "Exact current-tree historical objects and decompressed ZIP entries; no archive member executed",
        "limitations": ["Signature classification is heuristic, not malware analysis",
                        "PDF and PNG internal objects are not parsed",
                        "Full Git history is not inspected",
                        "Retained binary evidence requires human disposition"],
        "artifacts": artifacts,
    }, indent=2))


if __name__ == "__main__":
    main()
