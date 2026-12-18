# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Saulo Pavanello
"""Generate the experimental Python lock without installing the vulnerable pins."""
import argparse
import hashlib
from pathlib import Path
import re

VARIANT_SHA256 = "3fb2be175043eb6ceb1711bbac96c2e3ac6719665e5172668135b1c1d8552c29"
VARIANT_NAME = "semgrep-1.189.0+cryptobridge.1-cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-manylinux_2_34_x86_64.whl"
BASE_SHA256 = "262d109e1f4a94c67eebfa53247df02fb05204816a3e199e5437477bec7952c9"
REPLACEMENTS = {
    "mcp": ("1.29.0", "1.30.0", "666edb5009503e1047c9d60346a756f94b261f05cc2625f23d41c728ffc484d0"),
    "wcmatch": ("8.5.2", "13.0.1", "6a4c49845c29b83113e618da5e4d88e094971b2acc737d96d435512bcbbd8a2f"),
}


def prepare(baseline, wheel=None):
    if hashlib.sha256(baseline).hexdigest() != BASE_SHA256:
        raise ValueError("Unexpected Semgrep baseline lock")
    output = baseline.decode("utf-8")
    for name, (old, new, digest) in REPLACEMENTS.items():
        pattern = rf"(?m)^{name}=={re.escape(old)} \\\n(?:[ \t]+--hash=sha256:[a-f0-9]{{64}}(?: \\)?\n)+"
        replacement = f"{name}=={new} \\\n    --hash=sha256:{digest}\n"
        output, count = re.subn(pattern, lambda _: replacement, output)
        if count != 1:
            raise ValueError("Unexpected dependency pin: " + name)
    if wheel is not None:
        if wheel.name != VARIANT_NAME or not wheel.is_file() or wheel.is_symlink():
            raise ValueError("Unexpected candidate wheel")
        with wheel.open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != VARIANT_SHA256:
                raise ValueError("Candidate wheel hash mismatch")
        pattern = r"(?m)^semgrep==1\.189\.0 \\\n(?:[ \t]+--hash=sha256:[a-f0-9]{64}(?: \\)?\n)+"
        replacement = f"semgrep @ {wheel.resolve().as_uri()} \\\n    --hash=sha256:{VARIANT_SHA256}\n"
        output, count = re.subn(pattern, lambda _: replacement, output)
        if count != 1:
            raise ValueError("Unexpected Semgrep pin")
    return output.encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--wheel", type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.baseline.read_bytes(), args.wheel)
    with args.output.open("xb") as handle:
        handle.write(result)
    print(hashlib.sha256(result).hexdigest())


if __name__ == "__main__":
    main()
