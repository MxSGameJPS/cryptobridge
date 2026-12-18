# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Saulo Pavanello
"""Generate the experimental Python lock without installing the vulnerable pins."""
import argparse
import hashlib
from pathlib import Path
import re

BASE_SHA256 = "262d109e1f4a94c67eebfa53247df02fb05204816a3e199e5437477bec7952c9"
REPLACEMENTS = {
    "mcp": ("1.29.0", "1.30.0", "666edb5009503e1047c9d60346a756f94b261f05cc2625f23d41c728ffc484d0"),
    "wcmatch": ("8.5.2", "13.0.1", "6a4c49845c29b83113e618da5e4d88e094971b2acc737d96d435512bcbbd8a2f"),
}


def prepare(baseline):
    if hashlib.sha256(baseline).hexdigest() != BASE_SHA256:
        raise ValueError("Unexpected Semgrep baseline lock")
    output = baseline.decode("utf-8")
    for name, (old, new, digest) in REPLACEMENTS.items():
        pattern = rf"(?m)^{name}=={re.escape(old)} \\\n(?:[ \t]+--hash=sha256:[a-f0-9]{{64}}(?: \\)?\n)+"
        replacement = f"{name}=={new} \\\n    --hash=sha256:{digest}\n"
        output, count = re.subn(pattern, lambda _: replacement, output)
        if count != 1:
            raise ValueError("Unexpected dependency pin: " + name)
    return output.encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = prepare(args.baseline.read_bytes())
    with args.output.open("xb") as handle:
        handle.write(result)
    print(hashlib.sha256(result).hexdigest())


if __name__ == "__main__":
    main()
