#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Saulo Pavanello
set -euo pipefail
if [ "$#" -ne 2 ]; then
  echo 'Usage: install-semgrep-candidate.sh <repository> <new-work-directory>' >&2
  exit 2
fi
root=$(cd "$1" && pwd)
mkdir -m 700 "$2"
work=$(cd "$2" && pwd)
upstream="$work/semgrep-1.189.0-cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-manylinux_2_34_x86_64.whl"
variant_name="semgrep-1.189.0+cryptobridge.1-cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-manylinux_2_34_x86_64.whl"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 120 --max-filesize 85000000 'https://files.pythonhosted.org/packages/0b/79/02f1fcff3b474a5f46d3502f51c894bf4f1d99e401061474b0bf4cb723f0/semgrep-1.189.0-cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-manylinux_2_34_x86_64.whl' -o "$upstream"
python3 "$root/scripts/toolchain-candidate/build-semgrep.py" "$upstream" "$work/variant-one/$variant_name"
python3 "$root/scripts/toolchain-candidate/build-semgrep.py" "$upstream" "$work/variant-two/$variant_name"
cmp "$work/variant-one/$variant_name" "$work/variant-two/$variant_name"
python3 "$root/scripts/toolchain-candidate/prepare-semgrep.py" "$root/.github/semgrep-requirements.txt" "$work/semgrep-candidate.txt" --wheel "$work/variant-one/$variant_name"
python3 -m venv --without-pip "$work/venv"
wheel="$work/pip-26.3-py3-none-any.whl"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 90 --max-filesize 5000000 'https://files.pythonhosted.org/packages/07/25/ee8c38ae72d66b844ce8eb9711ba905dba21ca1a8a0c960057c41cd23337/pip-26.3-py3-none-any.whl' -o "$wheel"
printf '%s  %s\n' 'f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13' "$wheel" | sha256sum --check --strict
"$work/venv/bin/python" -I -c 'import runpy,sys; wheel=sys.argv.pop(1);sys.path.insert(0,wheel);runpy.run_module("pip",run_name="__main__")' "$wheel" install --no-index --no-deps --no-cache-dir --disable-pip-version-check "$wheel"
"$work/venv/bin/pip" install --disable-pip-version-check --require-hashes --only-binary :all: --no-deps -r "$work/semgrep-candidate.txt"
"$work/venv/bin/pip" check
