"""Repete etapas selecionadas do workflow da revisão em uma cópia descartável."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

import yaml

parser = argparse.ArgumentParser()
parser.add_argument("fonte", type=Path)
parser.add_argument("saida", type=Path)
parser.add_argument("grupos", nargs="*")
args = parser.parse_args()
root = args.fonte.resolve()
out = args.saida.resolve()
out.mkdir(parents=True, exist_ok=True)
revision = "fe7c82c0e05aa9b9eaedea810de2a43d9575ebe2"
workflow = yaml.safe_load((root / ".github/workflows/ci.yml").read_text())
selected = {
    "test": ["Yarn Classic reference lockfile", "Yarn Classic graph references",
             "pnpm v9 reference lockfile", "pnpm v9 positive graph reference",
             "Yarn Modern v8 reference lockfile", "Bun text v1 reference lockfile"],
    "cbom-schema": ["Validate against CycloneDX 1.6.2", "CycloneDX CLI JSON and XML interoperability"],
    "pq-reference": ["Install reference implementation", "NIST ACVP key generation vectors",
                     "NIST ACVP operation vectors", "Expanded NIST operation vectors",
                     "Independent implementation interoperability"],
    "signature-reference": ["Wycheproof signature verification"],
    "package-preview": ["Build and install preview package"],
}

for group in args.grupos or selected:
    with tempfile.TemporaryDirectory(prefix="cb-astra-") as temp:
        run_dir = Path(temp)
        env = dict(os.environ, RUNNER_TEMP=temp, GITHUB_WORKSPACE=str(root),
                   GITHUB_SHA=revision, npm_config_cache=str(out / "cache"))
        steps = []
        for step in workflow["jobs"][group]["steps"]:
            if step.get("name") not in selected[group]:
                continue
            try:
                proc = subprocess.run(["bash", "-euo", "pipefail", "-c", step["run"]],
                                      env=env, cwd=root, capture_output=True, text=True, timeout=600)
                item = dict(etapa=step["name"], codigo=proc.returncode,
                            stdout=proc.stdout.replace(temp, "$RUNNER_TEMP")[-18000:],
                            stderr=proc.stderr.replace(temp, "$RUNNER_TEMP")[-3000:])
            except subprocess.TimeoutExpired:
                item = dict(etapa=step["name"], codigo=None, erro="timeout de 600 s")
            steps.append(item)
            print(group, step["name"], item["codigo"], flush=True)
        outputs = {}
        for name in ["package-preview/size.json", "package-preview/runtime-size.json",
                     "package-preview/import-footprint.json", "package-preview/SHA256SUMS",
                     "cbom-roundtrip/result.json"]:
            path = run_dir / name
            if path.is_file():
                outputs[name] = json.loads(path.read_text()) if path.suffix == ".json" else path.read_text()
        (out / (group + ".json")).write_text(json.dumps(dict(etapas=steps, produtos=outputs),
                                                       ensure_ascii=False, indent=2) + "\n")

