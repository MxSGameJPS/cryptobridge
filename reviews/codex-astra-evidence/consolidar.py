"""Agrupa as saídas das execuções sem alterar os vereditos dos programas."""
import json
import platform
import subprocess
import sys
from pathlib import Path

work = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve()
out.mkdir(parents=True, exist_ok=True)
log = work / "log"

def read(path):
    return json.loads(path.read_text()) if path.suffix == ".json" else path.read_text()

def write(name, data):
    (out / name).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")

def group(base, names):
    return {name: read(base / name) for name in names.split()}

def version(args):
    return subprocess.check_output(args, text=True).strip()

data = group(log, "install.txt node22-install.txt audit.json test.txt test22.txt coverage.txt")
data["ambiente"] = {
    "sistema": platform.freedesktop_os_release().get("PRETTY_NAME"), "kernel": platform.release(),
    "arquitetura": platform.machine(), "velhosENovosRuntimes": [read(log / f"suites{n}.json")["node"] for n in (22, 24)],
    "npm": version(["npm","-v"]), "python": platform.python_version(), "git": version(["git","--version"]),
    "cpuCgroup": Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
    "memoriaCgroup": Path("/sys/fs/cgroup/memory.max").read_text().strip(),
    "processo": read(log / "benchmark.json")["environment"]
}
write("testes.json", data)
write("experimentos.json", group(log,"corpus.json fluxo.json suites22.json suites24.json links.json links-runtime.json"))
write("desempenho.json",group(log,"escala.json recursos.json lab.json benchmark.json"))
write("validacoes.json",group(work / "ci","test.json cbom-schema.json pq-reference.json signature-reference.json package-preview.json"))
write("claude.json",dict(
    originais=group(work / "comparacao","discovery-original.json cli-bridge-original.json"),
    adaptacoes=group(work / "comparacao","discovery-dispositions.json cli-bridge-strict.json cli-bridge-investigative.json"),
    recursos=group(log,"perf-original.txt perf-heavy.txt")))
write("fontes.json",read(log / "fontes.json"))

