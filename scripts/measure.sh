#!/usr/bin/env bash
# Build the release binary, run the replay suite and benchmarks, and write
# docs/bench/results.json (inputs for README numbers and the results plate).
# Records the release version and host CPU class; no host names, load averages, or paths.
set -euo pipefail
export PATH="${HOME}/.cargo/bin:${PATH}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
ITER="${ITERATIONS:-30}"
TARGET="${CARGO_TARGET_DIR:-${ROOT}/target}"

CARGO_TARGET_DIR="${TARGET}" cargo +stable build --locked --release -p lrd-cli >/dev/null
BIN="${TARGET}/release/lockfile-risk-diff"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

"${BIN}" replay --format json > "${TMP}/replay.json" || true
"${BIN}" bench --iterations "${ITER}" --json > "${TMP}/bench.json"

CORES="$(awk -F': ' '/^cpu cores/{print $2; exit}' /proc/cpuinfo 2>/dev/null || true)"
if [ -z "${CORES}" ]; then
  CORES="$(nproc)"
fi
CPU="${CORES}-core $(uname -m) Linux CPU"

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  DIRTY="$(git status --porcelain --untracked-files=no -- crates Cargo.lock Cargo.toml | wc -l | tr -d ' ')"
else
  DIRTY="0"
fi

mkdir -p docs/bench
python3 - "${TMP}" "${DIRTY}" "${CPU}" "${ITER}" <<'PY'
import json, sys, tomllib
tmp, dirty, cpu, iters = sys.argv[1:]
with open("Cargo.toml", "rb") as fh:
    version = tomllib.load(fh)["workspace"]["package"]["version"]
rep = json.load(open(f"{tmp}/replay.json"))
bench = json.load(open(f"{tmp}/bench.json"))
names = {"pnpm": "npm", "uv": "PyPI", "cargo": "crates.io", "go": "Go", "gosum": "Go"}
by = {v: {"attacks": 0, "detected": 0, "benign": 0} for v in names.values()}
for c in rep["cases"]:
    e = names[c["ecosystem"]]
    if c["kind"] == "attack":
        by[e]["attacks"] += 1
        by[e]["detected"] += int(c["pass"])
    else:
        by[e]["benign"] += 1
out = {
    "version": version,
    "source_tree_clean": dirty == "0",
    "host": {"cpu": cpu, "gpu": "not measured"},
    "command": f"scripts/measure.sh (lockfile-risk-diff replay --format json; lockfile-risk-diff bench --iterations {iters} --json)",
    "replay": {
        "attack_total": rep["attack_total"],
        "attack_detected": rep["attack_passed"],
        "benign_total": rep["benign_total"],
        "benign_high_or_worse": rep["benign_high_false_positives"],
        "late_review_8d_blocked": len(bench["late_review_8d_blocked"]),
        "runs": bench["replay_audit_us"]["iterations"],
        "audit_us_median": bench["replay_audit_us"]["p50_us"],
        "audit_us_p95": bench["replay_audit_us"]["p95_us"],
        "wall_us_median": bench["replay_wall_us"]["p50_us"],
        "by_ecosystem": by,
    },
    "bench": {k: bench[k] for k in ("lockfile_diff", "typosquat", "archive_bomb")},
}
json.dump(out, open("docs/bench/results.json", "w"), indent=2)
open("docs/bench/results.json", "a").write("\n")
print(json.dumps({"version": version, "cpu": cpu, "replay_ms": out["replay"]["audit_us_median"] / 1000}))
PY
