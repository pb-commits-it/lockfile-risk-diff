#!/usr/bin/env bash
# Build the release binary, run the replay suite and benchmarks, and write
# docs/bench/results.json (inputs for README numbers and the results plate).
# Records the release version and host CPU class; no host names, load averages, or paths.
set -euo pipefail
export PATH="${HOME}/.cargo/bin:${PATH}"
export RUSTUP_AUTO_INSTALL=0
export CARGO_NET_OFFLINE=true

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
ITER="${ITERATIONS:-30}"
TARGET="${CARGO_TARGET_DIR:-${ROOT}/target}"

CARGO_TARGET_DIR="${TARGET}" cargo +stable build --offline --locked --release -p lrd-cli >/dev/null
BIN="${TARGET}/release/lockfile-risk-diff"
TMP="$(mktemp -d)"
cleanup_tmp() {
  if [ -n "${TMP:-}" ] && [ -d "${TMP}" ]; then
    rm -rf "${TMP}"
  fi
}
trap cleanup_tmp EXIT

"${BIN}" replay --format json > "${TMP}/replay.json"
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
python3 -I -B - "${TMP}" "${DIRTY}" "${CPU}" "${ITER}" <<'PY'
import json, pathlib, sys, tomllib

tmp, dirty, cpu, iters = sys.argv[1:]
with open("Cargo.toml", "rb") as fh:
    version = tomllib.load(fh)["workspace"]["package"]["version"]
rep = json.loads(pathlib.Path(f"{tmp}/replay.json").read_text(encoding="utf-8"))
bench = json.loads(pathlib.Path(f"{tmp}/bench.json").read_text(encoding="utf-8"))

if rep.get("all_passed") is not True:
    raise SystemExit("ERROR: replay suite did not pass all cases")
if rep.get("attack_passed") != rep.get("attack_total"):
    raise SystemExit(
        f"ERROR: replay attack recall incomplete ({rep.get('attack_passed')}/{rep.get('attack_total')})"
    )
if rep.get("benign_high_false_positives") != 0:
    raise SystemExit(
        f"ERROR: replay benign_high_false_positives is {rep.get('benign_high_false_positives')}, expected 0"
    )

names = {
    "pnpm": "npm",
    "npm": "npm",
    "uv": "PyPI",
    "poetry": "PyPI",
    "cargo": "crates.io",
    "go": "Go",
    "gosum": "Go",
}
by = {k: {"attacks": 0, "detected": 0, "benign": 0} for k in ("npm", "PyPI", "crates.io", "Go")}
for c in rep["cases"]:
    eco_key = c["ecosystem"]
    if eco_key not in names:
        raise SystemExit(f"ERROR: unmapped replay ecosystem {eco_key!r}")
    e = names[eco_key]
    if c["kind"] == "attack":
        by[e]["attacks"] += 1
        by[e]["detected"] += int(bool(c["pass"]))
    else:
        by[e]["benign"] += 1

bench_keys = (
    "lockfile_diff",
    "large_cargo_diff",
    "large_npm_diff",
    "typosquat",
    "archive_bomb",
)
for bk in bench_keys:
    if bk not in bench:
        raise SystemExit(f"ERROR: bench JSON missing required key {bk!r}")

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
    "bench": {k: bench[k] for k in bench_keys},
}
out_path = pathlib.Path("docs/bench/results.json")
out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
print(
    json.dumps(
        {
            "version": version,
            "cpu": cpu,
            "attacks": f"{out['replay']['attack_detected']}/{out['replay']['attack_total']}",
            "benign_fp": f"{out['replay']['benign_high_or_worse']}/{out['replay']['benign_total']}",
            "replay_ms": out["replay"]["audit_us_median"] / 1000.0,
        }
    )
)
PY
