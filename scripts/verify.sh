#!/usr/bin/env bash
set -euo pipefail

if [ -d "${HOME:-}/.cargo/bin" ]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi
export RUSTUP_AUTO_INSTALL=0
export CARGO_NET_OFFLINE=true

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [ -e "${ROOT}/.github" ]; then
  echo "ERROR: .github must not exist (local verification only)" >&2
  exit 1
fi

MSRV_TOOLCHAIN="${MSRV_TOOLCHAIN:-1.85.0}"
STABLE_TOOLCHAIN="${STABLE_TOOLCHAIN:-stable}"
BASE_TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/target}"

echo "==> rustfmt check (${STABLE_TOOLCHAIN})"
cargo "+${STABLE_TOOLCHAIN}" fmt --all -- --check

echo "==> clippy & tests on MSRV (${MSRV_TOOLCHAIN})"
CARGO_TARGET_DIR="${BASE_TARGET_DIR}/msrv" cargo "+${MSRV_TOOLCHAIN}" clippy --offline --locked --workspace --all-targets --all-features -- -D warnings
CARGO_TARGET_DIR="${BASE_TARGET_DIR}/msrv" cargo "+${MSRV_TOOLCHAIN}" test --offline --locked --workspace --all-targets --all-features
CARGO_TARGET_DIR="${BASE_TARGET_DIR}/msrv" cargo "+${MSRV_TOOLCHAIN}" test --offline --locked --workspace --doc --all-features

echo "==> clippy, tests & release build on stable (${STABLE_TOOLCHAIN})"
CARGO_TARGET_DIR="${BASE_TARGET_DIR}" cargo "+${STABLE_TOOLCHAIN}" clippy --offline --locked --workspace --all-targets --all-features -- -D warnings
CARGO_TARGET_DIR="${BASE_TARGET_DIR}" cargo "+${STABLE_TOOLCHAIN}" test --offline --locked --workspace --all-targets --all-features
CARGO_TARGET_DIR="${BASE_TARGET_DIR}" cargo "+${STABLE_TOOLCHAIN}" test --offline --locked --workspace --doc --all-features
CARGO_TARGET_DIR="${BASE_TARGET_DIR}" cargo "+${STABLE_TOOLCHAIN}" build --offline --locked --workspace --release --all-features

echo "==> release replay & bench smoke checks"
TMP_SMOKE="$(mktemp -d)"
cleanup_smoke() {
  if [ -n "${TMP_SMOKE:-}" ] && [ -d "${TMP_SMOKE}" ]; then
    rm -rf "${TMP_SMOKE}"
  fi
}
trap cleanup_smoke EXIT

BIN="${BASE_TARGET_DIR}/release/lockfile-risk-diff"
"${BIN}" replay --format json > "${TMP_SMOKE}/replay.json"
"${BIN}" bench --iterations 1 --json > "${TMP_SMOKE}/bench.json"

python3 -I -B - "${TMP_SMOKE}/replay.json" "${TMP_SMOKE}/bench.json" <<'PY'
import json, pathlib, sys

rep = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
bench = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))

if rep.get("all_passed") is not True:
    raise SystemExit("ERROR: release replay all_passed is not True")
if rep.get("attack_total") != 29 or rep.get("attack_passed") != 29:
    raise SystemExit(
        f"ERROR: expected 29/29 replay attacks, got {rep.get('attack_passed')}/{rep.get('attack_total')}"
    )
if rep.get("benign_total") != 12 or rep.get("benign_high_false_positives") != 0:
    raise SystemExit(
        f"ERROR: expected 12 benign controls with 0 FP, got {rep.get('benign_total')} / FP={rep.get('benign_high_false_positives')}"
    )

for key in ("lockfile_diff", "large_cargo_diff", "large_npm_diff"):
    entry = bench.get(key)
    if not isinstance(entry, dict) or entry.get("injected_detected") is not True:
        raise SystemExit(f"ERROR: bench.{key} did not detect injected package")

if bench.get("large_cargo_diff", {}).get("base_packages") != 1500:
    raise SystemExit("ERROR: large_cargo_diff base_packages != 1500")
if bench.get("large_npm_diff", {}).get("base_packages") != 1500:
    raise SystemExit("ERROR: large_npm_diff base_packages != 1500")
if bench.get("archive_bomb", {}).get("rejected") is not True:
    raise SystemExit("ERROR: bench.archive_bomb was not rejected")
if len(bench.get("late_review_8d_blocked", [])) != 27:
    raise SystemExit(
        f"ERROR: expected 27 late_review_8d_blocked cases, got {len(bench.get('late_review_8d_blocked', []))}"
    )
PY

echo "verify.sh: ALL CHECKS PASSED"
