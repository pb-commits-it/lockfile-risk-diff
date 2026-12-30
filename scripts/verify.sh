#!/usr/bin/env bash
set -euo pipefail

if [ -d "${HOME:-}/.cargo/bin" ]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi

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
CARGO_TARGET_DIR="${BASE_TARGET_DIR}/msrv" cargo "+${MSRV_TOOLCHAIN}" clippy --locked --workspace --all-targets --all-features -- -D warnings
CARGO_TARGET_DIR="${BASE_TARGET_DIR}/msrv" cargo "+${MSRV_TOOLCHAIN}" test --locked --workspace --all-targets --all-features
CARGO_TARGET_DIR="${BASE_TARGET_DIR}/msrv" cargo "+${MSRV_TOOLCHAIN}" test --locked --workspace --doc --all-features

echo "==> clippy, tests & release build on stable (${STABLE_TOOLCHAIN})"
CARGO_TARGET_DIR="${BASE_TARGET_DIR}" cargo "+${STABLE_TOOLCHAIN}" clippy --locked --workspace --all-targets --all-features -- -D warnings
CARGO_TARGET_DIR="${BASE_TARGET_DIR}" cargo "+${STABLE_TOOLCHAIN}" test --locked --workspace --all-targets --all-features
CARGO_TARGET_DIR="${BASE_TARGET_DIR}" cargo "+${STABLE_TOOLCHAIN}" test --locked --workspace --doc --all-features
CARGO_TARGET_DIR="${BASE_TARGET_DIR}" cargo "+${STABLE_TOOLCHAIN}" build --locked --workspace --release --all-features

echo "verify.sh: ALL CHECKS PASSED"
