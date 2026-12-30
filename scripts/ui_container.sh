#!/usr/bin/env bash
# Run tools/ui/verify.mjs inside a clean ubuntu:24.04 container whose ONLY font package is
# fonts-dejavu-core, proving the report and plates render with their embedded fonts.
#
# Requires: docker, a Linux x86_64 Chrome directory and a Node >= 22 directory on the host,
# passed as CHROME_DIR (containing `chrome`) and NODE_DIR (containing `bin/node`). Both are
# mounted read-only. Report/plate paths are relative to the repository root.
#
# Usage: CHROME_DIR=... NODE_DIR=... scripts/ui_container.sh <out-dir> --report r.html --plate p.svg ...
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
shift
: "${CHROME_DIR:?set CHROME_DIR to a directory containing the chrome binary}"
: "${NODE_DIR:?set NODE_DIR to a Node installation directory}"
[ -d "${ROOT}/tools/ui/node_modules/axe-core" ] || { echo "run: (cd tools/ui && npm ci --include=dev)" >&2; exit 2; }

NAME="lockfile-risk-diff-ui-verify-$$"
docker run --rm --name "${NAME}" \
  -v "${ROOT}:/src:ro" -v "${OUT}:/out" \
  -v "${CHROME_DIR}:/opt/chrome:ro" -v "${NODE_DIR}:/opt/node:ro" \
  -e CHROME_BIN=/opt/chrome/chrome -e HOME=/tmp \
  ubuntu:24.04 bash -euo pipefail -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null
    apt-get install -y -qq --no-install-recommends fonts-dejavu-core fontconfig \
      libnss3 libatk1.0-0t64 libatk-bridge2.0-0t64 libcups2t64 libdrm2 libxkbcommon0 \
      libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libpango-1.0-0 libcairo2 \
      libasound2t64 libxshmfence1 libdbus-1-3 libexpat1 >/dev/null
    FONT_PKGS=$(dpkg-query -W -f="\${Package}\n" | grep -E "^(fonts-|ttf-|xfonts-)" | sort | tr "\n" " ")
    echo "font packages: ${FONT_PKGS}"
    # fonts-dejavu-core on 24.04 pulls in its own split-out sibling fonts-dejavu-mono; nothing else is allowed.
    ALLOWED=$( (echo fonts-dejavu-core; dpkg-query -W -f="\${Depends}\n" fonts-dejavu-core | tr "," "\n" | sed -E "s/[ (].*//;s/^ +//" | grep -E "^fonts-") | sort -u | tr "\n" " ")
    [ "${FONT_PKGS}" = "${ALLOWED}" ] || { echo "unexpected font packages: ${FONT_PKGS} (allowed: ${ALLOWED})" >&2; exit 1; }
    fc-list : family | sort -u > /out/fc-list.txt
    cat /out/fc-list.txt
    grep -vqi dejavu /out/fc-list.txt && { echo "non-DejaVu system font present" >&2; exit 1; }
    . /etc/os-release && echo "os: ${PRETTY_NAME}" > /out/container.txt
    echo "font packages: ${FONT_PKGS}" >> /out/container.txt
    cd /src
    /opt/node/bin/node tools/ui/verify.mjs --shots /out/shots --json /out/ui-verify.json "$@"
  ' _ "$@"
echo "container ui-verify passed; summary in ${OUT}/ui-verify.json"
