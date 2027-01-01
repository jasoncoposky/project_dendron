#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE_DIR="${SCRIPT_DIR}/cache"
JAR="${CACHE_DIR}/tla2tools.jar"
TLA2TOOLS_VERSION="${TLA2TOOLS_VERSION:-v1.8.0}"
PRIMARY_URL="https://github.com/tlaplus/tlaplus/releases/download/${TLA2TOOLS_VERSION}/tla2tools.jar"
FALLBACK_URL="https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar"

FORCE=0
if [[ "${1:-}" == "--force" ]]; then
    FORCE=1
fi

if ! command -v java >/dev/null 2>&1; then
    echo "error: java runtime is required to run TLC (tla2tools.jar)" >&2
    exit 1
fi

download_url() {
    local url="$1"
    local dst="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fSL --retry 3 --connect-timeout 15 -o "${dst}" "${url}"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "${dst}" "${url}"
    else
        echo "error: neither curl nor wget is installed" >&2
        return 1
    fi
}

if [[ "${FORCE}" -eq 1 || ! -s "${JAR}" ]]; then
    mkdir -p "${CACHE_DIR}"
    TMP_JAR="${JAR}.tmp.$$"
    trap 'rm -f "${TMP_JAR}"' EXIT
    echo "Downloading tla2tools.jar (${TLA2TOOLS_VERSION})..."
    if ! download_url "${PRIMARY_URL}" "${TMP_JAR}"; then
        echo "Primary URL failed; trying fallback latest release..." >&2
        download_url "${FALLBACK_URL}" "${TMP_JAR}"
    fi
    mv -f "${TMP_JAR}" "${JAR}"
    trap - EXIT
fi

HELP_OUT="$(java -cp "${JAR}" tlc2.TLC -h 2>&1 || true)"
if ! printf '%s\n' "${HELP_OUT}" | grep -Eq "TLC2|TLC - provides model checking"; then
    echo "error: ${JAR} does not appear to be a valid tla2tools.jar" >&2
    printf '%s\n' "${HELP_OUT}" | head -n 10 >&2
    exit 1
fi

printf '%s\n' "${HELP_OUT}" | grep -Em 1 "TLC2|TLC - provides model checking" | sed 's/^[[:space:]]*//'
echo "Cached: ${JAR}"
