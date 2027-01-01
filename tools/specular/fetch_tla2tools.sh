#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE_DIR="${SCRIPT_DIR}/cache"
JAR="${CACHE_DIR}/tla2tools.jar"
TLA2TOOLS_VERSION="${TLA2TOOLS_VERSION:-v1.8.0}"
PINNED_V1_8_0_SHA256="31fe0a81bb10c68f42b1a3fbfb9b3134122e866bfe6191869291b4d41a55191c"
EXPECTED_SHA256="${TLA2TOOLS_SHA256:-}"
if [[ -z "${EXPECTED_SHA256}" && "${TLA2TOOLS_VERSION}" == "v1.8.0" ]]; then
    EXPECTED_SHA256="${PINNED_V1_8_0_SHA256}"
fi

PRIMARY_URL="https://github.com/tlaplus/tlaplus/releases/download/${TLA2TOOLS_VERSION}/tla2tools.jar"
FALLBACK_URL="https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar"

FORCE=0
ALLOW_UNPINNED=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --force)
            FORCE=1
            shift
            ;;
        --allow-unpinned)
            ALLOW_UNPINNED=1
            shift
            ;;
        *)
            echo "error: unknown option '$1' (expected --force or --allow-unpinned)" >&2
            exit 1
            ;;
    esac
done

if ! command -v java >/dev/null 2>&1; then
    echo "error: java runtime is required to run TLC (tla2tools.jar)" >&2
    exit 1
fi

compute_sha256() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${file}" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${file}" | awk '{print $1}'
    else
        echo "error: neither sha256sum nor shasum is installed to verify SHA-256" >&2
        return 1
    fi
}

verify_sha256() {
    local file="$1"
    local actual
    actual="$(compute_sha256 "${file}")"
    if [[ -n "${EXPECTED_SHA256}" ]]; then
        if [[ "${actual}" != "${EXPECTED_SHA256}" ]]; then
            if [[ "${ALLOW_UNPINNED}" -eq 1 ]]; then
                echo "warning: SHA-256 mismatch allowed by --allow-unpinned (got ${actual}, expected ${EXPECTED_SHA256})" >&2
                return 0
            fi
            echo "error: SHA-256 mismatch for ${file}" >&2
            echo "  expected: ${EXPECTED_SHA256}" >&2
            echo "  actual:   ${actual}" >&2
            return 1
        fi
        echo "SHA-256 verified (${TLA2TOOLS_VERSION}): ${actual}"
    else
        if [[ "${ALLOW_UNPINNED}" -eq 1 ]]; then
            echo "warning: using unpinned tla2tools.jar (SHA-256: ${actual})" >&2
            return 0
        fi
        echo "error: no pinned SHA-256 configured for TLA2TOOLS_VERSION='${TLA2TOOLS_VERSION}'." >&2
        echo "Set TLA2TOOLS_SHA256 or pass --allow-unpinned explicitly." >&2
        return 1
    fi
}

verify_jar_runnable() {
    local file="$1"
    local help_out
    help_out="$(java -cp "${file}" tlc2.TLC -h 2>&1 || true)"
    if ! printf '%s\n' "${help_out}" | grep -Eq "TLC2|TLC - provides model checking"; then
        echo "error: ${file} does not appear to be a valid tla2tools.jar" >&2
        printf '%s\n' "${help_out}" | head -n 10 >&2
        return 1
    fi
    printf '%s\n' "${help_out}" | grep -Em 1 "TLC2|TLC - provides model checking" | sed 's/^[[:space:]]*//'
}

download_url() {
    local url="$1"
    local dst="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 -o "${dst}" "${url}"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --https-only --secure-protocol=TLSv1_2 --timeout=15 --tries=3 -O "${dst}" "${url}"
    else
        echo "error: neither curl nor wget is installed" >&2
        return 1
    fi
}

if [[ "${FORCE}" -eq 1 || ! -s "${JAR}" ]]; then
    mkdir -p "${CACHE_DIR}"
    TMP_JAR="$(mktemp "${CACHE_DIR}/tla2tools.jar.tmp.XXXXXX")"
    trap 'rm -f "${TMP_JAR}"' EXIT
    echo "Downloading tla2tools.jar (${TLA2TOOLS_VERSION})..."
    if ! download_url "${PRIMARY_URL}" "${TMP_JAR}"; then
        if [[ "${ALLOW_UNPINNED}" -eq 1 ]]; then
            echo "warning: primary URL failed; trying unpinned latest release (--allow-unpinned)..." >&2
            download_url "${FALLBACK_URL}" "${TMP_JAR}"
        else
            echo "error: failed to download pinned release ${PRIMARY_URL} (pass --allow-unpinned to allow latest fallback)" >&2
            exit 1
        fi
    fi
    verify_sha256 "${TMP_JAR}"
    verify_jar_runnable "${TMP_JAR}"
    mv -f "${TMP_JAR}" "${JAR}"
    trap - EXIT
else
    verify_sha256 "${JAR}"
    verify_jar_runnable "${JAR}"
fi

echo "Cached: ${JAR}"
