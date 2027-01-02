#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE_DIR="${SCRIPT_DIR}/cache"
TARGET="${CACHE_DIR}/cvc5"

CVC5_VERSION="${CVC5_VERSION:-1.5.0}"
ARCHIVE_NAME="cvc5-Linux-x86_64-static.zip"
ARCHIVE_MEMBER="cvc5-Linux-x86_64-static/bin/cvc5"
PINNED_1_5_0_ARCHIVE_SHA256="1627d6a1debbb64d1f7ae3659233d8e14e1ac53db22c1f4e5663da8972ddd6a6"
PINNED_1_5_0_BIN_SHA256="f8ddc08a292b0d21ff0ec68371c742c14abe09df3a118ba913ec7e47459b602c"

EXPECTED_ARCHIVE_SHA256="${CVC5_ARCHIVE_SHA256:-}"
EXPECTED_BIN_SHA256="${CVC5_BIN_SHA256:-}"
if [[ -z "${EXPECTED_ARCHIVE_SHA256}" && "${CVC5_VERSION}" == "1.5.0" ]]; then
    EXPECTED_ARCHIVE_SHA256="${PINNED_1_5_0_ARCHIVE_SHA256}"
fi
if [[ -z "${EXPECTED_BIN_SHA256}" && "${CVC5_VERSION}" == "1.5.0" ]]; then
    EXPECTED_BIN_SHA256="${PINNED_1_5_0_BIN_SHA256}"
fi

PRIMARY_URL="https://github.com/cvc5/cvc5/releases/download/cvc5-${CVC5_VERSION}/${ARCHIVE_NAME}"
FALLBACK_URL="https://github.com/cvc5/cvc5/releases/latest/download/${ARCHIVE_NAME}"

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

ARCH="$(uname -m)"
OS="$(uname -s)"
if [[ "${OS}" != "Linux" || "${ARCH}" != "x86_64" ]]; then
    echo "error: fetch_cvc5.sh supports Linux x86_64 static builds (detected ${OS} ${ARCH})" >&2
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
    local label="$1"
    local file="$2"
    local expected="$3"
    local actual
    actual="$(compute_sha256 "${file}")"
    if [[ -n "${expected}" ]]; then
        if [[ "${actual}" != "${expected}" ]]; then
            if [[ "${ALLOW_UNPINNED}" -eq 1 ]]; then
                echo "warning: ${label} SHA-256 mismatch allowed by --allow-unpinned (got ${actual}, expected ${expected})" >&2
                return 0
            fi
            echo "error: ${label} SHA-256 mismatch for ${file}" >&2
            echo "  expected: ${expected}" >&2
            echo "  actual:   ${actual}" >&2
            return 1
        fi
        echo "SHA-256 verified (${label}, cvc5-${CVC5_VERSION}): ${actual}"
    else
        if [[ "${ALLOW_UNPINNED}" -eq 1 ]]; then
            echo "warning: using unpinned ${label} (SHA-256: ${actual})" >&2
            return 0
        fi
        echo "error: no pinned SHA-256 configured for ${label} (CVC5_VERSION='${CVC5_VERSION}')." >&2
        echo "Set CVC5_ARCHIVE_SHA256/CVC5_BIN_SHA256 or pass --allow-unpinned explicitly." >&2
        return 1
    fi
}

verify_cvc5_runnable() {
    local file="$1"
    local ver_out
    if ! ver_out="$("${file}" --version 2>&1)"; then
        echo "error: ${file} --version exited non-zero" >&2
        printf '%s\n' "${ver_out}" | head -n 10 >&2
        return 1
    fi
    if ! printf '%s\n' "${ver_out}" | grep -Eq "^(This is )?cvc5 "; then
        echo "error: ${file} does not appear to be a valid cvc5 binary" >&2
        printf '%s\n' "${ver_out}" | head -n 10 >&2
        return 1
    fi
    printf '%s\n' "${ver_out}" | head -n 1
}

download_url() {
    local url="$1"
    local dst="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 300 -o "${dst}" "${url}"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --https-only --secure-protocol=TLSv1_2 --timeout=15 --tries=3 -O "${dst}" "${url}"
    else
        echo "error: neither curl nor wget is installed" >&2
        return 1
    fi
}

extract_cvc5_bin() {
    local zip_path="$1"
    local out_bin="$2"
    if command -v unzip >/dev/null 2>&1; then
        unzip -p "${zip_path}" "${ARCHIVE_MEMBER}" > "${out_bin}"
    elif command -v python3 >/dev/null 2>&1; then
        python3 - "${zip_path}" "${ARCHIVE_MEMBER}" "${out_bin}" <<'PY'
import sys, zipfile
zip_path, member, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(zip_path, "r") as zf:
    with zf.open(member, "r") as src, open(out_path, "wb") as dst:
        while True:
            chunk = src.read(1 << 20)
            if not chunk:
                break
            dst.write(chunk)
PY
    else
        echo "error: neither unzip nor python3 is installed to extract ${zip_path}" >&2
        return 1
    fi
    if [[ ! -s "${out_bin}" ]]; then
        echo "error: extracted cvc5 binary is empty (${ARCHIVE_MEMBER})" >&2
        return 1
    fi
}

if [[ "${FORCE}" -eq 1 || ! -s "${TARGET}" ]]; then
    mkdir -p "${CACHE_DIR}"
    TMP_DIR="$(mktemp -d "${CACHE_DIR}/.cvc5.fetch.XXXXXX")"
    trap 'rm -rf "${TMP_DIR}"' EXIT INT TERM
    TMP_ZIP="${TMP_DIR}/cvc5.zip"
    TMP_BIN="${TMP_DIR}/cvc5"
    echo "Downloading ${ARCHIVE_NAME} (cvc5-${CVC5_VERSION})..."
    if ! download_url "${PRIMARY_URL}" "${TMP_ZIP}"; then
        if [[ "${ALLOW_UNPINNED}" -eq 1 ]]; then
            echo "warning: primary URL failed; trying unpinned latest release (--allow-unpinned)..." >&2
            download_url "${FALLBACK_URL}" "${TMP_ZIP}"
        else
            echo "error: failed to download pinned release ${PRIMARY_URL} (pass --allow-unpinned to allow latest fallback)" >&2
            exit 1
        fi
    fi
    verify_sha256 "archive" "${TMP_ZIP}" "${EXPECTED_ARCHIVE_SHA256}"
    extract_cvc5_bin "${TMP_ZIP}" "${TMP_BIN}"
    rm -f "${TMP_ZIP}"
    chmod 0755 "${TMP_BIN}"
    verify_sha256 "binary" "${TMP_BIN}" "${EXPECTED_BIN_SHA256}"
    verify_cvc5_runnable "${TMP_BIN}"
    mv -f "${TMP_BIN}" "${TARGET}"
    rm -rf "${TMP_DIR}"
    trap - EXIT INT TERM
else
    verify_sha256 "binary" "${TARGET}" "${EXPECTED_BIN_SHA256}"
    verify_cvc5_runnable "${TARGET}"
fi

echo "Cached: ${TARGET}"
