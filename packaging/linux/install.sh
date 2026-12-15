#!/usr/bin/env bash
set -euo pipefail

VERSION="0.2.0.54"
REPO="HiTube1/billet"
PREFIX="${BILLET_PREFIX:-/usr/local}"
ALLOW_UNVERIFIED=0
ARCHIVE_PATH=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="$2"
            shift 2
            ;;
        --prefix)
            PREFIX="$2"
            shift 2
            ;;
        --archive)
            ARCHIVE_PATH="$2"
            shift 2
            ;;
        --allow-unverified)
            ALLOW_UNVERIFIED=1
            shift
            ;;
        -h|--help)
            echo "Usage: install.sh [--version VER] [--prefix DIR] [--archive FILE] [--allow-unverified]"
            exit 0
            ;;
        *)
            echo "error: unknown flag: $1" >&2
            exit 1
            ;;
    esac
done

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
    aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
    *)
        echo "error: unsupported Linux architecture: $ARCH" >&2
        exit 1
        ;;
esac

ARCHIVE_NAME="billet-v${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ -n "$ARCHIVE_PATH" ]]; then
    cp -- "$ARCHIVE_PATH" "${TMP_DIR}/${ARCHIVE_NAME}"
    SUMS_SRC="$(dirname "$ARCHIVE_PATH")/SHA256SUMS.txt"
    if [[ -f "$SUMS_SRC" ]]; then
        cp -- "$SUMS_SRC" "${TMP_DIR}/SHA256SUMS.txt"
    fi
else
    echo "Downloading ${ARCHIVE_NAME}..."
    curl -fsSL "${BASE_URL}/${ARCHIVE_NAME}" -o "${TMP_DIR}/${ARCHIVE_NAME}"
    if ! curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"; then
        rm -f "${TMP_DIR}/SHA256SUMS.txt"
    fi
fi

# Fail-closed SHA-256 verification (#34)
if [[ -f "${TMP_DIR}/SHA256SUMS.txt" ]]; then
    tr -d '\r' < "${TMP_DIR}/SHA256SUMS.txt" > "${TMP_DIR}/SHA256SUMS.clean"
    MATCH_LINE="$(awk -v name="$ARCHIVE_NAME" '$2 == name || $2 == "*"name { print $1 "  " name }' "${TMP_DIR}/SHA256SUMS.clean" | head -n 1)"
    if [[ -z "$MATCH_LINE" ]]; then
        echo "error: SHA256SUMS.txt does not contain an entry for ${ARCHIVE_NAME}" >&2
        exit 1
    fi
    printf '%s\n' "$MATCH_LINE" > "${TMP_DIR}/expected.sha256"
    (cd "$TMP_DIR" && sha256sum -c expected.sha256)
else
    if [[ "$ALLOW_UNVERIFIED" -ne 1 ]]; then
        echo "error: SHA256SUMS.txt is missing; refusing unverified install (pass --allow-unverified to override)" >&2
        exit 1
    fi
    echo "warning: proceeding without SHA-256 verification (--allow-unverified)" >&2
fi

STAGE_DIR="${TMP_DIR}/stage"
mkdir -p "$STAGE_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "$STAGE_DIR"

SRC_ROOT="$STAGE_DIR"
if [[ -d "${STAGE_DIR}/billet-v${VERSION}-${TARGET}" ]]; then
    SRC_ROOT="${STAGE_DIR}/billet-v${VERSION}-${TARGET}"
fi

INSTALL_LIB="${PREFIX}/lib/billet"
mkdir -p "${PREFIX}/bin" "${INSTALL_LIB}"

install -m 0755 "${SRC_ROOT}/bin/billet" "${PREFIX}/bin/billet.new"
install -m 0755 "${SRC_ROOT}/bin/anvil" "${PREFIX}/bin/anvil.new"
mv -f "${PREFIX}/bin/billet.new" "${PREFIX}/bin/billet"
mv -f "${PREFIX}/bin/anvil.new" "${PREFIX}/bin/anvil"

rm -rf "${INSTALL_LIB}.new"
mkdir -p "${INSTALL_LIB}.new"
cp -R "${SRC_ROOT}/lib" "${INSTALL_LIB}.new/lib"
[[ -d "${SRC_ROOT}/assets" ]] && cp -R "${SRC_ROOT}/assets" "${INSTALL_LIB}.new/assets"
[[ -d "${SRC_ROOT}/docs" ]] && cp -R "${SRC_ROOT}/docs" "${INSTALL_LIB}.new/docs"
[[ -d "${SRC_ROOT}/examples" ]] && cp -R "${SRC_ROOT}/examples" "${INSTALL_LIB}.new/examples"
rm -rf "${INSTALL_LIB}"
mv "${INSTALL_LIB}.new" "${INSTALL_LIB}"

echo "Billet v${VERSION} installed successfully to ${PREFIX}"
"${PREFIX}/bin/billet" --version
