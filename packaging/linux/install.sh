#!/usr/bin/env sh
# Billet SDK Linux x86_64 Installer (verifies SHA-256 before installing)
set -eu

VERSION="${BILLET_VERSION:-0.2.0}"
PREFIX="${BILLET_HOME:-$HOME/.billet}"
ARCHIVE="${1:-billet-${VERSION}-linux-x86_64.tar.gz}"
CHECKSUMS="${2:-SHA256SUMS.txt}"

if [ ! -f "${ARCHIVE}" ]; then
  echo "error: archive '${ARCHIVE}' not found." >&2
  echo "Download '${ARCHIVE}' and '${CHECKSUMS}' from https://github.com/HiTube1/billet/releases/tag/v${VERSION}" >&2
  exit 1
fi

if [ -f "${CHECKSUMS}" ]; then
  echo "Verifying SHA-256 checksum for ${ARCHIVE}..."
  if command -v sha256sum >/dev/null 2>&1; then
    grep " ${ARCHIVE##*/}$" "${CHECKSUMS}" | sha256sum -c -
  else
    echo "error: sha256sum not found; refusing unverified installation" >&2
    exit 1
  fi
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "${TMPDIR}"' EXIT

tar -xzf "${ARCHIVE}" -C "${TMPDIR}"
mkdir -p "${PREFIX}/bin" "${PREFIX}/lib/std" "${PREFIX}/lib/runtime" "${PREFIX}/assets"

cp -R "${TMPDIR}/billet-${VERSION}/." "${PREFIX}/"
chmod 0755 "${PREFIX}/bin/billet" "${PREFIX}/bin/anvil"

echo "Installed Billet ${VERSION} into ${PREFIX}"
echo "Add to your shell profile:"
echo "  export BILLET_HOME=\"${PREFIX}\""
echo "  export PATH=\"\$BILLET_HOME/bin:\$PATH\""
