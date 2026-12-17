#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.2.4}"
STAGE_SRC="${2:-dist/linux-stage}"
OUT_DEB="${3:-dist/billet_${VERSION}_amd64.deb}"
DEB_ARCH="${4:-amd64}"

PKG_ROOT="$(mktemp -d)"
chmod 0755 "$PKG_ROOT"
trap 'rm -rf "$PKG_ROOT"' EXIT

mkdir -p \
    "${PKG_ROOT}/DEBIAN" \
    "${PKG_ROOT}/usr/bin" \
    "${PKG_ROOT}/usr/lib/billet" \
    "${PKG_ROOT}/usr/share/doc/billet" \
    "${PKG_ROOT}/usr/share/mime/packages" \
    "${PKG_ROOT}/usr/share/icons/hicolor/256x256/mimetypes"

install -m 0755 "${STAGE_SRC}/bin/billet" "${PKG_ROOT}/usr/bin/billet"
install -m 0755 "${STAGE_SRC}/bin/anvil" "${PKG_ROOT}/usr/bin/anvil"
cp -R "${STAGE_SRC}/lib" "${PKG_ROOT}/usr/lib/billet/lib"
cp -R "${STAGE_SRC}/docs" "${PKG_ROOT}/usr/share/doc/billet/docs"
cp -R "${STAGE_SRC}/examples" "${PKG_ROOT}/usr/share/doc/billet/examples"
install -m 0644 "${STAGE_SRC}/README.md" "${PKG_ROOT}/usr/share/doc/billet/README.md"
install -m 0644 "${STAGE_SRC}/LICENSE-MIT" "${PKG_ROOT}/usr/share/doc/billet/LICENSE-MIT"
install -m 0644 "${STAGE_SRC}/LICENSE-APACHE" "${PKG_ROOT}/usr/share/doc/billet/LICENSE-APACHE"
install -m 0644 "${STAGE_SRC}/CHANGELOG.md" "${PKG_ROOT}/usr/share/doc/billet/CHANGELOG.md"

install -m 0644 "${STAGE_SRC}/share/mime/packages/billet.xml" \
    "${PKG_ROOT}/usr/share/mime/packages/billet.xml"
install -m 0644 "${STAGE_SRC}/share/icons/hicolor/256x256/mimetypes/text-x-billet.png" \
    "${PKG_ROOT}/usr/share/icons/hicolor/256x256/mimetypes/text-x-billet.png"
install -m 0644 "${STAGE_SRC}/share/icons/hicolor/256x256/mimetypes/text-x-billet-library.png" \
    "${PKG_ROOT}/usr/share/icons/hicolor/256x256/mimetypes/text-x-billet-library.png"

# Only amd64 ships native x86_64 libbillet_rt.so and registers /etc/ld.so.conf.d/billet.conf.
if [[ "$DEB_ARCH" == "amd64" ]]; then
    mkdir -p "${PKG_ROOT}/etc/ld.so.conf.d"
    printf '/usr/lib/billet/lib/runtime\n' > "${PKG_ROOT}/etc/ld.so.conf.d/billet.conf"
    chmod 0644 "${PKG_ROOT}/etc/ld.so.conf.d/billet.conf"
    printf '/etc/ld.so.conf.d/billet.conf\n' > "${PKG_ROOT}/DEBIAN/conffiles"
    chmod 0644 "${PKG_ROOT}/DEBIAN/conffiles"
else
    rm -f "${PKG_ROOT}/usr/lib/billet/lib/runtime/libbillet_rt.so"
fi

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: billet
Version: ${VERSION}
Section: devel
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Billet Contributors <noreply@github.com>
Homepage: https://github.com/HiTube1/billet
Description: Billet systems programming language, bltL standard library, and Anvil package manager
 Memory-safe, zero-dependency x86-64 systems programming language with native bltL
 library interfaces and the Anvil package manager.
EOF

if [[ "$DEB_ARCH" == "amd64" ]]; then
cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v ldconfig >/dev/null 2>&1; then
    ldconfig || true
fi
if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database /usr/share/mime >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
EOF
cat > "${PKG_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v ldconfig >/dev/null 2>&1; then
    ldconfig || true
fi
if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database /usr/share/mime >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
EOF
else
cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database /usr/share/mime >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
EOF
cat > "${PKG_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database /usr/share/mime >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
EOF
fi

# Normalize all directory permissions to 0755 and non-executable files to 0644.
find "$PKG_ROOT" -type d -exec chmod 0755 {} +
find "${PKG_ROOT}/usr/lib/billet" "${PKG_ROOT}/usr/share" -type f -exec chmod 0644 {} +
if [[ -d "${PKG_ROOT}/etc" ]]; then
    find "${PKG_ROOT}/etc" -type f -exec chmod 0644 {} +
fi
chmod 0644 "${PKG_ROOT}/DEBIAN/control"
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst" "${PKG_ROOT}/DEBIAN/postrm"
chmod 0755 "${PKG_ROOT}/usr/bin/billet" "${PKG_ROOT}/usr/bin/anvil"
if [[ -f "${PKG_ROOT}/usr/lib/billet/lib/runtime/libbillet_rt.so" ]]; then
    chmod 0755 "${PKG_ROOT}/usr/lib/billet/lib/runtime/libbillet_rt.so"
fi

mkdir -p "$(dirname "$OUT_DEB")"
dpkg-deb --build --root-owner-group "$PKG_ROOT" "$OUT_DEB"
echo "Built Debian package: ${OUT_DEB} (arch=${DEB_ARCH})"
