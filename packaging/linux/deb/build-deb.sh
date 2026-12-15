#!/usr/bin/env sh
set -eu

VERSION="${1:-0.2.0}"
STAGE_DIR="${2:-target/deb-stage}"
OUT_DEB="${3:-target/billet_${VERSION}_amd64.deb}"

rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/DEBIAN"
mkdir -p "${STAGE_DIR}/usr/local/lib/billet/bin"
mkdir -p "${STAGE_DIR}/usr/local/lib/billet/lib/std"
mkdir -p "${STAGE_DIR}/usr/local/lib/billet/lib/runtime"
mkdir -p "${STAGE_DIR}/usr/local/lib/billet/assets"
mkdir -p "${STAGE_DIR}/usr/local/bin"

sed "s/^Version: .*/Version: ${VERSION}/" packaging/linux/deb/control > "${STAGE_DIR}/DEBIAN/control"

install -m 0755 target/release/billet "${STAGE_DIR}/usr/local/lib/billet/bin/billet"
install -m 0755 target/release/anvil "${STAGE_DIR}/usr/local/lib/billet/bin/anvil"
if [ -f target/release/libbillet_rt.so ]; then
  install -m 0755 target/release/libbillet_rt.so "${STAGE_DIR}/usr/local/lib/billet/bin/libbillet_rt.so"
fi

cp lib/std/*.bltl lib/std/*.blt "${STAGE_DIR}/usr/local/lib/billet/lib/std/"
cp lib/runtime/*.bltl lib/runtime/*.blt "${STAGE_DIR}/usr/local/lib/billet/lib/runtime/"
cp assets/*.png "${STAGE_DIR}/usr/local/lib/billet/assets/"

ln -sf /usr/local/lib/billet/bin/billet "${STAGE_DIR}/usr/local/bin/billet"
ln -sf /usr/local/lib/billet/bin/anvil "${STAGE_DIR}/usr/local/bin/anvil"

dpkg-deb --build --root-owner-group "${STAGE_DIR}" "${OUT_DEB}"
echo "Built ${OUT_DEB}"
