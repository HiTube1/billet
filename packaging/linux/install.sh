#!/usr/bin/env bash
set -euo pipefail

VERSION="0.2.0.98"
REPO="HiTube1/billet"
if [[ "$(id -u)" -eq 0 ]]; then
    PREFIX="${BILLET_PREFIX:-/usr/local/lib/billet}"
else
    PREFIX="${BILLET_PREFIX:-${HOME}/.billet}"
fi
PREFIX_SET=0
NO_PATH=0
UNINSTALL=0
REINSTALL=0
RUN_CHECK=0
ALLOW_UNVERIFIED=0
ARCHIVE_PATH=""
CHECKSUMS_PATH=""

usage() {
    cat <<'EOF'
Billet Linux Installer (v0.2.0.98)

Usage: install.sh [OPTIONS]
  --version VER       Release version to install (default: 0.2.0.98)
  --prefix DIR        Installation directory (default: ~/.billet or /usr/local/lib/billet)
  --no-path           Do not modify ~/.bashrc, ~/.zshrc, or ~/.profile
  --reinstall, --force Overwrite existing installation non-interactively
  --uninstall         Remove Billet installation and PATH block
  --run-check         Run `billet --version && anvil --version` after install
  --archive FILE      Install from a local .tar.gz archive
  --checksums FILE    Verify local archive against a local SHA256SUMS.txt file
  --allow-unverified  Allow install without SHA256SUMS.txt (not recommended)
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="$2"
            shift 2
            ;;
        --prefix)
            PREFIX="$2"
            PREFIX_SET=1
            shift 2
            ;;
        --no-path)
            NO_PATH=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --reinstall|--force)
            REINSTALL=1
            shift
            ;;
        --run-check)
            RUN_CHECK=1
            shift
            ;;
        --archive)
            ARCHIVE_PATH="$2"
            shift 2
            ;;
        --checksums)
            CHECKSUMS_PATH="$2"
            shift 2
            ;;
        --allow-unverified)
            ALLOW_UNVERIFIED=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown flag: $1" >&2
            exit 1
            ;;
    esac
done

remove_path_block() {
    local rc
    for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
        if [[ -f "$rc" ]] && grep -q "# >>> billet PATH >>>" "$rc"; then
            local tmp_rc
            tmp_rc="$(mktemp)"
            awk '
                /# >>> billet PATH >>>/ { skip=1; next }
                /# <<< billet PATH <<</ { skip=0; next }
                !skip { print }
            ' "$rc" > "$tmp_rc"
            mv -f "$tmp_rc" "$rc"
        fi
    done
}

do_uninstall() {
    echo "Uninstalling Billet from ${PREFIX}..."
    remove_path_block
    if [[ -d "$PREFIX" ]]; then
        rm -rf "$PREFIX"
    fi
    echo "Billet uninstalled cleanly."
}

if [[ "$UNINSTALL" -eq 1 ]]; then
    do_uninstall
    exit 0
fi

# Interactive mode when attached to a TTY and not forced non-interactively.
if [[ -t 0 && "$REINSTALL" -ne 1 ]]; then
    if [[ -x "${PREFIX}/bin/billet" ]]; then
        echo "Existing Billet installation detected at ${PREFIX}:"
        "${PREFIX}/bin/billet" --version || true
        echo ""
        echo "  [1] Upgrade / Reinstall"
        echo "  [2] Uninstall"
        echo "  [3] Change install path"
        echo "  [4] Cancel"
        printf "Select an option [1-4]: "
        read -r choice
        case "$choice" in
            1) ;;
            2) do_uninstall; exit 0 ;;
            3)
                printf "Enter new install directory [%s]: " "$PREFIX"
                read -r custom_dir
                if [[ -n "$custom_dir" ]]; then
                    PREFIX="$custom_dir"
                    PREFIX_SET=1
                fi
                ;;
            *) echo "Cancelled."; exit 0 ;;
        esac
    else
        if [[ "$PREFIX_SET" -eq 0 ]]; then
            printf "Install directory [%s]: " "$PREFIX"
            read -r custom_dir
            if [[ -n "$custom_dir" ]]; then
                PREFIX="$custom_dir"
            fi
        fi
        if [[ "$NO_PATH" -eq 0 ]]; then
            printf "Add %s/bin to PATH in shell profile? [Y/n]: " "$PREFIX"
            read -r add_path_ans
            if [[ "$add_path_ans" == "n" || "$add_path_ans" == "N" ]]; then
                NO_PATH=1
            fi
        fi
        if [[ "$RUN_CHECK" -eq 0 ]]; then
            printf "Run post-install verification check? [Y/n]: "
            read -r chk_ans
            if [[ "$chk_ans" != "n" && "$chk_ans" != "N" ]]; then
                RUN_CHECK=1
            fi
        fi
    fi
fi

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) TARGET="linux-x86_64-musl" ;;
    i386|i686)    TARGET="linux-x86-musl" ;;
    aarch64|arm64) TARGET="linux-arm64-musl" ;;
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
    cp "$ARCHIVE_PATH" "${TMP_DIR}/${ARCHIVE_NAME}"
    if [[ -n "$CHECKSUMS_PATH" ]]; then
        cp "$CHECKSUMS_PATH" "${TMP_DIR}/SHA256SUMS.txt"
    elif [[ -f "$(dirname "$ARCHIVE_PATH")/SHA256SUMS.txt" ]]; then
        cp "$(dirname "$ARCHIVE_PATH")/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"
    fi
else
    echo "Downloading ${BASE_URL}/${ARCHIVE_NAME}..."
    curl -fsSL "${BASE_URL}/${ARCHIVE_NAME}" -o "${TMP_DIR}/${ARCHIVE_NAME}"
    if ! curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"; then
        rm -f "${TMP_DIR}/SHA256SUMS.txt"
    fi
fi

if [[ -f "${TMP_DIR}/SHA256SUMS.txt" ]]; then
    echo "Verifying SHA-256 checksum..."
    MATCH_LINE="$(grep -F "  ${ARCHIVE_NAME}" "${TMP_DIR}/SHA256SUMS.txt" || grep -F " *${ARCHIVE_NAME}" "${TMP_DIR}/SHA256SUMS.txt" || true)"
    if [[ -z "$MATCH_LINE" ]]; then
        echo "error: ${ARCHIVE_NAME} not found in SHA256SUMS.txt" >&2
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

mkdir -p "${PREFIX}/bin"
install -m 0755 "${SRC_ROOT}/bin/billet" "${PREFIX}/bin/billet.new"
install -m 0755 "${SRC_ROOT}/bin/anvil" "${PREFIX}/bin/anvil.new"
mv -f "${PREFIX}/bin/billet.new" "${PREFIX}/bin/billet"
mv -f "${PREFIX}/bin/anvil.new" "${PREFIX}/bin/anvil"

rm -rf "${PREFIX}/lib.new"
cp -R "${SRC_ROOT}/lib" "${PREFIX}/lib.new"
rm -rf "${PREFIX}/lib"
mv "${PREFIX}/lib.new" "${PREFIX}/lib"

for extra in docs examples; do
    if [[ -d "${SRC_ROOT}/${extra}" ]]; then
        rm -rf "${PREFIX}/${extra}.new"
        cp -R "${SRC_ROOT}/${extra}" "${PREFIX}/${extra}.new"
        rm -rf "${PREFIX}/${extra}"
        mv "${PREFIX}/${extra}.new" "${PREFIX}/${extra}"
    fi
done

for docf in README.md LICENSE-MIT LICENSE-APACHE CHANGELOG.md; do
    if [[ -f "${SRC_ROOT}/${docf}" ]]; then
        install -m 0644 "${SRC_ROOT}/${docf}" "${PREFIX}/${docf}"
    fi
done

# Generate standalone uninstaller at $PREFIX/bin/billet-uninstall
cat > "${PREFIX}/bin/billet-uninstall" <<EOF
#!/usr/bin/env bash
set -euo pipefail
for rc in "\${HOME}/.bashrc" "\${HOME}/.zshrc" "\${HOME}/.profile"; do
    if [[ -f "\$rc" ]] && grep -q "# >>> billet PATH >>>" "\$rc"; then
        tmp_rc="\$(mktemp)"
        awk '
            /# >>> billet PATH >>>/ { skip=1; next }
            /# <<< billet PATH <<</ { skip=0; next }
            !skip { print }
        ' "\$rc" > "\$tmp_rc"
        mv -f "\$tmp_rc" "\$rc"
    fi
done
rm -rf "${PREFIX}"
echo "Billet uninstalled from ${PREFIX}."
EOF
chmod 0755 "${PREFIX}/bin/billet-uninstall"

if [[ "$NO_PATH" -eq 0 ]]; then
    remove_path_block
    PATH_BLOCK="$(cat <<EOF
# >>> billet PATH >>>
export BILLET_HOME="${PREFIX}"
export PATH="${PREFIX}/bin:\$PATH"
# <<< billet PATH <<<
EOF
)"
    for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
        if [[ -f "$rc" ]]; then
            printf '\n%s\n' "$PATH_BLOCK" >> "$rc"
        fi
    done
fi

echo "Billet v${VERSION} installed successfully to ${PREFIX}"
if [[ "$RUN_CHECK" -eq 1 ]]; then
    "${PREFIX}/bin/billet" --version
    "${PREFIX}/bin/anvil" --version
fi
