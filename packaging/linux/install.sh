#!/usr/bin/env bash
set -euo pipefail

VERSION="0.2.4"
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
Billet Linux Installer (v0.2.4)

Usage: install.sh [OPTIONS]
  --version VER        Release version to install (default: 0.2.4)
  --prefix DIR         Installation directory (default: ~/.billet or /usr/local/lib/billet)
  --no-path            Do not modify ~/.bashrc, ~/.zshrc, or ~/.profile
  --reinstall, --force Overwrite existing installation non-interactively
  --uninstall          Remove Billet installation and PATH block
  --run-check          Run `billet --version && anvil --version` after install
  --archive FILE       Install from a local .tar.gz archive
  --checksums FILE     Verify local archive against a local SHA256SUMS.txt file
  --allow-unverified   Allow install without SHA256SUMS.txt (not recommended)
  -h, --help           Show this help
EOF
}

require_arg() {
    if [[ "$2" -lt 2 ]]; then
        echo "error: missing value for $1" >&2
        exit 2
    fi
}

match_checksum() {
    awk -v f="$1" 'NF == 2 && ($2 == f || $2 == "*" f) { line = $0; c++ } END { if (c != 1) exit 1; print line }'
}

validate_prefix() {
    local p="$1"
    if [[ -z "$p" ]]; then
        echo "error: --prefix cannot be empty" >&2
        exit 2
    fi
    # Reject control characters and shell metacharacters that could enable injection.
    if [[ "$p" == *$'\n'* || "$p" == *$'\r'* || "$p" == *$'\t'* ]]; then
        echo "error: unsafe whitespace/control character in --prefix" >&2
        exit 2
    fi
    case "$p" in
        *'`'*|*'$'*|*'"'*|*"'"*|*';'*|*'|'*|*'&'*|*'\\'*|*'\'*|*'>'*|*'<'*)
            echo "error: unsafe shell metacharacter in --prefix: $p" >&2
            exit 2
            ;;
    esac

    local norm="$p"
    if command -v realpath >/dev/null 2>&1; then
        norm="$(realpath -m -- "$p")"
    else
        while [[ "$norm" != "/" && "$norm" == */ ]]; do
            norm="${norm%/}"
        done
    fi

    local home_norm="${HOME:-}"
    if [[ -n "$home_norm" ]]; then
        if command -v realpath >/dev/null 2>&1; then
            home_norm="$(realpath -m -- "$home_norm")"
        else
            while [[ "$home_norm" != "/" && "$home_norm" == */ ]]; do
                home_norm="${home_norm%/}"
            done
        fi
    fi

    case "$norm" in
        ""|"/"|"/usr"|"/usr/local"|"/opt"|"/bin"|"/sbin"|"/etc"|"/var"|"/home"|"/root"|"/tmp")
            echo "error: refusing dangerous --prefix path: $norm" >&2
            exit 2
            ;;
    esac
    if [[ -n "$home_norm" && "$norm" == "$home_norm" ]]; then
        echo "error: refusing to target HOME directory directly as --prefix: $norm" >&2
        exit 2
    fi
    PREFIX="$norm"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            require_arg "$1" "$#"
            VERSION="$2"
            shift 2
            ;;
        --prefix)
            require_arg "$1" "$#"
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
            require_arg "$1" "$#"
            ARCHIVE_PATH="$2"
            shift 2
            ;;
        --checksums)
            require_arg "$1" "$#"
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

validate_prefix "$PREFIX"

# Symlink- and mode-preserving removal of the Billet PATH block from shell rc files.
remove_path_block() {
    local rc target_rc tmp_rc
    for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
        if [[ -e "$rc" ]] && grep -q "# >>> billet PATH >>>" "$rc"; then
            target_rc="$rc"
            if [[ -L "$rc" ]] && command -v readlink >/dev/null 2>&1; then
                target_rc="$(readlink -f -- "$rc")"
            fi
            tmp_rc="$(mktemp)"
            awk '
                /# >>> billet PATH >>>/ { skip=1; next }
                /# <<< billet PATH <<</ { skip=0; next }
                !skip { print }
            ' "$target_rc" > "$tmp_rc"
            cat "$tmp_rc" > "$target_rc"
            rm -f "$tmp_rc"
        fi
    done
}

do_uninstall() {
    validate_prefix "$PREFIX"
    if [[ ! -f "${PREFIX}/.billet-install" ]]; then
        echo "error: refusing to uninstall from ${PREFIX}: missing .billet-install marker" >&2
        exit 1
    fi
    echo "Uninstalling Billet from ${PREFIX}..."
    remove_path_block

    rm -f \
        "${PREFIX}/bin/billet" \
        "${PREFIX}/bin/anvil" \
        "${PREFIX}/bin/billet-uninstall" \
        "${PREFIX}/README.md" \
        "${PREFIX}/LICENSE-MIT" \
        "${PREFIX}/LICENSE-APACHE" \
        "${PREFIX}/CHANGELOG.md" \
        "${PREFIX}/.billet-install"
    rm -rf \
        "${PREFIX}/lib" \
        "${PREFIX}/docs" \
        "${PREFIX}/examples" \
        "${PREFIX}/share/billet"
    rmdir "${PREFIX}/bin" 2>/dev/null || true
    rmdir "${PREFIX}/share" 2>/dev/null || true
    rmdir "${PREFIX}" 2>/dev/null || true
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
                    validate_prefix "$custom_dir"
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
                validate_prefix "$custom_dir"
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
    ARCHIVE_NAME="$(basename -- "$ARCHIVE_PATH")"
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
    if ! MATCH_LINE="$(match_checksum "$ARCHIVE_NAME" < "${TMP_DIR}/SHA256SUMS.txt")"; then
        echo "error: exact single entry for ${ARCHIVE_NAME} not found in SHA256SUMS.txt" >&2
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

# Write installation marker & manifest so uninstall never deletes arbitrary user directories.
cat > "${PREFIX}/.billet-install" <<EOF
version=${VERSION}
prefix=${PREFIX}
files=bin/billet,bin/anvil,bin/billet-uninstall,lib,docs,examples
EOF
chmod 0644 "${PREFIX}/.billet-install"

# Generate standalone uninstaller at $PREFIX/bin/billet-uninstall using shell-escaped PREFIX.
ESCAPED_PREFIX="$(printf '%q' "${PREFIX}")"
{
    printf '%s\n' '#!/usr/bin/env bash'
    printf '%s\n' 'set -euo pipefail'
    printf 'PREFIX=%s\n' "${ESCAPED_PREFIX}"
    cat <<'UNINST_BODY'
if [[ ! -f "${PREFIX}/.billet-install" ]]; then
    echo "error: refusing to uninstall from ${PREFIX}: missing .billet-install marker" >&2
    exit 1
fi
for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
    if [[ -e "$rc" ]] && grep -q "# >>> billet PATH >>>" "$rc"; then
        target_rc="$rc"
        if [[ -L "$rc" ]] && command -v readlink >/dev/null 2>&1; then
            target_rc="$(readlink -f -- "$rc")"
        fi
        tmp_rc="$(mktemp)"
        awk '
            /# >>> billet PATH >>>/ { skip=1; next }
            /# <<< billet PATH <<</ { skip=0; next }
            !skip { print }
        ' "$target_rc" > "$tmp_rc"
        cat "$tmp_rc" > "$target_rc"
        rm -f "$tmp_rc"
    fi
done
rm -f \
    "${PREFIX}/bin/billet" \
    "${PREFIX}/bin/anvil" \
    "${PREFIX}/bin/billet-uninstall" \
    "${PREFIX}/README.md" \
    "${PREFIX}/LICENSE-MIT" \
    "${PREFIX}/LICENSE-APACHE" \
    "${PREFIX}/CHANGELOG.md" \
    "${PREFIX}/.billet-install"
rm -rf "${PREFIX}/lib" "${PREFIX}/docs" "${PREFIX}/examples" "${PREFIX}/share/billet"
rmdir "${PREFIX}/bin" 2>/dev/null || true
rmdir "${PREFIX}/share" 2>/dev/null || true
rmdir "${PREFIX}" 2>/dev/null || true
echo "Billet uninstalled from ${PREFIX}."
UNINST_BODY
} > "${PREFIX}/bin/billet-uninstall"
chmod 0755 "${PREFIX}/bin/billet-uninstall"

if [[ "$NO_PATH" -eq 0 ]]; then
    validate_prefix "$PREFIX"
    remove_path_block
    PATH_BLOCK="$(printf '# >>> billet PATH >>>\nexport BILLET_HOME="%s"\nexport PATH="%s/bin:${PATH}"\n# <<< billet PATH <<<' "${PREFIX}" "${PREFIX}")"
    for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
        if [[ -e "$rc" ]]; then
            target_rc="$rc"
            if [[ -L "$rc" ]] && command -v readlink >/dev/null 2>&1; then
                target_rc="$(readlink -f -- "$rc")"
            fi
            printf '\n%s\n' "$PATH_BLOCK" >> "$target_rc"
        fi
    done
fi

echo "Billet v${VERSION} installed successfully to ${PREFIX}"
if [[ "$RUN_CHECK" -eq 1 ]]; then
    "${PREFIX}/bin/billet" --version
    "${PREFIX}/bin/anvil" --version
fi
