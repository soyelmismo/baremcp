#!/bin/sh
# Install the static Linux (x86_64/aarch64) baremcp binary (MCP server + native CLI client + exchange chat).
#
# One-liner:
#   curl -fsSL https://raw.githubusercontent.com/soyelmismo/baremcp/main/clients/install.sh | \
#     BAREMCP_URL=https://mcp.example/mcp BAREMCP_TOKEN=... sh
#
# Checksum verification:
#   Pass --sha256 <hex> or BAREMCP_SHA256=<hex>, or let the installer verify against
#   the release SHA256SUMS.txt file when published (aborts on mismatch).
#
# Optional overrides: INSTALL_DIR, CONFIG_DIR, BAREMCP_CLIENT_ENV, BAREMCP_DOWNLOAD_URL,
#                     BAREMCP_SHA256SUMS_URL, BAREMCP_SHA256, BAREMCP_REPO.
set -eu

INSTALL_DIR="${INSTALL_DIR:-${HOME:-/tmp}/.local/bin}"
CONFIG_DIR="${CONFIG_DIR:-${XDG_CONFIG_HOME:-${HOME:-/tmp}/.config}/baremcp}"
ENV_FILE="${BAREMCP_CLIENT_ENV:-$CONFIG_DIR/client.env}"
REPO="${BAREMCP_REPO:-soyelmismo/baremcp}"
EXPECTED_SHA256="${BAREMCP_SHA256:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --sha256)
            if [ $# -lt 2 ]; then
                echo "baremcp installer: --sha256 requires a hex digest" >&2
                exit 1
            fi
            EXPECTED_SHA256="$2"
            shift 2
            ;;
        --sha256=*)
            EXPECTED_SHA256="${1#--sha256=}"
            shift
            ;;
        -h|--help)
            echo "Usage: install.sh [--sha256 <hex>]"
            echo "Installs the static Linux (x86_64/aarch64) baremcp binary to \$INSTALL_DIR/baremcp."
            exit 0
            ;;
        *)
            echo "baremcp installer: unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

need() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "baremcp installer: missing required command: $1" >&2
        exit 1
    }
}

need curl
need install
need mktemp
need uname

calc_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print tolower($1)}'
    else
        echo "baremcp installer: missing sha256sum or shasum for SHA256 verification" >&2
        exit 1
    fi
}

case "$INSTALL_DIR" in
    /*) ;;
    *)
        echo "baremcp installer: INSTALL_DIR must be an absolute path" >&2
        exit 1
        ;;
esac

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Linux)
        case "$ARCH" in
            x86_64|amd64) ASSET="baremcp-linux-x86_64" ;;
            aarch64|arm64) ASSET="baremcp-linux-arm64" ;;
            *)
                echo "baremcp installer: unsupported Linux architecture: $ARCH (supported: x86_64, aarch64)" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "baremcp installer: unsupported OS: $OS (this installer supports Linux x86_64/aarch64; download manually from GitHub Releases)" >&2
        exit 1
        ;;
esac

DOWNLOAD_URL="${BAREMCP_DOWNLOAD_URL:-https://github.com/$REPO/releases/latest/download/$ASSET}"
CHECKSUMS_URL="${BAREMCP_SHA256SUMS_URL:-https://github.com/$REPO/releases/latest/download/SHA256SUMS.txt}"

mkdir -p "$INSTALL_DIR"
tmp_bin="$(mktemp)"
tmp_sums="$(mktemp)"
trap 'rm -f "$tmp_bin" "$tmp_sums"' EXIT INT TERM

curl -fsSL "$DOWNLOAD_URL" -o "$tmp_bin"

if [ -z "$EXPECTED_SHA256" ]; then
    if curl -fsSL "$CHECKSUMS_URL" -o "$tmp_sums" 2>/dev/null; then
        EXPECTED_SHA256="$(awk -v asset="$ASSET" '
            {
                name = $2
                sub(/^\*/, "", name)
                sub(/^.*\//, "", name)
                if (name == asset) {
                    print tolower($1)
                    exit
                }
            }
        ' "$tmp_sums")"
    fi
fi

if [ -n "$EXPECTED_SHA256" ]; then
    expected_norm="$(printf '%s' "$EXPECTED_SHA256" | tr 'A-F' 'a-f')"
    actual_sha="$(calc_sha256 "$tmp_bin")"
    if [ "$actual_sha" != "$expected_norm" ]; then
        echo "baremcp installer: SHA256 mismatch for $ASSET" >&2
        echo "  expected: $expected_norm" >&2
        echo "  actual:   $actual_sha" >&2
        exit 1
    fi
    echo "Verified SHA256: $actual_sha"
fi

install -m 755 "$tmp_bin" "$INSTALL_DIR/baremcp"

sh_quote() {
    printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

if [ -n "${BAREMCP_URL:-}" ] || [ -n "${BAREMCP_TOKEN:-}" ]; then
    env_dir="$(dirname "$ENV_FILE")"
    mkdir -p "$env_dir"
    (
        umask 077
        tmp_env="$(mktemp "$env_dir/.client.env.XXXXXX")"
        {
            if [ -n "${BAREMCP_URL:-}" ]; then
                printf "BAREMCP_URL='%s'\n" "$(sh_quote "$BAREMCP_URL")"
            fi
            if [ -n "${BAREMCP_TOKEN:-}" ]; then
                printf "BAREMCP_TOKEN='%s'\n" "$(sh_quote "$BAREMCP_TOKEN")"
            fi
        } > "$tmp_env"
        chmod 600 "$tmp_env"
        mv -f "$tmp_env" "$ENV_FILE"
    )
    echo "Config: $ENV_FILE (mode 0600)"
else
    echo "Config: $ENV_FILE (not written; set BAREMCP_URL/BAREMCP_TOKEN or edit it)"
fi

echo "Installed: $INSTALL_DIR/baremcp ($ASSET)"
echo "Try: baremcp health && baremcp tools"
