#!/bin/sh
# Install the static baremcp binary (MCP server + native CLI client + exchange chat).
#
# One-liner:
#   curl -fsSL https://raw.githubusercontent.com/soyelmismo/baremcp/main/clients/install.sh | \
#     BAREMCP_URL=https://mcp.example/mcp BAREMCP_TOKEN=... sh
#
# Optional overrides: INSTALL_DIR, CONFIG_DIR, BAREMCP_CLIENT_ENV, BAREMCP_DOWNLOAD_URL.
set -eu

INSTALL_DIR="${INSTALL_DIR:-${HOME:-/tmp}/.local/bin}"
CONFIG_DIR="${CONFIG_DIR:-${XDG_CONFIG_HOME:-${HOME:-/tmp}/.config}/baremcp}"
ENV_FILE="${BAREMCP_CLIENT_ENV:-$CONFIG_DIR/client.env}"
REPO="${BAREMCP_REPO:-soyelmismo/baremcp}"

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
                echo "baremcp installer: unsupported Linux architecture: $ARCH" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "baremcp installer: unsupported OS: $OS (download manually from GitHub Releases)" >&2
        exit 1
        ;;
esac

DOWNLOAD_URL="${BAREMCP_DOWNLOAD_URL:-https://github.com/$REPO/releases/latest/download/$ASSET}"

mkdir -p "$INSTALL_DIR"
tmp_bin="$(mktemp)"
trap 'rm -f "$tmp_bin"' EXIT INT TERM

curl -fsSL "$DOWNLOAD_URL" -o "$tmp_bin"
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
