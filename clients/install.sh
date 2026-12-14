#!/bin/sh
# Install the single-file baremcp client for agents that have shell but no MCP tools.
#
# One-liner:
#   curl -fsSL https://raw.githubusercontent.com/soyelmismo/baremcp/main/clients/install.sh | \
#     BAREMCP_URL=https://mcp.example/mcp BAREMCP_TOKEN=... sh
#
# Overrides: INSTALL_DIR, CONFIG_DIR, BAREMCP_CLIENT_CONFIG, BAREMCP_CLIENT_NAME,
#            BAREMCP_CLIENT_URL (for testing a local/forked copy).
set -eu

INSTALL_DIR="${INSTALL_DIR:-${HOME:-/tmp}/.local/bin}"
CONFIG_DIR="${CONFIG_DIR:-${XDG_CONFIG_HOME:-${HOME:-/tmp}/.config}/baremcp}"
CONFIG_FILE="${BAREMCP_CLIENT_CONFIG:-$CONFIG_DIR/client.json}"
COMMAND_NAME="${BAREMCP_CLIENT_NAME:-mcp-one}"
SOURCE="${BAREMCP_CLIENT_URL:-https://raw.githubusercontent.com/soyelmismo/baremcp/main/clients/mcp-one.py}"

need() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "mcp-one installer: missing required command: $1" >&2
        exit 1
    }
}
need curl
need python3
need install

case "$INSTALL_DIR" in
    /*) ;;
    *) echo "mcp-one installer: INSTALL_DIR must be an absolute path" >&2; exit 1 ;;
esac

mkdir -p "$INSTALL_DIR"
mkdir -p "$(dirname "$CONFIG_FILE")"

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT INT TERM
curl -fsSL "$SOURCE" -o "$tmp"

python3 - "$tmp" <<'PY'
import sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as handle:
    compile(handle.read(), path, "exec")
PY

install -m 755 "$tmp" "$INSTALL_DIR/$COMMAND_NAME"

if [ -n "${BAREMCP_URL:-}" ] || [ -n "${BAREMCP_TOKEN:-}" ]; then
    BAREMCP_URL="${BAREMCP_URL:-}" BAREMCP_TOKEN="${BAREMCP_TOKEN:-}" \
        python3 - "$CONFIG_FILE" <<'PY'
import json
import os
import sys

path = sys.argv[1]
url = os.environ.get("BAREMCP_URL", "")
token = os.environ.get("BAREMCP_TOKEN", "")
data = {}
if os.path.exists(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
        if isinstance(loaded, dict):
            data = loaded
    except (OSError, ValueError):
        pass
if url:
    data["url"] = url
if token:
    data["token"] = token
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    json.dump(data, handle, indent=2)
    handle.write("\n")
os.chmod(path, 0o600)
PY
    echo "Config: $CONFIG_FILE"
else
    echo "Config: $CONFIG_FILE (not written; set BAREMCP_URL/BAREMCP_TOKEN or edit it)"
fi

echo "Installed: $INSTALL_DIR/$COMMAND_NAME"
echo "Try: $COMMAND_NAME tools --card"
