#!/bin/sh
# Install the static Linux (x86_64/aarch64) baremcp binary (MCP server + native CLI client + exchange chat).
#
# One-liner:
#   curl -fsSL https://raw.githubusercontent.com/soyelmismo/baremcp/main/clients/install.sh | \
#     BAREMCP_URL=https://mcp.example/mcp BAREMCP_TOKEN=... sh
#
# No-pipe variant (for restricted sandboxes):
#   curl -fsSL -o /tmp/baremcp-install.sh https://raw.githubusercontent.com/soyelmismo/baremcp/main/clients/install.sh
#   BAREMCP_HOME=/tmp/baremcp BAREMCP_URL=https://mcp.example/mcp BAREMCP_TOKEN=... sh /tmp/baremcp-install.sh
#
# Checksum verification (fail-closed by default):
#   Pass --sha256 <hex> or BAREMCP_SHA256=<hex>, or let the installer verify against
#   the release SHA256SUMS.txt file. Aborts if no expected digest or SHA256 tool is
#   available unless --insecure or BAREMCP_INSECURE=1 is explicitly set.
#
# Optional overrides: BAREMCP_HOME, INSTALL_DIR, CONFIG_DIR, BAREMCP_CLIENT_ENV,
#                     BAREMCP_DOWNLOAD_URL, BAREMCP_SHA256SUMS_URL, BAREMCP_SHA256,
#                     BAREMCP_INSECURE, BAREMCP_ATTEST, BAREMCP_REPO.
set -eu

CUSTOM_INSTALL_DIR=0
CUSTOM_CONFIG_DIR=0
CUSTOM_CLIENT_ENV=0
HAS_BAREMCP_HOME=0

if [ -n "${INSTALL_DIR:-}" ]; then
    CUSTOM_INSTALL_DIR=1
fi
if [ -n "${CONFIG_DIR:-}" ]; then
    CUSTOM_CONFIG_DIR=1
fi
if [ -n "${BAREMCP_CLIENT_ENV:-}" ]; then
    CUSTOM_CLIENT_ENV=1
fi
if [ -n "${BAREMCP_HOME:-}" ]; then
    HAS_BAREMCP_HOME=1
    INSTALL_DIR="${INSTALL_DIR:-$BAREMCP_HOME/bin}"
    CONFIG_DIR="${CONFIG_DIR:-$BAREMCP_HOME}"
else
    INSTALL_DIR="${INSTALL_DIR:-${HOME:-/tmp}/.local/bin}"
    CONFIG_DIR="${CONFIG_DIR:-${XDG_CONFIG_HOME:-${HOME:-/tmp}/.config}/baremcp}"
fi

ENV_FILE="${BAREMCP_CLIENT_ENV:-$CONFIG_DIR/client.env}"
REPO="${BAREMCP_REPO:-soyelmismo/baremcp}"
EXPECTED_SHA256="${BAREMCP_SHA256:-}"
INSECURE="${BAREMCP_INSECURE:-0}"
ATTEST="${BAREMCP_ATTEST:-0}"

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
        --insecure)
            INSECURE=1
            shift
            ;;
        --attest)
            ATTEST=1
            shift
            ;;
        -h|--help)
            echo "Usage: install.sh [--sha256 <hex>] [--attest] [--insecure]"
            echo "Pass --attest or BAREMCP_ATTEST=1 to verify GitHub build provenance via 'gh attestation verify'."
            echo "Installs the static Linux (x86_64/aarch64) baremcp binary to \$INSTALL_DIR/baremcp."
            echo "Set BAREMCP_HOME to install binary and config under one directory."
            echo "SHA256 verification is fail-closed by default; pass --insecure or BAREMCP_INSECURE=1 to override."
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

need mktemp
need uname

download() {
    url="$1"
    dest="$2"
    case "$url" in
        https://*) ;;
        *)
            echo "baremcp installer: refusing non-HTTPS URL: $url" >&2
            return 1
            ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --proto-redir '=https' "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --https-only -O "$dest" "$url"
    elif command -v python3 >/dev/null 2>&1; then
        python3 - "$url" "$dest" <<'DL_PY'
import sys, urllib.request
class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise ValueError(f"refusing non-HTTPS redirect: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)
opener = urllib.request.build_opener(HttpsOnlyRedirect)
req = urllib.request.Request(sys.argv[1], headers={"User-Agent": "baremcp-installer"})
with opener.open(req, timeout=60) as resp, open(sys.argv[2], "wb") as out:
    if not resp.geturl().lower().startswith("https://"):
        raise ValueError(f"refusing non-HTTPS final URL: {resp.geturl()}")
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        out.write(chunk)
DL_PY
    else
        echo "baremcp installer: missing downloader; install curl, wget, or python3" >&2
        return 127
    fi
}

calc_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print tolower($1)}'
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
print(h.hexdigest().lower())' "$1"
    else
        return 1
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
tmp_target="$(mktemp "$INSTALL_DIR/.baremcp.new.XXXXXX")"
trap 'rm -f "$tmp_bin" "$tmp_sums" "$tmp_target"' EXIT INT TERM

download "$DOWNLOAD_URL" "$tmp_bin"

if [ -z "$EXPECTED_SHA256" ]; then
    if download "$CHECKSUMS_URL" "$tmp_sums" 2>/dev/null; then
        EXPECTED_SHA256="$(awk -v asset="$ASSET" '
            {
                digest = tolower($1)
                name = $2
                sub(/^\*/, "", name)
                sub(/^.*\//, "", name)
                if (name == asset && digest ~ /^[0-9a-f]{64}$/) {
                    print digest
                    exit
                }
            }
        ' "$tmp_sums")"
    fi
fi

if [ -z "$EXPECTED_SHA256" ]; then
    if [ "$INSECURE" = "1" ]; then
        echo "WARNING: skipping SHA256 verification (could not obtain expected digest for $ASSET from $CHECKSUMS_URL; --insecure / BAREMCP_INSECURE=1 set)" >&2
    else
        echo "baremcp installer: SHA256 verification failed — could not obtain expected digest for $ASSET from $CHECKSUMS_URL" >&2
        echo "  Pass --sha256 <hex> / BAREMCP_SHA256=<hex>, or explicitly override with --insecure or BAREMCP_INSECURE=1." >&2
        exit 1
    fi
else
    expected_norm="$(printf '%s' "$EXPECTED_SHA256" | tr 'A-F' 'a-f')"
    if actual_sha="$(calc_sha256 "$tmp_bin")"; then
        if [ "$actual_sha" != "$expected_norm" ]; then
            echo "baremcp installer: SHA256 mismatch for $ASSET" >&2
            echo "  expected: $expected_norm" >&2
            echo "  actual:   $actual_sha" >&2
            exit 1
        fi
        echo "Verified SHA256: $actual_sha"
    else
        if [ "$INSECURE" = "1" ]; then
            echo "WARNING: skipping SHA256 verification (no sha256sum, shasum, or python3 available; --insecure / BAREMCP_INSECURE=1 set)" >&2
        else
            echo "baremcp installer: SHA256 verification failed — missing sha256sum, shasum, and python3" >&2
            echo "  Install one of those tools, or explicitly override with --insecure or BAREMCP_INSECURE=1." >&2
            exit 1
        fi
    fi
fi

if [ "$ATTEST" = "1" ]; then
    if ! command -v gh >/dev/null 2>&1; then
        echo "baremcp installer: --attest / BAREMCP_ATTEST=1 requires GitHub CLI ('gh') in PATH" >&2
        exit 1
    fi
    if ! gh attestation verify "$tmp_bin" --repo "$REPO"; then
        echo "baremcp installer: GitHub build provenance attestation verification failed for $ASSET ($REPO)" >&2
        exit 1
    fi
    echo "Verified GitHub build provenance attestation ($REPO)"
fi

cp "$tmp_bin" "$tmp_target"
chmod 755 "$tmp_target"
mv -f "$tmp_target" "$INSTALL_DIR/baremcp"

sh_quote() {
    printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

env_key_prefix() {
    line="$1"
    key="$2"
    case "$line" in
        *"$key="*)
            prefix="${line%%"$key="*}"
            stripped="$(printf '%s' "$prefix" | sed 's/^[[:space:]]*//')"
            if [ -z "$stripped" ]; then
                printf '%s' "$prefix"
                return 0
            fi
            case "$stripped" in
                export[[:space:]]*)
                    after_exp="$(printf '%s' "$stripped" | sed 's/^export[[:space:]]*//')"
                    if [ -z "$after_exp" ]; then
                        printf '%s' "$prefix"
                        return 0
                    fi
                    ;;
            esac
            ;;
    esac
    return 1
}

if [ -n "${BAREMCP_URL:-}" ] || [ -n "${BAREMCP_TOKEN:-}" ]; then
    env_dir="$(dirname "$ENV_FILE")"
    (
        umask 077
        mkdir -p "$env_dir"
        chmod 700 "$env_dir" 2>/dev/null || true
        tmp_env="$(mktemp "$env_dir/.client.env.XXXXXX")"
        trap 'rm -f "$tmp_env"' EXIT INT TERM
        url_written=0
        token_written=0
        {
            if [ -f "$ENV_FILE" ]; then
                while IFS= read -r line || [ -n "$line" ]; do
                    if [ -n "${BAREMCP_URL:-}" ] && prefix="$(env_key_prefix "$line" "BAREMCP_URL")"; then
                        if [ "$url_written" = "0" ]; then
                            printf "%sBAREMCP_URL='%s'\n" "$prefix" "$(sh_quote "$BAREMCP_URL")"
                            url_written=1
                        fi
                    elif [ -n "${BAREMCP_TOKEN:-}" ] && prefix="$(env_key_prefix "$line" "BAREMCP_TOKEN")"; then
                        if [ "$token_written" = "0" ]; then
                            printf "%sBAREMCP_TOKEN='%s'\n" "$prefix" "$(sh_quote "$BAREMCP_TOKEN")"
                            token_written=1
                        fi
                    else
                        printf '%s\n' "$line"
                    fi
                done < "$ENV_FILE"
            fi
            if [ -n "${BAREMCP_URL:-}" ] && [ "$url_written" = "0" ]; then
                printf "BAREMCP_URL='%s'\n" "$(sh_quote "$BAREMCP_URL")"
            fi
            if [ -n "${BAREMCP_TOKEN:-}" ] && [ "$token_written" = "0" ]; then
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

NEED_PATH_EXPORT=0
case ":${PATH:-}:" in
    *":$INSTALL_DIR:"*) ;;
    *) NEED_PATH_EXPORT=1 ;;
esac

if [ "$HAS_BAREMCP_HOME" = "1" ] || [ "$CUSTOM_INSTALL_DIR" = "1" ] || [ "$CUSTOM_CONFIG_DIR" = "1" ] || [ "$CUSTOM_CLIENT_ENV" = "1" ] || [ "$NEED_PATH_EXPORT" = "1" ]; then
    echo "Session exports (copy-paste into your shell):"
    if [ "$NEED_PATH_EXPORT" = "1" ] || [ "$CUSTOM_INSTALL_DIR" = "1" ] || [ "$HAS_BAREMCP_HOME" = "1" ]; then
        printf "  export PATH='%s':\"\$PATH\"\n" "$(sh_quote "$INSTALL_DIR")"
    fi
    if [ "$HAS_BAREMCP_HOME" = "1" ]; then
        printf "  export BAREMCP_HOME='%s'\n" "$(sh_quote "$BAREMCP_HOME")"
    fi
    if [ "$CUSTOM_CLIENT_ENV" = "1" ] || { [ "$CUSTOM_CONFIG_DIR" = "1" ] && [ "$HAS_BAREMCP_HOME" = "0" ]; }; then
        printf "  export BAREMCP_CLIENT_ENV='%s'\n" "$(sh_quote "$ENV_FILE")"
    fi
fi

echo "Try: baremcp doctor && baremcp tools"
