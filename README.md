# baremcp

Minimal Rust MCP server: direct local shell, SSH terminal bridge, and built-in OAuth 2.1 in a single static binary.

Replaces multi-server MCP stacks (`mcp-unified-server`, `mcp-oauth`, `shell-mcp`, `server-filesystem`) so only **Nginx** and **`baremcp`** need to run.

## Features

- **Direct shell execution (`exec`)**: runs commands via `bash -l -s` locally or `ssh <host> bash -l -s` remotely, piping the command over `stdin` so pipes (`|`), redirects (`>`), `&&`, subshells, and heredocs work natively without quoting issues.
- **Hardened multi-host SSH**: built-in `ControlMaster=auto` (`ControlPersist=300` in private `0700` socket dir), TCP/SSH keepalives (`ServerAliveInterval=15`), `StrictHostKeyChecking=accept-new`, and strict host validation.
- **Host discovery (`list_hosts`)**: lists `"local"` plus concrete `Host` aliases parsed from `~/.ssh/config`.
- **Built-in OAuth 2.1 + API Key Auth**: when `--token` (`BAREMCP_TOKEN`) and `--public-url` (`BAREMCP_PUBLIC_URL`) are set, serves RFC 9728 / RFC 8414 discovery, RFC 7591 `/oauth/register`, PKCE (`S256`/`plain`) `/oauth/authorize`, and `/oauth/token` (`authorization_code` + `refresh_token`), plus `WWW-Authenticate` on `401`.
- **Two transports**:
  - **Streamable HTTP** (`POST /mcp`, `DELETE /mcp`, `GET /health`) with `Mcp-Session-Id`, CORS, and auth (`Authorization: Bearer`, `x-api-key`, `?token=`, `?api_key=`).
  - **Stdio** (`--stdio`) for local MCP clients.
- **Built-in guardrails**: configurable timeout per command (`timeout_secs`) and output size cap (`--max-output-bytes`).

## Install

### From GitHub Releases (static Linux x86_64 binary)

```bash
curl -fsSL https://github.com/soyelmismo/baremcp/releases/latest/download/baremcp-linux-x86_64 \
  -o ~/.local/bin/baremcp
chmod +x ~/.local/bin/baremcp
```

### Build from source

```bash
cargo build --release
install -m 755 target/release/baremcp ~/.local/bin/baremcp
```

## Usage

### Streamable HTTP with OAuth 2.1 (behind Nginx)

```bash
BAREMCP_TOKEN="<your-api-key>" \
BAREMCP_PUBLIC_URL="https://mcp.listo.click" \
baremcp --bind 127.0.0.1:8010 --cwd "$HOME"
```

See `nginx/mcp.listo.click.conf` for a minimal passthrough Nginx vhost (no hardcoded secrets, no separate OAuth port).

### Stdio

```bash
baremcp --stdio --cwd "$HOME"
```

### Systemd User Service

```bash
mkdir -p ~/.config/baremcp
printf 'BAREMCP_TOKEN=<your-api-key>\n' > ~/.config/baremcp/env
chmod 600 ~/.config/baremcp/env
cp systemd/baremcp.service ~/.config/systemd/user/baremcp.service
systemctl --user daemon-reload
systemctl --user enable --now baremcp.service
```

## Tools

| Tool | Description |
| --- | --- |
| `exec` | Execute a shell command or script locally (`bash -l -s`) or on a remote SSH host (`ssh <host> bash -l -s`) with timeout and output capping. |
| `list_hosts` | List `"local"` and non-wildcard `Host` aliases from `~/.ssh/config`. |

## License

MIT
