# baremcp

Minimal Rust MCP server: direct local shell and SSH terminal bridge in a single static binary.

Replaces multi-server MCP stacks (unified proxies, allowlist-restricted shell wrappers, Node.js filesystem servers) with one small binary exposing **Streamable HTTP** (`/mcp`, `/health`) and **stdio** transports.

## Features

- **Direct shell execution (`exec`)**: runs commands via `bash -l -s` locally or `ssh <host> bash -l -s` remotely, piping the command over `stdin` so pipes (`|`), redirects (`>`), `&&`, subshells, and heredocs work natively without quoting issues.
- **Multi-host over SSH**: pass `host: "local"` (default) or any `user@host` / `~/.ssh/config` alias.
- **Host discovery (`list_hosts`)**: lists `"local"` plus concrete `Host` aliases parsed from `~/.ssh/config`.
- **Two transports**:
  - **Streamable HTTP** (`POST /mcp`, `DELETE /mcp`, `GET /health`) with `Mcp-Session-Id`, CORS, and optional `--token` Bearer auth.
  - **Stdio** (`--stdio`) for local MCP clients.
- **Built-in guardrails**: configurable timeout per command (`timeout_secs`) and output size cap (`--max-output-bytes`).

## Build & Install

```bash
cargo build --release
cp target/release/baremcp ~/.local/bin/baremcp
```

## Usage

### Streamable HTTP (default)

```bash
baremcp --bind 0.0.0.0:8010 --cwd "$HOME"
```

Optional Bearer token authentication:

```bash
BAREMCP_TOKEN="secret" baremcp --bind 0.0.0.0:8010
```

### Stdio

```bash
baremcp --stdio --cwd "$HOME"
```

### Systemd User Service

```bash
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
