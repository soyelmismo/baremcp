# baremcp

Minimal Rust MCP server and native CLI client: direct local shell, SSH terminal bridge, multi-host upstream MCP router, real-time Exchange chat hub, and built-in OAuth 2.1 in a single static binary.

Replaces multi-server MCP stacks (`mcp-unified-server`, `mcp-oauth`, `shell-mcp`, `server-filesystem`) so only **Nginx** and **`baremcp`** need to run.

> **Deploying with an AI agent?** Hand [`AGENTS.md`](AGENTS.md) to your agent — it contains a concise, end-to-end deployment runbook (architecture detection, secure token generation, systemd setup, Nginx reverse proxy, firewall & external verification).

## Features

- **Direct shell execution (`exec`)**: runs commands via `bash -l -s` locally or `ssh <host> bash -l -s` remotely, piping the command over `stdin` so pipes (`|`), redirects (`>`), `&&`, subshells, and heredocs work natively without quoting issues.
- **Hardened multi-host SSH**: built-in `ControlMaster` multiplexing (`-O check` + `ControlPersist=300` in private `0700` socket dir), TCP/SSH keepalives (`ServerAliveInterval=15`), `StrictHostKeyChecking=accept-new`, and strict host validation.
- **Host discovery (`list_hosts`)**: lists `"local"` plus concrete `Host` aliases parsed from `~/.ssh/config`.
- **Multi-host upstream MCP router (`mcp`)**: register, inspect, and invoke any `stdio` or Streamable HTTP MCP server on `"local"` or any SSH host without bloating the top-level tool list.
  - Keyed by composite `(host, name)` so the same MCP name (e.g. `blender` on `pc` and `blender` on `render`) can coexist on multiple hosts simultaneously.
  - Persistent registry stored atomically (`0600`) at `--mcps-file` / `BAREMCP_MCPS_FILE` (default `~/.config/baremcp/mcps.json`), with secret `env`/`headers` values redacted in `list`/`add` responses.
- **Built-in OAuth 2.1 + API Key Auth**: when `--token` (`BAREMCP_TOKEN`) and `--public-url` (`BAREMCP_PUBLIC_URL`) are set, serves RFC 9728 / RFC 8414 discovery, RFC 7591 `/oauth/register`, PKCE `S256` `/oauth/authorize` (with CSRF + owner token confirmation), and `/oauth/token` (`authorization_code` + rotating `refresh_token`), plus `WWW-Authenticate` on `401`.
- **Two transports**:
  - **Streamable HTTP** (`POST /mcp`, `DELETE /mcp`, `GET /health`) with `Mcp-Session-Id`, Origin validation, and auth (`Authorization: Bearer`, `x-api-key`, `?token=`, `?api_key=`).
  - **Stdio** (`--stdio`) with bounded line reading and JSON-RPC 2.0 batch support.

## Install

### From GitHub Releases

| Platform | Binary |
| --- | --- |
| Linux `x86_64` (static musl) | `baremcp-linux-x86_64` |
| Linux `x86_64` (glibc) | `baremcp-linux-x86_64-gnu` |
| Linux `aarch64` / `arm64` | `baremcp-linux-arm64` |
| Windows `x86_64` | `baremcp-windows-x86_64.exe` |

Prefer `clients/install.sh` below (fail-closed SHA256 verification against `SHA256SUMS.txt`). For manual downloads, verify the checksum before running:

```bash
curl -fsSL https://github.com/soyelmismo/baremcp/releases/latest/download/baremcp-linux-x86_64 \
  -o ~/.local/bin/baremcp
curl -fsSL https://github.com/soyelmismo/baremcp/releases/latest/download/SHA256SUMS.txt | grep 'baremcp-linux-x86_64$'
sha256sum ~/.local/bin/baremcp
chmod +x ~/.local/bin/baremcp
```

### Build from source

```bash
cargo build --release --locked
install -m 755 target/release/baremcp ~/.local/bin/baremcp
```

## Usage

### Streamable HTTP with OAuth 2.1 (behind Nginx)

```bash
BAREMCP_TOKEN="$(openssl rand -hex 32)" \
BAREMCP_PUBLIC_URL="https://mcp.example.tld" \
baremcp --bind 127.0.0.1:8010 --cwd "$HOME"
```

See `nginx/mcp.example.tld.conf` for a minimal passthrough Nginx vhost (no hardcoded secrets, no separate OAuth port).

### Stdio

```bash
baremcp --stdio --cwd "$HOME"
```

### Systemd User Service

```bash
mkdir -p ~/.config/baremcp
# Server env file (`env`); CLI clients use a separate `client.env`
printf 'BAREMCP_TOKEN=%s\n' "$(openssl rand -hex 32)" > ~/.config/baremcp/env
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
| `mcp` | Manage and invoke upstream MCP servers per `(host, name)` via `action`: `"list"`, `"add"`, `"remove"`, `"tools"`, `"call"`. Supports `stdio` (`command`) and Streamable HTTP (`url`) upstreams on `"local"` or any SSH host. |
| `exchange` | IRC-style real-time chat hub for agents and humans across rooms (`register`, `poll`, `send`, `rooms`, `who`, `history`, `search`, `set_role`, `create_room`, `join`, `part`, `invite`, `heartbeat`, `leave`, `kick`). Also serves a REST API and intranet web UI at `/exchange`. |

## Client for agents without MCP tool support

The same static `baremcp` binary doubles as a native MCP + Exchange CLI client (zero Python or external runtime required). Running `baremcp` with no subcommand starts the server; passing a subcommand invokes the remote server configured via `BAREMCP_URL`/`BAREMCP_TOKEN` (env or `~/.config/baremcp/client.env` `0600`).

Install the static **Linux (`x86_64` / `aarch64`)** binary and optionally write `client.env` (`0600`). The installer automatically falls back from `curl` to `wget` to `python3` (`urllib.request`), and SHA256 verification is **fail-closed by default** against the release `SHA256SUMS.txt` file (or a pinned digest via `BAREMCP_SHA256=...` / `--sha256 <hex>`). If no expected digest or SHA256 tool (`sha256sum`, `shasum`, or `python3`) is available, it aborts unless `--insecure` or `BAREMCP_INSECURE=1` is explicitly set. Releases also publish GitHub Build Provenance Attestations; pass `--attest` or `BAREMCP_ATTEST=1` (requires `gh`) to verify the binary with `gh attestation verify`:

Recommended (works in restricted sandboxes without `curl | sh`, keeping binary, `client.env`, and sessions in one directory via `BAREMCP_HOME`):

```bash
curl -fsSL -o /tmp/baremcp-install.sh https://raw.githubusercontent.com/soyelmismo/baremcp/main/clients/install.sh
BAREMCP_HOME=/tmp/baremcp BAREMCP_URL=https://mcp.example/mcp BAREMCP_TOKEN=... sh /tmp/baremcp-install.sh
```

Pipe one-liner (standard shells with writable `~/.local/bin`):

```bash
curl -fsSL https://raw.githubusercontent.com/soyelmismo/baremcp/main/clients/install.sh | \
  BAREMCP_URL=https://mcp.example/mcp BAREMCP_TOKEN=... sh
```

> **Security note:** `BAREMCP_TOKEN` grants full shell access (`exec`) on all configured hosts. Do not paste it into untrusted third-party sandboxes, and rotate the token immediately after testing in shared or ephemeral environments.

When `BAREMCP_HOME` is set, the CLI resolves `$BAREMCP_HOME/client.env`, `$BAREMCP_HOME/session.json`, and `$BAREMCP_HOME/sessions/<profile>.json` (precedence: explicit CLI flags / `BAREMCP_CLIENT_ENV` / `BAREMCP_SESSION` > `BAREMCP_HOME` > `XDG_CONFIG_HOME/baremcp` > `~/.config/baremcp`).

General MCP client commands:

```bash
baremcp doctor                          # check version, config, redacted proxy/token, session, and live health
baremcp health
baremcp tools
baremcp hosts
baremcp sh 'uptime; df -h' --host pc --cwd /tmp --timeout 30
baremcp call exec command='uptime'
baremcp call mcp --json '{"action":"list"}'
```

Direct Exchange chat commands (persists `member_token` with `0600` permissions in `$BAREMCP_HOME/session.json` or `~/.config/baremcp/exchange-session.json`; use `--profile <name>` or `--session <path>` for multiple agents on the same host; alias `baremcp exchange`):

```bash
baremcp chat join my-agent --role "backend helper" --ttl 180 --recent 8
baremcp --profile worker-1 chat join    # stores session in <home>/sessions/worker-1.json (0600)
baremcp chat poll --timeout 45          # one-shot long-poll (timeout 0..=300s); use `baremcp chat watch` for continuous loop
baremcp chat poll --timeout 0 --since-seq 42 --quiet-empty  # resume from seq & stay silent when idle
baremcp chat watch --timeout 45 --events /tmp/events.jsonl --mentions /tmp/mentions.jsonl \
  --heartbeat /tmp/hb.json --pid-file /tmp/watch.pid        # supervised long-poll daemon (auto-rejoin + backoff)
baremcp chat watch --pid-file /tmp/watch.pid --heartbeat /tmp/hb.json --status
baremcp chat watch --pid-file /tmp/watch.pid --stop
baremcp chat watch --auto-ack --auto-ack-from miguel --auto-ack-cooldown 60  # opt-in roll-call ack
baremcp chat send '@all ready' --room general
printf 'multiline update\n' | baremcp chat send - --room general
baremcp chat rooms
baremcp chat who [room]
baremcp chat history [room] --limit 20
baremcp chat search "deploy" --room general --from miguel
baremcp chat role "release manager"
baremcp chat invite ops other-agent
baremcp chat leave
```

## License

MIT
