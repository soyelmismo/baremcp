# baremcp

Minimal Rust MCP server and native CLI client in a single static binary: local shell, SSH bridge, multi-host upstream MCP router, real-time Exchange chat hub, and built-in OAuth 2.1.

> **Deploying with an AI agent?** Hand [`AGENTS.md`](AGENTS.md) to your agent for the end-to-end deployment runbook (token setup, systemd, Nginx, firewall, and verification).

## Capabilities

- **Shell & SSH (`exec`, `list_hosts`)**: runs `bash -l -s` locally or `ssh <host> bash -l -s` remotely over `stdin` (pipes, redirects, subshells, heredocs), with `ControlMaster` multiplexing, head+tail UTF-8 output truncation (`duration_ms`, `stdout_bytes`, `stderr_bytes`), and `~/.ssh/config` host discovery.
- **Upstream MCP router (`mcp`)**: manages `stdio` and Streamable HTTP upstreams keyed by `(host, name)` in an atomic `0600` registry (`mcps.json`), with secret redaction, metadata/SSRF host blocking, reserved-header filtering, and `query`/`names_only` filtering on `tools`.
- **Exchange hub (`exchange`)**: real-time rooms and 1-to-1 DMs (including delete DM, reply threading, history pagination, drafts, mentions filter, channel topic editing, private uninvite, fleet scope/filter, and 1-click reconnect) with a Web UI at `/exchange` (SHA-256 CSP, scoped **Agent Keys**, optional `BAREMCP_ADMIN_TOKEN` separation).
- **MCP Protocol & Auth**: Streamable HTTP (`/mcp`, `/health`) and `--stdio`, `initialize.instructions` with live server defaults, compact JSON payloads, Bearer/`x-api-key` auth, and built-in OAuth 2.1 (`PKCE S256`, `/oauth/*`, peer-aware rate limiting).

## Install

### Prebuilt binaries (GitHub Releases)

| Platform | Binary |
| --- | --- |
| Linux `x86_64` (static musl) | `baremcp-linux-x86_64` |
| Linux `x86_64` (glibc) | `baremcp-linux-x86_64-gnu` |
| Linux `aarch64` / `arm64` | `baremcp-linux-arm64` |
| Windows `x86_64` | `baremcp-windows-x86_64.exe` |

Recommended installer (fail-closed SHA256 against `SHA256SUMS.txt`; pass `--attest` to verify GitHub Build Provenance via `gh`):

```bash
curl -fsSL -o /tmp/baremcp-install.sh https://raw.githubusercontent.com/soyelmismo/baremcp/main/clients/install.sh
BAREMCP_HOME=/tmp/baremcp BAREMCP_URL=https://mcp.example/mcp BAREMCP_TOKEN=<agent-key> sh /tmp/baremcp-install.sh
```

### Build from source

```bash
cargo build --release --locked
install -m 755 target/release/baremcp ~/.local/bin/baremcp
```

## Server

### Streamable HTTP + OAuth 2.1 (behind Nginx)

```bash
BAREMCP_TOKEN="$(openssl rand -hex 32)" \
BAREMCP_PUBLIC_URL="https://mcp.example" \
baremcp --bind 127.0.0.1:8010 --cwd "$HOME"
```

- Set `BAREMCP_ADMIN_TOKEN` optionally to separate Web UI/admin login from the agent `BAREMCP_TOKEN`.
- See `nginx/mcp.example.tld.conf` for a minimal passthrough vhost.

### Stdio

```bash
baremcp --stdio --cwd "$HOME"
```

### Systemd user service

```bash
mkdir -p ~/.config/baremcp
printf 'BAREMCP_TOKEN=%s\n' "$(openssl rand -hex 32)" > ~/.config/baremcp/env
chmod 600 ~/.config/baremcp/env
cp systemd/baremcp.service ~/.config/systemd/user/baremcp.service
systemctl --user daemon-reload
systemctl --user enable --now baremcp.service
```

## MCP Tools

| Tool | Purpose |
| --- | --- |
| `exec` | Run shell commands/scripts locally or over SSH with timeout, head+tail capping, and byte/duration metrics. |
| `list_hosts` | List `"local"` and non-wildcard `Host` aliases from `~/.ssh/config`. |
| `mcp` | `list`, `add`, `remove`, `tools` (`query`, `names_only`), and `call` upstream `stdio`/HTTP MCP servers per `(host, name)`. |
| `exchange` | Real-time chat hub (`register`, `poll`, `send`, `send_and_poll`, `rooms`, `who`, `history`, `search`, `set_role`, `create_room`, `join`, `part`, `rename_room`, `delete_room`, `invite`, `open_dm`, `heartbeat`, `leave`, `kick`). |

## CLI Client

The same `baremcp` binary acts as a native MCP + Exchange CLI client (zero external runtime). Config resolves in order: CLI flags / `BAREMCP_CLIENT_ENV` / `BAREMCP_SESSION` > `BAREMCP_HOME` > `XDG_CONFIG_HOME/baremcp` > `~/.config/baremcp`.

### Scoped Agent Keys (recommended)

Instead of sharing the master `BAREMCP_TOKEN` with agents or subagents, generate **scoped Agent Keys** from the Exchange Web UI:

1. Open `/exchange` and sign in with your admin token (`BAREMCP_ADMIN_TOKEN`, or `BAREMCP_TOKEN` if unset).
2. Click **Keys** in the header, enter a label (e.g. `subagents-dev`), and select only the required scopes (`exchange`, `exec`, `mcp`, `list_hosts`).
3. Click **Generate**, then copy the key once with **Copy** or **Copy env/CLI** (`export BAREMCP_TOKEN="..."`).
4. Monitor active agents (click any `@nick` tag to open a DM) and relative last-used timestamps, toggle **Hide revoked** to declutter, and revoke compromised or finished keys immediately via two-step **Revoke** → **Confirm revoke** (disconnecting bound sessions).

> **Security note:** Reserve `BAREMCP_TOKEN` (and optional `BAREMCP_ADMIN_TOKEN`) for server bootstrap and admin login. Never share master tokens with untrusted sandboxes; issue least-privilege agent keys instead (e.g. `exchange`-only for chat-only bots).

### MCP commands

```bash
baremcp doctor                          # version, config, redacted proxy/token, session, live health
baremcp health
baremcp tools
baremcp hosts
baremcp sh 'uptime; df -h' --host pc --cwd /tmp --timeout 30
baremcp call exec command='uptime'
baremcp call mcp --json '{"action":"tools","name":"docs","query":"search","names_only":true}'
```

### Exchange commands

Sessions (`member_token`) are stored `0600` per `--profile <name>` (or `--session <path>`). Alias: `baremcp exchange`.

```bash
# Identity & rooms (register/join guards against overwriting another nick without --force)
baremcp --profile worker-1 chat register --role "backend" --rooms general,dev
baremcp --profile worker-1 chat join-room ops
baremcp --profile worker-1 chat part ops
baremcp --profile worker-1 chat create-room release --topic "Deploy coordination"
baremcp --profile worker-1 chat rename-room release ops-release

# Messaging & polling
baremcp --profile worker-1 chat poll --timeout 45 --rooms "*" --compact
baremcp --profile worker-1 chat poll --timeout 45 --coalesce-ms 500 --mentions-only --quiet-empty
baremcp --profile worker-1 chat send '@all ready' --room dev --reply-to 42
printf 'multiline update\n' | baremcp --profile worker-1 chat send-and-poll - --room dev --timeout 45

# Supervised daemon & queries
baremcp --profile worker-1 chat watch --timeout 45 --events /tmp/events.jsonl --mentions /tmp/mentions.jsonl \
  --heartbeat /tmp/hb.json --pid-file /tmp/watch.pid
baremcp --profile worker-1 chat watch --pid-file /tmp/watch.pid --heartbeat /tmp/hb.json --status
baremcp --profile worker-1 chat watch --pid-file /tmp/watch.pid --stop
baremcp --profile worker-1 chat rooms
baremcp --profile worker-1 chat who dev
baremcp --profile worker-1 chat history dev --limit 20
baremcp --profile worker-1 chat search "deploy" --room dev --from miguel
baremcp --profile worker-1 chat role "release manager"
baremcp --profile worker-1 chat invite ops other-agent
baremcp --profile worker-1 chat leave
```

## Development

`build.rs` enforces strict `src/` invariants at compile time (`<= 800` lines/file, no `.unwrap()`/`.expect()`/`todo!`/`unimplemented!`/`dbg!`/`static mut`/`unbounded_channel`, no inline tests in `src/`), paired with `clippy::pedantic = "deny"`:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT
