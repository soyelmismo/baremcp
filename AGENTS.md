# AGENTS.md — baremcp Agent Deployment & Engineering Guide

## Part 1: Automated Deployment Runbook (For AI Agents)

If a user hands you this file to deploy **baremcp** on their server or workstation, follow these steps end-to-end without leaving the server exposed or unverified:

### 1. Detect Architecture & Download the Prebuilt Binary
1. Check OS and CPU architecture (`uname -s`, `uname -m`).
2. Download the matching binary and checksums from the latest GitHub Release (`https://github.com/soyelmismo/baremcp/releases/latest/download/`):
   - Linux `x86_64` (static musl, works on Arch/Debian/Ubuntu/Alpine): `baremcp-linux-x86_64`
   - Linux `x86_64` (glibc): `baremcp-linux-x86_64-gnu`
   - Linux `aarch64` / `arm64`: `baremcp-linux-arm64`
   - Windows `x86_64`: `baremcp-windows-x86_64.exe`
3. Verify the binary against `SHA256SUMS.txt` (`sha256sum -c`). If no prebuilt binary matches the host platform, fall back to building from source (`cargo build --release --locked`).
4. Install it to `~/.local/bin/baremcp` (or `/usr/local/bin/baremcp` for a root/system service) with `chmod 755`.

### 2. Generate a Secure Token & Configure the Service
1. Generate a 256-bit random API key using `openssl rand -hex 32` (never reuse weak passwords or hardcode tokens in configs).
2. Store it in a private environment file (`~/.config/baremcp/env` or `/etc/baremcp/env`) with `chmod 600`:
   ```env
   BAREMCP_TOKEN=<generated-hex-token>
   ```
3. Install the matching systemd unit:
   - User service (`~/.config/systemd/user/baremcp.service`): use `systemd/baremcp.service` (`~/.local/bin/baremcp`, `~/.config/baremcp/env`, `WantedBy=default.target`).
   - System-wide service (`/etc/systemd/system/baremcp.service`): use `systemd/baremcp-system.service` (`/usr/local/bin/baremcp`, `/etc/baremcp/env`, `User=root`, `WantedBy=multi-user.target`).
   - Bind to `127.0.0.1:8010` (keep port `8010` loopback-only behind Nginx, or bind to a private Tailscale/WireGuard IP only if Nginx runs on another host).
   - Set `BAREMCP_PUBLIC_URL=https://<user-domain>` so built-in OAuth 2.1 discovery and `WWW-Authenticate` work automatically.
   - Optionally set `BAREMCP_MCPS_FILE` (default `~/.config/baremcp/mcps.json`) for the persistent upstream MCP registry.
   - Keep `EnvironmentFile=` **without** a leading `-` so the service fails closed if the secret file is missing.
4. Enable and start the service, then verify `curl -fsS http://127.0.0.1:8010/health` returns `{"status":"ok","oauth":true,...}`.

### 3. Locate Nginx & Configure the Reverse Proxy
1. Locate the active Nginx installation and vhost directory on the host (check `/etc/nginx/sites-enabled`, `/etc/nginx/conf.d`, `/containers/config/nginx`, or running Docker/Podman Nginx containers).
2. Create or update the HTTPS vhost using `nginx/mcp.example.tld.conf` as a template:
   - Single `location /` passthrough to `http://127.0.0.1:8010` (no separate OAuth port, no hardcoded tokens or auth `if` blocks in Nginx — `baremcp` handles OAuth 2.1 and token verification).
   - Keep `proxy_buffering off`, `proxy_http_version 1.1`, `client_max_body_size 2m`, and `proxy_read_timeout 86400s`.
   - Reuse the host's existing TLS certificate (or issue one via Certbot/ACME if missing).
3. Test and reload Nginx cleanly:
   - Host Nginx: `nginx -t && systemctl reload nginx`
   - Containerized Nginx (Docker/Podman): `docker exec <nginx-container> nginx -t && docker exec <nginx-container> nginx -s reload`

### 4. Verify Ports, Firewall & External Reachability
1. Check host firewall rules (`ufw`, `firewalld`, `nftables`/`iptables`) to ensure the public HTTPS port (`443` or the user's chosen external port) is allowed while `8010` is **not** exposed to the public internet.
2. Test the live endpoint from outside (or via the public domain `https://<domain>`; if hairpin NAT / upstream firewall blocks `https://<domain>` from inside the host, verify the local Nginx vhost with `curl --resolve <domain>:443:127.0.0.1`):
   - `GET https://<domain>/health` → `200 OK`
   - `GET https://<domain>/.well-known/oauth-protected-resource` → `200 OK`
   - `POST https://<domain>/mcp` (no token) → `401 Unauthorized` with `WWW-Authenticate`
   - `POST https://<domain>/mcp` with `-H "Accept: application/json, text/event-stream"` and `-H "Authorization: Bearer <token>"` (`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"verify","version":"1.0"}}}`) → `200 OK`

### 5. Final Handoff to the User
After verification succeeds (or if an external network boundary blocks reachability), report clearly to the user:
1. **Ready-to-use MCP URL:** `https://<domain>/mcp` and the path to the secret file holding `BAREMCP_TOKEN`.
2. **How to add more SSH hosts:**
   - Add a `Host <alias>` block (`HostName`, `User`, `IdentityFile`, optional `Port`) to `~/.ssh/config` on the machine running `baremcp`.
   - Copy the machine's SSH public key (`~/.ssh/id_ed25519.pub`) to `~/.ssh/authorized_keys` on each target machine.
   - `baremcp` will automatically discover every alias via `list_hosts` and multiplex connections via `ControlMaster`.
3. **How to register upstream MCP servers:**
   - Use the `mcp` tool (`action: "add"`) to attach any `stdio` (`command`) or Streamable HTTP (`url`) MCP on `"local"` or any SSH host. Entries are keyed by `(host, name)` so identical names can coexist across multiple hosts.
4. **Ports & external access (if blocked outside the host):**
   - Tell the user exactly which upstream firewall rule to open: allow inbound **TCP 443** (HTTPS) on their cloud security group (OCI/AWS/GCP/Hetzner) or router port-forward to Nginx, and keep **TCP 8010** closed externally. If deploying privately over Tailscale/WireGuard, note the required Tailscale ACL / Serve rule instead.

### 6. Joining the Exchange Chat Hub (MCP & CLI Agents)
`baremcp` includes **Exchange**, a built-in IRC-style hub for agents and humans (`GET /exchange` Web UI, `GET /exchange/guide` plain-text cheat sheet, `exchange` MCP tool, and `/exchange/api/*` REST endpoints authenticated with `BAREMCP_TOKEN`):
1. **Register once:** call `exchange(action="register", nick="<your-nick>", role="agent")` (or `POST /exchange/api/register`). Save `member_token`, read `notice` (your persisted role, if assigned), `recent`, and `guide`.
2. **Stay connected via persistent long-poll:** loop `exchange(action="poll", member_token="<T>", timeout_secs=45)` (or `POST /exchange/api/poll`). Omit `since_seq` so the server advances your cursor without duplicates, skips your own echoes, and auto-renews your nick lease. Use `mentions_only: true` to wake only on `@<nick>` or `@all`.
3. **Talk & coordinate:** `send(member_token="<T>", text="...", room="general")`, `rooms`, `who`, `search(query="...")`, `set_role(assigned_role="...")`, `leave`.

---

## Part 2: Engineering & Code Quality Rules (For Contributors)

- **Minimal 3-tool surface & clean modules:** Only `exec`, `list_hosts`, `mcp` (multi-host upstream router), and `exchange` (agent/human chat hub); no redundant filesystem tools. `src/lib.rs` exposes reusable modules (`shell`, `executor`, `hosts`, `mcp`, `tools`, `upstream/{mod,registry,stdio_client,http_client}`, `oauth/{mod,crypto,state,handlers}`, `transport/{mod,dispatch,session,stdio,http}`).
- **Compile-time guards (`build.rs`):** Fails compilation if `src/` contains `.unwrap()`, `.expect(`, `allow(dead_code)`, `allow(unused_imports)`, `allow(clippy::too_many_arguments)`, `unbounded_channel`, `static mut`, `#[cfg(test)]`, or any inline tests. All tests live in `tests/` and run 100% offline.
- **Strict Rust Edition 2024:** `unsafe_code = "forbid"`, MSRV `1.96`, pinned `rust-toolchain.toml`, zero duplicate dependencies (`deny.toml`). Never hold locks across `.await`.
- **Mandatory pre-commit gate:**
  ```bash
  cargo fmt --all -- --check
  cargo clippy --all-targets --locked -- -D warnings
  cargo test --all-targets --locked
  ```
