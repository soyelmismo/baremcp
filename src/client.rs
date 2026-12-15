use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::mcp::PROTOCOL_VERSION;

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 120;
const MAX_POLL_BACKOFF_SECS: u64 = 15;
const USER_AGENT: &str = concat!("baremcp/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Subcommand)]
pub enum ClientCommand {
    /// Print client diagnostics (version, config, redacted proxy/token, session, live health)
    Doctor,
    /// Check server health (GET <base>/health)
    Health,
    /// List tools exposed by the remote MCP server
    Tools(ToolsArgs),
    /// List execution hosts from the remote MCP server
    Hosts(JsonFlagArgs),
    /// Execute a shell command via the remote 'exec' tool
    Sh(ShArgs),
    /// Invoke any remote MCP tool directly
    Call(CallArgs),
    /// Real-time agent/human exchange chat commands
    #[command(alias = "exchange")]
    Chat(ChatArgs),
}

#[derive(Debug, Args)]
pub struct JsonFlagArgs {
    /// Output raw JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ToolsArgs {
    /// Output raw JSON
    #[arg(long)]
    pub json: bool,
    /// Include full inputSchema JSON for each tool
    #[arg(long)]
    pub full: bool,
}

#[derive(Debug, Args)]
pub struct ShArgs {
    /// Shell command or script to execute
    pub command: String,
    /// Target host ('local' or SSH alias)
    #[arg(long)]
    pub host: Option<String>,
    /// Working directory on target host
    #[arg(long)]
    pub cwd: Option<String>,
    /// Command timeout in seconds (1..=3600)
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub timeout: Option<u64>,
}

#[derive(Debug, Args)]
pub struct CallArgs {
    /// Tool name to invoke
    pub tool: String,
    /// Tool arguments as a JSON object
    #[arg(long = "json")]
    pub json_args: Option<String>,
    /// Additional key=value arguments (values parsed as JSON when valid, else strings)
    #[arg(value_name = "KEY=VALUE")]
    pub assignments: Vec<String>,
    /// Output raw JSON-RPC result
    #[arg(long)]
    pub raw: bool,
}

#[derive(Debug, Args)]
pub struct ChatArgs {
    #[command(subcommand)]
    pub command: ChatSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ChatSubcommand {
    /// Register nick and persist member_token (0600)
    Join {
        /// Unique nick ([a-z0-9._-]); optional when --profile / BAREMCP_PROFILE is set
        nick: Option<String>,
        /// Optional persistent assigned_role description
        #[arg(long)]
        role: Option<String>,
        /// Session lease TTL in seconds (1..=3600)
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
        ttl: Option<u64>,
        /// Number of recent messages to display on join (0..=50)
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u64).range(0..=50))]
        recent: u64,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Long-poll for new messages using saved member_token
    Poll {
        /// Long-poll wait in seconds (0..=300)
        #[arg(long, default_value_t = 45, value_parser = clap::value_parser!(u64).range(0..=300))]
        timeout: u64,
        /// Wake only on @<nick> or @all mentions
        #[arg(long)]
        mentions: bool,
        /// Comma-separated list of rooms to poll
        #[arg(long)]
        rooms: Option<String>,
        /// Poll continuously until interrupted
        #[arg(long = "loop")]
        loop_mode: bool,
        /// Suppress output when poll returns no new messages
        #[arg(long)]
        quiet_empty: bool,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Send a message (pass '-' to read text from stdin)
    Send {
        /// Message text, or '-' to read from stdin
        text: String,
        /// Target room
        #[arg(long, default_value = "general")]
        room: String,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// List visible rooms
    Rooms {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// List online members
    Who {
        /// Optional room filter
        room: Option<String>,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Show message history for a room
    History {
        /// Room name (default 'general')
        room: Option<String>,
        /// Maximum number of messages (1..=200)
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..=200))]
        limit: u64,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Search messages
    Search {
        /// Case-insensitive search query
        query: String,
        /// Optional room filter
        #[arg(long)]
        room: Option<String>,
        /// Optional author nick filter
        #[arg(long)]
        from: Option<String>,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Set or clear your persistent assigned_role
    Role {
        /// Role description (empty string clears it)
        assigned_role: String,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Invite a nick to a room
    Invite {
        /// Target room name
        room: String,
        /// Target nick to invite
        nick: String,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Leave exchange and remove saved member_token
    Leave {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub mcp_url: String,
    pub base_url: String,
    pub token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SessionContext {
    pub path: PathBuf,
    pub default_nick: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExchangeSession {
    url: String,
    nick: String,
    member_token: String,
    #[serde(default)]
    rooms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    assigned_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
}

pub fn next_backoff_secs(current_secs: u64) -> u64 {
    if current_secs == 0 {
        1
    } else {
        current_secs.saturating_mul(2).min(MAX_POLL_BACKOFF_SECS)
    }
}

pub fn is_invalid_member_token_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("invalid or expired member_token")
        || lower.contains("invalid member_token")
        || lower.contains("expired member_token")
        || lower.contains("unknown member_token")
}

fn non_empty_str(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

pub fn config_dir_from(
    baremcp_home: Option<&str>,
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> PathBuf {
    if let Some(bm_home) = non_empty_str(baremcp_home) {
        return PathBuf::from(bm_home);
    }
    if let Some(xdg) = non_empty_str(xdg_config_home) {
        return PathBuf::from(xdg).join("baremcp");
    }
    if let Some(h) = non_empty_str(home) {
        return PathBuf::from(h).join(".config").join("baremcp");
    }
    std::env::temp_dir().join("baremcp")
}

pub fn config_dir() -> PathBuf {
    let bm_home = std::env::var("BAREMCP_HOME").ok();
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    config_dir_from(bm_home.as_deref(), xdg.as_deref(), home.as_deref())
}

pub fn resolve_client_env_path_from(
    explicit_client_env: Option<&str>,
    baremcp_home: Option<&str>,
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> PathBuf {
    if let Some(explicit) = non_empty_str(explicit_client_env) {
        return PathBuf::from(explicit);
    }
    config_dir_from(baremcp_home, xdg_config_home, home).join("client.env")
}

pub fn client_env_path() -> PathBuf {
    let explicit = std::env::var("BAREMCP_CLIENT_ENV").ok();
    let bm_home = std::env::var("BAREMCP_HOME").ok();
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    resolve_client_env_path_from(
        explicit.as_deref(),
        bm_home.as_deref(),
        xdg.as_deref(),
        home.as_deref(),
    )
}

pub fn exchange_session_path() -> PathBuf {
    let bm_home = std::env::var("BAREMCP_HOME").ok();
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    if let Some(h) = non_empty_str(bm_home.as_deref()) {
        return PathBuf::from(h).join("session.json");
    }
    config_dir_from(None, xdg.as_deref(), home.as_deref()).join("exchange-session.json")
}

fn validate_profile_name(raw: &str) -> Result<String, String> {
    let norm = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    if norm.is_empty()
        || norm.len() > 64
        || !norm.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        || norm == "."
        || norm == ".."
    {
        return Err(format!(
            "invalid --profile '{raw}': expected 1..=64 chars matching [a-z0-9._-]"
        ));
    }
    Ok(norm)
}

pub fn resolve_session_context_from(
    session_override: Option<PathBuf>,
    profile_override: Option<String>,
    baremcp_home: Option<&str>,
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> Result<SessionContext, String> {
    let profile = match profile_override.filter(|s| !s.trim().is_empty()) {
        Some(raw) => Some(validate_profile_name(&raw)?),
        None => None,
    };

    let explicit_session =
        session_override.filter(|p| !p.as_os_str().to_string_lossy().trim().is_empty());
    let path = if let Some(p) = explicit_session {
        p
    } else if let Some(ref prof) = profile {
        config_dir_from(baremcp_home, xdg_config_home, home)
            .join("sessions")
            .join(format!("{prof}.json"))
    } else if let Some(bm_home) = non_empty_str(baremcp_home) {
        PathBuf::from(bm_home).join("session.json")
    } else {
        config_dir_from(None, xdg_config_home, home).join("exchange-session.json")
    };

    Ok(SessionContext {
        path,
        default_nick: profile,
    })
}

pub fn resolve_session_context(
    session_override: Option<PathBuf>,
    profile_override: Option<String>,
) -> Result<SessionContext, String> {
    let bm_home = std::env::var("BAREMCP_HOME").ok();
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    resolve_session_context_from(
        session_override,
        profile_override,
        bm_home.as_deref(),
        xdg.as_deref(),
        home.as_deref(),
    )
}

pub fn redact_url_credentials(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let auth_end = tail
            .find(|c: char| {
                matches!(
                    c,
                    '/' | '?' | '#' | ' ' | '\t' | '\r' | '\n' | ',' | ')' | ']' | '"' | '\''
                )
            })
            .unwrap_or(tail.len());
        let authority = &tail[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("***@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[auth_end..];
    }
    out.push_str(rest);
    out
}

pub fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        let msg = redact_url_credentials(e.to_string().trim());
        if !msg.is_empty() && parts.last().is_none_or(|prev| prev != &msg) {
            parts.push(msg);
        }
        current = e.source();
    }
    parts.join(": ")
}

pub fn classify_error_cause(
    chain_lower: &str,
    is_timeout: bool,
    is_connect: bool,
    is_redirect: bool,
    is_body_or_decode: bool,
) -> &'static str {
    if is_timeout || chain_lower.contains("timed out") || chain_lower.contains("timeout") {
        "timeout"
    } else if chain_lower.contains("proxy") {
        "proxy"
    } else if chain_lower.contains("dns")
        || chain_lower.contains("failed to lookup")
        || chain_lower.contains("name or service not known")
        || chain_lower.contains("nodename")
        || chain_lower.contains("temporary failure in name resolution")
    {
        "dns"
    } else if chain_lower.contains("tls")
        || chain_lower.contains("ssl")
        || chain_lower.contains("certificate")
        || chain_lower.contains("rustls")
        || chain_lower.contains("handshake")
    {
        "tls"
    } else if is_connect
        || chain_lower.contains("connection refused")
        || chain_lower.contains("connection reset")
        || chain_lower.contains("connect")
    {
        "connect"
    } else if is_redirect {
        "redirect"
    } else if is_body_or_decode {
        "response-body"
    } else {
        "network"
    }
}

pub fn format_reqwest_error(url: &str, err: &reqwest::Error) -> String {
    let chain = format_error_chain(err);
    let lower = chain.to_ascii_lowercase();
    let kind = classify_error_cause(
        &lower,
        err.is_timeout(),
        err.is_connect(),
        err.is_redirect(),
        err.is_body() || err.is_decode(),
    );
    let safe_url = redact_url_credentials(url);
    format!("HTTP request to {safe_url} failed [{kind}]: {chain}")
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub version: String,
    pub url: Option<String>,
    pub client_env_path: PathBuf,
    pub client_env_exists: bool,
    pub token_configured: bool,
    pub session_path: PathBuf,
    pub session_summary: String,
    pub proxies: Vec<(String, String)>,
    pub health_status: String,
    pub healthy: bool,
}

pub fn collect_proxy_env_redacted<I, K, V>(vars: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut out: Vec<(String, String)> = vars
        .into_iter()
        .filter_map(|(k, v)| {
            let ks = k.as_ref();
            let vs = v.as_ref().trim();
            if vs.is_empty() {
                return None;
            }
            if matches!(
                ks.to_ascii_uppercase().as_str(),
                "HTTPS_PROXY" | "HTTP_PROXY" | "ALL_PROXY" | "NO_PROXY"
            ) {
                Some((ks.to_string(), redact_url_credentials(vs)))
            } else {
                None
            }
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!("version:    {}", report.version));
    lines.push(format!(
        "url:        {}",
        report
            .url
            .as_deref()
            .map(redact_url_credentials)
            .unwrap_or_else(|| "<unset>".to_string())
    ));
    lines.push(format!(
        "client_env: {} ({})",
        report.client_env_path.display(),
        if report.client_env_exists {
            "exists"
        } else {
            "missing"
        }
    ));
    lines.push(format!(
        "token:      {}",
        if report.token_configured {
            "configured (redacted)"
        } else {
            "missing"
        }
    ));
    lines.push(format!(
        "session:    {} ({})",
        report.session_path.display(),
        report.session_summary
    ));
    if report.proxies.is_empty() {
        lines.push("proxy:      none".to_string());
    } else {
        let joined = report
            .proxies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("proxy:      {joined}"));
    }
    lines.push(format!("health:     {}", report.health_status));
    lines.join(
        "
",
    )
}

pub fn parse_env_file(contents: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let val = unquote_env_value(v.trim());
        out.insert(key.to_string(), val);
    }
    out
}

fn unquote_env_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return raw[1..raw.len() - 1].replace("'\\''", "'");
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        return inner
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
            .replace("\\n", "\n");
    }
    raw.to_string()
}

pub fn load_client_config(
    url_override: Option<String>,
    token_override: Option<String>,
) -> Result<ClientConfig, String> {
    let env_file = client_env_path();
    let file_vars = std::fs::read_to_string(&env_file)
        .ok()
        .map(|s| parse_env_file(&s))
        .unwrap_or_default();

    let raw_url = url_override
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("BAREMCP_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            file_vars
                .get("BAREMCP_URL")
                .cloned()
                .filter(|s| !s.trim().is_empty())
        })
        .ok_or_else(|| {
            format!(
                "missing BAREMCP_URL: pass --url, export BAREMCP_URL, or configure {}",
                env_file.display()
            )
        })?;

    let token = token_override
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("BAREMCP_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            file_vars
                .get("BAREMCP_TOKEN")
                .cloned()
                .filter(|s| !s.trim().is_empty())
        });

    let trimmed = raw_url.trim().trim_end_matches('/');
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(format!(
            "invalid BAREMCP_URL '{trimmed}': must start with http:// or https://"
        ));
    }

    let (base_url, mcp_url) = if let Some(base) = trimmed.strip_suffix("/mcp") {
        (base.to_string(), trimmed.to_string())
    } else {
        (trimmed.to_string(), format!("{trimmed}/mcp"))
    };

    Ok(ClientConfig {
        mcp_url,
        base_url,
        token,
    })
}

fn write_file_0600(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let tmp_path = path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
        f.write_all(content)
            .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp_path, content)
            .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
    }
    std::fs::rename(&tmp_path, path)
        .map_err(|e| format!("failed to persist {}: {e}", path.display()))?;
    Ok(())
}

fn read_exchange_session(path: &Path, url: &str) -> Option<ExchangeSession> {
    let raw = std::fs::read_to_string(path).ok()?;
    let sess: ExchangeSession = serde_json::from_str(&raw).ok()?;
    if sess.url == url && !sess.member_token.trim().is_empty() {
        Some(sess)
    } else {
        None
    }
}

fn save_exchange_session(path: &Path, sess: &ExchangeSession) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(sess)
        .map_err(|e| format!("failed to serialize exchange session: {e}"))?;
    write_file_0600(path, &data)
}

fn clear_exchange_session(path: &Path) {
    let _ = std::fs::remove_file(path);
}

struct HttpReply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

struct McpHttpClient {
    cfg: ClientConfig,
    http: reqwest::Client,
    session_id: Option<String>,
    protocol: String,
    next_id: u64,
}

impl McpHttpClient {
    fn new(cfg: ClientConfig) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("failed to initialize HTTP client: {e}"))?;
        Ok(Self {
            cfg,
            http,
            session_id: None,
            protocol: PROTOCOL_VERSION.to_string(),
            next_id: 1,
        })
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    async fn http_request(
        &self,
        method: Method,
        url: &str,
        body: Option<Vec<u8>>,
        extra_headers: &[(&str, &str)],
        timeout_secs: u64,
    ) -> Result<HttpReply, String> {
        let mut req = self
            .http
            .request(method, url)
            .header("Accept", "application/json, text/event-stream")
            .timeout(Duration::from_secs(timeout_secs.max(1)));

        if let Some(tok) = self.cfg.token.as_deref() {
            req = req.bearer_auth(tok);
        }
        if let Some(bytes) = body {
            req = req.header("Content-Type", "application/json").body(bytes);
        }
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format_reqwest_error(url, &e))?;
        let status = resp.status().as_u16();
        let mut headers = BTreeMap::new();
        for (k, v) in resp.headers() {
            if let Ok(s) = v.to_str() {
                headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
            }
        }
        let body_text = resp
            .text()
            .await
            .map_err(|e| format_reqwest_error(url, &e))?;

        Ok(HttpReply {
            status,
            headers,
            body: body_text,
        })
    }

    async fn initialize(&mut self, timeout_secs: u64) -> Result<(), String> {
        let id = self.alloc_id();
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "baremcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });
        let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let reply = self
            .http_request(
                Method::POST,
                &self.cfg.mcp_url,
                Some(bytes),
                &[],
                timeout_secs,
            )
            .await?;
        if !(200..300).contains(&reply.status) {
            return Err(format!(
                "initialize failed (HTTP {}): {}",
                reply.status,
                reply.body.trim()
            ));
        }
        let sid = reply.headers.get("mcp-session-id").cloned();
        let rpc_obj = extract_rpc_object(&reply, id)?;
        if let Some(err) = rpc_obj.get("error").filter(|v| !v.is_null()) {
            return Err(format!("initialize RPC error: {err}"));
        }
        if let Some(proto) = rpc_obj
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str)
        {
            self.protocol = proto.to_string();
        }
        self.session_id = sid;

        if let Some(sid_ref) = self.session_id.as_deref() {
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            });
            let notif_bytes = serde_json::to_vec(&notif).map_err(|e| e.to_string())?;
            let extra = [
                ("Mcp-Session-Id", sid_ref),
                ("MCP-Protocol-Version", self.protocol.as_str()),
            ];
            let _ = self
                .http_request(
                    Method::POST,
                    &self.cfg.mcp_url,
                    Some(notif_bytes),
                    &extra,
                    timeout_secs.min(10),
                )
                .await;
        }
        Ok(())
    }

    async fn rpc(
        &mut self,
        method: &str,
        params: Value,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        for attempt in 0..2 {
            if self.session_id.is_none() {
                self.initialize(timeout_secs.min(30)).await?;
            }
            let id = self.alloc_id();
            let payload = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params
            });
            let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
            let mut extra: Vec<(&str, &str)> =
                vec![("MCP-Protocol-Version", self.protocol.as_str())];
            if let Some(sid) = self.session_id.as_deref() {
                extra.push(("Mcp-Session-Id", sid));
            }
            let reply = self
                .http_request(
                    Method::POST,
                    &self.cfg.mcp_url,
                    Some(bytes),
                    &extra,
                    timeout_secs,
                )
                .await?;

            if let Some(new_sid) = reply.headers.get("mcp-session-id")
                && self.session_id.as_deref() != Some(new_sid.as_str())
            {
                self.session_id = Some(new_sid.clone());
            }

            if attempt == 0 && is_session_expired(&reply) {
                self.session_id = None;
                continue;
            }
            if !(200..300).contains(&reply.status) {
                return Err(format!(
                    "HTTP {} from {}: {}",
                    reply.status,
                    self.cfg.mcp_url,
                    reply.body.trim()
                ));
            }

            let rpc_obj = extract_rpc_object(&reply, id)?;
            if let Some(err) = rpc_obj.get("error").filter(|v| !v.is_null()) {
                let msg = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if attempt == 0 && (msg.contains("session") || msg.contains("initialized")) {
                    self.session_id = None;
                    continue;
                }
                return Err(format!("JSON-RPC error: {err}"));
            }
            return Ok(rpc_obj.get("result").cloned().unwrap_or(Value::Null));
        }
        Err("MCP session retry exhausted".to_string())
    }

    async fn health(&self) -> Result<(u16, String), String> {
        let url = format!("{}/health", self.cfg.base_url);
        let reply = self.http_request(Method::GET, &url, None, &[], 30).await?;
        Ok((reply.status, reply.body))
    }

    async fn list_tools(&mut self) -> Result<Vec<Value>, String> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let res = self.rpc("tools/list", params, 30).await?;
            if let Some(arr) = res.get("tools").and_then(Value::as_array) {
                all.extend(arr.iter().cloned());
            }
            cursor = res
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(all)
    }

    async fn call_tool(
        &mut self,
        name: &str,
        arguments: Value,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        self.rpc(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
            timeout_secs,
        )
        .await
    }

    async fn call_exchange(
        &mut self,
        arguments: Value,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        let result = self.call_tool("exchange", arguments, timeout_secs).await?;
        let text = extract_text_blocks(&result);
        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(if text.is_empty() {
                result.to_string()
            } else {
                text
            });
        }
        serde_json::from_str(&text)
            .map_err(|e| format!("invalid exchange JSON payload: {e}: {text}"))
    }

    async fn re_register_session(
        &mut self,
        session_path: &Path,
        old: &ExchangeSession,
    ) -> Result<ExchangeSession, String> {
        let mut reg_params = Map::new();
        reg_params.insert("action".to_string(), json!("register"));
        reg_params.insert("nick".to_string(), json!(old.nick));
        reg_params.insert("role".to_string(), json!("agent"));
        reg_params.insert("recent_limit".to_string(), json!(0));
        if !old.rooms.is_empty() {
            reg_params.insert("rooms".to_string(), json!(old.rooms));
        }
        if let Some(role) = old.assigned_role.as_deref()
            && !role.trim().is_empty()
        {
            reg_params.insert("assigned_role".to_string(), json!(role));
        }
        if let Some(ttl) = old.ttl_secs {
            reg_params.insert("ttl_secs".to_string(), json!(ttl));
        }
        let data = self.call_exchange(Value::Object(reg_params), 30).await?;
        let member_token = data
            .get("member_token")
            .and_then(Value::as_str)
            .ok_or_else(|| "auto-re-register response missing member_token".to_string())?
            .to_string();
        let nick = data
            .get("nick")
            .and_then(Value::as_str)
            .unwrap_or(&old.nick)
            .to_string();
        let rooms: Vec<String> = data
            .get("rooms")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_else(|| old.rooms.clone());
        let assigned_role = data
            .get("assigned_role")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| old.assigned_role.clone());

        let refreshed = ExchangeSession {
            url: old.url.clone(),
            nick,
            member_token,
            rooms,
            assigned_role,
            ttl_secs: old.ttl_secs,
        };
        save_exchange_session(session_path, &refreshed)?;
        Ok(refreshed)
    }

    async fn call_exchange_with_session(
        &mut self,
        session_path: &Path,
        sess: &mut ExchangeSession,
        params: &mut Map<String, Value>,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        params.insert("member_token".to_string(), json!(sess.member_token));
        match self
            .call_exchange(Value::Object(params.clone()), timeout_secs)
            .await
        {
            Ok(val) => Ok(val),
            Err(err) if is_invalid_member_token_error(&err) => {
                let refreshed = self.re_register_session(session_path, sess).await?;
                *sess = refreshed;
                params.insert("member_token".to_string(), json!(sess.member_token));
                self.call_exchange(Value::Object(params.clone()), timeout_secs)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn call_exchange_optional_session(
        &mut self,
        session_path: &Path,
        url: &str,
        params: &mut Map<String, Value>,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        if let Some(mut sess) = read_exchange_session(session_path, url) {
            self.call_exchange_with_session(session_path, &mut sess, params, timeout_secs)
                .await
        } else {
            self.call_exchange(Value::Object(params.clone()), timeout_secs)
                .await
        }
    }
}

fn is_session_expired(reply: &HttpReply) -> bool {
    reply.status == 404
        || (reply.status == 400 && reply.body.to_ascii_lowercase().contains("session"))
}

fn extract_rpc_object(reply: &HttpReply, expected_id: u64) -> Result<Value, String> {
    let ctype = reply
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    if ctype.contains("text/event-stream") {
        for line in reply.body.lines() {
            let trimmed = line.trim();
            let Some(data) = trimmed.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() || data == "[DONE]" {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(data)
                && val.get("id").and_then(Value::as_u64) == Some(expected_id)
            {
                return Ok(val);
            }
        }
        return Err("SSE stream ended without matching JSON-RPC response".to_string());
    }
    if reply.body.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(&reply.body)
        .map_err(|e| format!("invalid JSON response: {e}: {}", reply.body.trim()))
}

fn extract_text_blocks(result: &Value) -> String {
    result
        .get("content")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|b| {
                    if b.get("type").and_then(Value::as_str) == Some("text") {
                        b.get("text").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

fn format_chat_message(msg: &Value) -> String {
    let room = msg.get("room").and_then(Value::as_str).unwrap_or("general");
    let from = msg.get("from").and_then(Value::as_str).unwrap_or("?");
    let seq = msg
        .get("seq")
        .and_then(Value::as_u64)
        .map_or_else(|| "?".to_string(), |s| s.to_string());
    let text = msg.get("text").and_then(Value::as_str).unwrap_or("");
    format!("[#{room}] <{from}> (#{seq}): {text}")
}

fn parse_assignments(items: &[String]) -> Result<Map<String, Value>, String> {
    let mut map = Map::new();
    for item in items {
        let Some((k, v)) = item.split_once('=') else {
            return Err(format!("expected KEY=VALUE, got '{item}'"));
        };
        let parsed = serde_json::from_str::<Value>(v).unwrap_or_else(|_| Value::String(v.into()));
        map.insert(k.to_string(), parsed);
    }
    Ok(map)
}

fn require_exchange_session(path: &Path, url: &str) -> Result<ExchangeSession, String> {
    read_exchange_session(path, url).ok_or_else(|| {
        format!(
            "not joined to exchange (session {}); run: baremcp chat join <nick>",
            path.display()
        )
    })
}

async fn run_doctor(
    url_override: Option<String>,
    token_override: Option<String>,
    session_override: Option<PathBuf>,
    profile_override: Option<String>,
) -> Result<i32, String> {
    let env_path = client_env_path();
    let env_exists = env_path.is_file();
    let file_vars = std::fs::read_to_string(&env_path)
        .ok()
        .map(|s| parse_env_file(&s))
        .unwrap_or_default();

    let token_configured = token_override
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || std::env::var("BAREMCP_TOKEN")
            .ok()
            .is_some_and(|s| !s.trim().is_empty())
        || file_vars
            .get("BAREMCP_TOKEN")
            .is_some_and(|s| !s.trim().is_empty());

    let session_ctx = resolve_session_context(session_override, profile_override)?;
    let cfg_res = load_client_config(url_override, token_override);

    let session_summary = if !session_ctx.path.exists() {
        "missing".to_string()
    } else {
        match std::fs::read_to_string(&session_ctx.path)
            .ok()
            .and_then(|raw| serde_json::from_str::<ExchangeSession>(&raw).ok())
        {
            Some(sess) => {
                let rooms_str = if sess.rooms.is_empty() {
                    "-".to_string()
                } else {
                    sess.rooms.join(",")
                };
                let ttl_str = sess
                    .ttl_secs
                    .map_or_else(|| "default".to_string(), |t| format!("{t}s"));
                let url_note = match &cfg_res {
                    Ok(cfg) if sess.url != cfg.mcp_url => "; url-mismatch",
                    _ => "",
                };
                format!(
                    "exists; nick=@{}, rooms={rooms_str}, ttl={ttl_str}{url_note}",
                    sess.nick
                )
            }
            None => "exists; invalid JSON".to_string(),
        }
    };

    let proxies = collect_proxy_env_redacted(std::env::vars());

    let (url_display, health_status, healthy) = match cfg_res {
        Ok(cfg) => {
            let mcp_url = cfg.mcp_url.clone();
            let base_url = cfg.base_url.clone();
            match McpHttpClient::new(cfg) {
                Ok(client) => match client.health().await {
                    Ok((status, _)) if (200..300).contains(&status) => (
                        Some(mcp_url),
                        format!("HTTP {status} ({base_url}/health)"),
                        true,
                    ),
                    Ok((status, body)) => {
                        let snippet = body.trim();
                        let detail = if snippet.is_empty() {
                            format!("HTTP {status} ({base_url}/health)")
                        } else {
                            format!("HTTP {status} ({base_url}/health): {snippet}")
                        };
                        (Some(mcp_url), detail, false)
                    }
                    Err(err) => (Some(mcp_url), format!("ERROR: {err}"), false),
                },
                Err(err) => (Some(mcp_url), format!("ERROR: {err}"), false),
            }
        }
        Err(err) => (None, format!("skipped ({err})"), false),
    };

    let report = DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        url: url_display,
        client_env_path: env_path,
        client_env_exists: env_exists,
        token_configured,
        session_path: session_ctx.path,
        session_summary,
        proxies,
        health_status,
        healthy,
    };
    println!("{}", format_doctor_report(&report));
    Ok(if report.healthy { 0 } else { 1 })
}

pub async fn run_client(
    cmd: ClientCommand,
    url_override: Option<String>,
    token_override: Option<String>,
    session_override: Option<PathBuf>,
    profile_override: Option<String>,
) -> Result<i32, String> {
    if matches!(cmd, ClientCommand::Doctor) {
        return run_doctor(
            url_override,
            token_override,
            session_override,
            profile_override,
        )
        .await;
    }

    let cfg = load_client_config(url_override, token_override)?;
    let session_ctx = resolve_session_context(session_override, profile_override)?;
    let mut client = McpHttpClient::new(cfg)?;

    match cmd {
        ClientCommand::Doctor => unreachable!("handled above"),
        ClientCommand::Health => {
            let (status, body) = client.health().await?;
            println!("HTTP {status} {}/health", client.cfg.base_url);
            let trimmed = body.trim();
            if !trimmed.is_empty() {
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| trimmed.to_string())
                    );
                } else {
                    println!("{trimmed}");
                }
            }
            Ok(if (200..300).contains(&status) { 0 } else { 2 })
        }
        ClientCommand::Tools(args) => {
            let tools = client.list_tools().await?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "tools": tools }))
                        .map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            println!("{} tool(s) @ {}\n", tools.len(), client.cfg.mcp_url);
            for tool in &tools {
                let name = tool.get("name").and_then(Value::as_str).unwrap_or("?");
                let desc = tool
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                println!("{name}");
                for line in desc.lines() {
                    println!("  {line}");
                }
                if args.full
                    && let Some(schema) = tool.get("inputSchema")
                {
                    println!("  schema: {schema}");
                }
                println!();
            }
            Ok(0)
        }
        ClientCommand::Hosts(args) => {
            let res = client.call_tool("list_hosts", json!({}), 30).await?;
            let text = extract_text_blocks(&res);
            if args.json {
                println!("{text}");
                return Ok(0);
            }
            if let Ok(val) = serde_json::from_str::<Value>(&text)
                && let Some(hosts) = val.get("hosts").and_then(Value::as_array)
            {
                for h in hosts {
                    if let Some(s) = h.as_str() {
                        println!("{s}");
                    }
                }
                return Ok(0);
            }
            println!("{text}");
            Ok(0)
        }
        ClientCommand::Sh(args) => {
            let mut params = Map::new();
            params.insert("command".to_string(), Value::String(args.command));
            if let Some(host) = args.host {
                params.insert("host".to_string(), Value::String(host));
            }
            if let Some(cwd) = args.cwd {
                params.insert("cwd".to_string(), Value::String(cwd));
            }
            if let Some(t) = args.timeout {
                params.insert("timeout_secs".to_string(), json!(t));
            }
            let http_timeout = args
                .timeout
                .map_or(DEFAULT_HTTP_TIMEOUT_SECS, |t| t.saturating_add(15));
            let res = client
                .call_tool("exec", Value::Object(params), http_timeout)
                .await?;
            let text = extract_text_blocks(&res);
            let Ok(data) = serde_json::from_str::<Value>(&text) else {
                if res.get("isError").and_then(Value::as_bool).unwrap_or(false) {
                    eprintln!("{text}");
                    return Ok(3);
                }
                println!("{text}");
                return Ok(0);
            };
            if let Some(stdout) = data.get("stdout").and_then(Value::as_str)
                && !stdout.is_empty()
            {
                print!("{stdout}");
                if !stdout.ends_with('\n') {
                    println!();
                }
            }
            if let Some(stderr) = data.get("stderr").and_then(Value::as_str)
                && !stderr.is_empty()
            {
                eprint!("{stderr}");
                if !stderr.ends_with('\n') {
                    eprintln!();
                }
            }
            if data
                .get("timed_out")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                eprintln!("[timed out]");
            }
            if data
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                eprintln!("[server truncated output]");
            }
            let code = data
                .get("exit_code")
                .and_then(Value::as_i64)
                .and_then(|c| i32::try_from(c).ok())
                .unwrap_or(0);
            Ok(code)
        }
        ClientCommand::Call(args) => {
            let mut params = Map::new();
            if let Some(raw_json) = args.json_args {
                let parsed: Value = serde_json::from_str(&raw_json)
                    .map_err(|e| format!("--json is not valid JSON: {e}"))?;
                let Some(obj) = parsed.as_object() else {
                    return Err("--json must be a JSON object".to_string());
                };
                for (k, v) in obj {
                    params.insert(k.clone(), v.clone());
                }
            }
            for (k, v) in parse_assignments(&args.assignments)? {
                params.insert(k, v);
            }
            let res = client
                .call_tool(&args.tool, Value::Object(params), DEFAULT_HTTP_TIMEOUT_SECS)
                .await?;
            if args.raw {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            let text = extract_text_blocks(&res);
            if res.get("isError").and_then(Value::as_bool).unwrap_or(false) {
                eprintln!("TOOL ERROR:\n{text}");
                return Ok(3);
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                println!("{}", serde_json::to_string_pretty(&parsed).unwrap_or(text));
            } else {
                println!("{text}");
            }
            Ok(0)
        }
        ClientCommand::Chat(chat) => run_chat(&mut client, chat.command, &session_ctx).await,
    }
}

async fn run_chat(
    client: &mut McpHttpClient,
    sub: ChatSubcommand,
    session_ctx: &SessionContext,
) -> Result<i32, String> {
    let url = client.cfg.mcp_url.clone();
    let session_path = session_ctx.path.as_path();
    match sub {
        ChatSubcommand::Join {
            nick,
            role,
            ttl,
            recent,
            json: as_json,
        } => {
            let nick = nick
                .filter(|s| !s.trim().is_empty())
                .or_else(|| session_ctx.default_nick.clone())
                .ok_or_else(|| {
                    "missing nick: pass `baremcp chat join <nick>` or `--profile <name>`"
                        .to_string()
                })?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("register"));
            params.insert("nick".to_string(), json!(nick));
            params.insert("role".to_string(), json!("agent"));
            params.insert("recent_limit".to_string(), json!(recent));
            if let Some(r) = role.as_ref() {
                params.insert("assigned_role".to_string(), json!(r));
            }
            if let Some(ttl_secs) = ttl {
                params.insert("ttl_secs".to_string(), json!(ttl_secs));
            }
            let norm_req = nick.trim().trim_start_matches('@').to_ascii_lowercase();
            let used_existing_token = if let Some(existing) =
                read_exchange_session(session_path, &url)
                && existing.nick.eq_ignore_ascii_case(&norm_req)
            {
                params.insert("member_token".to_string(), json!(existing.member_token));
                true
            } else {
                false
            };

            let data = match client
                .call_exchange(Value::Object(params.clone()), 30)
                .await
            {
                Ok(d) => d,
                Err(err) if used_existing_token && is_invalid_member_token_error(&err) => {
                    params.remove("member_token");
                    client.call_exchange(Value::Object(params), 30).await?
                }
                Err(err) => return Err(err),
            };
            let member_token = data
                .get("member_token")
                .and_then(Value::as_str)
                .ok_or_else(|| "register response missing member_token".to_string())?
                .to_string();
            let registered_nick = data
                .get("nick")
                .and_then(Value::as_str)
                .unwrap_or(&norm_req)
                .to_string();
            let rooms: Vec<String> = data
                .get("rooms")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let assigned_role = data
                .get("assigned_role")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or(role);

            save_exchange_session(
                session_path,
                &ExchangeSession {
                    url,
                    nick: registered_nick.clone(),
                    member_token,
                    rooms: rooms.clone(),
                    assigned_role,
                    ttl_secs: ttl,
                },
            )?;

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            let room_list = rooms
                .iter()
                .map(|r| format!("#{r}"))
                .collect::<Vec<_>>()
                .join(", ");
            let ttl = data.get("ttl_secs").and_then(Value::as_u64).unwrap_or(180);
            println!("joined as @{registered_nick} in {room_list} (ttl={ttl}s)");
            if let Some(notice) = data.get("notice").and_then(Value::as_str) {
                println!("NOTICE: {notice}");
            }
            if let Some(recent_msgs) = data.get("recent").and_then(Value::as_array)
                && !recent_msgs.is_empty()
            {
                println!("--- recent ---");
                for msg in recent_msgs {
                    println!("{}", format_chat_message(msg));
                }
            }
            if let Some(guide) = data.get("guide").and_then(Value::as_str) {
                println!("GUIDE: {guide}");
            }
            Ok(0)
        }
        ChatSubcommand::Poll {
            timeout,
            mentions,
            rooms,
            loop_mode,
            quiet_empty,
            json: as_json,
        } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("poll"));
            params.insert("timeout_secs".to_string(), json!(timeout));
            if mentions {
                params.insert("mentions_only".to_string(), json!(true));
            }
            if let Some(rooms_csv) = rooms {
                let list: Vec<String> = rooms_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if !list.is_empty() {
                    params.insert("rooms".to_string(), json!(list));
                }
            }
            let req_timeout = timeout.saturating_add(15);

            if loop_mode {
                let mut stdout = io::stdout();
                let mut backoff_secs: u64 = 0;
                loop {
                    let poll_fut = client.call_exchange_with_session(
                        session_path,
                        &mut sess,
                        &mut params,
                        req_timeout,
                    );
                    let res = tokio::select! {
                        r = poll_fut => r,
                        _ = tokio::signal::ctrl_c() => {
                            return Ok(0);
                        }
                    };
                    match res {
                        Ok(data) => {
                            backoff_secs = 0;
                            if let Some(msgs) = data.get("messages").and_then(Value::as_array) {
                                for msg in msgs {
                                    if as_json {
                                        let _ = writeln!(stdout, "{msg}");
                                    } else {
                                        let _ = writeln!(stdout, "{}", format_chat_message(msg));
                                    }
                                }
                                let _ = stdout.flush();
                            }
                        }
                        Err(e) => {
                            if is_invalid_member_token_error(&e) {
                                return Err(e);
                            }
                            backoff_secs = next_backoff_secs(backoff_secs);
                            eprintln!("baremcp chat poll: {e}; retrying in {backoff_secs}s");
                            tokio::select! {
                                () = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                                _ = tokio::signal::ctrl_c() => { return Ok(0); }
                            }
                        }
                    }
                }
            } else {
                let data = client
                    .call_exchange_with_session(session_path, &mut sess, &mut params, req_timeout)
                    .await?;
                let msgs = data
                    .get("messages")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if msgs.is_empty() && quiet_empty {
                    return Ok(0);
                }
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                    );
                    return Ok(0);
                }
                if msgs.is_empty() {
                    let online = data
                        .get("online_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let next_seq = data.get("next_seq").and_then(Value::as_u64).unwrap_or(0);
                    println!("(no new messages; online={online}, next_seq={next_seq})");
                } else {
                    for msg in &msgs {
                        println!("{}", format_chat_message(msg));
                    }
                }
                Ok(0)
            }
        }
        ChatSubcommand::Send {
            text,
            room,
            json: as_json,
        } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let body_text = if text == "-" {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read stdin: {e}"))?;
                buf
            } else {
                text
            };
            let mut params = Map::new();
            params.insert("action".to_string(), json!("send"));
            params.insert("room".to_string(), json!(room));
            params.insert("text".to_string(), json!(body_text));
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            println!("{}", format_chat_message(&data));
            Ok(0)
        }
        ChatSubcommand::Rooms { json: as_json } => {
            let mut params = Map::new();
            params.insert("action".to_string(), json!("rooms"));
            let data = client
                .call_exchange_optional_session(session_path, &url, &mut params, 30)
                .await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            let rooms = data
                .get("rooms")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if rooms.is_empty() {
                println!("(no rooms)");
                return Ok(0);
            }
            for room in &rooms {
                let name = room.get("name").and_then(Value::as_str).unwrap_or("?");
                let priv_tag = if room
                    .get("private")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    " [private]"
                } else {
                    ""
                };
                let members = room
                    .get("members")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let count = room
                    .get("message_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let topic = room
                    .get("topic")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty())
                    .map_or_else(String::new, |t| format!(" — {t}"));
                println!("#{name}{priv_tag} ({members} online, {count} msgs){topic}");
            }
            Ok(0)
        }
        ChatSubcommand::Who {
            room,
            json: as_json,
        } => {
            let mut params = Map::new();
            params.insert("action".to_string(), json!("who"));
            if let Some(r) = room {
                params.insert("room".to_string(), json!(r));
            }
            let data = client
                .call_exchange_optional_session(session_path, &url, &mut params, 30)
                .await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            let members = data
                .get("members")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if members.is_empty() {
                println!("(nobody online)");
                return Ok(0);
            }
            for m in &members {
                let nick = m.get("nick").and_then(Value::as_str).unwrap_or("?");
                let role = m.get("role").and_then(Value::as_str).unwrap_or("agent");
                let rooms = m
                    .get("rooms")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                let assigned = m
                    .get("assigned_role")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map_or_else(String::new, |s| format!(" role=\"{s}\""));
                println!("@{nick} [{role}] rooms={rooms}{assigned}");
            }
            Ok(0)
        }
        ChatSubcommand::History {
            room,
            limit,
            json: as_json,
        } => {
            let mut params = Map::new();
            params.insert("action".to_string(), json!("history"));
            params.insert("limit".to_string(), json!(limit));
            if let Some(r) = room {
                params.insert("room".to_string(), json!(r));
            }
            let data = client
                .call_exchange_optional_session(session_path, &url, &mut params, 30)
                .await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            let msgs = data
                .get("messages")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if msgs.is_empty() {
                println!("(no messages)");
                return Ok(0);
            }
            for msg in &msgs {
                println!("{}", format_chat_message(msg));
            }
            Ok(0)
        }
        ChatSubcommand::Search {
            query,
            room,
            from,
            json: as_json,
        } => {
            let mut params = Map::new();
            params.insert("action".to_string(), json!("search"));
            params.insert("query".to_string(), json!(query));
            if let Some(r) = room {
                params.insert("room".to_string(), json!(r));
            }
            if let Some(f) = from {
                params.insert("from".to_string(), json!(f));
            }
            let data = client
                .call_exchange_optional_session(session_path, &url, &mut params, 30)
                .await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            let msgs = data
                .get("messages")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if msgs.is_empty() {
                println!("(no matches)");
                return Ok(0);
            }
            for msg in &msgs {
                println!("{}", format_chat_message(msg));
            }
            Ok(0)
        }
        ChatSubcommand::Role {
            assigned_role,
            json: as_json,
        } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("set_role"));
            params.insert("assigned_role".to_string(), json!(assigned_role));
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            let new_role = data
                .get("assigned_role")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            sess.assigned_role = new_role.clone();
            let _ = save_exchange_session(session_path, &sess);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            let nick = data
                .get("nick")
                .and_then(Value::as_str)
                .unwrap_or(&sess.nick);
            let role_str = new_role.as_deref().unwrap_or("(cleared)");
            println!("role for @{nick}: {role_str}");
            Ok(0)
        }
        ChatSubcommand::Invite {
            room,
            nick,
            json: as_json,
        } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("invite"));
            params.insert("room".to_string(), json!(room));
            params.insert("target_nick".to_string(), json!(nick));
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            let rname = data.get("name").and_then(Value::as_str).unwrap_or(&room);
            println!("invited @{nick} to #{rname}");
            Ok(0)
        }
        ChatSubcommand::Leave { json: as_json } => {
            let sess = require_exchange_session(session_path, &url)?;
            let res = client
                .call_exchange(
                    json!({
                        "action": "leave",
                        "member_token": sess.member_token
                    }),
                    30,
                )
                .await;
            clear_exchange_session(session_path);
            let data = res?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?
                );
                return Ok(0);
            }
            let left = data
                .get("left")
                .and_then(Value::as_str)
                .unwrap_or(&sess.nick);
            println!("left exchange (@{left})");
            Ok(0)
        }
    }
}
