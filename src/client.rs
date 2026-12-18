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
const MAX_WATCH_BACKOFF_SECS: u64 = 60;
pub const DEFAULT_AUTO_ACK_REPLY: &str = "OK (daemon activo; LLM en pausa)";
pub const AUTO_ACK_MAX_AGE_SECS: u64 = 600;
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
    /// Output raw JSON
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: ChatSubcommand,
}

#[derive(Debug, Clone, Args)]
pub struct WatchArgs {
    /// Long-poll wait in seconds (0..=300)
    #[arg(long, default_value_t = 45, value_parser = clap::value_parser!(u64).range(0..=300))]
    pub timeout: u64,
    /// Suppress idle output when poll returns no new messages
    #[arg(long)]
    pub quiet_empty: bool,
    /// Comma-separated list of rooms to watch
    #[arg(long)]
    pub rooms: Option<String>,
    /// Append every received message as JSONL to this file (mode 0600)
    #[arg(long)]
    pub events: Option<PathBuf>,
    /// Append messages mentioning @<nick> or @all as JSONL with "urgent" flag (mode 0600)
    #[arg(long)]
    pub mentions: Option<PathBuf>,
    /// Atomically write heartbeat JSON on each poll cycle (mode 0600)
    #[arg(long)]
    pub heartbeat: Option<PathBuf>,
    /// Write current PID on start and remove on clean shutdown (SIGINT/SIGTERM)
    #[arg(long)]
    pub pid_file: Option<PathBuf>,
    /// Check whether watcher in --pid-file is running (optionally reads --heartbeat) and exit 0/1
    #[arg(long)]
    pub status: bool,
    /// Send SIGTERM to watcher PID in --pid-file and wait briefly for exit
    #[arg(long)]
    pub stop: bool,
    /// Opt-in: automatically acknowledge explicit roll-call mentions while LLM is paused
    #[arg(long)]
    pub auto_ack: bool,
    /// Restrict --auto-ack to messages from this sender nick (default: any non-self sender)
    #[arg(long)]
    pub auto_ack_from: Option<String>,
    /// Reply text sent by --auto-ack
    #[arg(long, default_value = DEFAULT_AUTO_ACK_REPLY)]
    pub auto_ack_reply: String,
    /// Minimum seconds between --auto-ack replies
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=86400))]
    pub auto_ack_cooldown: u64,
}

#[derive(Debug, Subcommand)]
pub enum ChatSubcommand {
    /// Register nick and persist member_token (0600)
    Register {
        /// Unique nick ([a-z0-9._-]); optional when --profile / BAREMCP_PROFILE is set
        nick: Option<String>,
        /// Optional persistent assigned_role description
        #[arg(long)]
        role: Option<String>,
        /// Session lease TTL in seconds (1..=3600)
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
        ttl: Option<u64>,
        /// Number of recent messages to display on register (0..=50)
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u64).range(0..=50))]
        recent: u64,
        /// Comma-separated list of rooms to join on registration
        #[arg(long)]
        rooms: Option<String>,
        /// Overwrite an existing session in this profile/session file even if it belongs to a different nick
        #[arg(long)]
        force: bool,
    },
    /// Register nick and persist member_token (0600) [alias for 'register'; use 'join-room' to join a room]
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
        /// Comma-separated list of rooms to join on registration
        #[arg(long)]
        rooms: Option<String>,
        /// Overwrite an existing session in this profile/session file even if it belongs to a different nick
        #[arg(long)]
        force: bool,
    },
    /// Join an existing room using your saved session
    JoinRoom {
        /// Target room name
        room: String,
    },
    /// Leave a room without disconnecting from exchange
    Part {
        /// Target room name
        room: String,
    },
    /// Create a new public or private room
    CreateRoom {
        /// Room name (1..=32 chars: [a-z0-9._-])
        room: String,
        /// Optional room topic
        #[arg(long)]
        topic: Option<String>,
        /// Create as a private room (only invited/allowed members can access)
        #[arg(long)]
        private: bool,
        /// Comma-separated initial allowed member nicks (for --private rooms)
        #[arg(long)]
        allow: Option<String>,
    },
    /// Rename an existing room
    RenameRoom {
        /// Current room name
        room: String,
        /// New room name (1..=32 chars: [a-z0-9._-])
        new_name: String,
    },
    /// Long-poll for new messages using saved member_token
    Poll {
        /// Long-poll wait in seconds (0..=300)
        #[arg(long, default_value_t = 45, value_parser = clap::value_parser!(u64).range(0..=300))]
        timeout: u64,
        /// Resume polling after this sequence number (0 = from beginning)
        #[arg(long)]
        since_seq: Option<u64>,
        /// Wake only on @<nick> or @all mentions
        #[arg(long, alias = "mentions-only")]
        mentions: bool,
        /// Comma-separated list of rooms to poll (pass '*' for all visible rooms)
        #[arg(long)]
        rooms: Option<String>,
        /// Optional burst coalescing window in milliseconds (0..=5000)
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=5000))]
        coalesce_ms: Option<u64>,
        /// Request minimal compact JSON response from server
        #[arg(long)]
        compact: bool,
        /// Suppress output when poll returns no new messages
        #[arg(long)]
        quiet_empty: bool,
    },
    /// Supervised foreground long-poll watcher (auto-rejoin, JSONL logs, heartbeat, pid-file, opt-in auto-ack)
    Watch(WatchArgs),
    /// Send a message (pass '-' to read text from stdin)
    Send {
        /// Message text, or '-' to read from stdin
        text: String,
        /// Target room (default 'general'; mutually exclusive with --to)
        #[arg(long, conflicts_with = "to")]
        room: Option<String>,
        /// Target nick for a private 1-to-1 DM (mutually exclusive with --room)
        #[arg(long, conflicts_with = "room")]
        to: Option<String>,
        /// Optional sequence number of the message being replied to
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        reply_to: Option<u64>,
    },
    /// Send a message and immediately long-poll for replies in one call
    SendAndPoll {
        /// Message text, or '-' to read from stdin
        text: String,
        /// Target room (default 'general'; mutually exclusive with --to)
        #[arg(long, conflicts_with = "to")]
        room: Option<String>,
        /// Target nick for a private 1-to-1 DM (mutually exclusive with --room)
        #[arg(long, conflicts_with = "room")]
        to: Option<String>,
        /// Optional sequence number of the message being replied to
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        reply_to: Option<u64>,
        /// Comma-separated list of rooms to poll (pass '*' for all visible rooms)
        #[arg(long)]
        rooms: Option<String>,
        /// Long-poll wait in seconds (0..=300)
        #[arg(long, default_value_t = 45, value_parser = clap::value_parser!(u64).range(0..=300))]
        timeout: u64,
        /// Optional burst coalescing window in milliseconds (0..=5000)
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=5000))]
        coalesce_ms: Option<u64>,
        /// Request minimal compact JSON response from server
        #[arg(long)]
        compact: bool,
        /// Wake only on @<nick> or @all mentions
        #[arg(long, alias = "mentions-only")]
        mentions: bool,
        /// Suppress empty poll status line when no replies arrive
        #[arg(long)]
        quiet_empty: bool,
    },
    /// Open a private 1-to-1 DM channel with a nick and optionally send a message (pass '-' to read text from stdin)
    Dm {
        /// Target nick for the private direct channel
        nick: String,
        /// Optional message text, or '-' to read from stdin
        text: Option<String>,
    },
    /// List visible rooms
    Rooms,
    /// List online members
    Who {
        /// Optional room filter
        room: Option<String>,
    },
    /// Show message history for a room
    History {
        /// Room name (default 'general')
        room: Option<String>,
        /// Target room name (alias for positional [ROOM])
        #[arg(long = "room", conflicts_with = "room")]
        room_flag: Option<String>,
        /// Maximum number of messages (1..=200)
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..=200))]
        limit: u64,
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
    },
    /// Set or clear your persistent assigned_role
    Role {
        /// Role description (empty string clears it)
        assigned_role: String,
    },
    /// Invite a nick to a room
    Invite {
        /// Target room name
        room: String,
        /// Target nick to invite
        nick: String,
    },
    /// Leave exchange and remove saved member_token
    Leave,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_seq: Option<u64>,
}

pub fn next_watch_backoff_secs(current_secs: u64) -> u64 {
    if current_secs == 0 {
        2
    } else {
        current_secs.saturating_mul(2).min(MAX_WATCH_BACKOFF_SECS)
    }
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn contains_mention_token(text: &str, target: &str) -> bool {
    let target_lower = target.trim().trim_start_matches('@').to_ascii_lowercase();
    if target_lower.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'.' | b'_' | b'-'))
            {
                end += 1;
            }
            if end > start && text[start..end].eq_ignore_ascii_case(&target_lower) {
                return true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

/// Returns `Some(true)` if `@<self_nick>` is explicitly mentioned or the message is an
/// incoming private DM (urgent), `Some(false)` if `@all` is mentioned, or `None` if neither.
pub fn classify_mention(msg: &Value, self_nick: &str) -> Option<bool> {
    let norm_self = self_nick
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    if !norm_self.is_empty()
        && let Some(sender) = msg.get("from").and_then(Value::as_str)
        && sender.trim().trim_start_matches('@').to_ascii_lowercase() == norm_self
    {
        return None;
    }
    let is_dm = msg.get("is_dm").and_then(Value::as_bool).unwrap_or(false)
        || msg
            .get("room")
            .and_then(Value::as_str)
            .is_some_and(|r| r.starts_with(crate::exchange::DM_ROOM_PREFIX));
    if is_dm {
        return Some(true);
    }
    let mut has_self = false;
    let mut has_all = false;

    if let Some(arr) = msg.get("mentions").and_then(Value::as_array) {
        for m in arr.iter().filter_map(Value::as_str) {
            let norm = m.trim().trim_start_matches('@').to_ascii_lowercase();
            if norm == norm_self && !norm_self.is_empty() {
                has_self = true;
            } else if norm == "all" {
                has_all = true;
            }
        }
    }
    if let Some(text) = msg.get("text").and_then(Value::as_str) {
        if !norm_self.is_empty() && contains_mention_token(text, &norm_self) {
            has_self = true;
        }
        if contains_mention_token(text, "all") {
            has_all = true;
        }
    }

    if has_self {
        Some(true)
    } else if has_all {
        Some(false)
    } else {
        None
    }
}

fn contains_rollcall_keyword(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("quien sigue") || lower.contains("quién sigue") {
        return true;
    }
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| matches!(w, "ping" | "ok" | "responda"))
}

pub fn should_auto_ack(
    now_ms: u64,
    msg: &Value,
    self_nick: &str,
    from_filter: Option<&str>,
    last_ack_ms: Option<u64>,
    cooldown_secs: u64,
    max_age_secs: u64,
) -> bool {
    let norm_self = self_nick
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    let Some(sender) = msg.get("from").and_then(Value::as_str) else {
        return false;
    };
    let norm_sender = sender.trim().trim_start_matches('@').to_ascii_lowercase();
    if norm_sender.is_empty() || norm_sender == norm_self {
        return false;
    }
    if let Some(expected) = from_filter.filter(|s| !s.trim().is_empty()) {
        let norm_expected = expected.trim().trim_start_matches('@').to_ascii_lowercase();
        if norm_sender != norm_expected {
            return false;
        }
    }
    let Some(ts_ms) = msg.get("ts_ms").and_then(Value::as_u64) else {
        return false;
    };
    if now_ms.saturating_sub(ts_ms) > max_age_secs.saturating_mul(1000) {
        return false;
    }
    if let Some(prev_ack) = last_ack_ms
        && now_ms.saturating_sub(prev_ack) < cooldown_secs.saturating_mul(1000)
    {
        return false;
    }
    if classify_mention(msg, self_nick).is_none() {
        return false;
    }
    let Some(text) = msg.get("text").and_then(Value::as_str) else {
        return false;
    };
    contains_rollcall_keyword(text)
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }
    Ok(())
}

fn write_bytes_0600(path: &Path, content: &[u8], append: bool) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true);
    if append {
        opts.append(true);
    } else {
        opts.write(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    f.write_all(content)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn append_jsonl_0600(path: &Path, val: &Value) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let mut line =
        serde_json::to_string(val).map_err(|e| format!("failed to serialize JSONL record: {e}"))?;
    line.push('\n');
    write_bytes_0600(path, line.as_bytes(), true)
}

pub fn write_heartbeat_0600(
    path: &Path,
    pid: u32,
    nick: &str,
    last_seq: Option<u64>,
    updated_at_ms: u64,
    lease_expires_at_ms: Option<u64>,
    online: Option<u64>,
) -> Result<(), String> {
    let payload = json!({
        "pid": pid,
        "nick": nick,
        "last_seq": last_seq,
        "updated_at_ms": updated_at_ms,
        "lease_expires_at_ms": lease_expires_at_ms,
        "online": online
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("failed to serialize heartbeat: {e}"))?;
    write_file_0600(path, &bytes)
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn send_sigterm(pid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        let status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("failed to invoke kill -TERM {pid}: {e}"))?;
        if !status.success() {
            return Err(format!("kill -TERM {pid} exited with {status}"));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        Err("sending SIGTERM is only supported on Unix".to_string())
    }
}

struct PidFileGuard {
    path: Option<PathBuf>,
}

impl PidFileGuard {
    fn acquire(path: Option<PathBuf>) -> Result<Self, String> {
        if let Some(ref p) = path {
            let pid_str = format!(
                "{}
",
                std::process::id()
            );
            write_file_0600(p, pid_str.as_bytes())?;
        }
        Ok(Self { path })
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn update_session_last_seq(session_path: &Path, sess: &mut ExchangeSession, next_seq: Option<u64>) {
    if let Some(seq) = next_seq
        && seq > sess.last_seq.unwrap_or(0)
    {
        sess.last_seq = Some(seq);
        let _ = save_exchange_session(session_path, sess);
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
    ensure_parent_dir(path)?;
    let tmp_path = path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    write_bytes_0600(&tmp_path, content, false)?;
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

    async fn close_session(&mut self) {
        let Some(sid) = self.session_id.take() else {
            return;
        };
        let extra = [
            ("Mcp-Session-Id", sid.as_str()),
            ("MCP-Protocol-Version", self.protocol.as_str()),
        ];
        let _ = self
            .http_request(Method::DELETE, &self.cfg.mcp_url, None, &extra, 2)
            .await;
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
        let refreshed = parse_registered_session(
            &data,
            old.clone(),
            "auto-re-register response missing member_token",
        )?;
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
                let injected_since_seq = params.get("action").and_then(Value::as_str)
                    == Some("poll")
                    && !params.contains_key("since_seq")
                    && sess.last_seq.is_some();
                if injected_since_seq && let Some(seq) = sess.last_seq {
                    params.insert("since_seq".to_string(), json!(seq));
                }
                let res = self
                    .call_exchange(Value::Object(params.clone()), timeout_secs)
                    .await;
                if injected_since_seq {
                    params.remove("since_seq");
                }
                res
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
    let is_dm = msg.get("is_dm").and_then(Value::as_bool).unwrap_or(false)
        || room.starts_with(crate::exchange::DM_ROOM_PREFIX);
    if is_dm {
        format!("[DM #{room}] <{from}> (#{seq}): {text}")
    } else {
        format!("[#{room}] <{from}> (#{seq}): {text}")
    }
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

fn print_json(val: &Value) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn parse_rooms_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_registered_session(
    data: &Value,
    mut fallback: ExchangeSession,
    missing_token_err: &str,
) -> Result<ExchangeSession, String> {
    fallback.member_token = data
        .get("member_token")
        .and_then(Value::as_str)
        .ok_or_else(|| missing_token_err.to_string())?
        .to_string();
    if let Some(nick) = data.get("nick").and_then(Value::as_str) {
        fallback.nick = nick.to_string();
    }
    if let Some(arr) = data.get("rooms").and_then(Value::as_array) {
        fallback.rooms = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
    }
    if let Some(role) = data.get("assigned_role").and_then(Value::as_str) {
        fallback.assigned_role = Some(role.to_string());
    }
    Ok(fallback)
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

    if let ClientCommand::Chat(ChatArgs {
        command: ChatSubcommand::Watch(ref args),
        ..
    }) = cmd
        && (args.status || args.stop)
    {
        return run_watch_control(args).await;
    }

    let cfg = load_client_config(url_override, token_override)?;
    let session_ctx = resolve_session_context(session_override, profile_override)?;
    let mut client = McpHttpClient::new(cfg)?;

    let result = run_client_command(&mut client, cmd, &session_ctx).await;
    client.close_session().await;
    result
}

async fn run_client_command(
    client: &mut McpHttpClient,
    cmd: ClientCommand,
    session_ctx: &SessionContext,
) -> Result<i32, String> {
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
                print_json(&json!({ "tools": tools }))?;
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
                print_json(&res)?;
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
        ClientCommand::Chat(chat) => run_chat(client, chat.command, chat.json, session_ctx).await,
    }
}

async fn run_chat(
    client: &mut McpHttpClient,
    sub: ChatSubcommand,
    as_json: bool,
    session_ctx: &SessionContext,
) -> Result<i32, String> {
    let url = client.cfg.mcp_url.clone();
    let session_path = session_ctx.path.as_path();
    match sub {
        ChatSubcommand::Register {
            nick,
            role,
            ttl,
            recent,
            rooms,
            force,
        }
        | ChatSubcommand::Join {
            nick,
            role,
            ttl,
            recent,
            rooms,
            force,
        } => {
            let nick = nick
                .filter(|s| !s.trim().is_empty())
                .or_else(|| session_ctx.default_nick.clone())
                .ok_or_else(|| {
                    "missing nick: pass `baremcp chat register <nick>` or `--profile <name>`"
                        .to_string()
                })?;
            let norm_req = nick.trim().trim_start_matches('@').to_ascii_lowercase();
            let existing_sess = read_exchange_session(session_path, &url);
            if let Some(existing) = existing_sess.as_ref()
                && !existing.nick.eq_ignore_ascii_case(&norm_req)
                && !force
            {
                return Err(format!(
                    "session already registered as '@{}'; refusing to overwrite with '@{norm_req}'. To join a room use `baremcp chat join-room {norm_req}`, or pass `--force` (or run `baremcp chat leave` first) to switch nicks.",
                    existing.nick
                ));
            }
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
            if let Some(rooms_csv) = rooms.as_deref() {
                let list = parse_rooms_csv(rooms_csv);
                if !list.is_empty() {
                    params.insert("rooms".to_string(), json!(list));
                }
            }
            let used_existing_token = if let Some(existing) = existing_sess.as_ref()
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
            let initial_last_seq = data.get("global_seq").and_then(Value::as_u64).or_else(|| {
                data.get("recent")
                    .and_then(Value::as_array)
                    .and_then(|arr| {
                        arr.iter()
                            .filter_map(|m| m.get("seq").and_then(Value::as_u64))
                            .max()
                    })
            });
            let sess = parse_registered_session(
                &data,
                ExchangeSession {
                    url,
                    nick: norm_req,
                    member_token: String::new(),
                    rooms: Vec::new(),
                    assigned_role: role,
                    ttl_secs: ttl,
                    last_seq: initial_last_seq,
                },
                "register response missing member_token",
            )?;
            let registered_nick = sess.nick.clone();
            let rooms = sess.rooms.clone();
            save_exchange_session(session_path, &sess)?;

            if as_json {
                print_json(&data)?;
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
        ChatSubcommand::JoinRoom { room } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("join"));
            params.insert("room".to_string(), json!(room));
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            let joined_room = room.trim().trim_start_matches('#').to_ascii_lowercase();
            if let Some(arr) = data.get("rooms").and_then(Value::as_array) {
                sess.rooms = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                let _ = save_exchange_session(session_path, &sess);
            } else if !joined_room.is_empty() && !sess.rooms.iter().any(|r| r == &joined_room) {
                sess.rooms.push(joined_room.clone());
                let _ = save_exchange_session(session_path, &sess);
            }
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            println!("joined #{joined_room}");
            Ok(0)
        }
        ChatSubcommand::Part { room } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("part"));
            params.insert("room".to_string(), json!(room));
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            let parted_room = room.trim().trim_start_matches('#').to_ascii_lowercase();
            if let Some(arr) = data.get("rooms").and_then(Value::as_array) {
                sess.rooms = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
            } else {
                sess.rooms.retain(|r| !r.eq_ignore_ascii_case(&parted_room));
            }
            let _ = save_exchange_session(session_path, &sess);
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            println!("left #{parted_room}");
            Ok(0)
        }
        ChatSubcommand::CreateRoom {
            room,
            topic,
            private,
            allow,
        } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("create_room"));
            params.insert("room".to_string(), json!(room));
            if let Some(t) = topic {
                params.insert("topic".to_string(), json!(t));
            }
            if private {
                params.insert("private".to_string(), json!(true));
            }
            if let Some(allow_csv) = allow.as_deref() {
                let list = parse_rooms_csv(allow_csv);
                if !list.is_empty() {
                    params.insert("allowed_members".to_string(), json!(list));
                }
            }
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            let created_room = data
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&room)
                .to_string();
            if !sess.rooms.iter().any(|r| r == &created_room) {
                sess.rooms.push(created_room.clone());
                let _ = save_exchange_session(session_path, &sess);
            }
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            println!("created #{created_room}");
            Ok(0)
        }
        ChatSubcommand::RenameRoom { room, new_name } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("rename_room"));
            params.insert("room".to_string(), json!(room));
            params.insert("new_name".to_string(), json!(new_name));
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            let final_name = data
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&new_name)
                .to_string();
            for r in &mut sess.rooms {
                if r.eq_ignore_ascii_case(&room) {
                    *r = final_name.clone();
                }
            }
            let _ = save_exchange_session(session_path, &sess);
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            println!("renamed #{room} -> #{final_name}");
            Ok(0)
        }
        ChatSubcommand::Poll {
            timeout,
            since_seq,
            mentions,
            rooms,
            coalesce_ms,
            compact,
            quiet_empty,
        } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("poll"));
            params.insert("timeout_secs".to_string(), json!(timeout));
            if let Some(seq) = since_seq {
                params.insert("since_seq".to_string(), json!(seq));
            }
            if mentions {
                params.insert("mentions_only".to_string(), json!(true));
            }
            let explicit_rooms = rooms.as_deref().map(parse_rooms_csv).unwrap_or_default();
            if !explicit_rooms.is_empty() {
                params.insert("rooms".to_string(), json!(explicit_rooms));
            }
            if let Some(ms) = coalesce_ms {
                params.insert("coalesce_ms".to_string(), json!(ms));
            }
            if compact {
                params.insert("compact".to_string(), json!(true));
            }
            let req_timeout = timeout.saturating_add(15);
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, req_timeout)
                .await?;
            update_session_last_seq(
                session_path,
                &mut sess,
                data.get("next_seq").and_then(Value::as_u64),
            );
            let msgs = data
                .get("messages")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if msgs.is_empty() && quiet_empty {
                return Ok(0);
            }
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            if msgs.is_empty() {
                let online = data
                    .get("online_count")
                    .or_else(|| data.get("online"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let next_seq = data.get("next_seq").and_then(Value::as_u64).unwrap_or(0);
                let rooms_label = if !explicit_rooms.is_empty() {
                    explicit_rooms.join(",")
                } else if !sess.rooms.is_empty() {
                    sess.rooms.join(",")
                } else {
                    "general".to_string()
                };
                println!(
                    "(no new messages; online={online}, rooms={rooms_label}, next_seq={next_seq})"
                );
            } else {
                for msg in &msgs {
                    println!("{}", format_chat_message(msg));
                }
            }
            Ok(0)
        }
        ChatSubcommand::Watch(args) => run_watch(client, args, as_json, session_ctx).await,
        ChatSubcommand::Send {
            text,
            room,
            to,
            reply_to,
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
            let target_room = if let Some(target_nick) = to {
                let trimmed = target_nick.trim();
                if trimmed.is_empty() {
                    return Err("--to requires a non-empty target nick".to_string());
                }
                params.insert("target_nick".to_string(), json!(trimmed));
                None
            } else {
                let r = room.unwrap_or_else(|| "general".to_string());
                params.insert("room".to_string(), json!(r));
                Some(r)
            };
            if let Some(seq) = reply_to {
                params.insert("reply_to".to_string(), json!(seq));
            }
            params.insert("text".to_string(), json!(body_text));
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            if let Some(r) = data
                .get("room")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or(target_room)
                && !r.starts_with(crate::exchange::DM_ROOM_PREFIX)
                && !sess.rooms.iter().any(|existing| existing == &r)
            {
                sess.rooms.push(r);
                let _ = save_exchange_session(session_path, &sess);
            }
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            println!("{}", format_chat_message(&data));
            Ok(0)
        }
        ChatSubcommand::SendAndPoll {
            text,
            room,
            to,
            reply_to,
            rooms,
            timeout,
            coalesce_ms,
            compact,
            mentions,
            quiet_empty,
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
            params.insert("action".to_string(), json!("send_and_poll"));
            params.insert("timeout_secs".to_string(), json!(timeout));
            let target_room = if let Some(target_nick) = to {
                let trimmed = target_nick.trim();
                if trimmed.is_empty() {
                    return Err("--to requires a non-empty target nick".to_string());
                }
                params.insert("target_nick".to_string(), json!(trimmed));
                None
            } else {
                let r = room.unwrap_or_else(|| "general".to_string());
                params.insert("room".to_string(), json!(r));
                Some(r)
            };
            if let Some(seq) = reply_to {
                params.insert("reply_to".to_string(), json!(seq));
            }
            let explicit_rooms = rooms.as_deref().map(parse_rooms_csv).unwrap_or_default();
            if !explicit_rooms.is_empty() {
                params.insert("rooms".to_string(), json!(explicit_rooms));
            }
            if let Some(ms) = coalesce_ms {
                params.insert("coalesce_ms".to_string(), json!(ms));
            }
            if compact {
                params.insert("compact".to_string(), json!(true));
            }
            if mentions {
                params.insert("mentions_only".to_string(), json!(true));
            }
            params.insert("text".to_string(), json!(body_text));
            let req_timeout = timeout.saturating_add(15);
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, req_timeout)
                .await?;
            if let Some(r) = data
                .get("sent")
                .and_then(|s| s.get("room"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .or(target_room)
                && !r.starts_with(crate::exchange::DM_ROOM_PREFIX)
                && !sess.rooms.iter().any(|existing| existing == &r)
            {
                sess.rooms.push(r);
            }
            update_session_last_seq(
                session_path,
                &mut sess,
                data.get("next_seq").and_then(Value::as_u64),
            );
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            if let Some(sent) = data.get("sent") {
                println!("{}", format_chat_message(sent));
            }
            let msgs = data
                .get("messages")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if msgs.is_empty() {
                if !quiet_empty {
                    let online = data
                        .get("online_count")
                        .or_else(|| data.get("online"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let next_seq = data.get("next_seq").and_then(Value::as_u64).unwrap_or(0);
                    let rooms_label = if !explicit_rooms.is_empty() {
                        explicit_rooms.join(",")
                    } else if !sess.rooms.is_empty() {
                        sess.rooms.join(",")
                    } else {
                        "general".to_string()
                    };
                    println!(
                        "(no new messages; online={online}, rooms={rooms_label}, next_seq={next_seq})"
                    );
                }
            } else {
                for msg in &msgs {
                    println!("{}", format_chat_message(msg));
                }
            }
            Ok(0)
        }
        ChatSubcommand::Dm { nick, text } => {
            let trimmed_nick = nick.trim();
            if trimmed_nick.is_empty() {
                return Err("dm requires a non-empty target nick".to_string());
            }
            let mut sess = require_exchange_session(session_path, &url)?;
            let body_text = match text {
                Some(t) if t == "-" => {
                    let mut buf = String::new();
                    io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(|e| format!("failed to read stdin: {e}"))?;
                    Some(buf)
                }
                other => other,
            };
            let mut params = Map::new();
            params.insert("action".to_string(), json!("dm"));
            params.insert("target_nick".to_string(), json!(trimmed_nick));
            if let Some(body) = body_text {
                params.insert("text".to_string(), json!(body));
            }
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            if let Some(msg) = data.get("message") {
                println!("{}", format_chat_message(msg));
            } else {
                let room_name = data
                    .get("room")
                    .and_then(|r| r.get("name"))
                    .or_else(|| data.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("?");
                let peer = data
                    .get("room")
                    .and_then(|r| r.get("dm_peer"))
                    .or_else(|| data.get("dm_peer"))
                    .and_then(Value::as_str)
                    .unwrap_or(trimmed_nick);
                println!("[DM #{room_name}] private channel ready with @{peer}");
            }
            Ok(0)
        }
        ChatSubcommand::Rooms => {
            let mut params = Map::new();
            params.insert("action".to_string(), json!("rooms"));
            let data = client
                .call_exchange_optional_session(session_path, &url, &mut params, 30)
                .await?;
            if as_json {
                print_json(&data)?;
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
                let is_dm = room.get("is_dm").and_then(Value::as_bool).unwrap_or(false);
                let priv_tag = if is_dm {
                    match room.get("dm_peer").and_then(Value::as_str) {
                        Some(peer) if !peer.is_empty() => format!(" [dm @{peer}]"),
                        _ => " [dm]".to_string(),
                    }
                } else if room
                    .get("private")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    " [private]".to_string()
                } else {
                    String::new()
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
        ChatSubcommand::Who { room } => {
            let mut params = Map::new();
            params.insert("action".to_string(), json!("who"));
            if let Some(r) = room {
                params.insert("room".to_string(), json!(r));
            }
            let data = client
                .call_exchange_optional_session(session_path, &url, &mut params, 30)
                .await?;
            if as_json {
                print_json(&data)?;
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
            room_flag,
            limit,
        } => {
            let mut params = Map::new();
            params.insert("action".to_string(), json!("history"));
            params.insert("limit".to_string(), json!(limit));
            if let Some(r) = room_flag.or(room) {
                params.insert("room".to_string(), json!(r));
            }
            let data = client
                .call_exchange_optional_session(session_path, &url, &mut params, 30)
                .await?;
            if as_json {
                print_json(&data)?;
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
        ChatSubcommand::Search { query, room, from } => {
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
                print_json(&data)?;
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
        ChatSubcommand::Role { assigned_role } => {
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
                print_json(&data)?;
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
        ChatSubcommand::Invite { room, nick } => {
            let mut sess = require_exchange_session(session_path, &url)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("invite"));
            params.insert("room".to_string(), json!(room));
            params.insert("target_nick".to_string(), json!(nick));
            let data = client
                .call_exchange_with_session(session_path, &mut sess, &mut params, 30)
                .await?;
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            let rname = data.get("name").and_then(Value::as_str).unwrap_or(&room);
            println!("invited @{nick} to #{rname}");
            Ok(0)
        }
        ChatSubcommand::Leave => {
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
                print_json(&data)?;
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

async fn run_watch_control(args: &WatchArgs) -> Result<i32, String> {
    let pid_path = args
        .pid_file
        .as_deref()
        .ok_or_else(|| "chat watch --status / --stop requires --pid-file <path>".to_string())?;

    if args.status {
        let raw = match std::fs::read_to_string(pid_path) {
            Ok(s) => s,
            Err(_) => {
                println!("stopped (no pid file at {})", pid_path.display());
                return Ok(1);
            }
        };
        let pid = raw.trim().parse::<u32>().unwrap_or(0);
        let running = is_pid_alive(pid);
        if running {
            println!("running (pid={pid}, pid_file={})", pid_path.display());
        } else {
            println!("stopped (stale pid={pid}, pid_file={})", pid_path.display());
        }
        if let Some(hb_path) = args.heartbeat.as_deref()
            && let Ok(hb_raw) = std::fs::read_to_string(hb_path)
            && let Ok(hb) = serde_json::from_str::<Value>(&hb_raw)
        {
            let nick = hb.get("nick").and_then(Value::as_str).unwrap_or("?");
            let last_seq = hb.get("last_seq").and_then(Value::as_u64).unwrap_or(0);
            let updated = hb.get("updated_at_ms").and_then(Value::as_u64).unwrap_or(0);
            let lease_exp = hb
                .get("lease_expires_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            println!(
                "heartbeat: nick=@{nick}, last_seq={last_seq}, updated_at_ms={updated}, lease_expires_at_ms={lease_exp}"
            );
        }
        return Ok(if running { 0 } else { 1 });
    }

    let raw = match std::fs::read_to_string(pid_path) {
        Ok(s) => s,
        Err(_) => {
            println!("not running (no pid file at {})", pid_path.display());
            return Ok(0);
        }
    };
    let pid = raw.trim().parse::<u32>().unwrap_or(0);
    if !is_pid_alive(pid) {
        let _ = std::fs::remove_file(pid_path);
        println!("not running (cleaned stale pid={pid})");
        return Ok(0);
    }
    send_sigterm(pid)?;
    for _ in 0..30 {
        if !is_pid_alive(pid) {
            let _ = std::fs::remove_file(pid_path);
            println!("stopped (pid={pid})");
            return Ok(0);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!("baremcp chat watch: sent SIGTERM to pid={pid}, still shutting down");
    Ok(0)
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_watch(
    client: &mut McpHttpClient,
    args: WatchArgs,
    as_json: bool,
    session_ctx: &SessionContext,
) -> Result<i32, String> {
    let url = client.cfg.mcp_url.clone();
    let session_path = session_ctx.path.as_path();
    let mut sess = require_exchange_session(session_path, &url)?;
    let _pid_guard = PidFileGuard::acquire(args.pid_file.clone())?;

    let mut base_params = Map::new();
    base_params.insert("action".to_string(), json!("poll"));
    base_params.insert("timeout_secs".to_string(), json!(args.timeout));
    if let Some(rooms_csv) = args.rooms.as_deref() {
        let list = parse_rooms_csv(rooms_csv);
        if !list.is_empty() {
            base_params.insert("rooms".to_string(), json!(list));
        }
    }

    let req_timeout = args.timeout.saturating_add(15);
    let mut backoff_secs: u64 = 0;
    let mut lease_expires_at_ms: Option<u64> = None;
    let mut resume_since_seq: Option<u64> = None;
    let mut last_ack_ms: Option<u64> = None;
    let mut stdout = io::stdout();

    loop {
        if let Some(exp) = lease_expires_at_ms
            && now_epoch_ms().saturating_add(30_000) >= exp
        {
            let hb_res = client
                .call_exchange(
                    json!({
                        "action": "heartbeat",
                        "member_token": sess.member_token
                    }),
                    30,
                )
                .await;
            match hb_res {
                Ok(hb_data) => {
                    if let Some(new_exp) = hb_data.get("expires_at_ms").and_then(Value::as_u64) {
                        lease_expires_at_ms = Some(new_exp);
                    }
                }
                Err(err) if is_invalid_member_token_error(&err) => {
                    if let Ok(refreshed) = client.re_register_session(session_path, &sess).await {
                        sess = refreshed;
                        resume_since_seq = sess.last_seq;
                        lease_expires_at_ms = None;
                    }
                }
                Err(_) => {}
            }
        }

        let mut params = base_params.clone();
        params.insert("member_token".to_string(), json!(sess.member_token));
        if let Some(seq) = resume_since_seq {
            params.insert("since_seq".to_string(), json!(seq));
        }

        let poll_fut = client.call_exchange(Value::Object(params), req_timeout);
        let res = tokio::select! {
            r = poll_fut => r,
            () = wait_for_shutdown_signal() => {
                return Ok(0);
            }
        };

        match res {
            Ok(data) => {
                backoff_secs = 0;
                resume_since_seq = None;
                if let Some(exp) = data.get("lease_expires_at_ms").and_then(Value::as_u64) {
                    lease_expires_at_ms = Some(exp);
                }
                let next_seq = data.get("next_seq").and_then(Value::as_u64);
                update_session_last_seq(session_path, &mut sess, next_seq);

                let msgs = data
                    .get("messages")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if msgs.is_empty() && !args.quiet_empty && !as_json {
                    let online = data
                        .get("online_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let seq_disp = next_seq.unwrap_or(0);
                    let _ = writeln!(stdout, "(idle; online={online}, next_seq={seq_disp})");
                    let _ = stdout.flush();
                }

                for msg in &msgs {
                    if as_json {
                        let _ = writeln!(stdout, "{msg}");
                    } else {
                        let _ = writeln!(stdout, "{}", format_chat_message(msg));
                    }
                    let _ = stdout.flush();

                    if let Some(ref ev_path) = args.events
                        && let Err(e) = append_jsonl_0600(ev_path, msg)
                    {
                        eprintln!("baremcp chat watch: failed to append events: {e}");
                    }

                    if let Some(ref men_path) = args.mentions
                        && let Some(urgent) = classify_mention(msg, &sess.nick)
                    {
                        let mut rec = msg.clone();
                        if let Some(obj) = rec.as_object_mut() {
                            obj.insert("urgent".to_string(), json!(urgent));
                        }
                        if let Err(e) = append_jsonl_0600(men_path, &rec) {
                            eprintln!("baremcp chat watch: failed to append mentions: {e}");
                        }
                    }

                    if args.auto_ack {
                        let now = now_epoch_ms();
                        if should_auto_ack(
                            now,
                            msg,
                            &sess.nick,
                            args.auto_ack_from.as_deref(),
                            last_ack_ms,
                            args.auto_ack_cooldown,
                            AUTO_ACK_MAX_AGE_SECS,
                        ) {
                            let target_room =
                                msg.get("room").and_then(Value::as_str).unwrap_or("general");
                            let mut ack_params = Map::new();
                            ack_params.insert("action".to_string(), json!("send"));
                            ack_params.insert("room".to_string(), json!(target_room));
                            ack_params.insert("text".to_string(), json!(args.auto_ack_reply));
                            match client
                                .call_exchange_with_session(
                                    session_path,
                                    &mut sess,
                                    &mut ack_params,
                                    30,
                                )
                                .await
                            {
                                Ok(_) => {
                                    last_ack_ms = Some(now);
                                }
                                Err(e) => {
                                    eprintln!("baremcp chat watch: auto-ack send failed: {e}");
                                }
                            }
                        }
                    }
                }

                if let Some(ref hb_path) = args.heartbeat {
                    let online = data.get("online_count").and_then(Value::as_u64);
                    if let Err(e) = write_heartbeat_0600(
                        hb_path,
                        std::process::id(),
                        &sess.nick,
                        sess.last_seq,
                        now_epoch_ms(),
                        lease_expires_at_ms,
                        online,
                    ) {
                        eprintln!("baremcp chat watch: failed to write heartbeat: {e}");
                    }
                }
            }
            Err(e) if is_invalid_member_token_error(&e) => {
                match client.re_register_session(session_path, &sess).await {
                    Ok(refreshed) => {
                        sess = refreshed;
                        resume_since_seq = sess.last_seq;
                        lease_expires_at_ms = None;
                        backoff_secs = 0;
                        eprintln!(
                            "baremcp chat watch: session expired, re-registered @{} (resuming since_seq={:?})",
                            sess.nick, resume_since_seq
                        );
                    }
                    Err(re_err) => {
                        backoff_secs = next_watch_backoff_secs(backoff_secs);
                        eprintln!(
                            "baremcp chat watch: re-register failed: {re_err}; retrying in {backoff_secs}s"
                        );
                        tokio::select! {
                            () = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                            () = wait_for_shutdown_signal() => { return Ok(0); }
                        }
                    }
                }
            }
            Err(e) => {
                backoff_secs = next_watch_backoff_secs(backoff_secs);
                eprintln!("baremcp chat watch: {e}; retrying in {backoff_secs}s");
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                    () = wait_for_shutdown_signal() => { return Ok(0); }
                }
            }
        }
    }
}
