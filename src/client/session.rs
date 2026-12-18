use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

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
pub(super) struct ExchangeSession {
    pub(super) url: String,
    pub(super) nick: String,
    pub(super) member_token: String,
    #[serde(default)]
    pub(super) rooms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) assigned_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) last_seq: Option<u64>,
}

pub(super) fn ensure_parent_dir(path: &Path) -> Result<(), String> {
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

pub(super) fn write_bytes_0600(path: &Path, content: &[u8], append: bool) -> Result<(), String> {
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

pub(super) fn update_session_last_seq(
    session_path: &Path,
    sess: &mut ExchangeSession,
    next_seq: Option<u64>,
) {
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

pub(super) fn write_file_0600(path: &Path, content: &[u8]) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let tmp_path = path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    write_bytes_0600(&tmp_path, content, false)?;
    std::fs::rename(&tmp_path, path)
        .map_err(|e| format!("failed to persist {}: {e}", path.display()))?;
    Ok(())
}

pub(super) fn read_exchange_session(path: &Path, url: &str) -> Option<ExchangeSession> {
    let raw = std::fs::read_to_string(path).ok()?;
    let sess: ExchangeSession = serde_json::from_str(&raw).ok()?;
    if sess.url == url && !sess.member_token.trim().is_empty() {
        Some(sess)
    } else {
        None
    }
}

pub(super) fn save_exchange_session(path: &Path, sess: &ExchangeSession) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(sess)
        .map_err(|e| format!("failed to serialize exchange session: {e}"))?;
    write_file_0600(path, &data)
}

pub(super) fn clear_exchange_session(path: &Path) {
    let _ = std::fs::remove_file(path);
}

pub(super) fn parse_registered_session(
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

pub(super) fn require_exchange_session(path: &Path, url: &str) -> Result<ExchangeSession, String> {
    read_exchange_session(path, url).ok_or_else(|| {
        format!(
            "not joined to exchange (session {}); run: baremcp chat join <nick>",
            path.display()
        )
    })
}

pub(super) fn sync_session_rooms_from_array(
    session_path: &Path,
    sess: &mut ExchangeSession,
    data: &Value,
) -> bool {
    let Some(arr) = data.get("rooms").and_then(Value::as_array) else {
        return false;
    };
    sess.rooms = arr
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let _ = save_exchange_session(session_path, sess);
    true
}

pub(super) fn record_session_room(
    session_path: &Path,
    sess: &mut ExchangeSession,
    room: &str,
    save_now: bool,
) {
    if !room.starts_with(crate::exchange::DM_ROOM_PREFIX)
        && !sess.rooms.iter().any(|existing| existing == room)
    {
        sess.rooms.push(room.to_string());
        if save_now {
            let _ = save_exchange_session(session_path, sess);
        }
    }
}
