use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

pub const MAX_SESSIONS: usize = 4096;
pub const SESSION_TTL: Duration = Duration::from_secs(3600);
const SESSION_TTL_MS: u64 = SESSION_TTL.as_secs() * 1000;
const PERSIST_THROTTLE_MS: u64 = 60_000;
const SESSION_HASH_PREFIX: &[u8] = b"baremcp-mcp-session-v1:";

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedSessions {
    #[serde(default)]
    sessions: HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    client_keys: HashMap<String, String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn hash_session_id(sid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SESSION_HASH_PREFIX);
    hasher.update(sid.as_bytes());
    let digest = hasher.finalize();

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in digest.iter() {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[derive(Debug, Clone)]
struct SessionEntry {
    last_seen_ms: u64,
    client_key: Option<String>,
    /// In-memory only (never persisted to disk) so LRU/TTL eviction can unbind from ExchangeHub.
    raw_sid: Option<String>,
}

fn load_sessions_from_path(path: &Path) -> HashMap<String, SessionEntry> {
    let Ok(content) = fs::read_to_string(path) else {
        return HashMap::new();
    };
    let Ok(parsed) = serde_json::from_str::<PersistedSessions>(&content) else {
        return HashMap::new();
    };
    let mut client_keys = parsed.client_keys;
    let now = now_ms();
    let mut valid: Vec<(String, u64)> = parsed
        .sessions
        .into_iter()
        .filter(|(k, ts)| !k.is_empty() && now.saturating_sub(*ts) < SESSION_TTL_MS)
        .collect();
    if valid.len() > MAX_SESSIONS {
        valid.sort_by_key(|b| std::cmp::Reverse(b.1));
        valid.truncate(MAX_SESSIONS);
    }
    valid
        .into_iter()
        .map(|(k, ts)| {
            let ck = client_keys
                .remove(&k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            (
                k,
                SessionEntry {
                    last_seen_ms: ts,
                    client_key: ck,
                    raw_sid: None,
                },
            )
        })
        .collect()
}

fn write_sessions_atomic(path: &Path, snapshot: &PersistedSessions) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create sessions dir '{}': {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let payload = serde_json::to_vec_pretty(snapshot)
        .map_err(|e| format!("failed to serialize mcp sessions: {e}"))?;

    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("mcp_sessions.json"),
        Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp sessions file: {e}"))?;

    if let Err(e) = file.write_all(&payload).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write temp sessions file: {e}"));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to commit sessions file '{}': {e}", path.display())
    })
}

pub struct SessionStore {
    sessions: RwLock<HashMap<String, SessionEntry>>,
    store_path: Option<PathBuf>,
    persist_lock: Mutex<()>,
    last_persist_ms: AtomicU64,
    max_sessions: usize,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self::with_max_sessions(MAX_SESSIONS)
    }

    pub fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            store_path: None,
            persist_lock: Mutex::new(()),
            last_persist_ms: AtomicU64::new(0),
            max_sessions,
        }
    }

    pub fn default_sessions_path() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg.trim())
                .join("baremcp")
                .join("mcp_sessions.json");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home.trim())
                .join(".config")
                .join("baremcp")
                .join("mcp_sessions.json");
        }
        PathBuf::from(".baremcp-mcp-sessions.json")
    }

    pub fn with_path(path: PathBuf) -> Self {
        let loaded = load_sessions_from_path(&path);
        Self {
            sessions: RwLock::new(loaded),
            store_path: Some(path),
            persist_lock: Mutex::new(()),
            last_persist_ms: AtomicU64::new(0),
            max_sessions: MAX_SESSIONS,
        }
    }

    async fn persist_latest(&self) {
        let Some(path) = self.store_path.clone() else {
            return;
        };
        let _persist_guard = self.persist_lock.lock().await;
        let snapshot = {
            let now = now_ms();
            let guard = self.sessions.read().await;
            let mut sessions = HashMap::new();
            let mut client_keys = HashMap::new();
            for (k, entry) in guard.iter() {
                if now.saturating_sub(entry.last_seen_ms) < SESSION_TTL_MS {
                    sessions.insert(k.clone(), entry.last_seen_ms);
                    if let Some(ref ck) = entry.client_key {
                        client_keys.insert(k.clone(), ck.clone());
                    }
                }
            }
            PersistedSessions {
                sessions,
                client_keys,
            }
        };
        let _ = tokio::task::spawn_blocking(move || write_sessions_atomic(&path, &snapshot)).await;
        self.last_persist_ms.store(now_ms(), Ordering::Relaxed);
    }

    pub async fn insert_new(&self) -> Option<String> {
        self.insert_new_with_client(None).await
    }

    pub async fn insert_new_with_client(&self, client_key: Option<String>) -> Option<String> {
        self.insert_new_with_client_and_evicted(client_key)
            .await
            .map(|(sid, _)| sid)
    }

    pub async fn insert_new_with_client_and_evicted(
        &self,
        client_key: Option<String>,
    ) -> Option<(String, Vec<String>)> {
        let sid = Uuid::new_v4().to_string();
        let hash = hash_session_id(&sid);
        let now = now_ms();
        let mut evicted_sids = Vec::new();
        {
            let mut sessions = self.sessions.write().await;
            sessions.retain(|_, entry| {
                let alive = now.saturating_sub(entry.last_seen_ms) < SESSION_TTL_MS;
                if !alive && let Some(raw) = entry.raw_sid.take() {
                    evicted_sids.push(raw);
                }
                alive
            });
            if self.max_sessions == 0 {
                return None;
            }
            while sessions.len() >= self.max_sessions {
                let oldest_key = sessions
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_seen_ms)
                    .map(|(k, _)| k.clone());
                match oldest_key {
                    Some(k) => {
                        if let Some(removed) = sessions.remove(&k)
                            && let Some(raw) = removed.raw_sid
                        {
                            evicted_sids.push(raw);
                        }
                    }
                    None => break,
                }
            }
            sessions.insert(
                hash,
                SessionEntry {
                    last_seen_ms: now,
                    client_key,
                    raw_sid: Some(sid.clone()),
                },
            );
        }
        self.persist_latest().await;
        Some((sid, evicted_sids))
    }

    pub async fn validate_and_touch(&self, sid: &str) -> bool {
        self.validate_and_touch_with_client(sid).await.is_some()
    }

    pub async fn validate_and_touch_with_client(&self, sid: &str) -> Option<Option<String>> {
        let hash = hash_session_id(sid);
        let now = now_ms();
        let mut client_key: Option<Option<String>> = None;
        let mut expired = false;
        {
            let mut sessions = self.sessions.write().await;
            if let Some(entry) = sessions.get_mut(&hash) {
                if now.saturating_sub(entry.last_seen_ms) < SESSION_TTL_MS {
                    entry.last_seen_ms = now;
                    if entry.raw_sid.is_none() {
                        entry.raw_sid = Some(sid.to_string());
                    }
                    client_key = Some(entry.client_key.clone());
                } else {
                    sessions.remove(&hash);
                    expired = true;
                }
            }
        }
        if expired {
            self.persist_latest().await;
            return None;
        }
        if let Some(ck) = client_key {
            let last = self.last_persist_ms.load(Ordering::Relaxed);
            if now.saturating_sub(last) >= PERSIST_THROTTLE_MS {
                self.persist_latest().await;
            }
            return Some(ck);
        }
        None
    }

    pub async fn remove(&self, sid: &str) {
        let hash = hash_session_id(sid);
        let removed = self.sessions.write().await.remove(&hash).is_some();
        if removed {
            self.persist_latest().await;
        }
    }

    pub async fn active_count(&self) -> usize {
        let now = now_ms();
        self.sessions
            .read()
            .await
            .values()
            .filter(|entry| now.saturating_sub(entry.last_seen_ms) < SESSION_TTL_MS)
            .count()
    }
}

pub(crate) fn extract_origin(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    ))
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

pub(crate) fn is_loopback_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    let Some(authority) = lower.strip_prefix("http://") else {
        return false;
    };
    if authority.contains(['/', '?', '#', '@']) {
        return false;
    }
    if authority == "localhost" || authority == "127.0.0.1" || authority == "[::1]" {
        return true;
    }
    if let Some(port) = authority.strip_prefix("localhost:") {
        return is_valid_port(port);
    }
    if let Some(port) = authority.strip_prefix("127.0.0.1:") {
        return is_valid_port(port);
    }
    if let Some(port) = authority.strip_prefix("[::1]:") {
        return is_valid_port(port);
    }
    false
}

pub(crate) fn extract_authority(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (_, rest) = trimmed.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(authority.to_ascii_lowercase())
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains(['/', '?', '#', '@', ' ']) {
        return false;
    }
    if lower == "localhost" || lower == "127.0.0.1" || lower == "[::1]" {
        return true;
    }
    if let Some(port) = lower.strip_prefix("localhost:") {
        return is_valid_port(port);
    }
    if let Some(port) = lower.strip_prefix("127.0.0.1:") {
        return is_valid_port(port);
    }
    if let Some(port) = lower.strip_prefix("[::1]:") {
        return is_valid_port(port);
    }
    false
}

pub fn is_allowed_host(headers: &HeaderMap, public_url: Option<&str>, auth_active: bool) -> bool {
    // If auth mode is active and check_auth already succeeded, the request carries a valid token.
    if auth_active {
        return true;
    }
    let Some(raw_host) = headers.get(header::HOST) else {
        return false;
    };
    let Ok(host) = raw_host.to_str() else {
        return false;
    };
    let trimmed = host.trim();
    if is_loopback_host(trimmed) {
        return true;
    }
    if let Some(public_url) = public_url
        && let Some(expected_authority) = extract_authority(public_url)
        && trimmed.eq_ignore_ascii_case(&expected_authority)
    {
        return true;
    }
    false
}

pub(crate) fn is_allowed_cors_origin(origin: &str, public_url: Option<&str>) -> bool {
    let trimmed = origin.trim();
    if is_loopback_origin(trimmed) {
        return true;
    }
    if let Some(public_url) = public_url
        && let Some(expected_origin) = extract_origin(public_url)
        && trimmed.eq_ignore_ascii_case(&expected_origin)
    {
        return true;
    }
    false
}

pub fn is_allowed_origin(headers: &HeaderMap, public_url: Option<&str>, auth_active: bool) -> bool {
    // If auth mode is active and check_auth already succeeded, the request carries a valid token.
    if auth_active {
        return true;
    }
    let Some(raw_origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = raw_origin.to_str() else {
        return false;
    };
    is_allowed_cors_origin(origin, public_url)
}
