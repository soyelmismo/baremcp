use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_ROOM: &str = "general";
pub const DM_ROOM_PREFIX: &str = "dm_";
pub const DEFAULT_TTL_SECS: u64 = 180;
pub const MIN_TTL_SECS: u64 = 1;
pub const MAX_TTL_SECS: u64 = 3600;
pub const DEFAULT_POLL_TIMEOUT_SECS: u64 = 45;
pub const MAX_POLL_TIMEOUT_SECS: u64 = 300;
pub const MAX_POLL_TIMEOUT_ENV_CAP_SECS: u64 = 600;
pub const MAX_COALESCE_MS: u64 = 5_000;
pub const DEFAULT_HISTORY_LIMIT: usize = 50;
pub const MAX_HISTORY_LIMIT: usize = 200;
pub const DEFAULT_RECENT_LIMIT: usize = 8;
pub const MAX_RECENT_LIMIT: usize = 50;
pub const DEFAULT_SEARCH_LIMIT: usize = 20;
pub const MAX_SEARCH_LIMIT: usize = 100;
pub const DEFAULT_RETENTION_DAYS: u64 = 14;
pub const MIN_RETENTION_DAYS: u64 = 1;
pub const MAX_RETENTION_DAYS: u64 = 365;
pub const MS_PER_DAY: u64 = 86_400_000;
pub const MAX_ROOM_HISTORY_IN_MEM: usize = 500;
pub const MAX_MESSAGE_LEN: usize = 16_384;
pub const MAX_TOPIC_LEN: usize = 256;
pub const MAX_ASSIGNED_ROLE_LEN: usize = 256;
pub const MAX_TAGS: usize = 8;
pub const MAX_TAG_LEN: usize = 24;
pub const MAX_ROOMS: usize = 128;
pub const MAX_DM_ROOMS: usize = 256;
pub const MAX_MENTIONS: usize = 64;
pub const MAX_MEMBERS: usize = 512;
pub const MAX_HUMAN_DEVICE_TOKENS: usize = 5;
pub const MAX_PROFILES: usize = 512;
pub const MAX_ALLOWED_MEMBERS: usize = 256;
pub const MAX_CONCURRENT_POLLERS: usize = 256;
pub const MAX_SEARCH_QUERY_LEN: usize = 256;
pub const MAX_KICK_REASON_LEN: usize = 256;
pub const DEFAULT_KICK_REASON: &str = "te pidieron que salgas, puedes terminar tu turno";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[default]
    Agent,
    Human,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub seq: u64,
    pub room: String,
    pub from: String,
    pub role: Role,
    pub text: String,
    pub mentions: Vec<String>,
    pub ts_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_dm: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberActivity {
    Working,
    Listening,
    #[default]
    Idle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberInfo {
    pub nick: String,
    pub role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_role: Option<String>,
    pub tags: Vec<String>,
    pub rooms: Vec<String>,
    pub last_seen_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub activity: MemberActivity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tool: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomInfo {
    pub name: String,
    pub topic: String,
    pub private: bool,
    pub allowed_members: Vec<String>,
    pub members: Vec<String>,
    pub message_count: usize,
    pub last_seq: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_dm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_participants: Option<[String; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_peer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedRoomMeta {
    pub name: String,
    #[serde(default)]
    pub topic: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub allowed_members: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_dm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_participants: Option<[String; 2]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NickProfile {
    pub nick: String,
    pub assigned_role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedSession {
    pub nick: String,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_role: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub token_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_token_hashes: Vec<String>,
    pub rooms: BTreeSet<String>,
    pub last_seen_ms: u64,
    pub ttl_secs: u64,
    pub last_poll_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_key_id: Option<String>,
}

#[derive(Debug, Clone)]
pub enum HubEvent {
    Message(Message),
    RoomChanged,
    PresenceChanged,
    ActivityChanged {
        role: Role,
    },
    Notice {
        target_nicks: Vec<String>,
    },
    MemberKicked {
        nick: String,
        session_uid: u64,
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub enum ExchangeError {
    InvalidParams(String),
    Unauthorized(String),
    Conflict(String),
    Forbidden(String),
    NotFound(String),
    TooManyRequests(String),
    Internal(String),
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(m)
            | Self::Unauthorized(m)
            | Self::Conflict(m)
            | Self::Forbidden(m)
            | Self::NotFound(m)
            | Self::TooManyRequests(m)
            | Self::Internal(m) => f.write_str(m),
        }
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn is_valid_ident_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
}

pub fn is_dm_room_name(room: &str) -> bool {
    room.starts_with(DM_ROOM_PREFIX)
}

pub fn dm_room_name(nick_a: &str, nick_b: &str) -> Result<String, ExchangeError> {
    let a = normalize_nick(nick_a)?;
    let b = normalize_nick(nick_b)?;
    if a == b {
        return Err(ExchangeError::InvalidParams(
            "DM participants must be two distinct nicks".to_string(),
        ));
    }
    let (min, max) = if a < b { (a, b) } else { (b, a) };
    let mut hasher = Sha256::new();
    hasher.update(min.as_bytes());
    hasher.update(b"\0");
    hasher.update(max.as_bytes());
    let digest = hasher.finalize();

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(DM_ROOM_PREFIX.len() + 16);
    out.push_str(DM_ROOM_PREFIX);
    for &byte in digest.iter().take(8) {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

pub fn normalize_nick(raw: &str) -> Result<String, ExchangeError> {
    let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    let lower = trimmed.to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 32 {
        return Err(ExchangeError::InvalidParams(
            "nick must be 1..=32 characters ([a-z0-9._-])".to_string(),
        ));
    }
    if !lower.bytes().all(is_valid_ident_char) || lower == "." || lower == ".." {
        return Err(ExchangeError::InvalidParams(format!(
            "invalid nick '{raw}': allowed characters are [a-z0-9._-]"
        )));
    }
    if matches!(lower.as_str(), "all" | "system") {
        return Err(ExchangeError::InvalidParams(format!(
            "nick '{lower}' is reserved"
        )));
    }
    Ok(lower)
}

pub fn normalize_room(raw: &str) -> Result<String, ExchangeError> {
    let trimmed = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    let lower = trimmed.to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 32 {
        return Err(ExchangeError::InvalidParams(
            "room name must be 1..=32 characters ([a-z0-9._-])".to_string(),
        ));
    }
    if !lower.bytes().all(is_valid_ident_char) || lower == "." || lower == ".." {
        return Err(ExchangeError::InvalidParams(format!(
            "invalid room name '{raw}': allowed characters are [a-z0-9._-]"
        )));
    }
    Ok(lower)
}

pub fn normalize_assigned_role(raw: &str) -> Result<Option<String>, ExchangeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_ASSIGNED_ROLE_LEN {
        return Err(ExchangeError::InvalidParams(format!(
            "assigned_role exceeds {MAX_ASSIGNED_ROLE_LEN} bytes"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ExchangeError::InvalidParams(
            "assigned_role cannot contain control characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn normalize_topic(raw: &str) -> Result<String, ExchangeError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_TOPIC_LEN {
        return Err(ExchangeError::InvalidParams(format!(
            "topic exceeds {MAX_TOPIC_LEN} bytes"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ExchangeError::InvalidParams(
            "topic cannot contain control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn normalize_tags(raw_tags: Vec<String>) -> Result<Vec<String>, ExchangeError> {
    if raw_tags.len() > MAX_TAGS {
        return Err(ExchangeError::InvalidParams(format!(
            "at most {MAX_TAGS} tags are allowed"
        )));
    }
    let mut out = Vec::with_capacity(raw_tags.len());
    for raw in raw_tags {
        let tag = raw.trim().to_ascii_lowercase();
        if tag.is_empty() {
            continue;
        }
        if tag.len() > MAX_TAG_LEN || !tag.bytes().all(is_valid_ident_char) {
            return Err(ExchangeError::InvalidParams(format!(
                "invalid tag '{raw}': 1..={MAX_TAG_LEN} chars of [a-z0-9._-]"
            )));
        }
        if !out.contains(&tag) {
            out.push(tag);
        }
    }
    Ok(out)
}

pub fn normalize_ttl(ttl_secs: Option<u64>) -> Result<u64, ExchangeError> {
    let val = ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
    if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&val) {
        return Err(ExchangeError::InvalidParams(format!(
            "ttl_secs must be between {MIN_TTL_SECS} and {MAX_TTL_SECS}"
        )));
    }
    Ok(val)
}

pub fn extract_mentions(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0;

    while i < len && out.len() < MAX_MENTIONS {
        if bytes[i] == b'@' {
            let valid_boundary = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || matches!(bytes[i - 1], b'_' | b'.' | b'-'));
            if valid_boundary {
                let start = i + 1;
                let mut end = start;
                while end < len
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'.' | b'_' | b'-'))
                {
                    end += 1;
                }
                let candidate = text[start..end].trim_end_matches('.');
                if !candidate.is_empty() && candidate.len() <= 32 {
                    let lower = candidate.to_ascii_lowercase();
                    if !out.contains(&lower) {
                        out.push(lower);
                        if out.len() >= MAX_MENTIONS {
                            break;
                        }
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }

    out
}
