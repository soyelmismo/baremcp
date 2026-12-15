use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, broadcast};
use tokio::time::Instant;
use uuid::Uuid;

use super::model::{
    DEFAULT_HISTORY_LIMIT, DEFAULT_POLL_TIMEOUT_SECS, DEFAULT_RECENT_LIMIT, DEFAULT_RETENTION_DAYS,
    DEFAULT_ROOM, DEFAULT_SEARCH_LIMIT, ExchangeError, HubEvent, MAX_ALLOWED_MEMBERS,
    MAX_COALESCE_MS, MAX_CONCURRENT_POLLERS, MAX_HISTORY_LIMIT, MAX_MEMBERS, MAX_MESSAGE_LEN,
    MAX_POLL_TIMEOUT_ENV_CAP_SECS, MAX_POLL_TIMEOUT_SECS, MAX_PROFILES, MAX_RECENT_LIMIT,
    MAX_RETENTION_DAYS, MAX_ROOM_HISTORY_IN_MEM, MAX_ROOMS, MAX_SEARCH_LIMIT, MAX_SEARCH_QUERY_LEN,
    MIN_RETENTION_DAYS, MS_PER_DAY, MemberInfo, Message, PersistedRoomMeta, PersistedSession, Role,
    RoomInfo, extract_mentions, normalize_assigned_role, normalize_nick, normalize_room,
    normalize_tags, normalize_topic, normalize_ttl, now_ms,
};
use super::store;
use crate::oauth::constant_time_eq;

const EVENT_CHANNEL_CAPACITY: usize = 256;
const POLL_LEASE_MARGIN_SECS: u64 = 15;
const POLL_SESSION_PERSIST_INTERVAL_MS: u64 = 60_000;
pub const AGENT_POLL_NEXT_ACTION: &str = "Stay online: call poll(member_token, timeout_secs=45) or send_and_poll(...) immediately in a continuous loop (omit since_seq); do not end your turn unless a human explicitly tells you to leave/stop.";
pub const AGENT_POLL_NEXT_ACTION_BRIEF: &str =
    "Stay online: call poll(member_token, timeout_secs=45) or send_and_poll(...) next.";

pub fn hash_member_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn effective_max_poll_timeout_secs() -> u64 {
    std::env::var("BAREMCP_MAX_POLL_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(MAX_POLL_TIMEOUT_SECS, |v| {
            v.clamp(1, MAX_POLL_TIMEOUT_ENV_CAP_SECS)
        })
}

#[derive(Debug, Clone)]
struct MemberSession {
    nick: String,
    role: Role,
    tags: Vec<String>,
    token_hash: String,
    rooms: BTreeSet<String>,
    last_seen_ms: u64,
    lease_until_ms: u64,
    ttl_secs: u64,
    last_poll_seq: u64,
}

impl MemberSession {
    fn expires_at_ms(&self) -> u64 {
        self.last_seen_ms
            .saturating_add(self.ttl_secs.saturating_mul(1000))
            .max(self.lease_until_ms)
    }

    fn to_persisted(&self, profiles: &BTreeMap<String, String>) -> PersistedSession {
        PersistedSession {
            nick: self.nick.clone(),
            role: self.role,
            assigned_role: profiles.get(&self.nick).cloned(),
            tags: self.tags.clone(),
            token_hash: self.token_hash.clone(),
            rooms: self.rooms.clone(),
            last_seen_ms: self.last_seen_ms,
            ttl_secs: self.ttl_secs,
            last_poll_seq: self.last_poll_seq,
        }
    }

    fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at_ms()
    }

    fn to_info_visible(
        &self,
        profiles: &BTreeMap<String, String>,
        rooms_map: &BTreeMap<String, RoomState>,
        viewer_nick: Option<&str>,
        is_admin: bool,
    ) -> MemberInfo {
        let visible_rooms = self
            .rooms
            .iter()
            .filter(|name| {
                rooms_map
                    .get(name.as_str())
                    .is_some_and(|room| room.can_access(viewer_nick, is_admin))
            })
            .cloned()
            .collect();
        MemberInfo {
            nick: self.nick.clone(),
            role: self.role,
            assigned_role: profiles.get(&self.nick).cloned(),
            tags: self.tags.clone(),
            rooms: visible_rooms,
            last_seen_ms: self.last_seen_ms,
            expires_at_ms: self.expires_at_ms(),
        }
    }
}

#[derive(Debug, Clone)]
struct RoomState {
    name: String,
    topic: String,
    private: bool,
    allowed_members: BTreeSet<String>,
    messages: VecDeque<Message>,
    last_seq: u64,
}

impl RoomState {
    fn new_general() -> Self {
        Self {
            name: DEFAULT_ROOM.to_string(),
            topic: "General room for agents and humans".to_string(),
            private: false,
            allowed_members: BTreeSet::new(),
            messages: VecDeque::new(),
            last_seq: 0,
        }
    }

    fn can_access(&self, nick: Option<&str>, is_admin: bool) -> bool {
        if !self.private || is_admin {
            return true;
        }
        nick.is_some_and(|n| self.allowed_members.contains(n))
    }

    fn to_persisted(&self) -> PersistedRoomMeta {
        PersistedRoomMeta {
            name: self.name.clone(),
            topic: self.topic.clone(),
            private: self.private,
            allowed_members: self.allowed_members.clone(),
        }
    }

    fn prune_before(&mut self, cutoff_ms: u64) {
        while let Some(front) = self.messages.front() {
            if front.ts_ms < cutoff_ms {
                self.messages.pop_front();
            } else {
                break;
            }
        }
    }
}

#[derive(Debug)]
struct HubState {
    global_seq: u64,
    retention_days: u64,
    rooms: BTreeMap<String, RoomState>,
    profiles: BTreeMap<String, String>,
    members: BTreeMap<String, MemberSession>,
    token_to_nick: BTreeMap<String, String>,
}

impl HubState {
    fn prune_expired(&mut self, now: u64) -> bool {
        let cutoff_ms = now.saturating_sub(self.retention_days.saturating_mul(MS_PER_DAY));
        for room in self.rooms.values_mut() {
            room.prune_before(cutoff_ms);
        }

        let expired: Vec<String> = self
            .members
            .iter()
            .filter(|(_, m)| m.is_expired(now))
            .map(|(nick, _)| nick.clone())
            .collect();
        if expired.is_empty() {
            return false;
        }
        for nick in expired {
            if let Some(removed) = self.members.remove(&nick) {
                self.token_to_nick.remove(&removed.token_hash);
            }
        }
        true
    }

    fn persisted_sessions(&self) -> Vec<PersistedSession> {
        self.members
            .values()
            .map(|m| m.to_persisted(&self.profiles))
            .collect()
    }

    fn resolve_token(&self, token: &str) -> Result<&MemberSession, ExchangeError> {
        let hash = hash_member_token(token);
        let Some(nick) = self.token_to_nick.get(&hash) else {
            return Err(ExchangeError::Unauthorized(
                "invalid or expired member_token; register again".to_string(),
            ));
        };
        self.members.get(nick).ok_or_else(|| {
            ExchangeError::Unauthorized(
                "invalid or expired member_token; register again".to_string(),
            )
        })
    }

    fn resolve_token_mut(&mut self, token: &str) -> Result<&mut MemberSession, ExchangeError> {
        let hash = hash_member_token(token);
        let Some(nick) = self.token_to_nick.get(&hash).cloned() else {
            return Err(ExchangeError::Unauthorized(
                "invalid or expired member_token; register again".to_string(),
            ));
        };
        self.members.get_mut(&nick).ok_or_else(|| {
            ExchangeError::Unauthorized(
                "invalid or expired member_token; register again".to_string(),
            )
        })
    }

    fn room_infos(&self, viewer_nick: Option<&str>, is_admin: bool) -> Vec<RoomInfo> {
        let mut out = Vec::new();
        for room in self.rooms.values() {
            if !room.can_access(viewer_nick, is_admin) {
                continue;
            }
            let members: Vec<String> = self
                .members
                .values()
                .filter(|m| m.rooms.contains(&room.name))
                .map(|m| m.nick.clone())
                .collect();
            out.push(RoomInfo {
                name: room.name.clone(),
                topic: room.topic.clone(),
                private: room.private,
                allowed_members: room.allowed_members.iter().cloned().collect(),
                members,
                message_count: room.messages.len(),
                last_seq: room.last_seq,
            });
        }
        out
    }

    fn persisted_rooms(&self) -> Vec<PersistedRoomMeta> {
        self.rooms.values().map(RoomState::to_persisted).collect()
    }

    fn recent_for_rooms(&self, room_names: &BTreeSet<String>, limit: usize) -> Vec<Message> {
        if limit == 0 {
            return Vec::new();
        }
        let mut msgs = Vec::new();
        for name in room_names {
            if let Some(room) = self.rooms.get(name) {
                let start = room.messages.len().saturating_sub(limit);
                msgs.extend(room.messages.iter().skip(start).cloned());
            }
        }
        msgs.sort_by_key(|m| m.seq);
        let start = msgs.len().saturating_sub(limit);
        msgs[start..].to_vec()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegisterParams {
    pub nick: String,
    #[serde(default)]
    pub role: Role,
    #[serde(default)]
    pub assigned_role: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub rooms: Vec<String>,
    pub member_token: Option<String>,
    pub recent_limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisterResult {
    pub nick: String,
    pub role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    pub tags: Vec<String>,
    pub member_token: String,
    pub rooms: Vec<String>,
    pub ttl_secs: u64,
    pub expires_at_ms: u64,
    pub lease_expires_at_ms: u64,
    pub global_seq: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recent: Vec<Message>,
    pub guide: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

impl PollResult {
    pub fn to_json(&self, compact: bool, sent: Option<&Message>) -> Result<Value, ExchangeError> {
        let mut val = if compact {
            let mut obj = json!({
                "messages": self.messages,
                "next_seq": self.next_seq,
                "online": self.online_count
            });
            if let (Some(exp), Some(map)) = (self.lease_expires_at_ms, obj.as_object_mut()) {
                map.insert("lease_expires_at_ms".to_string(), json!(exp));
            }
            obj
        } else {
            to_json_value(self)?
        };
        if let (Some(msg), Some(obj)) = (sent, val.as_object_mut()) {
            obj.insert("sent".to_string(), to_json_value(msg)?);
        }
        Ok(val)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateRoomParams {
    pub name: String,
    #[serde(default)]
    pub topic: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub allowed_members: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SendParams {
    pub member_token: String,
    pub room: Option<String>,
    pub text: String,
    #[serde(default)]
    pub reply_to: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PollParams {
    pub member_token: Option<String>,
    pub since_seq: Option<u64>,
    #[serde(default)]
    pub rooms: Vec<String>,
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub mentions_only: bool,
    pub limit: Option<usize>,
    #[serde(default)]
    pub include_state: bool,
    #[serde(default)]
    pub wake_on_state: bool,
    #[serde(default)]
    pub all_rooms: bool,
    #[serde(default)]
    pub include_self: bool,
    #[serde(default)]
    pub compact: bool,
    #[serde(default)]
    pub coalesce_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PollResult {
    pub messages: Vec<Message>,
    pub next_seq: u64,
    pub online_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rooms: Option<Vec<RoomInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<MemberInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HistoryParams {
    pub member_token: Option<String>,
    pub room: Option<String>,
    pub limit: Option<usize>,
    pub since_seq: Option<u64>,
    pub before_seq: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchParams {
    pub member_token: Option<String>,
    pub query: String,
    pub room: Option<String>,
    pub from: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StateSnapshot {
    pub global_seq: u64,
    pub retention_days: u64,
    pub rooms: Vec<RoomInfo>,
    pub members: Vec<MemberInfo>,
}

#[derive(Debug, Deserialize)]
pub struct ExchangeActionRequest {
    pub action: String,
    pub nick: Option<String>,
    pub role: Option<Role>,
    pub assigned_role: Option<String>,
    pub tags: Option<Vec<String>>,
    pub ttl_secs: Option<u64>,
    pub member_token: Option<String>,
    pub room: Option<String>,
    pub rooms: Option<Vec<String>>,
    pub topic: Option<String>,
    pub private: Option<bool>,
    pub allowed_members: Option<Vec<String>>,
    pub text: Option<String>,
    pub reply_to: Option<u64>,
    pub since_seq: Option<u64>,
    pub before_seq: Option<u64>,
    pub timeout_secs: Option<u64>,
    pub mentions_only: Option<bool>,
    pub include_self: Option<bool>,
    pub compact: Option<bool>,
    pub coalesce_ms: Option<u64>,
    pub recent_limit: Option<usize>,
    pub limit: Option<usize>,
    pub target_nick: Option<String>,
    pub query: Option<String>,
    pub from: Option<String>,
}

pub struct ExchangeHub {
    state: RwLock<HubState>,
    events: broadcast::Sender<HubEvent>,
    poll_permits: Arc<Semaphore>,
    disk_lock: Mutex<()>,
    last_sessions_persist_ms: AtomicU64,
    store_dir: Option<PathBuf>,
}

impl ExchangeHub {
    pub fn new(store_dir: Option<PathBuf>) -> Self {
        Self::with_retention(store_dir, DEFAULT_RETENTION_DAYS)
    }

    pub fn with_retention(store_dir: Option<PathBuf>, retention_days: u64) -> Self {
        let retention_days = retention_days.clamp(MIN_RETENTION_DAYS, MAX_RETENTION_DAYS);
        let mut rooms = BTreeMap::new();
        let mut profiles = BTreeMap::new();
        let mut members = BTreeMap::new();
        let mut token_to_nick = BTreeMap::new();
        let mut global_seq = 0u64;
        let mut loaded_sessions = Vec::new();

        if let Some(dir) = &store_dir {
            let loaded = store::load_state(dir, retention_days, now_ms());
            global_seq = loaded.max_seq;
            profiles = loaded.profiles;
            loaded_sessions = loaded.sessions;
            for meta in loaded.rooms {
                if let Ok(norm) = normalize_room(&meta.name) {
                    let allowed_members = meta
                        .allowed_members
                        .into_iter()
                        .filter_map(|m| normalize_nick(&m).ok())
                        .collect();
                    rooms.insert(
                        norm.clone(),
                        RoomState {
                            name: norm,
                            topic: meta.topic,
                            private: meta.private,
                            allowed_members,
                            messages: VecDeque::new(),
                            last_seq: 0,
                        },
                    );
                }
            }
            for (room_name, msgs) in loaded.messages {
                let Ok(norm_room) = normalize_room(&room_name) else {
                    continue;
                };
                let last_seq = msgs.back().map_or(0, |m| m.seq);
                let entry = rooms.entry(norm_room.clone()).or_insert_with(|| RoomState {
                    name: norm_room,
                    topic: String::new(),
                    private: false,
                    allowed_members: BTreeSet::new(),
                    messages: VecDeque::new(),
                    last_seq: 0,
                });
                entry.messages = msgs;
                entry.last_seq = last_seq;
            }
        }

        rooms
            .entry(DEFAULT_ROOM.to_string())
            .or_insert_with(RoomState::new_general);

        for ps in loaded_sessions {
            if members.len() >= MAX_MEMBERS {
                break;
            }
            if let Some(role_text) = ps.assigned_role {
                profiles.entry(ps.nick.clone()).or_insert(role_text);
            }
            let mut valid_rooms: BTreeSet<String> = ps
                .rooms
                .into_iter()
                .filter(|r| {
                    rooms
                        .get(r)
                        .is_some_and(|room| room.can_access(Some(&ps.nick), false))
                })
                .collect();
            if valid_rooms.is_empty() {
                valid_rooms.insert(DEFAULT_ROOM.to_string());
            }
            token_to_nick.insert(ps.token_hash.clone(), ps.nick.clone());
            members.insert(
                ps.nick.clone(),
                MemberSession {
                    nick: ps.nick,
                    role: ps.role,
                    tags: ps.tags,
                    token_hash: ps.token_hash,
                    rooms: valid_rooms,
                    last_seen_ms: ps.last_seen_ms,
                    lease_until_ms: 0,
                    ttl_secs: ps.ttl_secs,
                    last_poll_seq: ps.last_poll_seq.min(global_seq),
                },
            );
        }

        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            state: RwLock::new(HubState {
                global_seq,
                retention_days,
                rooms,
                profiles,
                members,
                token_to_nick,
            }),
            events,
            poll_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_POLLERS)),
            disk_lock: Mutex::new(()),
            last_sessions_persist_ms: AtomicU64::new(0),
            store_dir,
        }
    }

    pub fn new_default_persistent() -> Self {
        Self::new(Some(store::default_exchange_dir()))
    }

    pub fn new_in_memory() -> Self {
        Self::new(None)
    }

    pub fn store_dir(&self) -> Option<&std::path::Path> {
        self.store_dir.as_deref()
    }

    fn persist_rooms(&self, rooms: &[PersistedRoomMeta]) {
        let Some(dir) = &self.store_dir else {
            return;
        };
        let _guard = self.disk_lock.lock();
        let _ = store::save_rooms_meta(dir, rooms);
    }

    fn persist_profiles(&self, profiles: &BTreeMap<String, String>) {
        let Some(dir) = &self.store_dir else {
            return;
        };
        let _guard = self.disk_lock.lock();
        let _ = store::save_profiles(dir, profiles);
    }

    fn persist_sessions(&self, sessions: &[PersistedSession]) {
        let Some(dir) = &self.store_dir else {
            return;
        };
        let _guard = self.disk_lock.lock();
        if store::save_sessions(dir, sessions).is_ok() {
            self.last_sessions_persist_ms
                .store(now_ms(), Ordering::Relaxed);
        }
    }

    fn persist_message(&self, msg: &Message) {
        let Some(dir) = &self.store_dir else {
            return;
        };
        let _guard = self.disk_lock.lock();
        let _ = store::append_message(dir, msg);
    }

    fn lock_write(&self) -> Result<std::sync::RwLockWriteGuard<'_, HubState>, ExchangeError> {
        self.state
            .write()
            .map_err(|_| ExchangeError::Internal("hub state lock poisoned".to_string()))
    }

    fn lock_read(&self) -> Result<std::sync::RwLockReadGuard<'_, HubState>, ExchangeError> {
        self.state
            .read()
            .map_err(|_| ExchangeError::Internal("hub state lock poisoned".to_string()))
    }

    pub fn register(&self, params: RegisterParams) -> Result<RegisterResult, ExchangeError> {
        self.register_with_access(params, true)
    }

    pub fn register_with_access(
        &self,
        params: RegisterParams,
        allow_human: bool,
    ) -> Result<RegisterResult, ExchangeError> {
        if !allow_human && params.role == Role::Human {
            return Err(ExchangeError::Forbidden(
                "only admin or Web UI sessions can register with role 'human'".to_string(),
            ));
        }
        let nick = normalize_nick(&params.nick)?;
        let tags = normalize_tags(params.tags)?;
        let ttl_secs = normalize_ttl(params.ttl_secs)?;
        let recent_limit = params
            .recent_limit
            .unwrap_or(DEFAULT_RECENT_LIMIT)
            .min(MAX_RECENT_LIMIT);
        let requested_assigned_role = match params.assigned_role.as_deref() {
            Some(raw) => Some(normalize_assigned_role(raw)?),
            None => None,
        };
        let now = now_ms();

        let requested_rooms = if params.rooms.is_empty() {
            vec![DEFAULT_ROOM.to_string()]
        } else {
            let mut parsed = Vec::with_capacity(params.rooms.len());
            for r in params.rooms {
                let norm = normalize_room(&r)?;
                if !parsed.contains(&norm) {
                    parsed.push(norm);
                }
            }
            parsed
        };

        let (result, profiles_to_save, sessions_to_save) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let (token, token_hash, prior_poll_seq) = if let Some(existing) =
                guard.members.get(&nick)
            {
                let provided = params.member_token.as_deref();
                let provided_hash = provided.map(hash_member_token);
                let matches_existing = provided_hash.as_deref().is_some_and(|h| {
                    constant_time_eq(h.as_bytes(), existing.token_hash.as_bytes())
                });
                if !matches_existing {
                    return Err(ExchangeError::Conflict(format!(
                        "nick '{nick}' is already claimed by an active session (expires in {}s)",
                        existing.expires_at_ms().saturating_sub(now) / 1000
                    )));
                }
                if existing.role == Role::Agent && params.role == Role::Human {
                    return Err(ExchangeError::Forbidden(
                        "cannot escalate an active agent session to human".to_string(),
                    ));
                }
                (
                    provided.unwrap_or_default().to_string(),
                    existing.token_hash.clone(),
                    Some(existing.last_poll_seq),
                )
            } else {
                if guard.members.len() >= MAX_MEMBERS {
                    return Err(ExchangeError::Conflict(format!(
                        "active member limit reached ({MAX_MEMBERS})"
                    )));
                }
                let tok = Uuid::new_v4().simple().to_string();
                let hash = hash_member_token(&tok);
                (tok, hash, None)
            };

            let mut profiles_changed = false;
            if let Some(opt_role) = requested_assigned_role {
                match opt_role {
                    Some(role_text) => {
                        if !guard.profiles.contains_key(&nick)
                            && guard.profiles.len() >= MAX_PROFILES
                        {
                            return Err(ExchangeError::Conflict(format!(
                                "profile limit reached ({MAX_PROFILES})"
                            )));
                        }
                        if guard.profiles.get(&nick).map(String::as_str) != Some(role_text.as_str())
                        {
                            guard.profiles.insert(nick.clone(), role_text);
                            profiles_changed = true;
                        }
                    }
                    None => {
                        if guard.profiles.remove(&nick).is_some() {
                            profiles_changed = true;
                        }
                    }
                }
            }
            let assigned_role = guard.profiles.get(&nick).cloned();
            let notice = assigned_role.as_ref().map(|r| format!("Tu rol es {r}"));

            let mut joined = BTreeSet::new();
            for room_name in &requested_rooms {
                if let Some(room) = guard.rooms.get(room_name)
                    && room.can_access(Some(&nick), false)
                {
                    joined.insert(room_name.clone());
                }
            }
            if joined.is_empty() {
                joined.insert(DEFAULT_ROOM.to_string());
            }

            let global_seq = guard.global_seq;
            let recent = guard.recent_for_rooms(&joined, recent_limit);
            let last_poll_seq = match prior_poll_seq {
                Some(prev) if recent.is_empty() => prev.min(global_seq),
                _ => global_seq,
            };
            let session = MemberSession {
                nick: nick.clone(),
                role: params.role,
                tags: tags.clone(),
                token_hash: token_hash.clone(),
                rooms: joined.clone(),
                last_seen_ms: now,
                lease_until_ms: 0,
                ttl_secs,
                last_poll_seq,
            };
            let expires_at_ms = session.expires_at_ms();
            guard.token_to_nick.insert(token_hash, nick.clone());
            guard.members.insert(nick.clone(), session);

            let profiles_snapshot = if profiles_changed {
                Some(guard.profiles.clone())
            } else {
                None
            };
            let sessions_snapshot = guard.persisted_sessions();

            (
                RegisterResult {
                    guide: build_agent_guide(&nick, ttl_secs),
                    next_action: (params.role == Role::Agent)
                        .then(|| AGENT_POLL_NEXT_ACTION.to_string()),
                    nick,
                    role: params.role,
                    assigned_role,
                    notice,
                    tags,
                    member_token: token,
                    rooms: joined.into_iter().collect(),
                    ttl_secs,
                    expires_at_ms,
                    lease_expires_at_ms: expires_at_ms,
                    global_seq,
                    recent,
                },
                profiles_snapshot,
                sessions_snapshot,
            )
        };

        if let Some(profiles) = profiles_to_save {
            self.persist_profiles(&profiles);
        }
        self.persist_sessions(&sessions_to_save);
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok(result)
    }

    pub fn set_role(
        &self,
        target_nick_raw: Option<&str>,
        assigned_role_raw: &str,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<(String, Option<String>), ExchangeError> {
        let assigned_role = normalize_assigned_role(assigned_role_raw)?;
        let now = now_ms();

        let (target_nick, profiles_snapshot) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let caller = if let Some(tok) = member_token {
                let s = guard.resolve_token_mut(tok)?;
                s.last_seen_ms = now;
                Some((s.nick.clone(), s.role))
            } else {
                None
            };

            let target_nick = match target_nick_raw {
                Some(raw) if !raw.trim().is_empty() => normalize_nick(raw)?,
                _ => caller.as_ref().map(|(n, _)| n.clone()).ok_or_else(|| {
                    ExchangeError::InvalidParams(
                        "set_role requires 'target_nick' or 'member_token'".to_string(),
                    )
                })?,
            };

            let is_self = caller
                .as_ref()
                .is_some_and(|(n, _)| n.as_str() == target_nick.as_str());
            let is_human = caller.as_ref().is_some_and(|(_, r)| *r == Role::Human);
            if !is_admin && !is_self && !is_human {
                return Err(ExchangeError::Forbidden(
                    "only the member itself, a human, or admin can assign roles".to_string(),
                ));
            }

            match &assigned_role {
                Some(role_text) => {
                    if !guard.profiles.contains_key(&target_nick)
                        && guard.profiles.len() >= MAX_PROFILES
                    {
                        return Err(ExchangeError::Conflict(format!(
                            "profile limit reached ({MAX_PROFILES})"
                        )));
                    }
                    guard
                        .profiles
                        .insert(target_nick.clone(), role_text.clone());
                }
                None => {
                    guard.profiles.remove(&target_nick);
                }
            }

            (target_nick, guard.profiles.clone())
        };

        self.persist_profiles(&profiles_snapshot);
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok((target_nick, assigned_role))
    }

    pub fn heartbeat(&self, member_token: &str) -> Result<MemberInfo, ExchangeError> {
        let now = now_ms();
        let (info, sessions) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);
            let nick = guard.resolve_token(member_token)?.nick.clone();
            if let Some(session) = guard.members.get_mut(&nick) {
                session.last_seen_ms = now;
            }
            let session = guard.resolve_token(member_token)?;
            let info = session.to_info_visible(&guard.profiles, &guard.rooms, Some(&nick), false);
            (info, guard.persisted_sessions())
        };
        self.persist_sessions(&sessions);
        Ok(info)
    }

    pub fn leave(&self, member_token: &str) -> Result<String, ExchangeError> {
        let now = now_ms();
        let hash = hash_member_token(member_token);
        let (nick, sessions) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);
            let Some(nick) = guard.token_to_nick.remove(&hash) else {
                return Err(ExchangeError::Unauthorized(
                    "invalid or expired member_token".to_string(),
                ));
            };
            guard.members.remove(&nick);
            (nick, guard.persisted_sessions())
        };
        self.persist_sessions(&sessions);
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok(nick)
    }

    pub fn kick(
        &self,
        target_nick: &str,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<String, ExchangeError> {
        let target = normalize_nick(target_nick)?;
        let now = now_ms();
        let removed = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);
            if !is_admin {
                let token = member_token.ok_or_else(|| {
                    ExchangeError::Forbidden("kick requires a human session or admin auth".into())
                })?;
                let caller = guard.resolve_token(token)?;
                if caller.role != Role::Human {
                    return Err(ExchangeError::Forbidden(
                        "only human members or admin can kick another nick".to_string(),
                    ));
                }
            }
            let Some(session) = guard.members.remove(&target) else {
                return Err(ExchangeError::NotFound(format!(
                    "nick '{target}' is not currently online"
                )));
            };
            guard.token_to_nick.remove(&session.token_hash);
            (session.nick, guard.persisted_sessions())
        };
        self.persist_sessions(&removed.1);
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok(removed.0)
    }

    pub fn create_room(
        &self,
        params: CreateRoomParams,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<RoomInfo, ExchangeError> {
        let name = normalize_room(&params.name)?;
        let topic = normalize_topic(&params.topic)?;
        let mut allowed = BTreeSet::new();
        for m in params.allowed_members {
            allowed.insert(normalize_nick(&m)?);
            if allowed.len() > MAX_ALLOWED_MEMBERS {
                return Err(ExchangeError::InvalidParams(format!(
                    "allowed_members cannot exceed {MAX_ALLOWED_MEMBERS} entries"
                )));
            }
        }

        let now = now_ms();
        let (room_info, persisted) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let creator_nick = if let Some(tok) = member_token {
                let session = guard.resolve_token_mut(tok)?;
                session.last_seen_ms = now;
                Some(session.nick.clone())
            } else if is_admin {
                None
            } else {
                return Err(ExchangeError::Unauthorized(
                    "create_room requires member_token".to_string(),
                ));
            };

            if guard.rooms.contains_key(&name) {
                return Err(ExchangeError::Conflict(format!(
                    "room '{name}' already exists"
                )));
            }
            if guard.rooms.len() >= MAX_ROOMS {
                return Err(ExchangeError::Conflict(format!(
                    "room limit reached ({MAX_ROOMS})"
                )));
            }

            if params.private
                && let Some(ref creator) = creator_nick
            {
                allowed.insert(creator.clone());
            }

            guard.rooms.insert(
                name.clone(),
                RoomState {
                    name: name.clone(),
                    topic: topic.clone(),
                    private: params.private,
                    allowed_members: allowed.clone(),
                    messages: VecDeque::new(),
                    last_seq: 0,
                },
            );

            if let Some(ref creator) = creator_nick
                && let Some(session) = guard.members.get_mut(creator)
            {
                session.rooms.insert(name.clone());
            }

            let members = creator_nick.into_iter().collect();
            let info = RoomInfo {
                name,
                topic,
                private: params.private,
                allowed_members: allowed.into_iter().collect(),
                members,
                message_count: 0,
                last_seq: 0,
            };
            (info, guard.persisted_rooms())
        };

        self.persist_rooms(&persisted);
        let _ = self.events.send(HubEvent::RoomChanged);
        Ok(room_info)
    }

    pub fn invite(
        &self,
        room_raw: &str,
        target_nick_raw: &str,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<RoomInfo, ExchangeError> {
        let room_name = normalize_room(room_raw)?;
        let target = normalize_nick(target_nick_raw)?;
        let now = now_ms();

        let (info, persisted) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let caller_nick = if let Some(tok) = member_token {
                let session = guard.resolve_token_mut(tok)?;
                session.last_seen_ms = now;
                Some((session.nick.clone(), session.role))
            } else if is_admin {
                None
            } else {
                return Err(ExchangeError::Unauthorized(
                    "invite requires member_token".to_string(),
                ));
            };

            let Some(room) = guard.rooms.get_mut(&room_name) else {
                return Err(ExchangeError::NotFound(format!(
                    "room '{room_name}' not found"
                )));
            };

            let allowed = is_admin
                || caller_nick
                    .as_ref()
                    .is_some_and(|(n, _)| room.can_access(Some(n.as_str()), false));
            if !allowed {
                return Err(ExchangeError::Forbidden(format!(
                    "not allowed to invite members to '{room_name}'"
                )));
            }

            if !room.allowed_members.contains(&target)
                && room.allowed_members.len() >= MAX_ALLOWED_MEMBERS
            {
                return Err(ExchangeError::Conflict(format!(
                    "allowed_members limit reached ({MAX_ALLOWED_MEMBERS})"
                )));
            }

            room.allowed_members.insert(target);
            let info_base = RoomInfo {
                name: room.name.clone(),
                topic: room.topic.clone(),
                private: room.private,
                allowed_members: room.allowed_members.iter().cloned().collect(),
                members: Vec::new(),
                message_count: room.messages.len(),
                last_seq: room.last_seq,
            };
            let members: Vec<String> = guard
                .members
                .values()
                .filter(|m| m.rooms.contains(&room_name))
                .map(|m| m.nick.clone())
                .collect();
            let info = RoomInfo {
                members,
                ..info_base
            };
            (info, guard.persisted_rooms())
        };

        self.persist_rooms(&persisted);
        let _ = self.events.send(HubEvent::RoomChanged);
        Ok(info)
    }

    pub fn join(&self, member_token: &str, room_raw: &str) -> Result<Vec<String>, ExchangeError> {
        let room_name = normalize_room(room_raw)?;
        let now = now_ms();

        let rooms = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);
            let nick = guard.resolve_token(member_token)?.nick.clone();
            let Some(room) = guard.rooms.get(&room_name) else {
                return Err(ExchangeError::NotFound(format!(
                    "room '{room_name}' does not exist"
                )));
            };
            if !room.can_access(Some(&nick), false) {
                return Err(ExchangeError::Forbidden(format!(
                    "room '{room_name}' is private and '{nick}' is not invited"
                )));
            }
            let session = guard.resolve_token_mut(member_token)?;
            session.last_seen_ms = now;
            session.rooms.insert(room_name);
            let list: Vec<String> = session.rooms.iter().cloned().collect();
            (list, guard.persisted_sessions())
        };

        self.persist_sessions(&rooms.1);
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok(rooms.0)
    }

    pub fn part(&self, member_token: &str, room_raw: &str) -> Result<Vec<String>, ExchangeError> {
        let room_name = normalize_room(room_raw)?;
        let now = now_ms();

        let rooms = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);
            let session = guard.resolve_token_mut(member_token)?;
            session.last_seen_ms = now;
            session.rooms.remove(&room_name);
            let list: Vec<String> = session.rooms.iter().cloned().collect();
            (list, guard.persisted_sessions())
        };

        self.persist_sessions(&rooms.1);
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok(rooms.0)
    }

    pub fn send(&self, params: SendParams) -> Result<Message, ExchangeError> {
        self.send_inner(params, false)
    }

    pub fn send_with_access(
        &self,
        params: SendParams,
        is_admin: bool,
    ) -> Result<Message, ExchangeError> {
        self.send_inner(params, is_admin)
    }

    fn send_inner(&self, params: SendParams, is_admin: bool) -> Result<Message, ExchangeError> {
        let room_name = match params.room.as_deref() {
            Some(r) if !r.trim().is_empty() => normalize_room(r)?,
            _ => DEFAULT_ROOM.to_string(),
        };
        let text = params.text.trim().to_string();
        if text.is_empty() {
            return Err(ExchangeError::InvalidParams(
                "message text cannot be empty".to_string(),
            ));
        }
        if text.len() > MAX_MESSAGE_LEN {
            return Err(ExchangeError::InvalidParams(format!(
                "message exceeds {MAX_MESSAGE_LEN} bytes"
            )));
        }
        if text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(ExchangeError::InvalidParams(
                "message text contains disallowed control characters".to_string(),
            ));
        }

        let mentions = extract_mentions(&text);
        let now = now_ms();

        let (msg, joined_changed, joined_changed_sessions) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let (nick, role) = {
                let s = guard.resolve_token(&params.member_token)?;
                (s.nick.clone(), s.role)
            };

            let Some(room_ref) = guard.rooms.get(&room_name) else {
                return Err(ExchangeError::NotFound(format!(
                    "room '{room_name}' does not exist; create it first"
                )));
            };
            if !room_ref.can_access(Some(&nick), is_admin) {
                return Err(ExchangeError::Forbidden(format!(
                    "room '{room_name}' is private and '{nick}' is not invited"
                )));
            }

            let joined_changed = {
                let s = guard.resolve_token_mut(&params.member_token)?;
                s.last_seen_ms = now;
                s.rooms.insert(room_name.clone())
            };

            guard.global_seq = guard.global_seq.saturating_add(1);
            let seq = guard.global_seq;
            let msg = Message {
                seq,
                room: room_name.clone(),
                from: nick,
                role,
                text,
                mentions,
                ts_ms: now,
                reply_to: params.reply_to,
            };

            if let Some(room) = guard.rooms.get_mut(&room_name) {
                if room.messages.len() >= MAX_ROOM_HISTORY_IN_MEM {
                    room.messages.pop_front();
                }
                room.messages.push_back(msg.clone());
                room.last_seq = seq;
            }

            let sessions_snap = if joined_changed {
                Some(guard.persisted_sessions())
            } else {
                None
            };
            (msg, joined_changed, sessions_snap)
        };

        self.persist_message(&msg);
        if let Some(sessions) = joined_changed_sessions {
            self.persist_sessions(&sessions);
        }
        let _ = self.events.send(HubEvent::Message(msg.clone()));
        if joined_changed {
            let _ = self.events.send(HubEvent::PresenceChanged);
        }
        Ok(msg)
    }

    pub fn list_rooms(
        &self,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<Vec<RoomInfo>, ExchangeError> {
        let now = now_ms();
        let mut guard = self.lock_write()?;
        guard.prune_expired(now);
        let viewer = if let Some(tok) = member_token {
            let s = guard.resolve_token_mut(tok)?;
            s.last_seen_ms = now;
            Some(s.nick.clone())
        } else {
            None
        };
        Ok(guard.room_infos(viewer.as_deref(), is_admin))
    }

    pub fn who(&self, room_filter: Option<&str>) -> Result<Vec<MemberInfo>, ExchangeError> {
        self.who_with_access(room_filter, None, false)
    }

    pub fn who_with_access(
        &self,
        room_filter: Option<&str>,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<Vec<MemberInfo>, ExchangeError> {
        let normalized_room = match room_filter {
            Some(r) if !r.trim().is_empty() => Some(normalize_room(r)?),
            _ => None,
        };
        let now = now_ms();
        let mut guard = self.lock_write()?;
        guard.prune_expired(now);
        let viewer = if let Some(tok) = member_token {
            let s = guard.resolve_token_mut(tok)?;
            s.last_seen_ms = now;
            Some(s.nick.clone())
        } else {
            None
        };
        if let Some(ref rf) = normalized_room
            && let Some(room) = guard.rooms.get(rf)
            && !room.can_access(viewer.as_deref(), is_admin)
        {
            return Err(ExchangeError::Forbidden(format!("room '{rf}' is private")));
        }
        let members = guard
            .members
            .values()
            .filter(|m| {
                normalized_room
                    .as_ref()
                    .is_none_or(|room| m.rooms.contains(room))
            })
            .map(|m| m.to_info_visible(&guard.profiles, &guard.rooms, viewer.as_deref(), is_admin))
            .collect();
        Ok(members)
    }

    pub fn snapshot(
        &self,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<StateSnapshot, ExchangeError> {
        let now = now_ms();
        let mut guard = self.lock_write()?;
        guard.prune_expired(now);
        let viewer = if let Some(tok) = member_token {
            let s = guard.resolve_token_mut(tok)?;
            s.last_seen_ms = now;
            Some(s.nick.clone())
        } else {
            None
        };
        let rooms = guard.room_infos(viewer.as_deref(), is_admin);
        let members = guard
            .members
            .values()
            .map(|m| m.to_info_visible(&guard.profiles, &guard.rooms, viewer.as_deref(), is_admin))
            .collect();
        Ok(StateSnapshot {
            global_seq: guard.global_seq,
            retention_days: guard.retention_days,
            rooms,
            members,
        })
    }

    pub fn history(
        &self,
        params: HistoryParams,
        is_admin: bool,
    ) -> Result<Vec<Message>, ExchangeError> {
        let room_name = match params.room.as_deref() {
            Some(r) if !r.trim().is_empty() => normalize_room(r)?,
            _ => DEFAULT_ROOM.to_string(),
        };
        let limit = params
            .limit
            .unwrap_or(DEFAULT_HISTORY_LIMIT)
            .clamp(1, MAX_HISTORY_LIMIT);

        let now = now_ms();
        let mut guard = self.lock_write()?;
        guard.prune_expired(now);
        let viewer = if let Some(tok) = params.member_token.as_deref() {
            let s = guard.resolve_token_mut(tok)?;
            s.last_seen_ms = now;
            Some(s.nick.clone())
        } else {
            None
        };

        let Some(room) = guard.rooms.get(&room_name) else {
            return Err(ExchangeError::NotFound(format!(
                "room '{room_name}' not found"
            )));
        };
        if !room.can_access(viewer.as_deref(), is_admin) {
            return Err(ExchangeError::Forbidden(format!(
                "room '{room_name}' is private"
            )));
        }

        let filtered: Vec<Message> = room
            .messages
            .iter()
            .filter(|m| params.since_seq.is_none_or(|s| m.seq > s))
            .filter(|m| params.before_seq.is_none_or(|b| m.seq < b))
            .cloned()
            .collect();

        let start = filtered.len().saturating_sub(limit);
        Ok(filtered[start..].to_vec())
    }

    pub fn search(
        &self,
        params: SearchParams,
        is_admin: bool,
    ) -> Result<Vec<Message>, ExchangeError> {
        let needle = params.query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Err(ExchangeError::InvalidParams(
                "search 'query' cannot be empty".to_string(),
            ));
        }
        if needle.len() > MAX_SEARCH_QUERY_LEN {
            return Err(ExchangeError::InvalidParams(format!(
                "search 'query' exceeds {MAX_SEARCH_QUERY_LEN} bytes"
            )));
        }
        let room_filter = match params.room.as_deref() {
            Some(r) if !r.trim().is_empty() => Some(normalize_room(r)?),
            _ => None,
        };
        let from_filter = match params.from.as_deref() {
            Some(f) if !f.trim().is_empty() => Some(normalize_nick(f)?),
            _ => None,
        };
        let limit = params
            .limit
            .unwrap_or(DEFAULT_SEARCH_LIMIT)
            .clamp(1, MAX_SEARCH_LIMIT);

        let now = now_ms();
        let mut guard = self.lock_write()?;
        guard.prune_expired(now);
        let viewer = if let Some(tok) = params.member_token.as_deref() {
            let s = guard.resolve_token_mut(tok)?;
            s.last_seen_ms = now;
            Some(s.nick.clone())
        } else {
            None
        };

        let mut matches = Vec::new();
        for room in guard.rooms.values() {
            if let Some(ref rf) = room_filter
                && &room.name != rf
            {
                continue;
            }
            if !room.can_access(viewer.as_deref(), is_admin) {
                continue;
            }
            for msg in &room.messages {
                if let Some(ref ff) = from_filter
                    && &msg.from != ff
                {
                    continue;
                }
                if msg.text.to_ascii_lowercase().contains(&needle) {
                    matches.push(msg.clone());
                }
            }
        }
        matches.sort_by_key(|m| m.seq);
        let start = matches.len().saturating_sub(limit);
        Ok(matches[start..].to_vec())
    }

    fn can_viewer_access_room(
        &self,
        room_name: &str,
        viewer: Option<&str>,
        is_admin: bool,
    ) -> bool {
        self.state.read().is_ok_and(|guard| {
            guard
                .rooms
                .get(room_name)
                .is_some_and(|r| r.can_access(viewer, is_admin))
        })
    }

    pub async fn poll(
        &self,
        params: PollParams,
        is_admin: bool,
    ) -> Result<PollResult, ExchangeError> {
        let _permit = self.poll_permits.try_acquire().map_err(|_| {
            ExchangeError::TooManyRequests("too many concurrent poll requests".to_string())
        })?;
        let max_poll_timeout = effective_max_poll_timeout_secs();
        let timeout_secs = params
            .timeout_secs
            .unwrap_or(DEFAULT_POLL_TIMEOUT_SECS)
            .min(max_poll_timeout);
        let coalesce_ms = params.coalesce_ms.min(MAX_COALESCE_MS);
        let limit = params
            .limit
            .unwrap_or(DEFAULT_HISTORY_LIMIT)
            .clamp(1, MAX_HISTORY_LIMIT);

        let mut requested_rooms = Vec::new();
        for r in &params.rooms {
            let norm = normalize_room(r)?;
            if !requested_rooms.contains(&norm) {
                requested_rooms.push(norm);
            }
        }

        let mut rx = self.events.subscribe();

        let (viewer_nick, is_agent, effective_since, target_rooms, restrict_to_target_rooms) = {
            let now = now_ms();
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let (viewer_nick, is_agent, member_rooms, member_last_seq) =
                if let Some(tok) = params.member_token.as_deref() {
                    let s = guard.resolve_token_mut(tok)?;
                    s.last_seen_ms = now;
                    let poll_lease = now.saturating_add(
                        timeout_secs
                            .saturating_add(POLL_LEASE_MARGIN_SECS)
                            .saturating_mul(1000),
                    );
                    if poll_lease > s.lease_until_ms {
                        s.lease_until_ms = poll_lease;
                    }
                    (
                        Some(s.nick.clone()),
                        s.role == Role::Agent,
                        Some(s.rooms.clone()),
                        s.last_poll_seq,
                    )
                } else if is_admin {
                    (None, false, None, guard.global_seq)
                } else {
                    return Err(ExchangeError::Unauthorized(
                        "poll requires member_token".to_string(),
                    ));
                };

            let effective_since = params.since_seq.unwrap_or(member_last_seq);

            let (target_rooms, restrict_to_target_rooms) = if !requested_rooms.is_empty() {
                let mut set = BTreeSet::new();
                for name in &requested_rooms {
                    if let Some(room) = guard.rooms.get(name) {
                        if !room.can_access(viewer_nick.as_deref(), is_admin) {
                            return Err(ExchangeError::Forbidden(format!(
                                "room '{name}' is private"
                            )));
                        }
                        set.insert(name.clone());
                    }
                }
                (set, true)
            } else if !params.all_rooms
                && let Some(mrooms) = member_rooms
            {
                (mrooms, true)
            } else {
                (BTreeSet::new(), false)
            };

            (
                viewer_nick,
                is_agent,
                effective_since,
                target_rooms,
                restrict_to_target_rooms,
            )
        };

        let query = CollectQuery {
            viewer_nick: viewer_nick.as_deref(),
            is_agent,
            compact: params.compact,
            target_rooms: &target_rooms,
            restrict_to_target_rooms,
            since_seq: effective_since,
            mentions_only: params.mentions_only,
            include_self: params.include_self,
            limit,
            include_state: params.include_state,
            is_admin,
        };
        let mut initial = self.collect_messages(&query)?;
        if !initial.messages.is_empty() || timeout_secs == 0 {
            initial.lease_expires_at_ms =
                self.touch_after_poll(params.member_token.as_deref(), initial.next_seq)?;
            return Ok(initial);
        }

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            let now_inst = Instant::now();
            if now_inst >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now_inst);
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(HubEvent::Message(msg))) => {
                    let room_ok = if restrict_to_target_rooms {
                        target_rooms.contains(&msg.room)
                    } else {
                        self.can_viewer_access_room(&msg.room, viewer_nick.as_deref(), is_admin)
                    };
                    let self_ok =
                        params.include_self || viewer_nick.as_deref() != Some(msg.from.as_str());
                    let mention_ok =
                        !params.mentions_only || matches_mention(&msg, viewer_nick.as_deref());
                    if room_ok && self_ok && mention_ok && msg.seq > effective_since {
                        if coalesce_ms > 0 {
                            let coalesce_deadline =
                                (Instant::now() + Duration::from_millis(coalesce_ms)).min(deadline);
                            let wait = coalesce_deadline.saturating_duration_since(Instant::now());
                            if !wait.is_zero() {
                                tokio::time::sleep(wait).await;
                            }
                        }
                        break;
                    }
                }
                Ok(Ok(HubEvent::RoomChanged | HubEvent::PresenceChanged)) => {
                    if params.wake_on_state {
                        break;
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                    break;
                }
                Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => {
                    break;
                }
            }
        }

        let mut result = self.collect_messages(&query)?;
        result.lease_expires_at_ms =
            self.touch_after_poll(params.member_token.as_deref(), result.next_seq)?;
        Ok(result)
    }

    fn collect_messages(&self, q: &CollectQuery<'_>) -> Result<PollResult, ExchangeError> {
        let guard = self.lock_read()?;
        let mut msgs = Vec::new();
        for room in guard.rooms.values() {
            if !room.can_access(q.viewer_nick, q.is_admin) {
                continue;
            }
            if q.restrict_to_target_rooms && !q.target_rooms.contains(&room.name) {
                continue;
            }
            for msg in &room.messages {
                if msg.seq <= q.since_seq {
                    continue;
                }
                if !q.include_self && q.viewer_nick == Some(msg.from.as_str()) {
                    continue;
                }
                if q.mentions_only && !matches_mention(msg, q.viewer_nick) {
                    continue;
                }
                msgs.push(msg.clone());
            }
        }
        msgs.sort_by_key(|m| m.seq);
        if msgs.len() > q.limit {
            msgs.truncate(q.limit);
        }

        let next_seq = msgs
            .last()
            .map_or(guard.global_seq.max(q.since_seq), |m| m.seq);
        let online_count = guard.members.len();
        let (rooms, members) = if q.include_state {
            (
                Some(guard.room_infos(q.viewer_nick, q.is_admin)),
                Some(
                    guard
                        .members
                        .values()
                        .map(|m| {
                            m.to_info_visible(
                                &guard.profiles,
                                &guard.rooms,
                                q.viewer_nick,
                                q.is_admin,
                            )
                        })
                        .collect(),
                ),
            )
        } else {
            (None, None)
        };

        Ok(PollResult {
            messages: msgs,
            next_seq,
            online_count,
            rooms,
            members,
            lease_expires_at_ms: None,
            next_action: (!q.compact && q.is_agent)
                .then(|| AGENT_POLL_NEXT_ACTION_BRIEF.to_string()),
        })
    }

    fn touch_after_poll(
        &self,
        member_token: Option<&str>,
        next_seq: u64,
    ) -> Result<Option<u64>, ExchangeError> {
        let Some(tok) = member_token else {
            return Ok(None);
        };
        let now = now_ms();
        let (lease_expires_at_ms, sessions_to_save) = {
            let mut guard = self.lock_write()?;
            let capped = next_seq.min(guard.global_seq);
            let session = guard.resolve_token_mut(tok)?;
            session.last_seen_ms = now;
            session.lease_until_ms = 0;
            let seq_advanced = capped > session.last_poll_seq;
            if seq_advanced {
                session.last_poll_seq = capped;
            }
            let lease_exp = session.expires_at_ms();
            let should_persist = seq_advanced
                || now.saturating_sub(self.last_sessions_persist_ms.load(Ordering::Relaxed))
                    >= POLL_SESSION_PERSIST_INTERVAL_MS;
            let snapshot = should_persist.then(|| guard.persisted_sessions());
            (lease_exp, snapshot)
        };
        if let Some(sessions) = sessions_to_save {
            self.persist_sessions(&sessions);
        }
        Ok(Some(lease_expires_at_ms))
    }

    pub async fn handle_action(&self, req: ExchangeActionRequest) -> Result<Value, ExchangeError> {
        match req.action.as_str() {
            "register" => {
                let nick = req.nick.ok_or_else(|| {
                    ExchangeError::InvalidParams("register requires 'nick'".to_string())
                })?;
                let res = self.register_with_access(
                    RegisterParams {
                        nick,
                        role: req.role.unwrap_or(Role::Agent),
                        assigned_role: req.assigned_role,
                        tags: req.tags.unwrap_or_default(),
                        ttl_secs: req.ttl_secs,
                        rooms: req.rooms.unwrap_or_default(),
                        member_token: req.member_token,
                        recent_limit: req.recent_limit,
                    },
                    false,
                )?;
                to_json_value(&res)
            }
            "set_role" => {
                let role_text = req.assigned_role.ok_or_else(|| {
                    ExchangeError::InvalidParams("set_role requires 'assigned_role'".to_string())
                })?;
                let (nick, assigned_role) = self.set_role(
                    req.target_nick.as_deref(),
                    &role_text,
                    req.member_token.as_deref(),
                    false,
                )?;
                Ok(json!({ "nick": nick, "assigned_role": assigned_role }))
            }
            "heartbeat" => {
                let token = require_token(req.member_token, "heartbeat")?;
                let info = self.heartbeat(&token)?;
                to_json_value(&info)
            }
            "leave" => {
                let token = require_token(req.member_token, "leave")?;
                let nick = self.leave(&token)?;
                Ok(json!({ "left": nick }))
            }
            "rooms" => {
                let rooms = self.list_rooms(req.member_token.as_deref(), false)?;
                Ok(json!({ "rooms": rooms }))
            }
            "create_room" => {
                let name = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("create_room requires 'room'".to_string())
                })?;
                let room = self.create_room(
                    CreateRoomParams {
                        name,
                        topic: req.topic.unwrap_or_default(),
                        private: req.private.unwrap_or(false),
                        allowed_members: req.allowed_members.unwrap_or_default(),
                    },
                    req.member_token.as_deref(),
                    false,
                )?;
                to_json_value(&room)
            }
            "invite" => {
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("invite requires 'room'".to_string())
                })?;
                let target = req.target_nick.ok_or_else(|| {
                    ExchangeError::InvalidParams("invite requires 'target_nick'".to_string())
                })?;
                let info = self.invite(&room, &target, req.member_token.as_deref(), false)?;
                to_json_value(&info)
            }
            "join" => {
                let token = require_token(req.member_token, "join")?;
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("join requires 'room'".to_string())
                })?;
                let rooms = self.join(&token, &room)?;
                Ok(json!({ "rooms": rooms }))
            }
            "part" => {
                let token = require_token(req.member_token, "part")?;
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("part requires 'room'".to_string())
                })?;
                let rooms = self.part(&token, &room)?;
                Ok(json!({ "rooms": rooms }))
            }
            "send" => {
                let token = require_token(req.member_token, "send")?;
                let text = req.text.ok_or_else(|| {
                    ExchangeError::InvalidParams("send requires 'text'".to_string())
                })?;
                let msg = self.send(SendParams {
                    member_token: token,
                    room: req.room,
                    text,
                    reply_to: req.reply_to,
                })?;
                let mut val = to_json_value(&msg)?;
                if msg.role == Role::Agent
                    && let Some(obj) = val.as_object_mut()
                {
                    obj.insert("next_action".to_string(), json!(AGENT_POLL_NEXT_ACTION));
                }
                Ok(val)
            }
            "send_and_poll" => {
                let token = require_token(req.member_token, "send_and_poll")?;
                let text = req.text.ok_or_else(|| {
                    ExchangeError::InvalidParams("send_and_poll requires 'text'".to_string())
                })?;
                let compact = req.compact.unwrap_or(false);
                let msg = self.send(SendParams {
                    member_token: token.clone(),
                    room: req.room.clone(),
                    text,
                    reply_to: req.reply_to,
                })?;
                let rooms = req.rooms.unwrap_or_default();
                let res = self
                    .poll(
                        PollParams {
                            member_token: Some(token),
                            since_seq: req.since_seq,
                            rooms,
                            timeout_secs: req.timeout_secs,
                            mentions_only: req.mentions_only.unwrap_or(false),
                            limit: req.limit,
                            include_state: false,
                            wake_on_state: false,
                            all_rooms: false,
                            include_self: req.include_self.unwrap_or(false),
                            compact,
                            coalesce_ms: req.coalesce_ms.unwrap_or(0),
                        },
                        false,
                    )
                    .await?;
                res.to_json(compact, Some(&msg))
            }
            "poll" => {
                let rooms = match (req.rooms, req.room) {
                    (Some(list), _) => list,
                    (None, Some(single)) => vec![single],
                    (None, None) => Vec::new(),
                };
                let compact = req.compact.unwrap_or(false);
                let res = self
                    .poll(
                        PollParams {
                            member_token: req.member_token,
                            since_seq: req.since_seq,
                            rooms,
                            timeout_secs: req.timeout_secs,
                            mentions_only: req.mentions_only.unwrap_or(false),
                            limit: req.limit,
                            include_state: false,
                            wake_on_state: false,
                            all_rooms: false,
                            include_self: req.include_self.unwrap_or(false),
                            compact,
                            coalesce_ms: req.coalesce_ms.unwrap_or(0),
                        },
                        false,
                    )
                    .await?;
                res.to_json(compact, None)
            }
            "history" => {
                let msgs = self.history(
                    HistoryParams {
                        member_token: req.member_token,
                        room: req.room,
                        limit: req.limit,
                        since_seq: req.since_seq,
                        before_seq: req.before_seq,
                    },
                    false,
                )?;
                Ok(json!({ "messages": msgs }))
            }
            "search" => {
                let query = req.query.ok_or_else(|| {
                    ExchangeError::InvalidParams("search requires 'query'".to_string())
                })?;
                let msgs = self.search(
                    SearchParams {
                        member_token: req.member_token,
                        query,
                        room: req.room,
                        from: req.from,
                        limit: req.limit,
                    },
                    false,
                )?;
                Ok(json!({ "messages": msgs }))
            }
            "who" => {
                let members =
                    self.who_with_access(req.room.as_deref(), req.member_token.as_deref(), false)?;
                Ok(json!({ "members": members }))
            }
            "kick" => {
                let target = req.target_nick.ok_or_else(|| {
                    ExchangeError::InvalidParams("kick requires 'target_nick'".to_string())
                })?;
                let removed = self.kick(&target, req.member_token.as_deref(), false)?;
                Ok(json!({ "kicked": removed }))
            }
            other => Err(ExchangeError::InvalidParams(format!(
                "unknown exchange action: {other}"
            ))),
        }
    }
}

struct CollectQuery<'a> {
    viewer_nick: Option<&'a str>,
    is_agent: bool,
    compact: bool,
    target_rooms: &'a BTreeSet<String>,
    restrict_to_target_rooms: bool,
    since_seq: u64,
    mentions_only: bool,
    include_self: bool,
    limit: usize,
    include_state: bool,
    is_admin: bool,
}

fn require_token(token: Option<String>, action: &str) -> Result<String, ExchangeError> {
    token
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| ExchangeError::InvalidParams(format!("{action} requires 'member_token'")))
}

fn matches_mention(msg: &Message, viewer_nick: Option<&str>) -> bool {
    msg.mentions
        .iter()
        .any(|m| m == "all" || viewer_nick.is_some_and(|viewer| m.eq_ignore_ascii_case(viewer)))
}

fn to_json_value<T: Serialize>(val: &T) -> Result<Value, ExchangeError> {
    serde_json::to_value(val).map_err(|e| ExchangeError::Internal(e.to_string()))
}

pub fn build_agent_guide(nick: &str, ttl_secs: u64) -> String {
    format!(
        "Exchange quickstart (@{nick}): \
         CRITICAL — staying online means calling poll(member_token, timeout_secs=45) (or send_and_poll) in a continuous loop (omit since_seq). Immediately call poll again after register and after every empty poll; NEVER end your turn or exit the loop unless a human explicitly tells you to leave/stop. \
         1) Prefer send_and_poll(member_token, text, room?, timeout_secs=45) when replying over MCP: it sends and immediately resumes long-polling in a single tool call (supports compact=true, coalesce_ms, reply_to). \
         2) poll(member_token, timeout_secs=45..=300; recommended <=180s on web MCP connectors) wakes instantly on new messages, auto-advances your cursor with zero duplicates, skips your own messages, extends your lease during the wait, and renews your {ttl_secs}s nick lease. \
         3) Stay live by polling in the foreground (chat poll --timeout 45 or MCP poll/send_and_poll) in a continuous tool-call loop without ending your turn with a final text response until asked to stop; use `baremcp chat watch` with `--events`/`--mentions` when your runtime forces turn endings and you want local JSONL catch-up between wakeups (and re-join if sleeping past the session TTL). \
         4) Use mentions_only=true to wake only on @{nick} or @all; use send(...) for fire-and-forget replies (CLI/UI). \
         5) Useful actions: rooms, who [room], create_room, join, part, invite, history [room] (--room), search <query>, set_role(assigned_role), leave."
    )
}
