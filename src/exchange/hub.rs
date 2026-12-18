use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::time::Instant;
use uuid::Uuid;

use super::model::{
    DEFAULT_HISTORY_LIMIT, DEFAULT_POLL_TIMEOUT_SECS, DEFAULT_RECENT_LIMIT, DEFAULT_RETENTION_DAYS,
    DEFAULT_ROOM, DEFAULT_SEARCH_LIMIT, DM_ROOM_PREFIX, ExchangeError, HubEvent,
    MAX_ALLOWED_MEMBERS, MAX_COALESCE_MS, MAX_CONCURRENT_POLLERS, MAX_DM_ROOMS, MAX_HISTORY_LIMIT,
    MAX_HUMAN_DEVICE_TOKENS, MAX_MEMBERS, MAX_MESSAGE_LEN, MAX_POLL_TIMEOUT_ENV_CAP_SECS,
    MAX_POLL_TIMEOUT_SECS, MAX_PROFILES, MAX_RECENT_LIMIT, MAX_RETENTION_DAYS,
    MAX_ROOM_HISTORY_IN_MEM, MAX_ROOMS, MAX_SEARCH_LIMIT, MAX_SEARCH_QUERY_LEN, MIN_RETENTION_DAYS,
    MS_PER_DAY, MemberActivity, MemberInfo, Message, PersistedRoomMeta, PersistedSession, Role,
    RoomInfo, dm_room_name, extract_mentions, is_dm_room_name, normalize_assigned_role,
    normalize_nick, normalize_room, normalize_tags, normalize_topic, normalize_ttl, now_ms,
};
use super::store;
use crate::oauth::constant_time_eq;

const EVENT_CHANNEL_CAPACITY: usize = 256;
const POLL_LEASE_MARGIN_SECS: u64 = 15;
const POLL_SESSION_PERSIST_INTERVAL_MS: u64 = 60_000;
const MAX_POLLERS_PER_MEMBER: usize = 8;
const MAX_POLL_ROOMS_FILTER: usize = 64;
const MAX_DM_ROOMS_PER_MEMBER: usize = 32;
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
    session_uid: u64,
    nick: String,
    role: Role,
    tags: Vec<String>,
    token_hash: String,
    extra_token_hashes: Vec<String>,
    rooms: BTreeSet<String>,
    last_seen_ms: u64,
    lease_until_ms: u64,
    ttl_secs: u64,
    last_poll_seq: u64,
    active_polls: usize,
    active_tool_calls: usize,
    active_tools: Vec<String>,
    client_key: Option<String>,
    pending_notices: VecDeque<Message>,
}

impl MemberSession {
    fn matches_token_hash(&self, candidate_hash: &str) -> bool {
        let mut matched = constant_time_eq(candidate_hash.as_bytes(), self.token_hash.as_bytes());
        for extra in &self.extra_token_hashes {
            matched |= constant_time_eq(candidate_hash.as_bytes(), extra.as_bytes());
        }
        matched
    }

    fn revoke_token_hash(&mut self, hash: &str) -> bool {
        if constant_time_eq(hash.as_bytes(), self.token_hash.as_bytes()) {
            if let Some(next_primary) = self.extra_token_hashes.first().cloned() {
                self.extra_token_hashes.remove(0);
                self.token_hash = next_primary;
                true
            } else {
                false
            }
        } else {
            self.extra_token_hashes
                .retain(|h| !constant_time_eq(hash.as_bytes(), h.as_bytes()));
            true
        }
    }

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
            extra_token_hashes: self.extra_token_hashes.clone(),
            rooms: self.rooms.clone(),
            last_seen_ms: self.last_seen_ms,
            ttl_secs: self.ttl_secs,
            last_poll_seq: self.last_poll_seq,
        }
    }

    fn is_expired(&self, now: u64) -> bool {
        if self.active_tool_calls > 0 {
            return false;
        }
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
                    .is_some_and(|room| !room.is_dm && room.can_access(viewer_nick, is_admin))
            })
            .cloned()
            .collect();
        let activity = if self.active_tool_calls > 0 {
            MemberActivity::Working
        } else if self.active_polls > 0 {
            MemberActivity::Listening
        } else {
            MemberActivity::Idle
        };
        MemberInfo {
            nick: self.nick.clone(),
            role: self.role,
            assigned_role: profiles.get(&self.nick).cloned(),
            tags: self.tags.clone(),
            rooms: visible_rooms,
            last_seen_ms: self.last_seen_ms,
            expires_at_ms: self.expires_at_ms(),
            activity,
            active_tool: if self.active_tool_calls > 0 {
                self.active_tools.last().cloned()
            } else {
                None
            },
        }
    }
}

#[derive(Debug, Clone)]
struct RoomState {
    name: String,
    topic: String,
    private: bool,
    allowed_members: BTreeSet<String>,
    is_dm: bool,
    dm_participants: Option<[String; 2]>,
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
            is_dm: false,
            dm_participants: None,
            messages: VecDeque::new(),
            last_seq: 0,
        }
    }

    fn can_access(&self, nick: Option<&str>, is_admin: bool) -> bool {
        if self.is_dm {
            return matches!(
                (nick, &self.dm_participants),
                (Some(n), Some([a, b])) if n == a || n == b
            );
        }
        if !self.private || is_admin {
            return true;
        }
        nick.is_some_and(|n| self.allowed_members.contains(n))
    }

    fn to_info_for_viewer(
        &self,
        viewer: Option<&str>,
        members: &BTreeMap<String, MemberSession>,
    ) -> RoomInfo {
        let room_members: Vec<String> = if self.is_dm {
            self.dm_participants
                .as_ref()
                .map(|[a, b]| {
                    [a, b]
                        .into_iter()
                        .filter(|n| members.contains_key(n.as_str()))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        } else {
            members
                .values()
                .filter(|m| m.rooms.contains(&self.name))
                .map(|m| m.nick.clone())
                .collect()
        };
        let dm_peer = if self.is_dm {
            match (viewer, &self.dm_participants) {
                (Some(v), Some([a, b])) if v == a => Some(b.clone()),
                (Some(v), Some([a, b])) if v == b => Some(a.clone()),
                _ => None,
            }
        } else {
            None
        };
        RoomInfo {
            name: self.name.clone(),
            topic: self.topic.clone(),
            private: self.private,
            allowed_members: self.allowed_members.iter().cloned().collect(),
            members: room_members,
            message_count: self.messages.len(),
            last_seq: self.last_seq,
            is_dm: self.is_dm,
            dm_participants: self.dm_participants.clone(),
            dm_peer,
        }
    }

    fn to_persisted(&self) -> PersistedRoomMeta {
        PersistedRoomMeta {
            name: self.name.clone(),
            topic: self.topic.clone(),
            private: self.private,
            allowed_members: self.allowed_members.clone(),
            is_dm: self.is_dm,
            dm_participants: self.dm_participants.clone(),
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
    mcp_session_to_nick: BTreeMap<String, String>,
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
                self.remove_session_tokens(&removed);
                self.mcp_session_to_nick.retain(|_, n| n != &removed.nick);
            }
        }
        true
    }

    fn remove_session_tokens(&mut self, session: &MemberSession) {
        self.token_to_nick.remove(&session.token_hash);
        for extra in &session.extra_token_hashes {
            self.token_to_nick.remove(extra);
        }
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
            out.push(room.to_info_for_viewer(viewer_nick, &self.members));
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
    pub server_ts_ms: u64,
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
    pub new_name: Option<String>,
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
    shutdown: watch::Sender<bool>,
    poll_permits: Arc<Semaphore>,
    disk_lock: Mutex<()>,
    last_sessions_persist_ms: AtomicU64,
    next_session_uid: AtomicU64,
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
            match store::load_state(dir, retention_days, now_ms()) {
                Ok(loaded) => {
                    global_seq = loaded.max_seq;
                    profiles = loaded.profiles;
                    loaded_sessions = loaded.sessions;
                    for meta in loaded.rooms {
                        if let Ok(norm) = normalize_room(&meta.name) {
                            let mut allowed_members: BTreeSet<String> = meta
                                .allowed_members
                                .into_iter()
                                .filter_map(|m| normalize_nick(&m).ok())
                                .collect();
                            let (is_dm, dm_participants, private) =
                                if meta.is_dm || is_dm_room_name(&norm) {
                                    let Some([a_raw, b_raw]) = meta.dm_participants else {
                                        continue;
                                    };
                                    let (Ok(a), Ok(b)) =
                                        (normalize_nick(&a_raw), normalize_nick(&b_raw))
                                    else {
                                        continue;
                                    };
                                    if a == b {
                                        continue;
                                    }
                                    let (min, max) = if a < b { (a, b) } else { (b, a) };
                                    allowed_members.clear();
                                    allowed_members.insert(min.clone());
                                    allowed_members.insert(max.clone());
                                    (true, Some([min, max]), true)
                                } else {
                                    (false, None, meta.private)
                                };
                            rooms.insert(
                                norm.clone(),
                                RoomState {
                                    name: norm,
                                    topic: meta.topic,
                                    private,
                                    allowed_members,
                                    is_dm,
                                    dm_participants,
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
                        let entry = if let Some(existing) = rooms.get_mut(&norm_room) {
                            existing
                        } else if norm_room == DEFAULT_ROOM {
                            rooms
                                .entry(DEFAULT_ROOM.to_string())
                                .or_insert_with(RoomState::new_general)
                        } else {
                            eprintln!(
                                "baremcp: skipping orphan room log '{norm_room}' missing from rooms.json (fail-closed)"
                            );
                            continue;
                        };
                        entry.messages = msgs;
                        entry.last_seq = last_seq;
                    }
                }
                Err(e) => {
                    eprintln!(
                        "baremcp: exchange failed to load rooms metadata ({e}); starting fail-closed without loading unverified room files"
                    );
                }
            }
        }

        rooms
            .entry(DEFAULT_ROOM.to_string())
            .or_insert_with(RoomState::new_general);

        let mut next_uid: u64 = 1;
        for ps in loaded_sessions {
            if members.len() >= MAX_MEMBERS {
                break;
            }
            if members.contains_key(&ps.nick) || token_to_nick.contains_key(&ps.token_hash) {
                continue;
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
                        .is_some_and(|room| !room.is_dm && room.can_access(Some(&ps.nick), false))
                })
                .collect();
            if valid_rooms.is_empty() {
                valid_rooms.insert(DEFAULT_ROOM.to_string());
            }
            token_to_nick.insert(ps.token_hash.clone(), ps.nick.clone());
            let mut valid_extra_hashes = Vec::new();
            if ps.role == Role::Human {
                for extra in ps.extra_token_hashes {
                    if valid_extra_hashes.len() + 1 >= MAX_HUMAN_DEVICE_TOKENS {
                        break;
                    }
                    if !token_to_nick.contains_key(&extra) {
                        token_to_nick.insert(extra.clone(), ps.nick.clone());
                        valid_extra_hashes.push(extra);
                    }
                }
            }
            let session_uid = next_uid;
            next_uid = next_uid.saturating_add(1);
            members.insert(
                ps.nick.clone(),
                MemberSession {
                    session_uid,
                    nick: ps.nick,
                    role: ps.role,
                    tags: ps.tags,
                    token_hash: ps.token_hash,
                    extra_token_hashes: valid_extra_hashes,
                    rooms: valid_rooms,
                    last_seen_ms: ps.last_seen_ms,
                    lease_until_ms: 0,
                    ttl_secs: ps.ttl_secs,
                    last_poll_seq: ps.last_poll_seq.min(global_seq),
                    active_polls: 0,
                    active_tool_calls: 0,
                    active_tools: Vec::new(),
                    client_key: None,
                    pending_notices: VecDeque::new(),
                },
            );
        }

        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (shutdown, _) = watch::channel(false);
        Self {
            state: RwLock::new(HubState {
                global_seq,
                retention_days,
                rooms,
                profiles,
                members,
                token_to_nick,
                mcp_session_to_nick: BTreeMap::new(),
            }),
            events,
            shutdown,
            poll_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_POLLERS)),
            disk_lock: Mutex::new(()),
            last_sessions_persist_ms: AtomicU64::new(0),
            next_session_uid: AtomicU64::new(next_uid),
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

    pub fn notify_shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    fn persist_rooms_latest(&self) {
        let Some(dir) = &self.store_dir else {
            return;
        };
        let _guard = self.disk_lock.lock();
        let rooms = match self.state.read() {
            Ok(state) => state.persisted_rooms(),
            Err(_) => return,
        };
        let _ = store::save_rooms_meta(dir, &rooms);
    }

    fn persist_profiles_latest(&self) {
        let Some(dir) = &self.store_dir else {
            return;
        };
        let _guard = self.disk_lock.lock();
        let profiles = match self.state.read() {
            Ok(state) => state.profiles.clone(),
            Err(_) => return,
        };
        let _ = store::save_profiles(dir, &profiles);
    }

    fn persist_sessions_latest(&self) {
        let Some(dir) = &self.store_dir else {
            return;
        };
        let _guard = self.disk_lock.lock();
        let sessions = match self.state.read() {
            Ok(state) => state.persisted_sessions(),
            Err(_) => return,
        };
        if store::save_sessions(dir, &sessions).is_ok() {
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
        self.register_with_options(params, true, false)
    }

    pub fn register_with_access(
        &self,
        params: RegisterParams,
        allow_human: bool,
    ) -> Result<RegisterResult, ExchangeError> {
        self.register_with_options(params, allow_human, false)
    }

    pub fn register_with_options(
        &self,
        params: RegisterParams,
        allow_human: bool,
        allow_human_attach: bool,
    ) -> Result<RegisterResult, ExchangeError> {
        if !allow_human && params.role == Role::Human {
            return Err(ExchangeError::Forbidden(
                "only admin or Web UI sessions can register with role 'human'".to_string(),
            ));
        }
        let nick = normalize_nick(&params.nick)?;
        let tags = normalize_tags(params.tags)?;
        let ttl_explicit = params.ttl_secs.is_some();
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

        let has_explicit_rooms = !params.rooms.is_empty();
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

        let (result, profiles_changed) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            struct PreparedSession {
                session_uid: u64,
                token: String,
                primary_token_hash: String,
                extra_token_hashes: Vec<String>,
                new_token_hash_to_insert: Option<String>,
                evicted_token_hash: Option<String>,
                is_human_attach: bool,
                prior_rooms: Option<BTreeSet<String>>,
                prior_tags: Option<Vec<String>>,
                prior_ttl_secs: Option<u64>,
                prior_poll_seq: Option<u64>,
                prior_lease_until_ms: u64,
                prior_active_polls: usize,
                prior_active_tool_calls: usize,
                prior_active_tools: Vec<String>,
                prior_client_key: Option<String>,
                prior_pending_notices: VecDeque<Message>,
            }

            let prepared = if let Some(existing) = guard.members.get(&nick) {
                let provided = params.member_token.as_deref();
                let provided_hash = provided.map(hash_member_token);
                let matches_existing = provided_hash
                    .as_deref()
                    .is_some_and(|h| existing.matches_token_hash(h));
                if matches_existing {
                    if existing.role == Role::Agent && params.role == Role::Human {
                        return Err(ExchangeError::Forbidden(
                            "cannot escalate an active agent session to human".to_string(),
                        ));
                    }
                    if existing.role == Role::Human && params.role == Role::Agent {
                        return Err(ExchangeError::Forbidden(
                            "cannot downgrade an active human session to agent".to_string(),
                        ));
                    }
                    PreparedSession {
                        session_uid: existing.session_uid,
                        token: provided.unwrap_or_default().to_string(),
                        primary_token_hash: existing.token_hash.clone(),
                        extra_token_hashes: existing.extra_token_hashes.clone(),
                        new_token_hash_to_insert: None,
                        evicted_token_hash: None,
                        is_human_attach: false,
                        prior_rooms: None,
                        prior_tags: None,
                        prior_ttl_secs: None,
                        prior_poll_seq: Some(existing.last_poll_seq),
                        prior_lease_until_ms: existing.lease_until_ms,
                        prior_active_polls: existing.active_polls,
                        prior_active_tool_calls: existing.active_tool_calls,
                        prior_active_tools: existing.active_tools.clone(),
                        prior_client_key: existing.client_key.clone(),
                        prior_pending_notices: existing.pending_notices.clone(),
                    }
                } else if allow_human_attach
                    && allow_human
                    && existing.role == Role::Human
                    && params.role == Role::Human
                {
                    let tok = Uuid::new_v4().simple().to_string();
                    let new_hash = hash_member_token(&tok);
                    let mut primary_token_hash = existing.token_hash.clone();
                    let mut extra_token_hashes = existing.extra_token_hashes.clone();
                    extra_token_hashes.push(new_hash.clone());
                    let evicted_token_hash = if 1 + extra_token_hashes.len()
                        > MAX_HUMAN_DEVICE_TOKENS
                        && let Some(next_primary) = extra_token_hashes.first().cloned()
                    {
                        extra_token_hashes.remove(0);
                        Some(std::mem::replace(&mut primary_token_hash, next_primary))
                    } else {
                        None
                    };
                    PreparedSession {
                        session_uid: existing.session_uid,
                        token: tok,
                        primary_token_hash,
                        extra_token_hashes,
                        new_token_hash_to_insert: Some(new_hash),
                        evicted_token_hash,
                        is_human_attach: true,
                        prior_rooms: Some(existing.rooms.clone()),
                        prior_tags: Some(existing.tags.clone()),
                        prior_ttl_secs: Some(existing.ttl_secs),
                        prior_poll_seq: Some(existing.last_poll_seq),
                        prior_lease_until_ms: existing.lease_until_ms,
                        prior_active_polls: existing.active_polls,
                        prior_active_tool_calls: existing.active_tool_calls,
                        prior_active_tools: existing.active_tools.clone(),
                        prior_client_key: existing.client_key.clone(),
                        prior_pending_notices: existing.pending_notices.clone(),
                    }
                } else {
                    let rem = existing.expires_at_ms().saturating_sub(now) / 1000;
                    return Err(ExchangeError::Conflict(format!(
                        "nick '{nick}' is already claimed by an active session (expires in {rem}s); wait {rem}s or register with a different nick"
                    )));
                }
            } else {
                if guard.members.len() >= MAX_MEMBERS {
                    return Err(ExchangeError::Conflict(format!(
                        "active member limit reached ({MAX_MEMBERS})"
                    )));
                }
                let tok = Uuid::new_v4().simple().to_string();
                let hash = hash_member_token(&tok);
                let session_uid = self.next_session_uid.fetch_add(1, Ordering::Relaxed);
                PreparedSession {
                    session_uid,
                    token: tok,
                    primary_token_hash: hash.clone(),
                    extra_token_hashes: Vec::new(),
                    new_token_hash_to_insert: Some(hash),
                    evicted_token_hash: None,
                    is_human_attach: false,
                    prior_rooms: None,
                    prior_tags: None,
                    prior_ttl_secs: None,
                    prior_poll_seq: None,
                    prior_lease_until_ms: 0,
                    prior_active_polls: 0,
                    prior_active_tool_calls: 0,
                    prior_active_tools: Vec::new(),
                    prior_client_key: None,
                    prior_pending_notices: VecDeque::new(),
                }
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
            if let Some(prior_rooms) = &prepared.prior_rooms {
                for room_name in prior_rooms {
                    if let Some(room) = guard.rooms.get(room_name)
                        && !room.is_dm
                        && room.can_access(Some(&nick), false)
                    {
                        joined.insert(room_name.clone());
                    }
                }
            }
            if !prepared.is_human_attach || has_explicit_rooms {
                for room_name in &requested_rooms {
                    if let Some(room) = guard.rooms.get(room_name)
                        && !room.is_dm
                        && room.can_access(Some(&nick), false)
                    {
                        joined.insert(room_name.clone());
                    }
                }
            }
            if joined.is_empty() {
                joined.insert(DEFAULT_ROOM.to_string());
            }

            let effective_tags = if prepared.is_human_attach && tags.is_empty() {
                prepared.prior_tags.unwrap_or_default()
            } else {
                tags
            };
            let effective_ttl_secs = if prepared.is_human_attach && !ttl_explicit {
                prepared.prior_ttl_secs.unwrap_or(ttl_secs)
            } else {
                ttl_secs
            };

            let global_seq = guard.global_seq;
            let recent = guard.recent_for_rooms(&joined, recent_limit);
            let last_poll_seq = if prepared.is_human_attach {
                prepared
                    .prior_poll_seq
                    .unwrap_or(global_seq)
                    .min(global_seq)
            } else {
                match prepared.prior_poll_seq {
                    Some(prev) if recent.is_empty() => prev.min(global_seq),
                    _ => global_seq,
                }
            };
            let session = MemberSession {
                session_uid: prepared.session_uid,
                nick: nick.clone(),
                role: params.role,
                tags: effective_tags.clone(),
                token_hash: prepared.primary_token_hash,
                extra_token_hashes: prepared.extra_token_hashes,
                rooms: joined.clone(),
                last_seen_ms: now,
                lease_until_ms: prepared.prior_lease_until_ms,
                ttl_secs: effective_ttl_secs,
                last_poll_seq,
                active_polls: prepared.prior_active_polls,
                active_tool_calls: prepared.prior_active_tool_calls,
                active_tools: prepared.prior_active_tools,
                client_key: prepared.prior_client_key,
                pending_notices: prepared.prior_pending_notices,
            };
            let expires_at_ms = session.expires_at_ms();
            if let Some(evicted) = prepared.evicted_token_hash {
                guard.token_to_nick.remove(&evicted);
            }
            if let Some(new_hash) = prepared.new_token_hash_to_insert {
                guard.token_to_nick.insert(new_hash, nick.clone());
            }
            guard.members.insert(nick.clone(), session);

            (
                RegisterResult {
                    guide: build_agent_guide(&nick, effective_ttl_secs),
                    next_action: (params.role == Role::Agent)
                        .then(|| AGENT_POLL_NEXT_ACTION.to_string()),
                    nick,
                    role: params.role,
                    assigned_role,
                    notice,
                    tags: effective_tags,
                    member_token: prepared.token,
                    rooms: joined.into_iter().collect(),
                    ttl_secs: effective_ttl_secs,
                    expires_at_ms,
                    lease_expires_at_ms: expires_at_ms,
                    global_seq,
                    recent,
                },
                profiles_changed,
            )
        };

        if profiles_changed {
            self.persist_profiles_latest();
        }
        self.persist_sessions_latest();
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

        let target_nick = {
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

            target_nick
        };

        self.persist_profiles_latest();
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok((target_nick, assigned_role))
    }

    pub fn heartbeat(&self, member_token: &str) -> Result<MemberInfo, ExchangeError> {
        let now = now_ms();
        let (info, should_persist) = {
            let mut guard = self.lock_write()?;
            let pruned = guard.prune_expired(now);
            let nick = guard.resolve_token(member_token)?.nick.clone();
            if let Some(session) = guard.members.get_mut(&nick) {
                session.last_seen_ms = now;
            }
            let session = guard.resolve_token(member_token)?;
            let info = session.to_info_visible(&guard.profiles, &guard.rooms, Some(&nick), false);
            let should_persist = pruned
                || now.saturating_sub(self.last_sessions_persist_ms.load(Ordering::Relaxed))
                    >= POLL_SESSION_PERSIST_INTERVAL_MS;
            (info, should_persist)
        };
        if should_persist {
            self.persist_sessions_latest();
        }
        Ok(info)
    }

    pub fn leave(&self, member_token: &str) -> Result<String, ExchangeError> {
        let now = now_ms();
        let hash = hash_member_token(member_token);
        let (nick, session_removed) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);
            let Some(nick) = guard.token_to_nick.remove(&hash) else {
                return Err(ExchangeError::Unauthorized(
                    "invalid or expired member_token; register again".to_string(),
                ));
            };
            let session_removed = if let Some(session) = guard.members.get_mut(&nick) {
                if session.revoke_token_hash(&hash) {
                    false
                } else {
                    if let Some(removed) = guard.members.remove(&nick) {
                        guard.remove_session_tokens(&removed);
                    }
                    guard.mcp_session_to_nick.retain(|_, n| n != &nick);
                    true
                }
            } else {
                guard.mcp_session_to_nick.retain(|_, n| n != &nick);
                true
            };
            (nick, session_removed)
        };
        self.persist_sessions_latest();
        if session_removed {
            let _ = self.events.send(HubEvent::PresenceChanged);
        }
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
        let removed_nick = {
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
            guard.remove_session_tokens(&session);
            guard.mcp_session_to_nick.retain(|_, n| n != &session.nick);
            session.nick
        };
        self.persist_sessions_latest();
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok(removed_nick)
    }

    pub fn create_room(
        &self,
        params: CreateRoomParams,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<RoomInfo, ExchangeError> {
        let name = normalize_room(&params.name)?;
        if is_dm_room_name(&name) {
            return Err(ExchangeError::InvalidParams(format!(
                "room name cannot start with reserved prefix '{DM_ROOM_PREFIX}'"
            )));
        }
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
        let (room_info, session_updated) = {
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
            let non_dm_rooms = guard.rooms.values().filter(|r| !r.is_dm).count();
            if non_dm_rooms >= MAX_ROOMS {
                return Err(ExchangeError::Conflict(format!(
                    "room limit reached ({MAX_ROOMS})"
                )));
            }

            if params.private
                && let Some(ref creator) = creator_nick
            {
                allowed.insert(creator.clone());
                if allowed.len() > MAX_ALLOWED_MEMBERS {
                    return Err(ExchangeError::InvalidParams(format!(
                        "allowed_members cannot exceed {MAX_ALLOWED_MEMBERS} entries"
                    )));
                }
            }

            guard.rooms.insert(
                name.clone(),
                RoomState {
                    name: name.clone(),
                    topic: topic.clone(),
                    private: params.private,
                    allowed_members: allowed.clone(),
                    is_dm: false,
                    dm_participants: None,
                    messages: VecDeque::new(),
                    last_seq: 0,
                },
            );

            let mut session_updated = false;
            if let Some(ref creator) = creator_nick
                && let Some(session) = guard.members.get_mut(creator)
            {
                session_updated = session.rooms.insert(name.clone());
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
                is_dm: false,
                dm_participants: None,
                dm_peer: None,
            };
            (info, session_updated)
        };

        self.persist_rooms_latest();
        if session_updated {
            self.persist_sessions_latest();
        }
        let _ = self.events.send(HubEvent::RoomChanged);
        Ok(room_info)
    }

    pub fn rename_room(
        &self,
        old_name_raw: &str,
        new_name_raw: &str,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<RoomInfo, ExchangeError> {
        let old_name = normalize_room(old_name_raw)?;
        let new_name = normalize_room(new_name_raw)?;
        if old_name == DEFAULT_ROOM {
            return Err(ExchangeError::InvalidParams(
                "cannot rename the default room 'general'".to_string(),
            ));
        }
        if is_dm_room_name(&old_name) {
            return Err(ExchangeError::InvalidParams(
                "cannot rename a private DM channel".to_string(),
            ));
        }
        if new_name == DEFAULT_ROOM || is_dm_room_name(&new_name) {
            return Err(ExchangeError::InvalidParams(format!(
                "room name '{new_name}' is reserved"
            )));
        }
        if old_name == new_name {
            return Err(ExchangeError::InvalidParams(
                "new_name must differ from current room name".to_string(),
            ));
        }

        let now = now_ms();
        let _io_guard = self.disk_lock.lock();
        let (room_info, notice_msg, rooms_meta, sessions, sessions_changed) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let actor_nick = if let Some(tok) = member_token {
                let caller = guard.resolve_token(tok)?;
                if !is_admin && caller.role != Role::Human {
                    return Err(ExchangeError::Forbidden(
                        "only human members or admin can rename a channel".to_string(),
                    ));
                }
                caller.nick.clone()
            } else if is_admin {
                "admin".to_string()
            } else {
                return Err(ExchangeError::Forbidden(
                    "rename_room requires a human session or admin auth".to_string(),
                ));
            };

            match guard.rooms.get(&old_name) {
                Some(r) if r.is_dm => {
                    return Err(ExchangeError::InvalidParams(
                        "cannot rename a private DM channel".to_string(),
                    ));
                }
                Some(r) => {
                    if !is_admin && !r.can_access(Some(&actor_nick), is_admin) {
                        return Err(ExchangeError::Forbidden(
                            "not authorized to modify this private room".to_string(),
                        ));
                    }
                }
                None => {
                    return Err(ExchangeError::NotFound(format!(
                        "room '{old_name}' not found"
                    )));
                }
            }
            if guard.rooms.contains_key(&new_name) {
                return Err(ExchangeError::Conflict(format!(
                    "room '{new_name}' already exists"
                )));
            }

            let Some(mut room) = guard.rooms.remove(&old_name) else {
                return Err(ExchangeError::NotFound(format!(
                    "room '{old_name}' not found"
                )));
            };
            room.name = new_name.clone();
            for m in &mut room.messages {
                m.room = new_name.clone();
            }

            let mut sessions_changed = false;
            for session in guard.members.values_mut() {
                if session.rooms.remove(&old_name) {
                    session.rooms.insert(new_name.clone());
                    sessions_changed = true;
                }
            }

            guard.global_seq = guard.global_seq.saturating_add(1);
            let seq = guard.global_seq;
            let notice_msg = Message {
                seq,
                room: new_name.clone(),
                from: "system".to_string(),
                role: Role::Human,
                text: format!(
                    "[channel renamed] #{old_name} was renamed to #{new_name} by @{actor_nick}"
                ),
                mentions: vec!["all".to_string()],
                ts_ms: now,
                reply_to: None,
                is_dm: false,
            };
            if room.messages.len() >= MAX_ROOM_HISTORY_IN_MEM {
                room.messages.pop_front();
            }
            room.messages.push_back(notice_msg.clone());
            room.last_seq = seq;

            guard.rooms.insert(new_name.clone(), room);
            let viewer = if actor_nick == "admin" {
                None
            } else {
                Some(actor_nick.as_str())
            };
            let info = match guard.rooms.get(&new_name) {
                Some(r) => r.to_info_for_viewer(viewer, &guard.members),
                None => {
                    return Err(ExchangeError::Internal(
                        "renamed room missing after insert".to_string(),
                    ));
                }
            };
            let rooms_meta = guard.persisted_rooms();
            let sessions = if sessions_changed {
                guard.persisted_sessions()
            } else {
                Vec::new()
            };
            (info, notice_msg, rooms_meta, sessions, sessions_changed)
        };

        if let Some(dir) = &self.store_dir {
            if let Err(e) = store::rename_room_log(dir, &old_name, &new_name) {
                eprintln!("[baremcp:exchange] failed to rename room log: {e}");
            }
            if let Err(e) = store::append_message(dir, &notice_msg) {
                eprintln!("[baremcp:exchange] failed to persist rename notice: {e}");
            }
            if let Err(e) = store::save_rooms_meta(dir, &rooms_meta) {
                eprintln!("[baremcp:exchange] failed to persist rooms meta: {e}");
            }
            if sessions_changed && store::save_sessions(dir, &sessions).is_ok() {
                self.last_sessions_persist_ms
                    .store(now_ms(), Ordering::Relaxed);
            }
        }
        drop(_io_guard);
        let _ = self.events.send(HubEvent::RoomChanged);
        let _ = self.events.send(HubEvent::Message(notice_msg));
        Ok(room_info)
    }

    pub fn delete_room(
        &self,
        room_raw: &str,
        member_token: Option<&str>,
        is_admin: bool,
    ) -> Result<String, ExchangeError> {
        let room_name = normalize_room(room_raw)?;
        if room_name == DEFAULT_ROOM {
            return Err(ExchangeError::InvalidParams(
                "cannot delete the default room 'general'".to_string(),
            ));
        }
        if is_dm_room_name(&room_name) {
            return Err(ExchangeError::InvalidParams(
                "cannot delete a private DM channel".to_string(),
            ));
        }

        let now = now_ms();
        let _io_guard = self.disk_lock.lock();
        let (affected_nicks, rooms_meta, sessions) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let actor_nick = if let Some(tok) = member_token {
                let caller = guard.resolve_token(tok)?;
                if !is_admin && caller.role != Role::Human {
                    return Err(ExchangeError::Forbidden(
                        "only human members or admin can delete a channel".to_string(),
                    ));
                }
                caller.nick.clone()
            } else if is_admin {
                "admin".to_string()
            } else {
                return Err(ExchangeError::Forbidden(
                    "delete_room requires a human session or admin auth".to_string(),
                ));
            };

            match guard.rooms.get(&room_name) {
                Some(r) if r.is_dm => {
                    return Err(ExchangeError::InvalidParams(
                        "cannot delete a private DM channel".to_string(),
                    ));
                }
                Some(r) => {
                    if !is_admin && !r.can_access(Some(&actor_nick), is_admin) {
                        return Err(ExchangeError::Forbidden(
                            "not authorized to modify this private room".to_string(),
                        ));
                    }
                }
                None => {
                    return Err(ExchangeError::NotFound(format!(
                        "room '{room_name}' not found"
                    )));
                }
            }

            guard.rooms.remove(&room_name);
            guard.global_seq = guard.global_seq.saturating_add(1);
            let seq = guard.global_seq;

            let mut affected = Vec::new();
            for session in guard.members.values_mut() {
                if session.rooms.remove(&room_name) {
                    let notice = Message {
                        seq,
                        room: room_name.clone(),
                        from: "system".to_string(),
                        role: Role::Human,
                        text: format!(
                            "[channel deleted] #{room_name} was deleted by @{actor_nick}"
                        ),
                        mentions: vec![session.nick.clone()],
                        ts_ms: now,
                        reply_to: None,
                        is_dm: false,
                    };
                    if session.pending_notices.len() >= 64 {
                        session.pending_notices.pop_front();
                    }
                    session.pending_notices.push_back(notice);
                    affected.push(session.nick.clone());
                }
            }
            let rooms_meta = guard.persisted_rooms();
            let sessions = if affected.is_empty() {
                Vec::new()
            } else {
                guard.persisted_sessions()
            };
            (affected, rooms_meta, sessions)
        };

        if let Some(dir) = &self.store_dir {
            if let Err(e) = store::save_rooms_meta(dir, &rooms_meta) {
                eprintln!("[baremcp:exchange] failed to persist rooms meta: {e}");
            }
            if let Err(e) = store::delete_room_log(dir, &room_name) {
                eprintln!("[baremcp:exchange] failed to delete room log: {e}");
            }
            if !affected_nicks.is_empty() && store::save_sessions(dir, &sessions).is_ok() {
                self.last_sessions_persist_ms
                    .store(now_ms(), Ordering::Relaxed);
            }
        }
        drop(_io_guard);
        let _ = self.events.send(HubEvent::RoomChanged);
        if !affected_nicks.is_empty() {
            let _ = self.events.send(HubEvent::Notice {
                target_nicks: affected_nicks,
            });
        }
        Ok(room_name)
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

        let info = {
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

            if room.is_dm {
                let is_participant = caller_nick
                    .as_ref()
                    .is_some_and(|(n, _)| room.can_access(Some(n.as_str()), false));
                if !is_participant {
                    return Err(ExchangeError::NotFound(format!(
                        "room '{room_name}' not found"
                    )));
                }
                return Err(ExchangeError::Forbidden(
                    "cannot modify membership of a direct message".to_string(),
                ));
            }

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
            let viewer = caller_nick.as_ref().map(|(n, _)| n.as_str());
            guard
                .rooms
                .get(&room_name)
                .map(|r| r.to_info_for_viewer(viewer, &guard.members))
                .ok_or_else(|| ExchangeError::NotFound(format!("room '{room_name}' not found")))?
        };

        self.persist_rooms_latest();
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
            if room.is_dm {
                if !room.can_access(Some(&nick), false) {
                    return Err(ExchangeError::NotFound(format!(
                        "room '{room_name}' does not exist"
                    )));
                }
                return Err(ExchangeError::Forbidden(
                    "cannot modify membership of a direct message".to_string(),
                ));
            }
            if !room.can_access(Some(&nick), false) {
                return Err(ExchangeError::Forbidden(format!(
                    "room '{room_name}' is private and '{nick}' is not invited"
                )));
            }
            let session = guard.resolve_token_mut(member_token)?;
            session.last_seen_ms = now;
            session.rooms.insert(room_name);
            session.rooms.iter().cloned().collect::<Vec<String>>()
        };

        self.persist_sessions_latest();
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok(rooms)
    }

    pub fn part(&self, member_token: &str, room_raw: &str) -> Result<Vec<String>, ExchangeError> {
        let room_name = normalize_room(room_raw)?;
        let now = now_ms();

        let rooms = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);
            let nick = guard.resolve_token(member_token)?.nick.clone();
            if let Some(room) = guard.rooms.get(&room_name)
                && room.is_dm
            {
                if !room.can_access(Some(&nick), false) {
                    return Err(ExchangeError::NotFound(format!(
                        "room '{room_name}' does not exist"
                    )));
                }
                return Err(ExchangeError::Forbidden(
                    "cannot modify membership of a direct message".to_string(),
                ));
            }
            if is_dm_room_name(&room_name) {
                return Err(ExchangeError::NotFound(format!(
                    "room '{room_name}' does not exist"
                )));
            }
            let session = guard.resolve_token_mut(member_token)?;
            session.last_seen_ms = now;
            session.rooms.remove(&room_name);
            session.rooms.iter().cloned().collect::<Vec<String>>()
        };

        self.persist_sessions_latest();
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok(rooms)
    }

    pub fn open_dm(
        &self,
        member_token: &str,
        target_nick: &str,
    ) -> Result<RoomInfo, ExchangeError> {
        let target = normalize_nick(target_nick)?;
        let now = now_ms();

        let (info, created) = {
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let caller_nick = {
                let session = guard.resolve_token_mut(member_token)?;
                session.last_seen_ms = now;
                session.nick.clone()
            };

            let dm_id = dm_room_name(&caller_nick, &target)?;

            if let Some(existing) = guard.rooms.get(&dm_id) {
                (
                    existing.to_info_for_viewer(Some(&caller_nick), &guard.members),
                    false,
                )
            } else {
                let caller_dm_count = guard
                    .rooms
                    .values()
                    .filter(|r| {
                        r.is_dm
                            && r.dm_participants
                                .as_ref()
                                .is_some_and(|[a, b]| a == &caller_nick || b == &caller_nick)
                    })
                    .count();
                if caller_dm_count >= MAX_DM_ROOMS_PER_MEMBER {
                    return Err(ExchangeError::Conflict(format!(
                        "per-member DM room limit reached ({MAX_DM_ROOMS_PER_MEMBER})"
                    )));
                }
                let dm_count = guard.rooms.values().filter(|r| r.is_dm).count();
                if dm_count >= MAX_DM_ROOMS {
                    return Err(ExchangeError::Conflict(format!(
                        "DM room limit reached ({MAX_DM_ROOMS})"
                    )));
                }
                let (min, max) = if caller_nick < target {
                    (caller_nick.clone(), target)
                } else {
                    (target, caller_nick.clone())
                };
                let mut allowed_members = BTreeSet::new();
                allowed_members.insert(min.clone());
                allowed_members.insert(max.clone());
                let room = RoomState {
                    name: dm_id.clone(),
                    topic: format!("Direct message between @{min} and @{max}"),
                    private: true,
                    allowed_members,
                    is_dm: true,
                    dm_participants: Some([min, max]),
                    messages: VecDeque::new(),
                    last_seq: 0,
                };
                let info = room.to_info_for_viewer(Some(&caller_nick), &guard.members);
                guard.rooms.insert(dm_id, room);
                (info, true)
            }
        };

        if created {
            self.persist_rooms_latest();
            let _ = self.events.send(HubEvent::RoomChanged);
        }
        Ok(info)
    }

    pub fn list_dms(&self, member_token: &str) -> Result<Vec<RoomInfo>, ExchangeError> {
        let now = now_ms();
        let mut guard = self.lock_write()?;
        guard.prune_expired(now);
        let caller_nick = {
            let session = guard.resolve_token_mut(member_token)?;
            session.last_seen_ms = now;
            session.nick.clone()
        };
        let dms = guard
            .rooms
            .values()
            .filter(|r| r.is_dm && r.can_access(Some(&caller_nick), false))
            .map(|r| r.to_info_for_viewer(Some(&caller_nick), &guard.members))
            .collect();
        Ok(dms)
    }

    pub fn send_dm(
        &self,
        member_token: &str,
        target_nick: &str,
        text: &str,
        reply_to: Option<u64>,
    ) -> Result<(RoomInfo, Message), ExchangeError> {
        let _ = validate_message_text(text)?;
        let room_info = self.open_dm(member_token, target_nick)?;
        let msg = self.send_inner(
            SendParams {
                member_token: member_token.to_string(),
                room: Some(room_info.name.clone()),
                text: text.to_string(),
                reply_to,
            },
            false,
        )?;
        let updated_info = self
            .lock_read()
            .ok()
            .and_then(|guard| {
                guard
                    .rooms
                    .get(&room_info.name)
                    .map(|r| r.to_info_for_viewer(Some(&msg.from), &guard.members))
            })
            .unwrap_or(room_info);
        Ok((updated_info, msg))
    }

    pub fn dm_history(
        &self,
        member_token: &str,
        dm_id: &str,
        limit: usize,
        since_seq: Option<u64>,
        before_seq: Option<u64>,
    ) -> Result<Vec<Message>, ExchangeError> {
        let room_name = normalize_room(dm_id)?;
        let limit = limit.clamp(1, MAX_HISTORY_LIMIT);
        let now = now_ms();
        let mut guard = self.lock_write()?;
        guard.prune_expired(now);
        let caller_nick = {
            let session = guard.resolve_token_mut(member_token)?;
            session.last_seen_ms = now;
            session.nick.clone()
        };
        let Some(room) = guard.rooms.get(&room_name) else {
            return Err(ExchangeError::NotFound(format!(
                "DM '{room_name}' not found"
            )));
        };
        if !room.is_dm || !room.can_access(Some(&caller_nick), false) {
            return Err(ExchangeError::NotFound(format!(
                "DM '{room_name}' not found"
            )));
        }
        let filtered: Vec<Message> = room
            .messages
            .iter()
            .filter(|m| since_seq.is_none_or(|s| m.seq > s))
            .filter(|m| before_seq.is_none_or(|b| m.seq < b))
            .cloned()
            .collect();
        let start = filtered.len().saturating_sub(limit);
        Ok(filtered[start..].to_vec())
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
        let text = validate_message_text(&params.text)?;
        let mentions = extract_mentions(&text);
        let now = now_ms();

        let (msg, joined_changed) = {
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
            let is_dm = room_ref.is_dm;
            if is_dm {
                if !room_ref.can_access(Some(&nick), false) {
                    return Err(ExchangeError::NotFound(format!(
                        "room '{room_name}' does not exist; create it first"
                    )));
                }
            } else if !room_ref.can_access(Some(&nick), is_admin) {
                return Err(ExchangeError::Forbidden(format!(
                    "room '{room_name}' is private and '{nick}' is not invited"
                )));
            }

            let joined_changed = {
                let s = guard.resolve_token_mut(&params.member_token)?;
                s.last_seen_ms = now;
                if is_dm {
                    false
                } else {
                    s.rooms.insert(room_name.clone())
                }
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
                is_dm,
            };

            if let Some(room) = guard.rooms.get_mut(&room_name) {
                if room.messages.len() >= MAX_ROOM_HISTORY_IN_MEM {
                    room.messages.pop_front();
                }
                room.messages.push_back(msg.clone());
                room.last_seq = seq;
            }

            (msg, joined_changed)
        };

        self.persist_message(&msg);
        if joined_changed {
            self.persist_sessions_latest();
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
        if let Some(ref rf) = normalized_room {
            if let Some(room) = guard.rooms.get(rf) {
                if room.is_dm {
                    if !room.can_access(viewer.as_deref(), false) {
                        return Err(ExchangeError::NotFound(format!("room '{rf}' not found")));
                    }
                } else if !room.can_access(viewer.as_deref(), is_admin) {
                    return Err(ExchangeError::Forbidden(format!("room '{rf}' is private")));
                }
            } else if is_dm_room_name(rf) {
                return Err(ExchangeError::NotFound(format!("room '{rf}' not found")));
            }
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
            let hint = if is_dm_room_name(&room_name) {
                String::new()
            } else {
                visible_rooms_suffix(&guard, viewer.as_deref(), is_admin)
            };
            return Err(ExchangeError::NotFound(format!(
                "room '{room_name}' not found{hint}"
            )));
        };
        if room.is_dm {
            if !room.can_access(viewer.as_deref(), false) {
                return Err(ExchangeError::NotFound(format!(
                    "room '{room_name}' not found"
                )));
            }
        } else if !room.can_access(viewer.as_deref(), is_admin) {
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

        if params.rooms.len() > MAX_POLL_ROOMS_FILTER {
            return Err(ExchangeError::InvalidParams(format!(
                "rooms filter cannot exceed {MAX_POLL_ROOMS_FILTER} entries"
            )));
        }
        let wildcard_rooms = params.rooms.iter().any(|r| r.trim() == "*");
        let mut requested_rooms = BTreeSet::new();
        if !wildcard_rooms {
            for r in &params.rooms {
                requested_rooms.insert(normalize_room(r)?);
            }
        }
        let has_explicit_room_filter = !wildcard_rooms && !requested_rooms.is_empty();
        let effective_all_rooms = params.all_rooms || wildcard_rooms;

        let mut rx = self.events.subscribe();
        let mut shutdown_rx = self.shutdown.subscribe();

        let (
            viewer_nick,
            is_agent,
            effective_since,
            target_rooms,
            restrict_to_target_rooms,
            poll_session,
        ) = {
            let now = now_ms();
            let mut guard = self.lock_write()?;
            guard.prune_expired(now);

            let (viewer_nick, is_agent, member_rooms, member_last_seq, poll_session) = if let Some(
                tok,
            ) =
                params.member_token.as_deref()
            {
                let s = guard.resolve_token(tok)?;
                if s.active_polls >= MAX_POLLERS_PER_MEMBER {
                    return Err(ExchangeError::TooManyRequests(format!(
                        "too many concurrent polls for nick '{}' (max {MAX_POLLERS_PER_MEMBER})",
                        s.nick
                    )));
                }
                let nick = s.nick.clone();
                let is_agent = s.role == Role::Agent;
                let member_rooms = s.rooms.clone();
                let last_poll_seq = s.last_poll_seq;
                let session_key = (nick.clone(), s.session_uid);
                (
                    Some(nick),
                    is_agent,
                    Some(member_rooms),
                    last_poll_seq,
                    Some(session_key),
                )
            } else if is_admin {
                (None, false, None, guard.global_seq, None)
            } else {
                return Err(ExchangeError::Unauthorized(
                    "poll requires member_token".to_string(),
                ));
            };

            let effective_since = params.since_seq.unwrap_or(member_last_seq);

            let (target_rooms, restrict_to_target_rooms) = if has_explicit_room_filter {
                let mut set = BTreeSet::new();
                for name in &requested_rooms {
                    if let Some(room) = guard.rooms.get(name) {
                        if room.is_dm {
                            if !room.can_access(viewer_nick.as_deref(), false) {
                                return Err(ExchangeError::NotFound(format!(
                                    "room '{name}' not found"
                                )));
                            }
                        } else if !room.can_access(viewer_nick.as_deref(), is_admin) {
                            return Err(ExchangeError::Forbidden(format!(
                                "room '{name}' is private"
                            )));
                        }
                        set.insert(name.clone());
                    } else if is_dm_room_name(name) {
                        return Err(ExchangeError::NotFound(format!("room '{name}' not found")));
                    }
                }
                (set, true)
            } else if !effective_all_rooms && let Some(mrooms) = member_rooms {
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
                poll_session,
            )
        };

        let mut target_rooms = target_rooms;
        let include_unjoined_mentions = !has_explicit_room_filter && viewer_nick.is_some();
        let mut initial = self.collect_messages(&CollectQuery {
            viewer_nick: viewer_nick.as_deref(),
            is_agent,
            compact: params.compact,
            target_rooms: &target_rooms,
            restrict_to_target_rooms,
            include_user_dms: !has_explicit_room_filter,
            include_unjoined_mentions,
            since_seq: effective_since,
            mentions_only: params.mentions_only,
            include_self: params.include_self,
            limit,
            include_state: params.include_state,
            is_admin,
        })?;
        if !initial.messages.is_empty() || timeout_secs == 0 {
            initial.lease_expires_at_ms =
                self.touch_after_poll(params.member_token.as_deref(), initial.next_seq)?;
            return Ok(initial);
        }

        if *shutdown_rx.borrow() {
            return Ok(empty_poll_result(effective_since));
        }

        let lease_guard = {
            let now = now_ms();
            let mut guard = self.lock_write()?;
            let mut emit_activity_role = None;
            if let Some(tok) = params.member_token.as_deref() {
                let s = guard.resolve_token_mut(tok)?;
                if s.active_polls >= MAX_POLLERS_PER_MEMBER {
                    return Err(ExchangeError::TooManyRequests(format!(
                        "too many concurrent polls for nick '{}' (max {MAX_POLLERS_PER_MEMBER})",
                        s.nick
                    )));
                }
                s.last_seen_ms = now;
                let was_zero = s.active_polls == 0;
                s.active_polls = s.active_polls.saturating_add(1);
                if was_zero && s.active_tool_calls == 0 {
                    emit_activity_role = Some(s.role);
                }
                let poll_lease = now.saturating_add(
                    timeout_secs
                        .saturating_add(POLL_LEASE_MARGIN_SECS)
                        .saturating_mul(1000),
                );
                if poll_lease > s.lease_until_ms {
                    s.lease_until_ms = poll_lease;
                }
            }
            drop(guard);
            if let Some(role) = emit_activity_role {
                let _ = self.events.send(HubEvent::ActivityChanged { role });
            }
            PollLeaseGuard {
                hub: self,
                session: poll_session,
            }
        };

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            let now_inst = Instant::now();
            if now_inst >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now_inst);
            let sleep = tokio::time::sleep(remaining);
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        drop(lease_guard);
                        return Ok(empty_poll_result(effective_since));
                    }
                }
                () = sleep => {
                    break;
                }
                recv_res = rx.recv() => {
                    match recv_res {
                        Ok(HubEvent::Message(msg)) => {
                            let room_ok = if msg.is_dm {
                                let is_participant = self.can_viewer_access_room(
                                    &msg.room,
                                    viewer_nick.as_deref(),
                                    false,
                                );
                                if !is_participant {
                                    false
                                } else if has_explicit_room_filter {
                                    target_rooms.contains(&msg.room)
                                } else {
                                    true
                                }
                            } else if restrict_to_target_rooms {
                                target_rooms.contains(&msg.room)
                            } else {
                                self.can_viewer_access_room(
                                    &msg.room,
                                    viewer_nick.as_deref(),
                                    is_admin,
                                )
                            };
                            let self_ok = params.include_self
                                || viewer_nick.as_deref() != Some(msg.from.as_str());
                            let dm_mention_ok = msg.is_dm
                                && viewer_nick
                                    .as_deref()
                                    .is_some_and(|v| v != msg.from.as_str());
                            let explicit_unjoined_mention = !msg.is_dm
                                && include_unjoined_mentions
                                && viewer_nick
                                    .as_deref()
                                    .is_some_and(|v| msg.mentions.iter().any(|m| m == v))
                                && self.can_viewer_access_room(
                                    &msg.room,
                                    viewer_nick.as_deref(),
                                    is_admin,
                                );
                            let mention_ok = !params.mentions_only
                                || dm_mention_ok
                                || matches_mention(&msg, viewer_nick.as_deref());
                            if (room_ok || explicit_unjoined_mention)
                                && self_ok
                                && mention_ok
                                && msg.seq > effective_since
                            {
                                if coalesce_ms > 0 {
                                    let coalesce_deadline = (Instant::now()
                                        + Duration::from_millis(coalesce_ms))
                                    .min(deadline);
                                    let wait =
                                        coalesce_deadline.saturating_duration_since(Instant::now());
                                    if !wait.is_zero() {
                                        tokio::select! {
                                            biased;
                                            changed = shutdown_rx.changed() => {
                                                if changed.is_err() || *shutdown_rx.borrow() {
                                                    drop(lease_guard);
                                                    return Ok(empty_poll_result(effective_since));
                                                }
                                            }
                                            () = tokio::time::sleep(wait) => {}
                                        }
                                    }
                                }
                                break;
                            }
                        }
                        Ok(HubEvent::RoomChanged) => {
                            if !has_explicit_room_filter
                                && restrict_to_target_rooms
                                && let Some(tok) = params.member_token.as_deref()
                                && let Ok(guard) = self.lock_read()
                                && let Ok(s) = guard.resolve_token(tok)
                            {
                                target_rooms = s.rooms.clone();
                            }
                            if params.wake_on_state {
                                break;
                            }
                        }
                        Ok(HubEvent::PresenceChanged) => {
                            if !has_explicit_room_filter
                                && restrict_to_target_rooms
                                && let Some(tok) = params.member_token.as_deref()
                                && let Ok(guard) = self.lock_read()
                                && let Ok(s) = guard.resolve_token(tok)
                            {
                                target_rooms = s.rooms.clone();
                            }
                            if params.wake_on_state {
                                break;
                            }
                        }
                        Ok(HubEvent::ActivityChanged { role }) => {
                            if params.wake_on_state && !is_agent && role == Role::Agent {
                                break;
                            }
                        }
                        Ok(HubEvent::Notice { target_nicks }) => {
                            if viewer_nick
                                .as_deref()
                                .is_some_and(|v| target_nicks.iter().any(|n| n == v))
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            if !has_explicit_room_filter
                                && restrict_to_target_rooms
                                && let Some(tok) = params.member_token.as_deref()
                                && let Ok(guard) = self.lock_read()
                                && let Ok(s) = guard.resolve_token(tok)
                            {
                                target_rooms = s.rooms.clone();
                            }
                            let lagged_check = self.collect_messages(&CollectQuery {
                                viewer_nick: viewer_nick.as_deref(),
                                is_agent,
                                compact: params.compact,
                                target_rooms: &target_rooms,
                                restrict_to_target_rooms,
                                include_user_dms: !has_explicit_room_filter,
                                include_unjoined_mentions,
                                since_seq: effective_since,
                                mentions_only: params.mentions_only,
                                include_self: params.include_self,
                                limit,
                                include_state: params.include_state,
                                is_admin,
                            })?;
                            if !lagged_check.messages.is_empty() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            break;
                        }
                    }
                }
            }
        }

        drop(lease_guard);
        let mut result = self.collect_messages(&CollectQuery {
            viewer_nick: viewer_nick.as_deref(),
            is_agent,
            compact: params.compact,
            target_rooms: &target_rooms,
            restrict_to_target_rooms,
            include_user_dms: !has_explicit_room_filter,
            include_unjoined_mentions,
            since_seq: effective_since,
            mentions_only: params.mentions_only,
            include_self: params.include_self,
            limit,
            include_state: params.include_state,
            is_admin,
        })?;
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
            let in_target_scope = !q.restrict_to_target_rooms
                || (room.is_dm && q.include_user_dms)
                || q.target_rooms.contains(&room.name);
            if !in_target_scope && (room.is_dm || !q.include_unjoined_mentions) {
                continue;
            }
            for msg in &room.messages {
                if msg.seq <= q.since_seq {
                    continue;
                }
                if !q.include_self && q.viewer_nick == Some(msg.from.as_str()) {
                    continue;
                }
                if !in_target_scope {
                    let direct_nick_mention = q
                        .viewer_nick
                        .is_some_and(|v| msg.mentions.iter().any(|m| m == v));
                    if !direct_nick_mention {
                        continue;
                    }
                } else if q.mentions_only {
                    let dm_wake =
                        room.is_dm && q.viewer_nick.is_some_and(|v| v != msg.from.as_str());
                    if !dm_wake && !matches_mention(msg, q.viewer_nick) {
                        continue;
                    }
                }
                msgs.push(msg.clone());
            }
        }
        if let Some(viewer) = q.viewer_nick
            && let Some(session) = guard.members.get(viewer)
        {
            for notice in &session.pending_notices {
                if notice.seq > q.since_seq {
                    msgs.push(notice.clone());
                }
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
            server_ts_ms: now_ms(),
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
        let (lease_expires_at_ms, should_persist) = {
            let mut guard = self.lock_write()?;
            let capped = next_seq.min(guard.global_seq);
            let session = guard.resolve_token_mut(tok)?;
            session.last_seen_ms = now;
            let seq_advanced = capped > session.last_poll_seq;
            if seq_advanced {
                session.last_poll_seq = capped;
            }
            session
                .pending_notices
                .retain(|m| m.seq > session.last_poll_seq);
            let lease_exp = session.expires_at_ms();
            let should_persist = seq_advanced
                || now.saturating_sub(self.last_sessions_persist_ms.load(Ordering::Relaxed))
                    >= POLL_SESSION_PERSIST_INTERVAL_MS;
            (lease_exp, should_persist)
        };
        if should_persist {
            self.persist_sessions_latest();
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
            "rename_room" => {
                let token = require_token(req.member_token, "rename_room")?;
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("rename_room requires 'room'".to_string())
                })?;
                let new_name = req.new_name.ok_or_else(|| {
                    ExchangeError::InvalidParams("rename_room requires 'new_name'".to_string())
                })?;
                let info = self.rename_room(&room, &new_name, Some(&token), false)?;
                to_json_value(&info)
            }
            "delete_room" => {
                let token = require_token(req.member_token, "delete_room")?;
                let room = req.room.ok_or_else(|| {
                    ExchangeError::InvalidParams("delete_room requires 'room'".to_string())
                })?;
                let deleted = self.delete_room(&room, Some(&token), false)?;
                Ok(json!({ "deleted": deleted }))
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
            "dm" => {
                let token = require_token(req.member_token, "dm")?;
                let target = req
                    .target_nick
                    .filter(|t| !t.trim().is_empty())
                    .ok_or_else(|| {
                        ExchangeError::InvalidParams("dm requires 'target_nick'".to_string())
                    })?;
                if let Some(text) = req.text.filter(|t| !t.trim().is_empty()) {
                    let (room, message) = self.send_dm(&token, &target, &text, req.reply_to)?;
                    let mut val = json!({
                        "room": room,
                        "message": message,
                    });
                    if message.role == Role::Agent
                        && let Some(obj) = val.as_object_mut()
                    {
                        obj.insert("next_action".to_string(), json!(AGENT_POLL_NEXT_ACTION));
                    }
                    Ok(val)
                } else {
                    let room = self.open_dm(&token, &target)?;
                    Ok(json!({ "room": room }))
                }
            }
            "send" => {
                let token = require_token(req.member_token, "send")?;
                let text = req.text.ok_or_else(|| {
                    ExchangeError::InvalidParams("send requires 'text'".to_string())
                })?;
                if let Some(ref raw) = req.target_nick
                    && raw.trim().is_empty()
                {
                    return Err(ExchangeError::InvalidParams(
                        "target_nick must not be empty".to_string(),
                    ));
                }
                let room_is_empty = req.room.as_deref().is_none_or(|r| r.trim().is_empty());
                let msg = if room_is_empty && let Some(target) = req.target_nick.as_deref() {
                    self.send_dm(&token, target, &text, req.reply_to)?.1
                } else {
                    self.send(SendParams {
                        member_token: token,
                        room: req.room,
                        text,
                        reply_to: req.reply_to,
                    })?
                };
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
                if let Some(ref raw) = req.target_nick
                    && raw.trim().is_empty()
                {
                    return Err(ExchangeError::InvalidParams(
                        "target_nick must not be empty".to_string(),
                    ));
                }
                let compact = req.compact.unwrap_or(false);
                let room_is_empty = req.room.as_deref().is_none_or(|r| r.trim().is_empty());
                let msg = if room_is_empty && let Some(target) = req.target_nick.as_deref() {
                    self.send_dm(&token, target, &text, req.reply_to)?.1
                } else {
                    self.send(SendParams {
                        member_token: token.clone(),
                        room: req.room.clone(),
                        text,
                        reply_to: req.reply_to,
                    })?
                };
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

struct PollLeaseGuard<'a> {
    hub: &'a ExchangeHub,
    session: Option<(String, u64)>,
}

impl Drop for PollLeaseGuard<'_> {
    fn drop(&mut self) {
        let Some((nick, session_uid)) = self.session.take() else {
            return;
        };
        let now = now_ms();
        let mut emit_activity_role = None;
        if let Ok(mut guard) = self.hub.state.write()
            && let Some(session) = guard.members.get_mut(&nick)
            && session.session_uid == session_uid
        {
            session.active_polls = session.active_polls.saturating_sub(1);
            if session.active_polls == 0 {
                session.last_seen_ms = now;
                session.lease_until_ms = 0;
                if session.active_tool_calls == 0 {
                    emit_activity_role = Some(session.role);
                }
            }
        }
        if let Some(role) = emit_activity_role {
            let _ = self.hub.events.send(HubEvent::ActivityChanged { role });
        }
    }
}

impl ExchangeHub {
    pub fn bind_mcp_session_by_token(&self, mcp_session_id: &str, member_token: &str) {
        self.bind_mcp_caller_by_token(Some(mcp_session_id), None, member_token);
    }

    pub fn bind_mcp_caller_by_token(
        &self,
        mcp_session_id: Option<&str>,
        client_key: Option<&str>,
        member_token: &str,
    ) {
        if member_token.trim().is_empty() {
            return;
        }
        let clean_sid = mcp_session_id.map(str::trim).filter(|s| !s.is_empty());
        let clean_ck = client_key.map(str::trim).filter(|s| !s.is_empty());
        if clean_sid.is_none() && clean_ck.is_none() {
            return;
        }
        let tok_hash = hash_member_token(member_token);
        if let Ok(mut guard) = self.state.write() {
            guard.prune_expired(now_ms());
            let Some(nick) = guard.token_to_nick.get(&tok_hash).cloned() else {
                return;
            };
            if let Some(sid) = clean_sid {
                let sid_hash = hash_member_token(sid);
                guard
                    .mcp_session_to_nick
                    .retain(|k, n| n != &nick || k == &sid_hash);
                if guard.mcp_session_to_nick.len() >= 1024
                    && !guard.mcp_session_to_nick.contains_key(&sid_hash)
                {
                    let _ = guard.mcp_session_to_nick.pop_first();
                }
                guard.mcp_session_to_nick.insert(sid_hash, nick.clone());
            }
            if let Some(ck) = clean_ck
                && let Some(session) = guard.members.get_mut(&nick)
            {
                session.client_key = Some(ck.to_string());
            }
        }
    }

    pub fn unbind_mcp_session(&self, mcp_session_id: &str) {
        if mcp_session_id.trim().is_empty() {
            return;
        }
        let sid_hash = hash_member_token(mcp_session_id);
        if let Ok(mut guard) = self.state.write() {
            guard.mcp_session_to_nick.remove(&sid_hash);
        }
    }

    pub fn begin_mcp_tool_call<'a>(
        &'a self,
        mcp_session_id: &str,
        tool_name: &str,
    ) -> Option<WorkLeaseGuard<'a>> {
        self.begin_mcp_tool_call_with_context(Some(mcp_session_id), None, tool_name)
    }

    pub fn begin_mcp_tool_call_with_context<'a>(
        &'a self,
        mcp_session_id: Option<&str>,
        client_key: Option<&str>,
        tool_name: &str,
    ) -> Option<WorkLeaseGuard<'a>> {
        let clean_sid = mcp_session_id.map(str::trim).filter(|s| !s.is_empty());
        let clean_ck = client_key.map(str::trim).filter(|s| !s.is_empty());
        if clean_sid.is_none() && clean_ck.is_none() {
            return None;
        }
        let now = now_ms();
        let (work_session, emit_activity_role) = {
            let mut guard = self.state.write().ok()?;
            guard.prune_expired(now);
            let matched_nick = clean_sid
                .and_then(|sid| {
                    let sid_hash = hash_member_token(sid);
                    guard.mcp_session_to_nick.get(&sid_hash).cloned()
                })
                .filter(|nick| guard.members.contains_key(nick))
                .or_else(|| {
                    let ck = clean_ck?;
                    let matching: Vec<(&String, &MemberSession)> = guard
                        .members
                        .iter()
                        .filter(|(_, m)| {
                            m.role == Role::Agent
                                && !m.is_expired(now)
                                && m.client_key.as_deref() == Some(ck)
                        })
                        .collect();
                    if matching.len() == 1 {
                        return matching.first().map(|(nick, _)| (*nick).clone());
                    }
                    if matching.len() > 1 {
                        let non_polling: Vec<&String> = matching
                            .iter()
                            .filter(|(_, m)| m.active_polls == 0)
                            .map(|(nick, _)| *nick)
                            .collect();
                        if non_polling.len() == 1 {
                            return non_polling.first().map(|nick| (*nick).clone());
                        }
                    }
                    None
                })?;
            let session = guard.members.get_mut(&matched_nick)?;
            let was_idle = session.active_tool_calls == 0;
            session.active_tool_calls = session.active_tool_calls.saturating_add(1);
            session.active_tools.push(tool_name.to_string());
            session.last_seen_ms = now;
            (
                (session.nick.clone(), session.session_uid),
                was_idle.then_some(session.role),
            )
        };
        if let Some(role) = emit_activity_role {
            let _ = self.events.send(HubEvent::ActivityChanged { role });
        }
        Some(WorkLeaseGuard {
            hub: self,
            session: Some(work_session),
            tool_name: tool_name.to_string(),
        })
    }
}

pub struct WorkLeaseGuard<'a> {
    hub: &'a ExchangeHub,
    session: Option<(String, u64)>,
    tool_name: String,
}

impl Drop for WorkLeaseGuard<'_> {
    fn drop(&mut self) {
        let Some((nick, session_uid)) = self.session.take() else {
            return;
        };
        let now = now_ms();
        let mut emit_activity_role = None;
        if let Ok(mut guard) = self.hub.state.write()
            && let Some(session) = guard.members.get_mut(&nick)
            && session.session_uid == session_uid
        {
            session.active_tool_calls = session.active_tool_calls.saturating_sub(1);
            if let Some(pos) = session
                .active_tools
                .iter()
                .rposition(|t| t == &self.tool_name)
            {
                session.active_tools.remove(pos);
            }
            session.last_seen_ms = now;
            if session.active_tool_calls == 0 {
                emit_activity_role = Some(session.role);
            }
        }
        if let Some(role) = emit_activity_role {
            let _ = self.hub.events.send(HubEvent::ActivityChanged { role });
        }
    }
}

struct CollectQuery<'a> {
    viewer_nick: Option<&'a str>,
    is_agent: bool,
    compact: bool,
    target_rooms: &'a BTreeSet<String>,
    restrict_to_target_rooms: bool,
    include_user_dms: bool,
    include_unjoined_mentions: bool,
    since_seq: u64,
    mentions_only: bool,
    include_self: bool,
    limit: usize,
    include_state: bool,
    is_admin: bool,
}

fn visible_rooms_suffix(state: &HubState, viewer: Option<&str>, is_admin: bool) -> String {
    let mut visible: Vec<&str> = state
        .rooms
        .values()
        .filter(|r| !r.is_dm && r.can_access(viewer, is_admin))
        .map(|r| r.name.as_str())
        .collect();
    if visible.is_empty() {
        return String::new();
    }
    visible.sort_unstable();
    visible.truncate(20);
    format!(" (visible rooms: {})", visible.join(", "))
}

fn empty_poll_result(next_seq: u64) -> PollResult {
    PollResult {
        messages: Vec::new(),
        next_seq,
        server_ts_ms: now_ms(),
        online_count: 0,
        rooms: None,
        members: None,
        lease_expires_at_ms: None,
        next_action: None,
    }
}

fn validate_message_text(raw: &str) -> Result<String, ExchangeError> {
    let text = raw.trim().to_string();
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
    Ok(text)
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
