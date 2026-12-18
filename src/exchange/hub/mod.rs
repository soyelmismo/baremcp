mod actions;
mod members;
mod messages;
mod poll;
mod room_admin;
mod rooms;
mod state;
mod types;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, broadcast, watch};

use super::keys::{AgentKeyRecord, AgentKeyStore, AgentKeyView, AuthenticatedAgentKey};
use super::model::{
    DEFAULT_RETENTION_DAYS, DEFAULT_ROOM, ExchangeError, HubEvent, MAX_CONCURRENT_POLLERS,
    MAX_HUMAN_DEVICE_TOKENS, MAX_MEMBERS, MAX_MESSAGE_LEN, MAX_POLL_TIMEOUT_ENV_CAP_SECS,
    MAX_POLL_TIMEOUT_SECS, MAX_RETENTION_DAYS, MIN_RETENTION_DAYS, Message, Role, is_dm_room_name,
    normalize_nick, normalize_room, now_ms,
};
use super::store;
use state::{HubState, MemberSession, RoomState};

pub use members::WorkLeaseGuard;
pub use types::{
    CreateRoomParams, ExchangeActionRequest, HistoryParams, PollParams, PollResult, RegisterParams,
    RegisterResult, SearchParams, SendParams, StateSnapshot,
};

pub(super) const EVENT_CHANNEL_CAPACITY: usize = 256;
pub(super) const POLL_LEASE_MARGIN_SECS: u64 = 15;
pub(super) const POLL_SESSION_PERSIST_INTERVAL_MS: u64 = 60_000;
pub(super) const MAX_POLLERS_PER_MEMBER: usize = 8;
pub(super) const MAX_POLL_ROOMS_FILTER: usize = 64;
pub(super) const MAX_DM_ROOMS_PER_MEMBER: usize = 32;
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

pub struct ExchangeHub {
    state: RwLock<HubState>,
    pub(super) events: broadcast::Sender<HubEvent>,
    pub(super) shutdown: watch::Sender<bool>,
    pub(super) poll_permits: Arc<Semaphore>,
    pub(super) disk_lock: Mutex<()>,
    pub(super) last_sessions_persist_ms: AtomicU64,
    pub(super) next_session_uid: AtomicU64,
    pub(super) store_dir: Option<PathBuf>,
    pub(super) agent_keys: AgentKeyStore,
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
                    agent_key_id: ps.agent_key_id,
                    pending_notices: VecDeque::new(),
                },
            );
        }

        let agent_keys = AgentKeyStore::new(store_dir.as_deref());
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
            agent_keys,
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

    pub fn authenticate_agent_key(&self, raw_token: &str) -> Option<AuthenticatedAgentKey> {
        self.agent_keys.authenticate(raw_token)
    }

    pub fn create_agent_key(
        &self,
        label: &str,
        scopes: &[String],
    ) -> Result<(AgentKeyRecord, String), ExchangeError> {
        self.agent_keys.create_key(label, scopes)
    }

    pub fn list_agent_keys(&self) -> Vec<AgentKeyView> {
        let mut by_key: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let now = now_ms();
        if let Ok(guard) = self.lock_read() {
            for session in guard.members.values() {
                if session.is_expired(now) {
                    continue;
                }
                if let Some(ref key_id) = session.agent_key_id {
                    by_key
                        .entry(key_id.clone())
                        .or_default()
                        .push(session.nick.clone());
                }
            }
        }
        for nicks in by_key.values_mut() {
            nicks.sort_unstable();
        }
        self.agent_keys.list_views(&by_key)
    }

    pub fn revoke_agent_key(
        &self,
        key_id: &str,
    ) -> Result<(AgentKeyRecord, Vec<String>), ExchangeError> {
        let rec = self.agent_keys.revoke_key(key_id)?;
        let kicked_nicks = self.kick_by_agent_key_id(
            &rec.id,
            "tu clave de acceso fue revocada, puedes terminar tu turno",
        );
        Ok((rec, kicked_nicks))
    }

    pub fn bind_agent_key_by_token(&self, member_token: &str, key_id: &str) {
        if key_id.is_empty() || member_token.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.lock_write()
            && let Ok(session) = guard.resolve_token_mut(member_token)
        {
            session.agent_key_id = Some(key_id.to_string());
        }
    }

    fn kick_by_agent_key_id(&self, key_id: &str, reason: &str) -> Vec<String> {
        let mut removed = Vec::new();
        if let Ok(mut guard) = self.lock_write() {
            let nicks: Vec<String> = guard
                .members
                .values()
                .filter(|s| s.agent_key_id.as_deref() == Some(key_id))
                .map(|s| s.nick.clone())
                .collect();
            for nick in nicks {
                if let Some(session) = guard.members.remove(&nick) {
                    guard.remove_session_tokens(&session);
                    guard.mcp_session_to_nick.retain(|_, n| n != &session.nick);
                    removed.push((session.nick, session.session_uid));
                }
            }
        }
        if !removed.is_empty() {
            self.persist_sessions_latest();
            for (nick, session_uid) in &removed {
                let _ = self.events.send(HubEvent::MemberKicked {
                    nick: nick.clone(),
                    session_uid: *session_uid,
                    reason: reason.to_string(),
                });
            }
            let _ = self.events.send(HubEvent::PresenceChanged);
        }
        removed.into_iter().map(|(n, _)| n).collect()
    }

    pub fn notify_shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    pub(super) fn persist_rooms_latest(&self) {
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

    pub(super) fn persist_profiles_latest(&self) {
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

    pub(super) fn persist_sessions_latest(&self) {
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

    pub(super) fn persist_message(&self, msg: &Message) {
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

pub(super) fn empty_poll_result(next_seq: u64) -> PollResult {
    PollResult {
        messages: Vec::new(),
        next_seq,
        server_ts_ms: now_ms(),
        online_count: 0,
        rooms: None,
        members: None,
        lease_expires_at_ms: None,
        next_action: None,
        kicked: false,
        kick_reason: None,
    }
}

pub(super) fn kicked_poll_result(next_seq: u64, reason: String) -> PollResult {
    let next_action =
        format!("You were kicked: {reason}. Do NOT re-register; end your turn cleanly.");
    PollResult {
        messages: Vec::new(),
        next_seq,
        server_ts_ms: now_ms(),
        online_count: 0,
        rooms: None,
        members: None,
        lease_expires_at_ms: None,
        next_action: Some(next_action),
        kicked: true,
        kick_reason: Some(reason),
    }
}

pub(super) fn validate_message_text(raw: &str) -> Result<String, ExchangeError> {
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

pub(super) fn require_token(token: Option<String>, action: &str) -> Result<String, ExchangeError> {
    token
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| ExchangeError::InvalidParams(format!("{action} requires 'member_token'")))
}

pub(super) fn matches_mention(msg: &Message, viewer_nick: Option<&str>) -> bool {
    msg.mentions
        .iter()
        .any(|m| m == "all" || viewer_nick.is_some_and(|viewer| m.eq_ignore_ascii_case(viewer)))
}

pub(super) fn to_json_value<T: Serialize>(val: &T) -> Result<Value, ExchangeError> {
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
