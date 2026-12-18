use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::Ordering;

use uuid::Uuid;

use super::super::model::{
    DEFAULT_KICK_REASON, DEFAULT_RECENT_LIMIT, DEFAULT_ROOM, ExchangeError, HubEvent,
    MAX_HUMAN_DEVICE_TOKENS, MAX_KICK_REASON_LEN, MAX_MEMBERS, MAX_PROFILES, MAX_RECENT_LIMIT,
    MemberInfo, Message, Role, is_dm_room_name, normalize_assigned_role, normalize_nick,
    normalize_room, normalize_tags, normalize_ttl, now_ms,
};
use super::state::MemberSession;
use super::types::{RegisterParams, RegisterResult, StateSnapshot};
use super::{
    AGENT_POLL_NEXT_ACTION, ExchangeHub, POLL_SESSION_PERSIST_INTERVAL_MS, build_agent_guide,
    hash_member_token,
};

impl ExchangeHub {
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
                agent_key_id: None,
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
        let (nick, _) = self.kick_with_reason(target_nick, member_token, is_admin, None)?;
        Ok(nick)
    }

    pub fn kick_with_reason(
        &self,
        target_nick: &str,
        member_token: Option<&str>,
        is_admin: bool,
        reason: Option<&str>,
    ) -> Result<(String, String), ExchangeError> {
        let target = normalize_nick(target_nick)?;
        let effective_reason = match reason.map(str::trim).filter(|r| !r.is_empty()) {
            Some(r) if r.chars().count() > MAX_KICK_REASON_LEN => {
                return Err(ExchangeError::InvalidParams(format!(
                    "kick reason exceeds {MAX_KICK_REASON_LEN} characters"
                )));
            }
            Some(r) => r.to_string(),
            None => DEFAULT_KICK_REASON.to_string(),
        };
        let now = now_ms();
        let (removed_nick, removed_uid) = {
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
            (session.nick, session.session_uid)
        };
        self.persist_sessions_latest();
        let _ = self.events.send(HubEvent::MemberKicked {
            nick: removed_nick.clone(),
            session_uid: removed_uid,
            reason: effective_reason.clone(),
        });
        let _ = self.events.send(HubEvent::PresenceChanged);
        Ok((removed_nick, effective_reason))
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
