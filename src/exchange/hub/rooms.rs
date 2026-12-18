use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::Ordering;

use super::super::model::{
    DEFAULT_ROOM, DM_ROOM_PREFIX, ExchangeError, HubEvent, MAX_ALLOWED_MEMBERS, MAX_DM_ROOMS,
    MAX_HISTORY_LIMIT, MAX_ROOM_HISTORY_IN_MEM, MAX_ROOMS, Message, Role, RoomInfo, dm_room_name,
    is_dm_room_name, normalize_nick, normalize_room, normalize_topic, now_ms,
};
use super::super::store;
use super::state::RoomState;
use super::types::{CreateRoomParams, SendParams};
use super::{ExchangeHub, MAX_DM_ROOMS_PER_MEMBER, validate_message_text};

impl ExchangeHub {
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
}
