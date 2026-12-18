use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::broadcast;
use tokio::time::Instant;

use super::super::model::{
    DEFAULT_HISTORY_LIMIT, DEFAULT_POLL_TIMEOUT_SECS, ExchangeError, HubEvent, MAX_COALESCE_MS,
    MAX_HISTORY_LIMIT, Role, is_dm_room_name, normalize_room, now_ms,
};
use super::types::{PollParams, PollResult};
use super::{
    AGENT_POLL_NEXT_ACTION_BRIEF, ExchangeHub, MAX_POLL_ROOMS_FILTER, MAX_POLLERS_PER_MEMBER,
    POLL_LEASE_MARGIN_SECS, POLL_SESSION_PERSIST_INTERVAL_MS, effective_max_poll_timeout_secs,
    empty_poll_result, kicked_poll_result, matches_mention,
};

impl ExchangeHub {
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
                session: poll_session.clone(),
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
                        Ok(HubEvent::MemberKicked {
                            nick,
                            session_uid,
                            reason,
                        }) => {
                            if let Some((ref my_nick, my_uid)) = poll_session
                                && my_nick == &nick
                                && (session_uid == 0 || my_uid == session_uid)
                            {
                                drop(lease_guard);
                                return Ok(kicked_poll_result(effective_since, reason));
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
            kicked: false,
            kick_reason: None,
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
