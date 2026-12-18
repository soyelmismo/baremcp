use std::io::{self, Read};

use serde_json::{Map, Value, json};

use super::cli::ChatSubcommand;
use super::rpc::McpHttpClient;
use super::session::{
    ExchangeSession, SessionContext, clear_exchange_session, is_invalid_member_token_error,
    parse_registered_session, read_exchange_session, record_session_room, require_exchange_session,
    save_exchange_session, sync_session_rooms_from_array, update_session_last_seq,
};
use super::watch::run_watch;
use super::{format_chat_message, parse_rooms_csv, print_json};

fn read_text_or_stdin(text: String) -> Result<String, String> {
    if text == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        Ok(text)
    }
}

fn apply_target_room_or_dm(
    params: &mut Map<String, Value>,
    room: Option<String>,
    to: Option<String>,
) -> Result<Option<String>, String> {
    if let Some(target_nick) = to {
        let trimmed = target_nick.trim();
        if trimmed.is_empty() {
            return Err("--to requires a non-empty target nick".to_string());
        }
        params.insert("target_nick".to_string(), json!(trimmed));
        Ok(None)
    } else {
        let r = room.unwrap_or_else(|| "general".to_string());
        params.insert("room".to_string(), json!(r));
        Ok(Some(r))
    }
}

fn print_empty_poll_status(data: &Value, explicit_rooms: &[String], session_rooms: &[String]) {
    let online = data
        .get("online_count")
        .or_else(|| data.get("online"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let next_seq = data.get("next_seq").and_then(Value::as_u64).unwrap_or(0);
    let rooms_label = if !explicit_rooms.is_empty() {
        explicit_rooms.join(",")
    } else if !session_rooms.is_empty() {
        session_rooms.join(",")
    } else {
        "general".to_string()
    };
    println!("(no new messages; online={online}, rooms={rooms_label}, next_seq={next_seq})");
}

pub(super) async fn run_chat(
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
            if !sync_session_rooms_from_array(session_path, &mut sess, &data) {
                record_session_room(session_path, &mut sess, &joined_room, true);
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
            if !sync_session_rooms_from_array(session_path, &mut sess, &data) {
                sess.rooms.retain(|r| !r.eq_ignore_ascii_case(&parted_room));
                let _ = save_exchange_session(session_path, &sess);
            }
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
            record_session_room(session_path, &mut sess, &created_room, true);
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
            if data.get("kicked").and_then(Value::as_bool) == Some(true) {
                let _ = std::fs::remove_file(session_path);
                if as_json {
                    print_json(&data)?;
                } else {
                    let reason = data
                        .get("kick_reason")
                        .and_then(Value::as_str)
                        .unwrap_or("te pidieron que salgas, puedes terminar tu turno");
                    println!("[kicked] {reason}");
                }
                return Ok(0);
            }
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
                print_empty_poll_status(&data, &explicit_rooms, &sess.rooms);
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
            let body_text = read_text_or_stdin(text)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("send"));
            let target_room = apply_target_room_or_dm(&mut params, room, to)?;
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
            {
                record_session_room(session_path, &mut sess, &r, true);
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
            let body_text = read_text_or_stdin(text)?;
            let mut params = Map::new();
            params.insert("action".to_string(), json!("send_and_poll"));
            params.insert("timeout_secs".to_string(), json!(timeout));
            let target_room = apply_target_room_or_dm(&mut params, room, to)?;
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
            {
                record_session_room(session_path, &mut sess, &r, false);
            }
            update_session_last_seq(
                session_path,
                &mut sess,
                data.get("next_seq").and_then(Value::as_u64),
            );
            let was_kicked = data.get("kicked").and_then(Value::as_bool) == Some(true);
            if was_kicked {
                let _ = std::fs::remove_file(session_path);
            }
            if as_json {
                print_json(&data)?;
                return Ok(0);
            }
            if let Some(sent) = data.get("sent") {
                println!("{}", format_chat_message(sent));
            }
            if was_kicked {
                let reason = data
                    .get("kick_reason")
                    .and_then(Value::as_str)
                    .unwrap_or("te pidieron que salgas, puedes terminar tu turno");
                println!("[kicked] {reason}");
                return Ok(0);
            }
            let msgs = data
                .get("messages")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if msgs.is_empty() {
                if !quiet_empty {
                    print_empty_poll_status(&data, &explicit_rooms, &sess.rooms);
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
