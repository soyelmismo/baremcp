use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::cli::WatchArgs;
use super::rpc::McpHttpClient;
use super::session::{
    SessionContext, ensure_parent_dir, is_invalid_member_token_error, require_exchange_session,
    update_session_last_seq, write_bytes_0600, write_file_0600,
};
use super::{format_chat_message, parse_rooms_csv};

const MAX_WATCH_BACKOFF_SECS: u64 = 60;
pub const DEFAULT_AUTO_ACK_REPLY: &str = "OK (daemon activo; LLM en pausa)";
pub const AUTO_ACK_MAX_AGE_SECS: u64 = 600;

pub fn next_watch_backoff_secs(current_secs: u64) -> u64 {
    if current_secs == 0 {
        2
    } else {
        current_secs.saturating_mul(2).min(MAX_WATCH_BACKOFF_SECS)
    }
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn contains_mention_token(text: &str, target: &str) -> bool {
    let target_lower = target.trim().trim_start_matches('@').to_ascii_lowercase();
    if target_lower.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'.' | b'_' | b'-'))
            {
                end += 1;
            }
            if end > start && text[start..end].eq_ignore_ascii_case(&target_lower) {
                return true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

/// Returns `Some(true)` if `@<self_nick>` is explicitly mentioned or the message is an
/// incoming private DM (urgent), `Some(false)` if `@all` is mentioned, or `None` if neither.
pub fn classify_mention(msg: &Value, self_nick: &str) -> Option<bool> {
    let norm_self = self_nick
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    if !norm_self.is_empty()
        && let Some(sender) = msg.get("from").and_then(Value::as_str)
        && sender.trim().trim_start_matches('@').to_ascii_lowercase() == norm_self
    {
        return None;
    }
    let is_dm = msg.get("is_dm").and_then(Value::as_bool).unwrap_or(false)
        || msg
            .get("room")
            .and_then(Value::as_str)
            .is_some_and(|r| r.starts_with(crate::exchange::DM_ROOM_PREFIX));
    if is_dm {
        return Some(true);
    }
    let mut has_self = false;
    let mut has_all = false;

    if let Some(arr) = msg.get("mentions").and_then(Value::as_array) {
        for m in arr.iter().filter_map(Value::as_str) {
            let norm = m.trim().trim_start_matches('@').to_ascii_lowercase();
            if norm == norm_self && !norm_self.is_empty() {
                has_self = true;
            } else if norm == "all" {
                has_all = true;
            }
        }
    }
    if let Some(text) = msg.get("text").and_then(Value::as_str) {
        if !norm_self.is_empty() && contains_mention_token(text, &norm_self) {
            has_self = true;
        }
        if contains_mention_token(text, "all") {
            has_all = true;
        }
    }

    if has_self {
        Some(true)
    } else if has_all {
        Some(false)
    } else {
        None
    }
}

fn contains_rollcall_keyword(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("quien sigue") || lower.contains("quién sigue") {
        return true;
    }
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| matches!(w, "ping" | "ok" | "responda"))
}

pub fn should_auto_ack(
    now_ms: u64,
    msg: &Value,
    self_nick: &str,
    from_filter: Option<&str>,
    last_ack_ms: Option<u64>,
    cooldown_secs: u64,
    max_age_secs: u64,
) -> bool {
    let norm_self = self_nick
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase();
    let Some(sender) = msg.get("from").and_then(Value::as_str) else {
        return false;
    };
    let norm_sender = sender.trim().trim_start_matches('@').to_ascii_lowercase();
    if norm_sender.is_empty() || norm_sender == norm_self {
        return false;
    }
    if let Some(expected) = from_filter.filter(|s| !s.trim().is_empty()) {
        let norm_expected = expected.trim().trim_start_matches('@').to_ascii_lowercase();
        if norm_sender != norm_expected {
            return false;
        }
    }
    let Some(ts_ms) = msg.get("ts_ms").and_then(Value::as_u64) else {
        return false;
    };
    if now_ms.saturating_sub(ts_ms) > max_age_secs.saturating_mul(1000) {
        return false;
    }
    if let Some(prev_ack) = last_ack_ms
        && now_ms.saturating_sub(prev_ack) < cooldown_secs.saturating_mul(1000)
    {
        return false;
    }
    if classify_mention(msg, self_nick).is_none() {
        return false;
    }
    let Some(text) = msg.get("text").and_then(Value::as_str) else {
        return false;
    };
    contains_rollcall_keyword(text)
}

pub fn append_jsonl_0600(path: &Path, val: &Value) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let mut line =
        serde_json::to_string(val).map_err(|e| format!("failed to serialize JSONL record: {e}"))?;
    line.push('\n');
    write_bytes_0600(path, line.as_bytes(), true)
}

pub fn write_heartbeat_0600(
    path: &Path,
    pid: u32,
    nick: &str,
    last_seq: Option<u64>,
    updated_at_ms: u64,
    lease_expires_at_ms: Option<u64>,
    online: Option<u64>,
) -> Result<(), String> {
    let payload = json!({
        "pid": pid,
        "nick": nick,
        "last_seq": last_seq,
        "updated_at_ms": updated_at_ms,
        "lease_expires_at_ms": lease_expires_at_ms,
        "online": online
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("failed to serialize heartbeat: {e}"))?;
    write_file_0600(path, &bytes)
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn send_sigterm(pid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        let status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("failed to invoke kill -TERM {pid}: {e}"))?;
        if !status.success() {
            return Err(format!("kill -TERM {pid} exited with {status}"));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        Err("sending SIGTERM is only supported on Unix".to_string())
    }
}

struct PidFileGuard {
    path: Option<PathBuf>,
}

impl PidFileGuard {
    fn acquire(path: Option<PathBuf>) -> Result<Self, String> {
        if let Some(ref p) = path {
            let pid_str = format!(
                "{}
",
                std::process::id()
            );
            write_file_0600(p, pid_str.as_bytes())?;
        }
        Ok(Self { path })
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub(super) async fn run_watch_control(args: &WatchArgs) -> Result<i32, String> {
    let pid_path = args
        .pid_file
        .as_deref()
        .ok_or_else(|| "chat watch --status / --stop requires --pid-file <path>".to_string())?;

    if args.status {
        let Ok(raw) = std::fs::read_to_string(pid_path) else {
            println!("stopped (no pid file at {})", pid_path.display());
            return Ok(1);
        };
        let pid = raw.trim().parse::<u32>().unwrap_or(0);
        let running = is_pid_alive(pid);
        if running {
            println!("running (pid={pid}, pid_file={})", pid_path.display());
        } else {
            println!("stopped (stale pid={pid}, pid_file={})", pid_path.display());
        }
        if let Some(hb_path) = args.heartbeat.as_deref()
            && let Ok(hb_raw) = std::fs::read_to_string(hb_path)
            && let Ok(hb) = serde_json::from_str::<Value>(&hb_raw)
        {
            let nick = hb.get("nick").and_then(Value::as_str).unwrap_or("?");
            let last_seq = hb.get("last_seq").and_then(Value::as_u64).unwrap_or(0);
            let updated = hb.get("updated_at_ms").and_then(Value::as_u64).unwrap_or(0);
            let lease_exp = hb
                .get("lease_expires_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            println!(
                "heartbeat: nick=@{nick}, last_seq={last_seq}, updated_at_ms={updated}, lease_expires_at_ms={lease_exp}"
            );
        }
        return Ok(i32::from(!running));
    }

    let Ok(raw) = std::fs::read_to_string(pid_path) else {
        println!("not running (no pid file at {})", pid_path.display());
        return Ok(0);
    };
    let pid = raw.trim().parse::<u32>().unwrap_or(0);
    if !is_pid_alive(pid) {
        let _ = std::fs::remove_file(pid_path);
        println!("not running (cleaned stale pid={pid})");
        return Ok(0);
    }
    send_sigterm(pid)?;
    for _ in 0..30 {
        if !is_pid_alive(pid) {
            let _ = std::fs::remove_file(pid_path);
            println!("stopped (pid={pid})");
            return Ok(0);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!("baremcp chat watch: sent SIGTERM to pid={pid}, still shutting down");
    Ok(0)
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub(super) async fn run_watch(
    client: &mut McpHttpClient,
    args: WatchArgs,
    as_json: bool,
    session_ctx: &SessionContext,
) -> Result<i32, String> {
    let url = client.cfg.mcp_url.clone();
    let session_path = session_ctx.path.as_path();
    let mut sess = require_exchange_session(session_path, &url)?;
    let _pid_guard = PidFileGuard::acquire(args.pid_file.clone())?;

    let mut base_params = Map::new();
    base_params.insert("action".to_string(), json!("poll"));
    base_params.insert("timeout_secs".to_string(), json!(args.timeout));
    if let Some(rooms_csv) = args.rooms.as_deref() {
        let list = parse_rooms_csv(rooms_csv);
        if !list.is_empty() {
            base_params.insert("rooms".to_string(), json!(list));
        }
    }

    let req_timeout = args.timeout.saturating_add(15);
    let mut backoff_secs: u64 = 0;
    let mut lease_expires_at_ms: Option<u64> = None;
    let mut resume_since_seq: Option<u64> = None;
    let mut last_ack_ms: Option<u64> = None;
    let mut stdout = io::stdout();

    loop {
        if let Some(exp) = lease_expires_at_ms
            && now_epoch_ms().saturating_add(30_000) >= exp
        {
            let hb_res = client
                .call_exchange(
                    json!({
                        "action": "heartbeat",
                        "member_token": sess.member_token
                    }),
                    30,
                )
                .await;
            match hb_res {
                Ok(hb_data) => {
                    if let Some(new_exp) = hb_data.get("expires_at_ms").and_then(Value::as_u64) {
                        lease_expires_at_ms = Some(new_exp);
                    }
                }
                Err(err) if is_invalid_member_token_error(&err) => {
                    if let Ok(refreshed) = client.re_register_session(session_path, &sess).await {
                        sess = refreshed;
                        resume_since_seq = sess.last_seq;
                        lease_expires_at_ms = None;
                    }
                }
                Err(_) => {}
            }
        }

        let mut params = base_params.clone();
        params.insert("member_token".to_string(), json!(sess.member_token));
        if let Some(seq) = resume_since_seq {
            params.insert("since_seq".to_string(), json!(seq));
        }

        let poll_fut = client.call_exchange(Value::Object(params), req_timeout);
        let res = tokio::select! {
            r = poll_fut => r,
            () = wait_for_shutdown_signal() => {
                return Ok(0);
            }
        };

        match res {
            Ok(data) => {
                backoff_secs = 0;
                resume_since_seq = None;
                if let Some(exp) = data.get("lease_expires_at_ms").and_then(Value::as_u64) {
                    lease_expires_at_ms = Some(exp);
                }
                if data.get("kicked").and_then(Value::as_bool) == Some(true) {
                    let _ = std::fs::remove_file(session_path);
                    if as_json {
                        let _ = writeln!(stdout, "{data}");
                    } else {
                        let reason = data
                            .get("kick_reason")
                            .and_then(Value::as_str)
                            .unwrap_or("te pidieron que salgas, puedes terminar tu turno");
                        let _ = writeln!(stdout, "[kicked] {reason}");
                    }
                    let _ = stdout.flush();
                    break Ok(0);
                }
                let next_seq = data.get("next_seq").and_then(Value::as_u64);
                update_session_last_seq(session_path, &mut sess, next_seq);

                let msgs = data
                    .get("messages")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if msgs.is_empty() && !args.quiet_empty && !as_json {
                    let online = data
                        .get("online_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let seq_disp = next_seq.unwrap_or(0);
                    let _ = writeln!(stdout, "(idle; online={online}, next_seq={seq_disp})");
                    let _ = stdout.flush();
                }

                for msg in &msgs {
                    if as_json {
                        let _ = writeln!(stdout, "{msg}");
                    } else {
                        let _ = writeln!(stdout, "{}", format_chat_message(msg));
                    }
                    let _ = stdout.flush();

                    if let Some(ref ev_path) = args.events
                        && let Err(e) = append_jsonl_0600(ev_path, msg)
                    {
                        eprintln!("baremcp chat watch: failed to append events: {e}");
                    }

                    if let Some(ref men_path) = args.mentions
                        && let Some(urgent) = classify_mention(msg, &sess.nick)
                    {
                        let mut rec = msg.clone();
                        if let Some(obj) = rec.as_object_mut() {
                            obj.insert("urgent".to_string(), json!(urgent));
                        }
                        if let Err(e) = append_jsonl_0600(men_path, &rec) {
                            eprintln!("baremcp chat watch: failed to append mentions: {e}");
                        }
                    }

                    if args.auto_ack {
                        let now = now_epoch_ms();
                        if should_auto_ack(
                            now,
                            msg,
                            &sess.nick,
                            args.auto_ack_from.as_deref(),
                            last_ack_ms,
                            args.auto_ack_cooldown,
                            AUTO_ACK_MAX_AGE_SECS,
                        ) {
                            let target_room =
                                msg.get("room").and_then(Value::as_str).unwrap_or("general");
                            let mut ack_params = Map::new();
                            ack_params.insert("action".to_string(), json!("send"));
                            ack_params.insert("room".to_string(), json!(target_room));
                            ack_params.insert("text".to_string(), json!(args.auto_ack_reply));
                            match client
                                .call_exchange_with_session(
                                    session_path,
                                    &mut sess,
                                    &mut ack_params,
                                    30,
                                )
                                .await
                            {
                                Ok(_) => {
                                    last_ack_ms = Some(now);
                                }
                                Err(e) => {
                                    eprintln!("baremcp chat watch: auto-ack send failed: {e}");
                                }
                            }
                        }
                    }
                }

                if let Some(ref hb_path) = args.heartbeat {
                    let online = data.get("online_count").and_then(Value::as_u64);
                    if let Err(e) = write_heartbeat_0600(
                        hb_path,
                        std::process::id(),
                        &sess.nick,
                        sess.last_seq,
                        now_epoch_ms(),
                        lease_expires_at_ms,
                        online,
                    ) {
                        eprintln!("baremcp chat watch: failed to write heartbeat: {e}");
                    }
                }
            }
            Err(e) if is_invalid_member_token_error(&e) => {
                match client.re_register_session(session_path, &sess).await {
                    Ok(refreshed) => {
                        sess = refreshed;
                        resume_since_seq = sess.last_seq;
                        lease_expires_at_ms = None;
                        backoff_secs = 0;
                        eprintln!(
                            "baremcp chat watch: session expired, re-registered @{} (resuming since_seq={:?})",
                            sess.nick, resume_since_seq
                        );
                    }
                    Err(re_err) => {
                        backoff_secs = next_watch_backoff_secs(backoff_secs);
                        eprintln!(
                            "baremcp chat watch: re-register failed: {re_err}; retrying in {backoff_secs}s"
                        );
                        tokio::select! {
                            () = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                            () = wait_for_shutdown_signal() => { return Ok(0); }
                        }
                    }
                }
            }
            Err(e) => {
                backoff_secs = next_watch_backoff_secs(backoff_secs);
                eprintln!("baremcp chat watch: {e}; retrying in {backoff_secs}s");
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                    () = wait_for_shutdown_signal() => { return Ok(0); }
                }
            }
        }
    }
}
