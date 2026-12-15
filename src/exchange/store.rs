use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::model::{
    MAX_HUMAN_DEVICE_TOKENS, MAX_ROOM_HISTORY_IN_MEM, MAX_TTL_SECS, MIN_TTL_SECS, MS_PER_DAY,
    Message, NickProfile, PersistedRoomMeta, PersistedSession, Role, normalize_assigned_role,
    normalize_nick, normalize_room,
};

fn is_valid_token_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Serialize, Deserialize)]
struct RoomsFile {
    rooms: Vec<PersistedRoomMeta>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProfilesFile {
    profiles: Vec<NickProfile>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionsFile {
    sessions: Vec<PersistedSession>,
}

pub struct LoadedState {
    pub rooms: Vec<PersistedRoomMeta>,
    pub profiles: BTreeMap<String, String>,
    pub sessions: Vec<PersistedSession>,
    pub messages: BTreeMap<String, VecDeque<Message>>,
    pub max_seq: u64,
}

pub fn default_exchange_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("baremcp").join("exchange");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".config")
            .join("baremcp")
            .join("exchange");
    }
    PathBuf::from(".baremcp-exchange")
}

fn ensure_private_dir(path: &Path, label: &str) -> Result<(), String> {
    fs::create_dir_all(path)
        .map_err(|e| format!("failed to create {label} '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "failed to set permissions on {label} '{}': {e}",
                path.display()
            )
        })?;
    }
    Ok(())
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut tmp_name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("exchange"));
    tmp_name.push(format!(".tmp.{}", uuid::Uuid::new_v4().simple()));
    let tmp_path = path.with_file_name(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write '{}': {e}", tmp_path.display()));
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to commit '{}': {e}", path.display())
    })
}

pub fn load_state(dir: &Path, retention_days: u64, now_ms: u64) -> Result<LoadedState, String> {
    let mut loaded = LoadedState {
        rooms: Vec::new(),
        profiles: BTreeMap::new(),
        sessions: Vec::new(),
        messages: BTreeMap::new(),
        max_seq: 0,
    };

    let meta_path = dir.join("rooms.json");
    match fs::read_to_string(&meta_path) {
        Ok(content) => {
            let parsed = serde_json::from_str::<RoomsFile>(&content).map_err(|e| {
                format!(
                    "failed to parse rooms metadata '{}': {e}",
                    meta_path.display()
                )
            })?;
            loaded.rooms = parsed.rooms;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "failed to read rooms metadata '{}': {e}",
                meta_path.display()
            ));
        }
    }

    let profiles_path = dir.join("profiles.json");
    if let Ok(content) = fs::read_to_string(&profiles_path)
        && let Ok(parsed) = serde_json::from_str::<ProfilesFile>(&content)
    {
        for p in parsed.profiles {
            if let Ok(nick) = normalize_nick(&p.nick)
                && let Ok(Some(role)) = normalize_assigned_role(&p.assigned_role)
            {
                loaded.profiles.insert(nick, role);
            }
        }
    }

    let sessions_path = dir.join("sessions.json");
    if let Ok(content) = fs::read_to_string(&sessions_path)
        && let Ok(parsed) = serde_json::from_str::<SessionsFile>(&content)
    {
        for mut s in parsed.sessions {
            let Ok(norm_nick) = normalize_nick(&s.nick) else {
                continue;
            };
            if !is_valid_token_hash(&s.token_hash) {
                continue;
            }
            if s.role != Role::Human {
                s.extra_token_hashes.clear();
            } else {
                let mut deduped = Vec::new();
                for h in s.extra_token_hashes.drain(..) {
                    if is_valid_token_hash(&h) && h != s.token_hash && !deduped.contains(&h) {
                        deduped.push(h);
                    }
                }
                let max_extra = MAX_HUMAN_DEVICE_TOKENS.saturating_sub(1);
                if deduped.len() > max_extra {
                    let drop_count = deduped.len().saturating_sub(max_extra);
                    deduped.drain(..drop_count);
                }
                s.extra_token_hashes = deduped;
            }
            s.nick = norm_nick;
            s.ttl_secs = s.ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
            let expires_at = s
                .last_seen_ms
                .saturating_add(s.ttl_secs.saturating_mul(1000));
            if now_ms < expires_at {
                loaded.sessions.push(s);
            }
        }
    }

    let cutoff_ms = now_ms.saturating_sub(retention_days.saturating_mul(MS_PER_DAY));
    let rooms_dir = dir.join("rooms");
    if let Ok(entries) = fs::read_dir(&rooms_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("jsonl") {
                continue;
            }
            let Some(raw_room_name) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(room_name) = normalize_room(raw_room_name) else {
                continue;
            };
            let Ok(file) = fs::File::open(&path) else {
                continue;
            };
            let mut reader = BufReader::new(file);
            let mut ring = VecDeque::new();
            let mut retained_lines = Vec::new();
            let mut dropped_any = false;
            let mut io_error = false;
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {
                        let Ok(line) = std::str::from_utf8(&buf) else {
                            dropped_any = true;
                            continue;
                        };
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(msg) = serde_json::from_str::<Message>(trimmed) {
                            if msg.seq > loaded.max_seq {
                                loaded.max_seq = msg.seq;
                            }
                            if msg.ts_ms < cutoff_ms {
                                dropped_any = true;
                                continue;
                            }
                            retained_lines.push(trimmed.to_string());
                            if ring.len() >= MAX_ROOM_HISTORY_IN_MEM {
                                ring.pop_front();
                            }
                            ring.push_back(msg);
                        } else {
                            dropped_any = true;
                        }
                    }
                    Err(_) => {
                        io_error = true;
                        break;
                    }
                }
            }
            if dropped_any && !io_error {
                let _ = rewrite_jsonl(&path, &retained_lines);
            }
            loaded.messages.insert(room_name, ring);
        }
    }

    Ok(loaded)
}

fn rewrite_jsonl(path: &Path, lines: &[String]) -> Result<(), String> {
    let mut payload = String::new();
    for line in lines {
        payload.push_str(line);
        payload.push('\n');
    }
    atomic_write(path, payload.as_bytes())
}

pub fn save_rooms_meta(dir: &Path, rooms: &[PersistedRoomMeta]) -> Result<(), String> {
    ensure_private_dir(dir, "exchange dir")?;
    let payload = serde_json::to_string_pretty(&RoomsFile {
        rooms: rooms.to_vec(),
    })
    .map_err(|e| format!("failed to serialize rooms metadata: {e}"))?;

    let final_path = dir.join("rooms.json");
    atomic_write(&final_path, payload.as_bytes())
}

pub fn save_profiles(dir: &Path, profiles: &BTreeMap<String, String>) -> Result<(), String> {
    ensure_private_dir(dir, "exchange dir")?;
    let list: Vec<NickProfile> = profiles
        .iter()
        .map(|(nick, assigned_role)| NickProfile {
            nick: nick.clone(),
            assigned_role: assigned_role.clone(),
        })
        .collect();
    let payload = serde_json::to_string_pretty(&ProfilesFile { profiles: list })
        .map_err(|e| format!("failed to serialize profiles: {e}"))?;

    let final_path = dir.join("profiles.json");
    atomic_write(&final_path, payload.as_bytes())
}

pub fn save_sessions(dir: &Path, sessions: &[PersistedSession]) -> Result<(), String> {
    ensure_private_dir(dir, "exchange dir")?;
    let payload = serde_json::to_string_pretty(&SessionsFile {
        sessions: sessions.to_vec(),
    })
    .map_err(|e| format!("failed to serialize sessions: {e}"))?;

    let final_path = dir.join("sessions.json");
    atomic_write(&final_path, payload.as_bytes())
}

pub fn rename_room_log(dir: &Path, old_name: &str, new_name: &str) -> Result<(), String> {
    let old_norm = normalize_room(old_name).map_err(|e| format!("invalid old room name: {e}"))?;
    let new_norm = normalize_room(new_name).map_err(|e| format!("invalid new room name: {e}"))?;
    if old_norm == new_norm {
        return Ok(());
    }
    let rooms_dir = dir.join("rooms");
    let old_path = rooms_dir.join(format!("{old_norm}.jsonl"));
    let new_path = rooms_dir.join(format!("{new_norm}.jsonl"));
    let file = match fs::File::open(&old_path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "failed to open '{}' for rename: {e}",
                old_path.display()
            ));
        }
    };
    ensure_private_dir(&rooms_dir, "exchange rooms dir")?;
    let mut reader = BufReader::new(file);
    let mut rewritten = Vec::new();
    let mut raw_buf = Vec::new();
    loop {
        raw_buf.clear();
        match reader.read_until(b'\n', &mut raw_buf) {
            Ok(0) => break,
            Ok(_) => {
                while matches!(raw_buf.last(), Some(b'\n' | b'\r')) {
                    raw_buf.pop();
                }
                let Ok(line) = String::from_utf8(raw_buf.clone()) else {
                    continue;
                };
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(mut msg) = serde_json::from_str::<Message>(&line) {
                    msg.room = new_norm.clone();
                    if let Ok(serialized) = serde_json::to_string(&msg) {
                        rewritten.push(serialized);
                    }
                }
            }
            Err(e) => {
                return Err(format!(
                    "failed to read '{}' during rename: {e}",
                    old_path.display()
                ));
            }
        }
    }
    rewrite_jsonl(&new_path, &rewritten)?;
    match fs::remove_file(&old_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed to remove old room log '{}': {e}",
            old_path.display()
        )),
    }
}

pub fn delete_room_log(dir: &Path, room_name: &str) -> Result<(), String> {
    let norm = normalize_room(room_name).map_err(|e| format!("invalid room name: {e}"))?;
    let path = dir.join("rooms").join(format!("{norm}.jsonl"));
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed to delete room log '{}': {e}",
            path.display()
        )),
    }
}

pub fn append_message(dir: &Path, msg: &Message) -> Result<(), String> {
    let room_name =
        normalize_room(&msg.room).map_err(|e| format!("invalid room name for message: {e}"))?;
    ensure_private_dir(dir, "exchange dir")?;
    let rooms_dir = dir.join("rooms");
    ensure_private_dir(&rooms_dir, "exchange rooms dir")?;
    let mut line =
        serde_json::to_string(msg).map_err(|e| format!("failed to serialize message: {e}"))?;
    line.push('\n');

    let path = rooms_dir.join(format!("{room_name}.jsonl"));
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("failed to append '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct CookieSessionsFile {
    sessions: std::collections::HashMap<String, u64>,
}

pub fn load_cookie_sessions(dir: &Path, now_ms: u64) -> std::collections::HashMap<String, u64> {
    let path = dir.join("cookie_sessions.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return std::collections::HashMap::new();
    };
    let Ok(parsed) = serde_json::from_str::<CookieSessionsFile>(&raw) else {
        return std::collections::HashMap::new();
    };
    parsed
        .sessions
        .into_iter()
        .filter(|(k, exp)| !k.trim().is_empty() && *exp > now_ms)
        .collect()
}

pub fn save_cookie_sessions(
    dir: &Path,
    sessions: &std::collections::HashMap<String, u64>,
) -> Result<(), String> {
    ensure_private_dir(dir, "exchange dir")?;
    let payload = serde_json::to_string_pretty(&CookieSessionsFile {
        sessions: sessions.clone(),
    })
    .map_err(|e| format!("failed to serialize cookie sessions: {e}"))?;
    let final_path = dir.join("cookie_sessions.json");
    atomic_write(&final_path, payload.as_bytes())
}
