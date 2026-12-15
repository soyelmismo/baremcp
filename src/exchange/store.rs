use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::model::{
    MAX_ROOM_HISTORY_IN_MEM, MAX_TTL_SECS, MIN_TTL_SECS, MS_PER_DAY, Message, NickProfile,
    PersistedRoomMeta, PersistedSession, normalize_assigned_role, normalize_nick, normalize_room,
};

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

pub fn load_state(dir: &Path, retention_days: u64, now_ms: u64) -> LoadedState {
    let mut loaded = LoadedState {
        rooms: Vec::new(),
        profiles: BTreeMap::new(),
        sessions: Vec::new(),
        messages: BTreeMap::new(),
        max_seq: 0,
    };

    let meta_path = dir.join("rooms.json");
    if let Ok(content) = fs::read_to_string(&meta_path)
        && let Ok(parsed) = serde_json::from_str::<RoomsFile>(&content)
    {
        loaded.rooms = parsed.rooms;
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
            if s.token_hash.len() != 64 || !s.token_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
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
            let reader = BufReader::new(file);
            let mut ring = VecDeque::new();
            let mut retained_lines = Vec::new();
            let mut dropped_any = false;
            for line in reader.lines().map_while(Result::ok) {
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
            if dropped_any {
                let _ = rewrite_jsonl(&path, &retained_lines);
            }
            loaded.messages.insert(room_name, ring);
        }
    }

    loaded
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
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create exchange dir '{}': {e}", dir.display()))?;
    let payload = serde_json::to_string_pretty(&RoomsFile {
        rooms: rooms.to_vec(),
    })
    .map_err(|e| format!("failed to serialize rooms metadata: {e}"))?;

    let final_path = dir.join("rooms.json");
    atomic_write(&final_path, payload.as_bytes())
}

pub fn save_profiles(dir: &Path, profiles: &BTreeMap<String, String>) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create exchange dir '{}': {e}", dir.display()))?;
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
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create exchange dir '{}': {e}", dir.display()))?;
    let payload = serde_json::to_string_pretty(&SessionsFile {
        sessions: sessions.to_vec(),
    })
    .map_err(|e| format!("failed to serialize sessions: {e}"))?;

    let final_path = dir.join("sessions.json");
    atomic_write(&final_path, payload.as_bytes())
}

pub fn append_message(dir: &Path, msg: &Message) -> Result<(), String> {
    let rooms_dir = dir.join("rooms");
    fs::create_dir_all(&rooms_dir).map_err(|e| {
        format!(
            "failed to create exchange rooms dir '{}': {e}",
            rooms_dir.display()
        )
    })?;
    let mut line =
        serde_json::to_string(msg).map_err(|e| format!("failed to serialize message: {e}"))?;
    line.push('\n');

    let path = rooms_dir.join(format!("{}.jsonl", msg.room));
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
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create exchange dir '{}': {e}", dir.display()))?;
    let payload = serde_json::to_string_pretty(&CookieSessionsFile {
        sessions: sessions.clone(),
    })
    .map_err(|e| format!("failed to serialize cookie sessions: {e}"))?;
    let final_path = dir.join("cookie_sessions.json");
    atomic_write(&final_path, payload.as_bytes())
}
