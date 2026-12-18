use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::model::{ExchangeError, now_ms};
use crate::oauth::constant_time_eq;

const AGENT_KEYS_FILE: &str = "agent_keys.json";
const MAX_AGENT_KEYS: usize = 256;
const MAX_TOTAL_AGENT_KEYS: usize = 512;
const MAX_LABEL_LEN: usize = 64;
const KEY_PREFIX: &str = "bmcp_k_";
const KEY_HASH_DOMAIN: &[u8] = b"baremcp-agent-key-v1:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyScope {
    Exchange,
    Exec,
    Mcp,
    ListHosts,
}

impl KeyScope {
    pub const ALL: [Self; 4] = [Self::Exchange, Self::Exec, Self::Mcp, Self::ListHosts];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exchange => "exchange",
            Self::Exec => "exec",
            Self::Mcp => "mcp",
            Self::ListHosts => "list_hosts",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "exchange" => Some(Self::Exchange),
            "exec" => Some(Self::Exec),
            "mcp" => Some(Self::Mcp),
            "list_hosts" => Some(Self::ListHosts),
            _ => None,
        }
    }

    pub fn from_tool_name(tool_name: &str) -> Option<Self> {
        Self::parse(tool_name)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentKeyRecord {
    pub id: String,
    pub label: String,
    pub prefix: String,
    pub token_hash: String,
    pub scopes: Vec<KeyScope>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
}

impl AgentKeyRecord {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at_ms.is_some()
    }

    pub fn to_view(&self, active_nicks: Vec<String>) -> AgentKeyView {
        AgentKeyView {
            id: self.id.clone(),
            label: self.label.clone(),
            prefix: self.prefix.clone(),
            scopes: self.scopes.clone(),
            created_at_ms: self.created_at_ms,
            last_used_ms: self.last_used_ms,
            revoked_at_ms: self.revoked_at_ms,
            active_nicks,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentKeyView {
    pub id: String,
    pub label: String,
    pub prefix: String,
    pub scopes: Vec<KeyScope>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
    pub active_nicks: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedAgentKey {
    pub id: String,
    pub scopes: Vec<KeyScope>,
}

impl AuthenticatedAgentKey {
    pub fn has_scope(&self, scope: KeyScope) -> bool {
        self.scopes.contains(&scope)
    }
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub is_master: bool,
    pub key_id: Option<String>,
    pub scopes: Vec<KeyScope>,
}

impl AuthContext {
    pub fn master() -> Self {
        Self {
            is_master: true,
            key_id: None,
            scopes: KeyScope::ALL.to_vec(),
        }
    }

    pub fn from_agent_key(key: AuthenticatedAgentKey) -> Self {
        Self {
            is_master: false,
            key_id: Some(key.id),
            scopes: key.scopes,
        }
    }

    pub fn allows_tool(&self, tool_name: &str) -> bool {
        if self.is_master {
            return true;
        }
        KeyScope::from_tool_name(tool_name).is_some_and(|scope| self.scopes.contains(&scope))
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedAgentKeys {
    #[serde(default)]
    keys: Vec<AgentKeyRecord>,
}

struct AgentKeyEntry {
    record: AgentKeyRecord,
    last_used_ms: AtomicU64,
}

impl AgentKeyEntry {
    fn from_record(record: AgentKeyRecord) -> Self {
        let initial_last_used = record.last_used_ms.unwrap_or(0);
        Self {
            record,
            last_used_ms: AtomicU64::new(initial_last_used),
        }
    }

    fn snapshot_record(&self) -> AgentKeyRecord {
        let mut rec = self.record.clone();
        let ts = self.last_used_ms.load(Ordering::Relaxed);
        rec.last_used_ms = (ts > 0).then_some(ts);
        rec
    }
}

pub struct AgentKeyStore {
    records: RwLock<Vec<AgentKeyEntry>>,
    file_path: Option<PathBuf>,
}

fn hash_agent_key(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEY_HASH_DOMAIN);
    hasher.update(raw_token.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn normalize_label(raw: &str) -> Result<String, ExchangeError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > MAX_LABEL_LEN {
        return Err(ExchangeError::InvalidParams(format!(
            "label exceeds max length of {MAX_LABEL_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ExchangeError::InvalidParams(
            "label must not contain control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_scopes(raw_scopes: &[String]) -> Result<Vec<KeyScope>, ExchangeError> {
    if raw_scopes.is_empty() {
        return Err(ExchangeError::InvalidParams(
            "at least one scope is required (exchange, exec, mcp, list_hosts)".to_string(),
        ));
    }
    let mut unique = BTreeSet::new();
    for raw in raw_scopes {
        let Some(scope) = KeyScope::parse(raw) else {
            return Err(ExchangeError::InvalidParams(format!(
                "unknown scope '{}'; expected one of: exchange, exec, mcp, list_hosts",
                raw.trim()
            )));
        };
        unique.insert(scope);
    }
    Ok(unique.into_iter().collect())
}

#[cfg(unix)]
fn set_private_file_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_private_file_perms(_path: &Path) {}

#[cfg(unix)]
fn set_private_dir_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_private_dir_perms(_path: &Path) {}

fn open_private_new_file(path: &Path) -> Result<fs::File, std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn load_keys_from_disk(path: &Path) -> Vec<AgentKeyRecord> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<PersistedAgentKeys>(&raw)
        .map(|doc| doc.keys)
        .unwrap_or_default()
}

fn save_keys_to_disk(path: &Path, records: &[AgentKeyRecord]) -> Result<(), ExchangeError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| ExchangeError::Internal(format!("create key store dir: {e}")))?;
        set_private_dir_perms(parent);
    }
    let payload = serde_json::to_string_pretty(&PersistedAgentKeys {
        keys: records.to_vec(),
    })
    .map_err(|e| ExchangeError::Internal(format!("serialize agent keys: {e}")))?;
    let tmp = path.with_extension(format!("json.tmp.{}", uuid::Uuid::new_v4().simple()));
    let mut file = open_private_new_file(&tmp)
        .map_err(|e| ExchangeError::Internal(format!("create agent keys temp file: {e}")))?;
    if let Err(e) = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ExchangeError::Internal(format!(
            "write agent keys temp file: {e}"
        )));
    }
    drop(file);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ExchangeError::Internal(format!("replace agent keys file: {e}"))
    })?;
    set_private_file_perms(path);
    Ok(())
}

fn prune_revoked_to_cap(records: &mut Vec<AgentKeyRecord>) {
    while records.len() > MAX_TOTAL_AGENT_KEYS {
        let oldest_revoked = records
            .iter()
            .enumerate()
            .filter(|(_, r)| r.is_revoked())
            .min_by_key(|(_, r)| r.revoked_at_ms.unwrap_or(r.created_at_ms))
            .map(|(idx, _)| idx);
        let Some(idx) = oldest_revoked else {
            break;
        };
        records.remove(idx);
    }
}

impl AgentKeyStore {
    pub fn new(store_dir: Option<&Path>) -> Self {
        let file_path = store_dir.map(|dir| dir.join(AGENT_KEYS_FILE));
        let records = file_path
            .as_deref()
            .map(load_keys_from_disk)
            .unwrap_or_default()
            .into_iter()
            .map(AgentKeyEntry::from_record)
            .collect();
        Self {
            records: RwLock::new(records),
            file_path,
        }
    }

    pub fn create_key(
        &self,
        label: &str,
        raw_scopes: &[String],
    ) -> Result<(AgentKeyRecord, String), ExchangeError> {
        let clean_label = normalize_label(label)?;
        let scopes = normalize_scopes(raw_scopes)?;

        let id_hex = uuid::Uuid::new_v4().simple().to_string();
        let id = format!("k_{}", &id_hex[..12]);
        let secret_a = uuid::Uuid::new_v4().simple().to_string();
        let secret_b = uuid::Uuid::new_v4().simple().to_string();
        let plaintext = format!("{KEY_PREFIX}{secret_a}{}", &secret_b[..16]);
        let prefix = plaintext.chars().take(14).collect();
        let token_hash = hash_agent_key(&plaintext);
        let record = AgentKeyRecord {
            id,
            label: clean_label,
            prefix,
            token_hash,
            scopes,
            created_at_ms: now_ms(),
            last_used_ms: None,
            revoked_at_ms: None,
        };

        let mut guard = self
            .records
            .write()
            .map_err(|_| ExchangeError::Internal("agent key store lock poisoned".into()))?;
        let active_count = guard.iter().filter(|e| !e.record.is_revoked()).count();
        if active_count >= MAX_AGENT_KEYS {
            return Err(ExchangeError::TooManyRequests(format!(
                "maximum active agent keys ({MAX_AGENT_KEYS}) reached"
            )));
        }
        let mut next: Vec<AgentKeyRecord> =
            guard.iter().map(AgentKeyEntry::snapshot_record).collect();
        next.push(record.clone());
        prune_revoked_to_cap(&mut next);
        if let Some(path) = self.file_path.as_deref() {
            save_keys_to_disk(path, &next)?;
        }
        *guard = next.into_iter().map(AgentKeyEntry::from_record).collect();
        drop(guard);
        Ok((record, plaintext))
    }

    pub fn authenticate(&self, raw_token: &str) -> Option<AuthenticatedAgentKey> {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with(KEY_PREFIX) {
            return None;
        }
        let candidate_hash = hash_agent_key(trimmed);
        let mut matched: Option<AuthenticatedAgentKey> = None;
        if let Ok(guard) = self.records.read() {
            let now = now_ms();
            for entry in guard.iter() {
                if entry.record.is_revoked() {
                    continue;
                }
                if constant_time_eq(
                    entry.record.token_hash.as_bytes(),
                    candidate_hash.as_bytes(),
                ) {
                    entry.last_used_ms.store(now, Ordering::Relaxed);
                    matched = Some(AuthenticatedAgentKey {
                        id: entry.record.id.clone(),
                        scopes: entry.record.scopes.clone(),
                    });
                }
            }
        }
        matched
    }

    pub fn list_views(
        &self,
        active_nicks_by_key: &BTreeMap<String, Vec<String>>,
    ) -> Vec<AgentKeyView> {
        let Ok(guard) = self.records.read() else {
            return Vec::new();
        };
        let mut views: Vec<AgentKeyView> = guard
            .iter()
            .map(|entry| {
                let rec = entry.snapshot_record();
                let nicks = active_nicks_by_key
                    .get(&rec.id)
                    .cloned()
                    .unwrap_or_default();
                rec.to_view(nicks)
            })
            .collect();
        views.sort_by(|a, b| {
            a.revoked_at_ms
                .is_some()
                .cmp(&b.revoked_at_ms.is_some())
                .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
        });
        views
    }

    pub fn revoke_key(&self, key_id: &str) -> Result<AgentKeyRecord, ExchangeError> {
        let target = key_id.trim();
        if target.is_empty() {
            return Err(ExchangeError::InvalidParams(
                "key id must not be empty".to_string(),
            ));
        }
        let mut guard = self
            .records
            .write()
            .map_err(|_| ExchangeError::Internal("agent key store lock poisoned".into()))?;
        let mut next: Vec<AgentKeyRecord> =
            guard.iter().map(AgentKeyEntry::snapshot_record).collect();
        let Some(rec) = next.iter_mut().find(|r| r.id == target) else {
            return Err(ExchangeError::NotFound(format!(
                "agent key '{target}' not found"
            )));
        };
        if rec.revoked_at_ms.is_none() {
            rec.revoked_at_ms = Some(now_ms());
        }
        let updated = rec.clone();
        if let Some(path) = self.file_path.as_deref() {
            save_keys_to_disk(path, &next)?;
        }
        *guard = next.into_iter().map(AgentKeyEntry::from_record).collect();
        drop(guard);
        Ok(updated)
    }
}
