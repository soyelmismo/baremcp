pub mod http_client;
mod redact;
pub mod registry;
pub mod stdio_client;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::executor::ExecConfig;
use crate::upstream::redact::{redacted_entry_json, scrub_secrets};
use crate::upstream::registry::{
    TransportKind, UpstreamEntry, UpstreamRegistry, default_registry_path, normalize_host,
    validate_entry, validate_env, validate_headers, validate_upstream_name, validate_upstream_url,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpActionError {
    InvalidParams(String),
    Execution(String),
}

pub struct UpstreamManager {
    registry: Arc<UpstreamRegistry>,
    exec_cfg: Arc<ExecConfig>,
}

impl UpstreamManager {
    pub fn new(exec_cfg: Arc<ExecConfig>, registry_path: Option<PathBuf>) -> Self {
        let path = registry_path.unwrap_or_else(default_registry_path);
        Self {
            registry: Arc::new(UpstreamRegistry::load_or_empty(path)),
            exec_cfg,
        }
    }

    pub fn registry(&self) -> &UpstreamRegistry {
        &self.registry
    }

    pub async fn handle_action(&self, req: McpActionRequest) -> Result<Value, McpActionError> {
        match req.action.as_str() {
            "list" => {
                req.allow_only("list", &["host"])?;
                if let Some(host) = req.host.as_deref() {
                    normalize_host(Some(host)).map_err(McpActionError::InvalidParams)?;
                }
                let entries = self
                    .registry
                    .list(req.host.as_deref())
                    .await
                    .map_err(McpActionError::Execution)?;
                let sanitized: Vec<Value> = entries.iter().map(redacted_entry_json).collect();
                Ok(json!({ "mcps": sanitized }))
            }
            "add" => {
                req.allow_only(
                    "add",
                    &[
                        "name",
                        "host",
                        "command",
                        "url",
                        "cwd",
                        "env",
                        "headers",
                        "timeout_secs",
                    ],
                )?;
                let name = req.require_valid_name("add")?;
                let host =
                    normalize_host(req.host.as_deref()).map_err(McpActionError::InvalidParams)?;

                if let Some(t) = req.timeout_secs
                    && !(1..=3600).contains(&t)
                {
                    return Err(McpActionError::InvalidParams(format!(
                        "invalid timeout_secs {t}: must be between 1 and 3600"
                    )));
                }

                let (transport, command, url) = match (req.command, req.url) {
                    (Some(_), Some(_)) => {
                        return Err(McpActionError::InvalidParams(
                            "action 'add' accepts either 'command' (stdio) or 'url' (http), not both"
                                .to_string(),
                        ));
                    }
                    (Some(cmd), None) => {
                        if cmd.trim().is_empty() {
                            return Err(McpActionError::InvalidParams(
                                "action 'add' requires a non-empty 'command'".to_string(),
                            ));
                        }
                        if req.headers.is_some() {
                            return Err(McpActionError::InvalidParams(
                                "action 'add' with stdio transport ('command') does not accept 'headers'"
                                    .to_string(),
                            ));
                        }
                        (TransportKind::Stdio, Some(cmd), None)
                    }
                    (None, Some(u)) => {
                        if u.trim().is_empty() {
                            return Err(McpActionError::InvalidParams(
                                "action 'add' requires a non-empty 'url'".to_string(),
                            ));
                        }
                        if req.cwd.is_some() || req.env.is_some() {
                            return Err(McpActionError::InvalidParams(
                                "action 'add' with http transport ('url') does not accept 'cwd' or 'env'"
                                    .to_string(),
                            ));
                        }
                        validate_upstream_url(&u).map_err(McpActionError::InvalidParams)?;
                        (TransportKind::Http, None, Some(u))
                    }
                    (None, None) => {
                        return Err(McpActionError::InvalidParams(
                            "action 'add' requires either 'command' (stdio) or 'url' (http)"
                                .to_string(),
                        ));
                    }
                };

                let env = req.env.unwrap_or_default();
                let headers = req.headers.unwrap_or_default();
                validate_env(&env).map_err(McpActionError::InvalidParams)?;
                validate_headers(&headers).map_err(McpActionError::InvalidParams)?;

                let entry = UpstreamEntry {
                    name,
                    host,
                    transport,
                    command,
                    url,
                    cwd: req.cwd.filter(|s| !s.trim().is_empty()),
                    env,
                    headers,
                    timeout_secs: req.timeout_secs,
                };
                validate_entry(&entry).map_err(McpActionError::InvalidParams)?;
                let saved = self
                    .registry
                    .upsert(entry)
                    .await
                    .map_err(McpActionError::Execution)?;
                Ok(json!({
                    "ok": true,
                    "mcp": redacted_entry_json(&saved)
                }))
            }
            "remove" => {
                req.allow_only("remove", &["name", "host"])?;
                let name = req.require_valid_name("remove")?;
                if let Some(host) = req.host.as_deref() {
                    normalize_host(Some(host)).map_err(McpActionError::InvalidParams)?;
                }
                let removed = self
                    .registry
                    .remove(&name, req.host.as_deref())
                    .await
                    .map_err(McpActionError::Execution)?;
                Ok(json!({
                    "ok": true,
                    "removed": {
                        "name": removed.name,
                        "host": removed.host
                    }
                }))
            }
            "tools" => {
                req.allow_only("tools", &["name", "host", "query", "names_only"])?;
                let name = req.require_valid_name("tools")?;
                if let Some(host) = req.host.as_deref() {
                    normalize_host(Some(host)).map_err(McpActionError::InvalidParams)?;
                }
                let entry = self
                    .registry
                    .resolve(&name, req.host.as_deref())
                    .await
                    .map_err(McpActionError::Execution)?;
                let result = self
                    .dispatch_upstream(&entry, "tools/list", json!({}))
                    .await
                    .map_err(McpActionError::Execution)?;
                let raw_tools = result
                    .get("tools")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let total_tools = raw_tools.len();
                let query_lc = req
                    .query
                    .as_deref()
                    .map(|q| q.trim().to_ascii_lowercase())
                    .filter(|q| !q.is_empty());
                let names_only = req.names_only.unwrap_or(false);
                let filtered: Vec<Value> = raw_tools
                    .into_iter()
                    .filter(|t| {
                        let Some(ref q) = query_lc else {
                            return true;
                        };
                        let name_match = t
                            .get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.to_ascii_lowercase().contains(q));
                        let desc_match = t
                            .get("description")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.to_ascii_lowercase().contains(q));
                        name_match || desc_match
                    })
                    .map(|t| {
                        if names_only {
                            let mut obj = serde_json::Map::new();
                            if let Some(n) = t.get("name") {
                                obj.insert("name".to_string(), n.clone());
                            }
                            if let Some(d) = t.get("description") {
                                obj.insert("description".to_string(), d.clone());
                            }
                            Value::Object(obj)
                        } else {
                            t
                        }
                    })
                    .collect();
                Ok(json!({
                    "mcp": entry.name,
                    "host": entry.host,
                    "total_tools": total_tools,
                    "tools": filtered
                }))
            }
            "call" => {
                req.allow_only("call", &["name", "host", "tool", "arguments"])?;
                let name = req.require_valid_name("call")?;
                if let Some(host) = req.host.as_deref() {
                    normalize_host(Some(host)).map_err(McpActionError::InvalidParams)?;
                }
                let tool = req
                    .tool
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        McpActionError::InvalidParams("action 'call' requires 'tool'".to_string())
                    })?;
                let arguments = match req.arguments {
                    None => json!({}),
                    Some(Value::Object(map)) => Value::Object(map),
                    Some(_) => {
                        return Err(McpActionError::InvalidParams(
                            "action 'call' requires 'arguments' to be a JSON object".to_string(),
                        ));
                    }
                };
                let entry = self
                    .registry
                    .resolve(&name, req.host.as_deref())
                    .await
                    .map_err(McpActionError::Execution)?;
                let params = json!({
                    "name": tool,
                    "arguments": arguments
                });
                let result = self
                    .dispatch_upstream(&entry, "tools/call", params)
                    .await
                    .map_err(McpActionError::Execution)?;
                Ok(json!({
                    "mcp": entry.name,
                    "host": entry.host,
                    "tool": tool,
                    "result": result
                }))
            }
            other => Err(McpActionError::InvalidParams(format!(
                "invalid action '{other}': expected one of list, add, remove, tools, call"
            ))),
        }
    }

    async fn dispatch_upstream(
        &self,
        entry: &UpstreamEntry,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let res = match entry.transport {
            TransportKind::Stdio => {
                stdio_client::stdio_request(&self.exec_cfg, entry, method, params).await
            }
            TransportKind::Http => {
                http_client::http_request(&self.exec_cfg, entry, method, params).await
            }
        };
        res.map_err(|msg| scrub_secrets(&msg, entry))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpActionRequest {
    pub action: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub arguments: Option<Value>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub names_only: Option<bool>,
}

impl McpActionRequest {
    fn allow_only(&self, action: &str, allowed: &[&str]) -> Result<(), McpActionError> {
        let fields = [
            ("name", self.name.is_some()),
            ("host", self.host.is_some()),
            ("command", self.command.is_some()),
            ("url", self.url.is_some()),
            ("cwd", self.cwd.is_some()),
            ("env", self.env.is_some()),
            ("headers", self.headers.is_some()),
            ("timeout_secs", self.timeout_secs.is_some()),
            ("tool", self.tool.is_some()),
            ("arguments", self.arguments.is_some()),
            ("query", self.query.is_some()),
            ("names_only", self.names_only.is_some()),
        ];
        for (field, present) in fields {
            if present && !allowed.contains(&field) {
                return Err(McpActionError::InvalidParams(format!(
                    "action '{action}' does not accept field '{field}'"
                )));
            }
        }
        Ok(())
    }

    fn require_valid_name(&self, action: &str) -> Result<String, McpActionError> {
        let name = self
            .name
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                McpActionError::InvalidParams(format!("action '{action}' requires 'name'"))
            })?;
        validate_upstream_name(name).map_err(McpActionError::InvalidParams)?;
        Ok(name.to_string())
    }
}
