use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use reqwest::Method;
use serde_json::{Map, Value, json};

use crate::mcp::PROTOCOL_VERSION;

use super::doctor::format_reqwest_error;
use super::session::{
    ClientConfig, ExchangeSession, is_invalid_member_token_error, parse_registered_session,
    read_exchange_session, save_exchange_session,
};

pub(super) const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 120;
const USER_AGENT: &str = concat!("baremcp/", env!("CARGO_PKG_VERSION"));

struct HttpReply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

pub(super) struct McpHttpClient {
    pub(super) cfg: ClientConfig,
    http: reqwest::Client,
    session_id: Option<String>,
    protocol: String,
    next_id: u64,
}

impl McpHttpClient {
    pub(super) fn new(cfg: ClientConfig) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("failed to initialize HTTP client: {e}"))?;
        Ok(Self {
            cfg,
            http,
            session_id: None,
            protocol: PROTOCOL_VERSION.to_string(),
            next_id: 1,
        })
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    async fn http_request(
        &self,
        method: Method,
        url: &str,
        body: Option<Vec<u8>>,
        extra_headers: &[(&str, &str)],
        timeout_secs: u64,
    ) -> Result<HttpReply, String> {
        let mut req = self
            .http
            .request(method, url)
            .header("Accept", "application/json, text/event-stream")
            .timeout(Duration::from_secs(timeout_secs.max(1)));

        if let Some(tok) = self.cfg.token.as_deref() {
            req = req.bearer_auth(tok);
        }
        if let Some(bytes) = body {
            req = req.header("Content-Type", "application/json").body(bytes);
        }
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format_reqwest_error(url, &e))?;
        let status = resp.status().as_u16();
        let mut headers = BTreeMap::new();
        for (k, v) in resp.headers() {
            if let Ok(s) = v.to_str() {
                headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
            }
        }
        let body_text = resp
            .text()
            .await
            .map_err(|e| format_reqwest_error(url, &e))?;

        Ok(HttpReply {
            status,
            headers,
            body: body_text,
        })
    }

    async fn initialize(&mut self, timeout_secs: u64) -> Result<(), String> {
        let id = self.alloc_id();
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "baremcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });
        let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let reply = self
            .http_request(
                Method::POST,
                &self.cfg.mcp_url,
                Some(bytes),
                &[],
                timeout_secs,
            )
            .await?;
        if !(200..300).contains(&reply.status) {
            return Err(format!(
                "initialize failed (HTTP {}): {}",
                reply.status,
                reply.body.trim()
            ));
        }
        let sid = reply.headers.get("mcp-session-id").cloned();
        let rpc_obj = extract_rpc_object(&reply, id)?;
        if let Some(err) = rpc_obj.get("error").filter(|v| !v.is_null()) {
            return Err(format!("initialize RPC error: {err}"));
        }
        if let Some(proto) = rpc_obj
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str)
        {
            self.protocol = proto.to_string();
        }
        self.session_id = sid;

        if let Some(sid_ref) = self.session_id.as_deref() {
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            });
            let notif_bytes = serde_json::to_vec(&notif).map_err(|e| e.to_string())?;
            let extra = [
                ("Mcp-Session-Id", sid_ref),
                ("MCP-Protocol-Version", self.protocol.as_str()),
            ];
            let _ = self
                .http_request(
                    Method::POST,
                    &self.cfg.mcp_url,
                    Some(notif_bytes),
                    &extra,
                    timeout_secs.min(10),
                )
                .await;
        }
        Ok(())
    }

    async fn rpc(
        &mut self,
        method: &str,
        params: Value,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        for attempt in 0..2 {
            if self.session_id.is_none() {
                self.initialize(timeout_secs.min(30)).await?;
            }
            let id = self.alloc_id();
            let payload = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params
            });
            let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
            let mut extra: Vec<(&str, &str)> =
                vec![("MCP-Protocol-Version", self.protocol.as_str())];
            if let Some(sid) = self.session_id.as_deref() {
                extra.push(("Mcp-Session-Id", sid));
            }
            let reply = self
                .http_request(
                    Method::POST,
                    &self.cfg.mcp_url,
                    Some(bytes),
                    &extra,
                    timeout_secs,
                )
                .await?;

            if let Some(new_sid) = reply.headers.get("mcp-session-id")
                && self.session_id.as_deref() != Some(new_sid.as_str())
            {
                self.session_id = Some(new_sid.clone());
            }

            if attempt == 0 && is_session_expired(&reply) {
                self.session_id = None;
                continue;
            }
            if !(200..300).contains(&reply.status) {
                return Err(format!(
                    "HTTP {} from {}: {}",
                    reply.status,
                    self.cfg.mcp_url,
                    reply.body.trim()
                ));
            }

            let rpc_obj = extract_rpc_object(&reply, id)?;
            if let Some(err) = rpc_obj.get("error").filter(|v| !v.is_null()) {
                let msg = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if attempt == 0 && (msg.contains("session") || msg.contains("initialized")) {
                    self.session_id = None;
                    continue;
                }
                return Err(format!("JSON-RPC error: {err}"));
            }
            return Ok(rpc_obj.get("result").cloned().unwrap_or(Value::Null));
        }
        Err("MCP session retry exhausted".to_string())
    }

    pub(super) async fn close_session(&mut self) {
        let Some(sid) = self.session_id.take() else {
            return;
        };
        let extra = [
            ("Mcp-Session-Id", sid.as_str()),
            ("MCP-Protocol-Version", self.protocol.as_str()),
        ];
        let _ = self
            .http_request(Method::DELETE, &self.cfg.mcp_url, None, &extra, 2)
            .await;
    }

    pub(super) async fn health(&self) -> Result<(u16, String), String> {
        let url = format!("{}/health", self.cfg.base_url);
        let reply = self.http_request(Method::GET, &url, None, &[], 30).await?;
        Ok((reply.status, reply.body))
    }

    pub(super) async fn list_tools(&mut self) -> Result<Vec<Value>, String> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let res = self.rpc("tools/list", params, 30).await?;
            if let Some(arr) = res.get("tools").and_then(Value::as_array) {
                all.extend(arr.iter().cloned());
            }
            cursor = res
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(all)
    }

    pub(super) async fn call_tool(
        &mut self,
        name: &str,
        arguments: Value,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        self.rpc(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
            timeout_secs,
        )
        .await
    }

    pub(super) async fn call_exchange(
        &mut self,
        arguments: Value,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        let result = self.call_tool("exchange", arguments, timeout_secs).await?;
        let text = extract_text_blocks(&result);
        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(if text.is_empty() {
                result.to_string()
            } else {
                text
            });
        }
        serde_json::from_str(&text)
            .map_err(|e| format!("invalid exchange JSON payload: {e}: {text}"))
    }

    pub(super) async fn re_register_session(
        &mut self,
        session_path: &Path,
        old: &ExchangeSession,
    ) -> Result<ExchangeSession, String> {
        let mut reg_params = Map::new();
        reg_params.insert("action".to_string(), json!("register"));
        reg_params.insert("nick".to_string(), json!(old.nick));
        reg_params.insert("role".to_string(), json!("agent"));
        reg_params.insert("recent_limit".to_string(), json!(0));
        if !old.rooms.is_empty() {
            reg_params.insert("rooms".to_string(), json!(old.rooms));
        }
        if let Some(role) = old.assigned_role.as_deref()
            && !role.trim().is_empty()
        {
            reg_params.insert("assigned_role".to_string(), json!(role));
        }
        if let Some(ttl) = old.ttl_secs {
            reg_params.insert("ttl_secs".to_string(), json!(ttl));
        }
        let data = self.call_exchange(Value::Object(reg_params), 30).await?;
        let refreshed = parse_registered_session(
            &data,
            old.clone(),
            "auto-re-register response missing member_token",
        )?;
        save_exchange_session(session_path, &refreshed)?;
        Ok(refreshed)
    }

    pub(super) async fn call_exchange_with_session(
        &mut self,
        session_path: &Path,
        sess: &mut ExchangeSession,
        params: &mut Map<String, Value>,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        params.insert("member_token".to_string(), json!(sess.member_token));
        match self
            .call_exchange(Value::Object(params.clone()), timeout_secs)
            .await
        {
            Ok(val) => Ok(val),
            Err(err) if is_invalid_member_token_error(&err) => {
                let refreshed = self.re_register_session(session_path, sess).await?;
                *sess = refreshed;
                params.insert("member_token".to_string(), json!(sess.member_token));
                let injected_since_seq = params.get("action").and_then(Value::as_str)
                    == Some("poll")
                    && !params.contains_key("since_seq")
                    && sess.last_seq.is_some();
                if injected_since_seq && let Some(seq) = sess.last_seq {
                    params.insert("since_seq".to_string(), json!(seq));
                }
                let res = self
                    .call_exchange(Value::Object(params.clone()), timeout_secs)
                    .await;
                if injected_since_seq {
                    params.remove("since_seq");
                }
                res
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn call_exchange_optional_session(
        &mut self,
        session_path: &Path,
        url: &str,
        params: &mut Map<String, Value>,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        if let Some(mut sess) = read_exchange_session(session_path, url) {
            self.call_exchange_with_session(session_path, &mut sess, params, timeout_secs)
                .await
        } else {
            self.call_exchange(Value::Object(params.clone()), timeout_secs)
                .await
        }
    }
}

fn is_session_expired(reply: &HttpReply) -> bool {
    reply.status == 404
        || (reply.status == 400 && reply.body.to_ascii_lowercase().contains("session"))
}

fn extract_rpc_object(reply: &HttpReply, expected_id: u64) -> Result<Value, String> {
    let ctype = reply
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    if ctype.contains("text/event-stream") {
        for line in reply.body.lines() {
            let trimmed = line.trim();
            let Some(data) = trimmed.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() || data == "[DONE]" {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(data)
                && val.get("id").and_then(Value::as_u64) == Some(expected_id)
            {
                return Ok(val);
            }
        }
        return Err("SSE stream ended without matching JSON-RPC response".to_string());
    }
    if reply.body.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(&reply.body)
        .map_err(|e| format!("invalid JSON response: {e}: {}", reply.body.trim()))
}

pub(super) fn extract_text_blocks(result: &Value) -> String {
    result
        .get("content")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|b| {
                    if b.get("type").and_then(Value::as_str) == Some("text") {
                        b.get("text").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}
