use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::exchange::{AuthContext, ExchangeHub};
use crate::executor::ExecConfig;
use crate::tools;
use crate::upstream::UpstreamManager;

pub const PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Debug, Default)]
pub enum RequestIdField {
    #[default]
    Absent,
    Present(Value),
}

fn deserialize_id<'de, D>(deserializer: D) -> Result<RequestIdField, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(RequestIdField::Present)
}

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    #[serde(default, deserialize_with = "deserialize_id")]
    pub id: RequestIdField,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

pub struct McpServer {
    pub cfg: Arc<ExecConfig>,
    pub upstream: Arc<UpstreamManager>,
    pub exchange: Arc<ExchangeHub>,
}

impl McpServer {
    pub fn new(cfg: ExecConfig) -> Self {
        Self::with_paths(cfg, None, None)
    }

    pub fn with_mcps_file(cfg: ExecConfig, mcps_file: Option<PathBuf>) -> Self {
        Self::with_paths(cfg, mcps_file, None)
    }

    pub fn with_paths(
        cfg: ExecConfig,
        mcps_file: Option<PathBuf>,
        exchange_dir: Option<PathBuf>,
    ) -> Self {
        Self::with_exchange_config(
            cfg,
            mcps_file,
            exchange_dir,
            crate::exchange::model::DEFAULT_RETENTION_DAYS,
        )
    }

    pub fn with_exchange_config(
        cfg: ExecConfig,
        mcps_file: Option<PathBuf>,
        exchange_dir: Option<PathBuf>,
        exchange_retention_days: u64,
    ) -> Self {
        let cfg = Arc::new(cfg);
        let upstream = Arc::new(UpstreamManager::new(Arc::clone(&cfg), mcps_file));
        let exchange = Arc::new(ExchangeHub::with_retention(
            exchange_dir,
            exchange_retention_days,
        ));
        Self {
            cfg,
            upstream,
            exchange,
        }
    }

    pub async fn handle_request(&self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        self.handle_request_with_session(req, None).await
    }

    pub async fn handle_request_with_session(
        &self,
        req: JsonRpcRequest,
        mcp_session_id: Option<&str>,
    ) -> Option<JsonRpcResponse> {
        self.handle_request_with_context(req, mcp_session_id, None)
            .await
    }

    pub async fn handle_request_with_context(
        &self,
        req: JsonRpcRequest,
        mcp_session_id: Option<&str>,
        client_key: Option<&str>,
    ) -> Option<JsonRpcResponse> {
        self.handle_request_with_auth(req, mcp_session_id, client_key, None)
            .await
    }

    pub async fn handle_request_with_auth(
        &self,
        req: JsonRpcRequest,
        mcp_session_id: Option<&str>,
        client_key: Option<&str>,
        auth: Option<&AuthContext>,
    ) -> Option<JsonRpcResponse> {
        let id = match req.id {
            RequestIdField::Absent => return None,
            RequestIdField::Present(id) => id,
        };

        if !matches!(id, Value::String(_) | Value::Number(_)) {
            return Some(JsonRpcResponse::err(
                Value::Null,
                -32600,
                "invalid request id",
            ));
        }

        if req.jsonrpc.as_deref() != Some("2.0") {
            let msg = match req.jsonrpc.as_deref() {
                Some(version) => format!("unsupported jsonrpc version: {version}"),
                None => "missing or invalid jsonrpc version".to_string(),
            };
            return Some(JsonRpcResponse::err(id, -32600, msg));
        }

        if let Some(params) = &req.params
            && !params.is_object()
        {
            return Some(JsonRpcResponse::err(
                id,
                -32602,
                "params must be a JSON object",
            ));
        }

        let resp = match req.method.as_str() {
            "initialize" => JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "baremcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": tools::server_instructions(&self.cfg)
                }),
            ),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => {
                let mut defs = tools::tool_definitions_for(&self.cfg);
                if let Some(ctx) = auth
                    && !ctx.is_master
                    && let Some(arr) = defs.as_array_mut()
                {
                    arr.retain(|item| {
                        item.get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|name| ctx.allows_tool(name))
                    });
                }
                JsonRpcResponse::ok(id, json!({ "tools": defs }))
            }
            "tools/call" => {
                let params = req.params.unwrap_or_else(|| json!({}));
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return Some(JsonRpcResponse::err(
                        id,
                        -32602,
                        "missing required parameter: name",
                    ));
                };
                let args = match params.get("arguments") {
                    None => json!({}),
                    Some(val) if val.is_object() => val.clone(),
                    Some(_) => {
                        return Some(JsonRpcResponse::err(
                            id,
                            -32602,
                            "parameter 'arguments' must be a JSON object",
                        ));
                    }
                };
                if let Some(ctx) = auth
                    && !ctx.allows_tool(name)
                {
                    return Some(JsonRpcResponse::err(
                        id,
                        -32602,
                        format!("access denied: agent key lacks required scope '{name}'"),
                    ));
                }
                let agent_key_id = auth.and_then(|ctx| ctx.key_id.as_deref());
                let is_exchange_register = name == "exchange"
                    && args.get("action").and_then(Value::as_str) == Some("register");
                if name == "exchange"
                    && let Some(tok) = args.get("member_token").and_then(Value::as_str)
                {
                    self.exchange
                        .bind_mcp_caller_by_token(mcp_session_id, client_key, tok);
                    if let Some(kid) = agent_key_id {
                        self.exchange.bind_agent_key_by_token(tok, kid);
                    }
                }
                let _work_guard = if name != "exchange" {
                    self.exchange
                        .begin_mcp_tool_call_with_context(mcp_session_id, client_key, name)
                } else {
                    None
                };
                match tools::call_tool(&self.cfg, &self.upstream, &self.exchange, name, args).await
                {
                    Ok(result) => {
                        if is_exchange_register
                            && result.get("isError").and_then(Value::as_bool) != Some(true)
                            && let Some(text) = result
                                .get("content")
                                .and_then(Value::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(|item| item.get("text"))
                                .and_then(Value::as_str)
                            && let Ok(parsed) = serde_json::from_str::<Value>(text)
                            && let Some(tok) = parsed.get("member_token").and_then(Value::as_str)
                        {
                            self.exchange
                                .bind_mcp_caller_by_token(mcp_session_id, client_key, tok);
                            if let Some(kid) = agent_key_id {
                                self.exchange.bind_agent_key_by_token(tok, kid);
                            }
                        }
                        JsonRpcResponse::ok(id, result)
                    }
                    Err(msg) => JsonRpcResponse::err(id, -32602, msg),
                }
            }
            other => JsonRpcResponse::err(id, -32601, format!("method not found: {other}")),
        };

        Some(resp)
    }
}
