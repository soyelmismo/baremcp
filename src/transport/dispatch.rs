use serde_json::Value;

use crate::exchange::AuthContext;
use crate::mcp::{JsonRpcRequest, JsonRpcResponse, McpServer};

pub const MAX_BATCH_SIZE: usize = 64;

pub enum DispatchBody {
    Empty,
    Single(JsonRpcResponse),
    Batch(Vec<JsonRpcResponse>),
}

pub struct DispatchOutcome {
    pub body: DispatchBody,
    pub init_succeeded: bool,
}

pub fn parse_jsonrpc_payload(raw: &str) -> Result<Value, JsonRpcResponse> {
    let payload: Value = serde_json::from_str(raw)
        .map_err(|e| JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {e}")))?;

    if let Value::Array(ref items) = payload {
        if items.is_empty() {
            return Err(JsonRpcResponse::err(
                Value::Null,
                -32600,
                "invalid request: empty batch",
            ));
        }
        if items.len() > MAX_BATCH_SIZE {
            return Err(JsonRpcResponse::err(
                Value::Null,
                -32600,
                format!("invalid request: batch size exceeds limit of {MAX_BATCH_SIZE}"),
            ));
        }
    }

    Ok(payload)
}

fn is_initialize_value(v: &Value) -> bool {
    v.get("method").and_then(Value::as_str) == Some("initialize")
}

pub fn is_pure_initialize(payload: &Value) -> bool {
    match payload {
        Value::Array(items) => items.iter().all(is_initialize_value),
        single => is_initialize_value(single),
    }
}

pub async fn dispatch_payload(server: &McpServer, payload: Value) -> DispatchOutcome {
    dispatch_payload_with_session(server, payload, None).await
}

pub async fn dispatch_payload_with_session(
    server: &McpServer,
    payload: Value,
    mcp_session_id: Option<&str>,
) -> DispatchOutcome {
    dispatch_payload_with_context(server, payload, mcp_session_id, None).await
}

pub async fn dispatch_payload_with_context(
    server: &McpServer,
    payload: Value,
    mcp_session_id: Option<&str>,
    client_key: Option<&str>,
) -> DispatchOutcome {
    dispatch_payload_with_auth(server, payload, mcp_session_id, client_key, None).await
}

pub async fn dispatch_payload_with_auth(
    server: &McpServer,
    payload: Value,
    mcp_session_id: Option<&str>,
    client_key: Option<&str>,
    auth: Option<&AuthContext>,
) -> DispatchOutcome {
    match payload {
        Value::Array(items) => {
            if items.is_empty() {
                return DispatchOutcome {
                    body: DispatchBody::Single(JsonRpcResponse::err(
                        Value::Null,
                        -32600,
                        "invalid request: empty batch",
                    )),
                    init_succeeded: false,
                };
            }
            if items.len() > MAX_BATCH_SIZE {
                return DispatchOutcome {
                    body: DispatchBody::Single(JsonRpcResponse::err(
                        Value::Null,
                        -32600,
                        format!("invalid request: batch size exceeds limit of {MAX_BATCH_SIZE}"),
                    )),
                    init_succeeded: false,
                };
            }

            let mut out = Vec::new();
            let mut init_succeeded = false;
            for item in items {
                match serde_json::from_value::<JsonRpcRequest>(item) {
                    Ok(req) => {
                        let is_init = req.method == "initialize";
                        if let Some(resp) = server
                            .handle_request_with_auth(req, mcp_session_id, client_key, auth)
                            .await
                        {
                            if is_init && resp.result.is_some() && resp.error.is_none() {
                                init_succeeded = true;
                            }
                            out.push(resp);
                        }
                    }
                    Err(e) => out.push(JsonRpcResponse::err(
                        Value::Null,
                        -32600,
                        format!("invalid request: {e}"),
                    )),
                }
            }

            let body = if out.is_empty() {
                DispatchBody::Empty
            } else {
                DispatchBody::Batch(out)
            };
            DispatchOutcome {
                body,
                init_succeeded,
            }
        }
        single => match serde_json::from_value::<JsonRpcRequest>(single) {
            Ok(req) => {
                let is_init = req.method == "initialize";
                match server
                    .handle_request_with_auth(req, mcp_session_id, client_key, auth)
                    .await
                {
                    Some(resp) => {
                        let init_succeeded =
                            is_init && resp.result.is_some() && resp.error.is_none();
                        DispatchOutcome {
                            body: DispatchBody::Single(resp),
                            init_succeeded,
                        }
                    }
                    None => DispatchOutcome {
                        body: DispatchBody::Empty,
                        init_succeeded: false,
                    },
                }
            }
            Err(e) => DispatchOutcome {
                body: DispatchBody::Single(JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    format!("invalid request: {e}"),
                )),
                init_succeeded: false,
            },
        },
    }
}
