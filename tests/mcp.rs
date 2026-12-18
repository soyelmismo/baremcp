use baremcp::executor::ExecConfig;
use baremcp::mcp::{JsonRpcRequest, McpServer, RequestIdField};
use serde_json::json;

fn test_server() -> McpServer {
    McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    })
}

#[tokio::test]
async fn initialize_and_tools_list_work() {
    let server = test_server();

    let init = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(1)),
            method: "initialize".into(),
            params: None,
        })
        .await
        .expect("initialize must respond");
    assert!(init.error.is_none());
    assert_eq!(
        init.result.expect("result")["serverInfo"]["name"],
        json!("baremcp")
    );

    let list = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(2)),
            method: "tools/list".into(),
            params: None,
        })
        .await
        .expect("tools/list must respond");
    let tools = list.result.expect("result")["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    assert_eq!(tools.len(), 4);
    let exchange_tool = tools
        .iter()
        .find(|t| t["name"] == json!("exchange"))
        .expect("exchange tool present");
    let exchange_desc = exchange_tool["description"]
        .as_str()
        .expect("exchange description");
    assert!(exchange_desc.contains("CRITICAL"));
    assert!(exchange_desc.contains("poll(member_token, timeout_secs=45)"));
    assert!(exchange_desc.contains("NEVER end your turn"));
    for tool in &tools {
        assert_eq!(
            tool["inputSchema"]["additionalProperties"],
            json!(false),
            "tool {} must set additionalProperties: false",
            tool["name"]
        );
    }
}

#[tokio::test]
async fn notification_returns_none() {
    let server = test_server();
    let req: JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }))
    .expect("deserialize notification");
    let res = server.handle_request(req).await;
    assert!(res.is_none());
}

#[tokio::test]
async fn null_id_returns_invalid_request() {
    let server = test_server();
    let req: JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "id": null,
        "method": "ping"
    }))
    .expect("deserialize request with null id");
    let res = server
        .handle_request(req)
        .await
        .expect("null id must return error response");
    assert_eq!(res.id, json!(null));
    let err = res.error.expect("error expected");
    assert_eq!(err.code, -32600);
}

#[tokio::test]
async fn bool_id_returns_invalid_request() {
    let server = test_server();
    let req: JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "id": true,
        "method": "ping"
    }))
    .expect("deserialize request with bool id");
    let res = server
        .handle_request(req)
        .await
        .expect("bool id must return error response");
    assert_eq!(res.id, json!(null));
    let err = res.error.expect("error expected");
    assert_eq!(err.code, -32600);
}

#[tokio::test]
async fn missing_jsonrpc_returns_invalid_request() {
    let server = test_server();
    let req: JsonRpcRequest = serde_json::from_value(json!({
        "id": "req-1",
        "method": "ping"
    }))
    .expect("deserialize request without jsonrpc");
    let res = server
        .handle_request(req)
        .await
        .expect("missing jsonrpc must return error response");
    assert_eq!(res.id, json!("req-1"));
    let err = res.error.expect("error expected");
    assert_eq!(err.code, -32600);
}

#[tokio::test]
async fn non_object_params_returns_invalid_params() {
    let server = test_server();
    let req: JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "ping",
        "params": [1, 2, 3]
    }))
    .expect("deserialize request with array params");
    let res = server
        .handle_request(req)
        .await
        .expect("non-object params must return error response");
    let err = res.error.expect("error expected");
    assert_eq!(err.code, -32602);

    let bad_args_req: JsonRpcRequest = serde_json::from_value(json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "list_hosts",
            "arguments": "not-an-object"
        }
    }))
    .expect("deserialize tools/call with non-object arguments");
    let bad_args_res = server
        .handle_request(bad_args_req)
        .await
        .expect("non-object arguments must return error response");
    let bad_args_err = bad_args_res.error.expect("error expected");
    assert_eq!(bad_args_err.code, -32602);
}

#[tokio::test]
async fn tools_call_exec_works() {
    let server = test_server();
    let res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(3)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exec",
                "arguments": {
                    "command": "echo ok && printf 42"
                }
            })),
        })
        .await
        .expect("tools/call must respond");
    assert!(res.error.is_none());
    let result = res.result.expect("result");
    assert_eq!(result["isError"], json!(false));
    let text = result["content"][0]["text"]
        .as_str()
        .expect("text")
        .to_string();
    assert!(text.contains("ok\\n42"));
}

#[tokio::test]
async fn tools_call_exec_nonzero_exit_is_normal_output() {
    let server = test_server();
    let res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(4)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exec",
                "arguments": {
                    "command": "exit 7"
                }
            })),
        })
        .await
        .expect("tools/call must respond");
    assert!(res.error.is_none());
    let result = res.result.expect("result");
    assert_eq!(result["isError"], json!(false));
    let text = result["content"][0]["text"].as_str().expect("text");
    let parsed: serde_json::Value = serde_json::from_str(text).expect("valid json");
    assert_eq!(parsed["exit_code"], json!(7));
}

#[tokio::test]
async fn tools_call_exec_unknown_key_returns_invalid_params() {
    let server = test_server();
    let res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(5)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exec",
                "arguments": {
                    "command": "echo hi",
                    "unexpected_key": true
                }
            })),
        })
        .await
        .expect("tools/call must respond");
    let err = res.error.expect("error expected for unknown exec key");
    assert_eq!(err.code, -32602);
}

#[tokio::test]
async fn tools_call_list_hosts_non_empty_args_returns_invalid_params() {
    let server = test_server();
    let res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(6)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "list_hosts",
                "arguments": {
                    "extra": "nope"
                }
            })),
        })
        .await
        .expect("tools/call must respond");
    let err = res
        .error
        .expect("error expected for non-empty list_hosts arguments");
    assert_eq!(err.code, -32602);
}

#[tokio::test]
async fn tools_call_list_hosts_omitted_args_succeeds() {
    let server = test_server();
    let res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(7)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "list_hosts"
            })),
        })
        .await
        .expect("tools/call must respond");
    assert!(res.error.is_none());
    let result = res.result.expect("result");
    assert_eq!(result["isError"], json!(false));
}

#[tokio::test]
async fn tools_call_exec_timeout_sets_is_error() {
    let server = test_server();
    let res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(8)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exec",
                "arguments": {
                    "command": "sleep 5",
                    "timeout_secs": 1
                }
            })),
        })
        .await
        .expect("tools/call must respond");
    assert!(res.error.is_none());
    let result = res.result.expect("result");
    assert_eq!(result["isError"], json!(true));
    let text = result["content"][0]["text"].as_str().expect("text");
    let parsed: serde_json::Value = serde_json::from_str(text).expect("valid json");
    assert_eq!(parsed["timed_out"], json!(true));
}

#[tokio::test]
async fn initialize_returns_instructions_and_tools_include_annotations_and_defaults() {
    let server = test_server();

    let init = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(100)),
            method: "initialize".into(),
            params: None,
        })
        .await
        .expect("initialize must respond");
    let init_res = init.result.expect("initialize result");
    let instructions = init_res["instructions"]
        .as_str()
        .expect("instructions must be a string");
    assert!(instructions.contains("timeout=10s"));
    assert!(instructions.contains("max_output=65536"));
    assert!(instructions.contains("transport"));

    let list = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(101)),
            method: "tools/list".into(),
            params: None,
        })
        .await
        .expect("tools/list must respond");
    let tools = list.result.expect("result")["tools"]
        .as_array()
        .expect("tools array")
        .clone();

    for tool in &tools {
        let ann = tool["annotations"]
            .as_object()
            .expect("each tool must expose MCP annotations");
        assert!(ann.contains_key("readOnlyHint"));
        assert!(ann.contains_key("destructiveHint"));
        assert!(ann.contains_key("idempotentHint"));
        assert!(ann.contains_key("openWorldHint"));
    }

    let list_hosts = tools
        .iter()
        .find(|t| t["name"] == json!("list_hosts"))
        .expect("list_hosts present");
    assert_eq!(list_hosts["annotations"]["readOnlyHint"], json!(true));
    assert_eq!(list_hosts["annotations"]["idempotentHint"], json!(true));
    assert_eq!(list_hosts["annotations"]["destructiveHint"], json!(false));

    let exec_tool = tools
        .iter()
        .find(|t| t["name"] == json!("exec"))
        .expect("exec present");
    assert_eq!(exec_tool["annotations"]["destructiveHint"], json!(true));
    let exec_desc = exec_tool["description"].as_str().expect("exec desc");
    assert!(exec_desc.contains("timeout=10s"));
    assert!(exec_desc.contains("65536 bytes"));
}

#[tokio::test]
async fn validation_errors_include_actionable_parameter_hints() {
    let server = test_server();

    // Classic mcp mistake: passing "transport" instead of command/url
    let mcp_res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(102)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "mcp",
                "arguments": {
                    "action": "add",
                    "name": "demo",
                    "transport": "stdio"
                }
            })),
        })
        .await
        .expect("mcp error response");
    let mcp_err = mcp_res.error.expect("expected -32602");
    assert_eq!(mcp_err.code, -32602);
    assert!(
        mcp_err
            .message
            .contains("unknown argument for mcp: transport")
    );
    assert!(mcp_err.message.contains("for action 'add'"));
    assert!(mcp_err.message.contains("command|url"));

    // Exchange action='send' with unknown argument
    let ex_res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(103)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exchange",
                "arguments": {
                    "action": "send",
                    "channel": "dev"
                }
            })),
        })
        .await
        .expect("exchange error response");
    let ex_err = ex_res.error.expect("expected -32602");
    assert_eq!(ex_err.code, -32602);
    assert!(ex_err.message.contains("for action 'send'"));
    assert!(ex_err.message.contains("required [member_token, text]"));

    // Exec output is compact single-line JSON (no pretty-print indentation)
    let ok_res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(104)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exec",
                "arguments": { "command": "printf hi" }
            })),
        })
        .await
        .expect("exec ok response");
    let text = ok_res.result.expect("result")["content"][0]["text"]
        .as_str()
        .expect("text")
        .to_string();
    assert!(!text.contains("\n  \""));
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid compact json");
    assert_eq!(parsed["stdout"], json!("hi"));
}
