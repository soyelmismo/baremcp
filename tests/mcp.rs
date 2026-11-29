use baremcp::executor::ExecConfig;
use baremcp::mcp::{JsonRpcRequest, McpServer};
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
            id: Some(json!(1)),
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
            id: Some(json!(2)),
            method: "tools/list".into(),
            params: None,
        })
        .await
        .expect("tools/list must respond");
    let tools = list.result.expect("result")["tools"]
        .as_array()
        .expect("tools array")
        .len();
    assert_eq!(tools, 2);
}

#[tokio::test]
async fn notification_returns_none() {
    let server = test_server();
    let res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: None,
            method: "notifications/initialized".into(),
            params: None,
        })
        .await;
    assert!(res.is_none());
}

#[tokio::test]
async fn tools_call_exec_works() {
    let server = test_server();
    let res = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: Some(json!(3)),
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
    let text = res.result.expect("result")["content"][0]["text"]
        .as_str()
        .expect("text")
        .to_string();
    assert!(text.contains("ok\\n42"));
}
