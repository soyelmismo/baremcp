use std::path::PathBuf;
use std::sync::Arc;

use baremcp::executor::ExecConfig;
use baremcp::mcp::{JsonRpcRequest, JsonRpcResponse, McpServer, RequestIdField};
use baremcp::transport::{HttpConfig, build_router};
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn temp_registry_path(tag: &str) -> PathBuf {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir()
        .join(format!("baremcp-test-upstream-{tag}-{pid}-{nanos}"))
        .join("mcps.json")
}

fn server_with_registry(path: PathBuf) -> McpServer {
    McpServer::with_mcps_file(
        ExecConfig {
            default_cwd: std::env::temp_dir(),
            default_timeout_secs: 15,
            max_output_bytes: 262_144,
        },
        Some(path),
    )
}

async fn call_mcp_raw(server: &McpServer, arguments: Value) -> JsonRpcResponse {
    server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(1)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "mcp",
                "arguments": arguments
            })),
        })
        .await
        .expect("tools/call must respond")
}

async fn call_mcp_tool(server: &McpServer, arguments: Value) -> (bool, Value) {
    let resp = call_mcp_raw(server, arguments).await;
    assert!(
        resp.error.is_none(),
        "unexpected JSON-RPC error: {:?}",
        resp.error
    );
    let result = resp.result.expect("result");
    let is_error = result["isError"].as_bool().unwrap_or(false);
    let text = result["content"][0]["text"].as_str().unwrap_or("");
    let parsed =
        serde_json::from_str::<Value>(text).unwrap_or_else(|_| Value::String(text.to_string()));
    (is_error, parsed)
}

async fn assert_invalid_params(server: &McpServer, arguments: Value, label: &str) {
    let resp = call_mcp_raw(server, arguments).await;
    let err = resp.error.unwrap_or_else(|| {
        panic!(
            "expected JSON-RPC -32602 for {label}, got ok: {:?}",
            resp.result
        )
    });
    assert_eq!(
        err.code, -32602,
        "expected -32602 for {label}, got {}: {}",
        err.code, err.message
    );
}

#[tokio::test]
async fn composite_host_name_keys_disambiguation_and_persistence() {
    let reg_path = temp_registry_path("composite");
    let server = server_with_registry(reg_path.clone());

    // Add 'blender' on local (default host) with secret env + inline command token
    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "add",
            "name": "blender",
            "command": "API_TOKEN=inline-secret-123 echo local-blender",
            "env": { "SECRET_TOKEN": "super-secret-value" }
        }),
    )
    .await;
    assert!(!is_err, "add local failed: {out}");
    assert_eq!(out["mcp"]["host"], json!("local"));
    assert_eq!(out["mcp"]["name"], json!("blender"));
    assert_eq!(out["mcp"]["env_keys"], json!(["SECRET_TOKEN"]));
    assert!(
        !out.to_string().contains("super-secret-value"),
        "secret env value leaked in add response"
    );
    assert!(
        !out.to_string().contains("inline-secret-123"),
        "inline command secret leaked in add response: {out}"
    );

    // Verify 0600 permissions on mcps.json on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&reg_path)
            .expect("mcps.json metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "mcps.json must be 0600, got {:o}", mode);
    }

    // Add same name 'blender' on remote host 'pc' with query secret
    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "add",
            "name": "blender",
            "host": "pc",
            "url": "http://127.0.0.1:9999/mcp?api_key=query-secret-456",
            "headers": { "Authorization": "Bearer secret-hdr-val" }
        }),
    )
    .await;
    assert!(!is_err, "add pc failed: {out}");
    assert_eq!(out["mcp"]["host"], json!("pc"));
    assert_eq!(out["mcp"]["name"], json!("blender"));
    assert_eq!(out["mcp"]["header_keys"], json!(["Authorization"]));
    assert!(
        !out.to_string().contains("secret-hdr-val"),
        "secret header leaked in add response"
    );
    assert!(
        !out.to_string().contains("query-secret-456"),
        "query secret leaked in add response: {out}"
    );

    // List all -> 2 entries
    let (is_err, out) = call_mcp_tool(&server, json!({ "action": "list" })).await;
    assert!(!is_err);
    assert_eq!(out["mcps"].as_array().expect("mcps array").len(), 2);

    // Filter list by host 'pc' -> 1 entry
    let (is_err, out) = call_mcp_tool(&server, json!({ "action": "list", "host": "pc" })).await;
    assert!(!is_err);
    let pc_mcps = out["mcps"].as_array().expect("mcps array");
    assert_eq!(pc_mcps.len(), 1);
    assert_eq!(pc_mcps[0]["host"], json!("pc"));

    // Ambiguous remove without host must fail listing both hosts
    let (is_err, out) =
        call_mcp_tool(&server, json!({ "action": "remove", "name": "blender" })).await;
    assert!(is_err, "ambiguous remove must fail");
    let msg = out.as_str().unwrap_or("");
    assert!(
        msg.contains("local") && msg.contains("pc"),
        "unexpected ambiguity msg: {msg}"
    );

    // Reload from disk in a fresh server -> both entries persisted
    let reloaded = server_with_registry(reg_path.clone());
    let (is_err, out) = call_mcp_tool(&reloaded, json!({ "action": "list" })).await;
    assert!(!is_err);
    assert_eq!(out["mcps"].as_array().expect("mcps array").len(), 2);

    // Targeted remove of ('pc', 'blender') leaves ('local', 'blender') intact
    let (is_err, out) = call_mcp_tool(
        &reloaded,
        json!({ "action": "remove", "name": "blender", "host": "pc" }),
    )
    .await;
    assert!(!is_err, "targeted remove failed: {out}");

    // Now remove without host resolves unambiguously to 'local'
    let (is_err, out) =
        call_mcp_tool(&reloaded, json!({ "action": "remove", "name": "blender" })).await;
    assert!(!is_err, "unambiguous remove failed: {out}");
    assert_eq!(out["removed"]["host"], json!("local"));

    if let Some(parent) = reg_path.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

#[tokio::test]
async fn validation_rejects_bad_inputs_with_invalid_params() {
    let reg_path = temp_registry_path("validation");
    let server = server_with_registry(reg_path.clone());

    assert_invalid_params(
        &server,
        json!({
            "action": "add",
            "name": "bad",
            "command": "echo hi",
            "url": "http://127.0.0.1:8010/mcp"
        }),
        "both command and url",
    )
    .await;

    assert_invalid_params(
        &server,
        json!({
            "action": "add",
            "name": "../evil",
            "command": "echo hi"
        }),
        "path traversal name",
    )
    .await;

    assert_invalid_params(
        &server,
        json!({
            "action": "add",
            "name": "fileurl",
            "url": "file:///etc/passwd"
        }),
        "non-http url scheme",
    )
    .await;

    assert_invalid_params(
        &server,
        json!({
            "action": "add",
            "name": "userinfourl",
            "url": "http://user:pass@127.0.0.1:8010/mcp"
        }),
        "embedded userinfo in url",
    )
    .await;

    assert_invalid_params(
        &server,
        json!({
            "action": "add",
            "name": "stdio-with-headers",
            "command": "echo hi",
            "headers": { "Authorization": "Bearer x" }
        }),
        "headers on stdio transport",
    )
    .await;

    assert_invalid_params(
        &server,
        json!({
            "action": "add",
            "name": "http-with-env",
            "url": "http://127.0.0.1:8010/mcp",
            "env": { "FOO": "bar" }
        }),
        "env on http transport",
    )
    .await;

    assert_invalid_params(
        &server,
        json!({
            "action": "list",
            "name": "unexpected"
        }),
        "forbidden field on list",
    )
    .await;

    assert_invalid_params(
        &server,
        json!({
            "action": "add",
            "name": "bad-timeout",
            "command": "echo hi",
            "timeout_secs": 0
        }),
        "zero timeout_secs",
    )
    .await;

    assert_invalid_params(&server, json!({ "action": "bogus" }), "unknown action").await;

    if let Some(parent) = reg_path.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

#[tokio::test]
async fn corrupt_registry_is_not_overwritten_silently() {
    let reg_path = temp_registry_path("corrupt");
    if let Some(parent) = reg_path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    let original = "{ not valid json";
    std::fs::write(&reg_path, original).expect("write corrupt json");

    let server = server_with_registry(reg_path.clone());
    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "add",
            "name": "test",
            "command": "echo hi"
        }),
    )
    .await;
    assert!(is_err, "upsert on corrupt registry must fail: {out}");
    let after = std::fs::read_to_string(&reg_path).expect("read corrupt file");
    assert_eq!(
        after, original,
        "corrupt registry file must not be overwritten"
    );

    if let Some(parent) = reg_path.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

#[tokio::test]
async fn stdio_upstream_e2e_lists_and_calls_tools() {
    let reg_path = temp_registry_path("stdio-e2e");
    let server = server_with_registry(reg_path.clone());
    let bin = env!("CARGO_BIN_EXE_baremcp");
    let cmd = format!("'{}' --stdio", bin.replace('\'', "'\\''"));

    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "add",
            "name": "self-stdio",
            "command": cmd
        }),
    )
    .await;
    assert!(!is_err, "add stdio upstream failed: {out}");

    // List tools from nested baremcp --stdio
    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "tools",
            "name": "self-stdio"
        }),
    )
    .await;
    assert!(!is_err, "tools/list stdio failed: {out}");
    let tools = out["tools"].as_array().expect("tools array");
    assert!(tools.iter().any(|t| t["name"] == json!("exec")));

    // Call exec on nested baremcp --stdio
    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "call",
            "name": "self-stdio",
            "tool": "exec",
            "arguments": { "command": "printf 'hello-from-stdio-upstream'" }
        }),
    )
    .await;
    assert!(!is_err, "tools/call stdio failed: {out}");
    assert!(
        out.to_string().contains("hello-from-stdio-upstream"),
        "expected nested stdout in response: {out}"
    );

    if let Some(parent) = reg_path.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

#[tokio::test]
async fn http_upstream_e2e_lists_and_calls_tools() {
    let reg_path = temp_registry_path("http-e2e");
    let upstream_reg = temp_registry_path("http-upstream-child");

    // Spin up a real baremcp Streamable HTTP server on loopback ephemeral port
    let child_server = Arc::new(server_with_registry(upstream_reg.clone()));
    let router = build_router(
        child_server,
        HttpConfig {
            token: Some("test-upstream-secret".to_string()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let server = server_with_registry(reg_path.clone());
    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "add",
            "name": "self-http",
            "url": format!("http://{addr}/mcp"),
            "headers": {
                "Authorization": "Bearer test-upstream-secret"
            }
        }),
    )
    .await;
    assert!(!is_err, "add http upstream failed: {out}");

    // List tools via HTTP upstream
    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "tools",
            "name": "self-http"
        }),
    )
    .await;
    assert!(!is_err, "tools/list http failed: {out}");
    let tools = out["tools"].as_array().expect("tools array");
    assert!(tools.iter().any(|t| t["name"] == json!("list_hosts")));

    // Call exec via HTTP upstream
    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "call",
            "name": "self-http",
            "tool": "exec",
            "arguments": { "command": "printf 'hello-from-http-upstream'" }
        }),
    )
    .await;
    assert!(!is_err, "tools/call http failed: {out}");
    assert!(
        out.to_string().contains("hello-from-http-upstream"),
        "expected nested stdout in http response: {out}"
    );

    srv_task.abort();
    if let Some(parent) = reg_path.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
    if let Some(parent) = upstream_reg.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

#[tokio::test]
async fn upstream_http_blocks_metadata_urls_and_reserved_headers() {
    let reg_path = temp_registry_path("upstream_ssrf_headers");
    let server = server_with_registry(reg_path.clone());

    for blocked_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://2852039166/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://0251.0376.0251.0376/latest/meta-data/",
        "http://169.254.43518/latest/meta-data/",
    ] {
        assert_invalid_params(
            &server,
            json!({
                "action": "add",
                "name": "meta-blocked",
                "url": blocked_url
            }),
            "blocked metadata url",
        )
        .await;
    }

    for reserved_header in ["Host", "Content-Type", "Accept", "Content-Length"] {
        assert_invalid_params(
            &server,
            json!({
                "action": "add",
                "name": "hdr-blocked",
                "url": "http://127.0.0.1:9999/mcp",
                "headers": { reserved_header: "evil" }
            }),
            "reserved upstream header",
        )
        .await;
    }

    if let Some(parent) = reg_path.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

#[tokio::test]
async fn mcp_tools_supports_query_and_names_only_filters() {
    let reg_path = temp_registry_path("tools-filter");
    let server = server_with_registry(reg_path.clone());
    let bin = env!("CARGO_BIN_EXE_baremcp");
    let cmd = format!("'{}' --stdio", bin.replace('\'', "'\\''"));

    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "add",
            "name": "self-filter",
            "command": cmd
        }),
    )
    .await;
    assert!(!is_err, "add stdio upstream failed: {out}");

    // Filter by query + names_only
    let (is_err, out) = call_mcp_tool(
        &server,
        json!({
            "action": "tools",
            "name": "self-filter",
            "query": "SSH",
            "names_only": true
        }),
    )
    .await;
    assert!(!is_err, "filtered tools failed: {out}");
    assert_eq!(out["total_tools"], json!(4));
    let tools = out["tools"].as_array().expect("tools array");
    assert!(!tools.is_empty());
    assert!(tools.len() < 4);
    for t in tools {
        assert!(t.get("name").is_some());
        assert!(
            t.get("inputSchema").is_none(),
            "names_only should omit inputSchema: {t}"
        );
    }

    // query/names_only rejected on non-tools actions
    assert_invalid_params(
        &server,
        json!({
            "action": "list",
            "query": "exec"
        }),
        "query disallowed on list",
    )
    .await;

    if let Some(parent) = reg_path.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}
