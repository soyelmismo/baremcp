use std::net::SocketAddr;
use std::sync::Arc;

use baremcp::executor::ExecConfig;
use baremcp::mcp::McpServer;
use baremcp::transport::stdio::{MAX_LINE_BYTES, run_stdio_io};
use baremcp::transport::{HttpConfig, build_router, run_http};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn test_server() -> Arc<McpServer> {
    Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }))
}

async fn spawn_http(cfg: HttpConfig) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = build_router(test_server(), cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

async fn raw_http_request(addr: SocketAddr, req: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("valid http response");
    let status = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("numeric status");
    (status, head.to_string(), body.to_string())
}

fn extract_header(head: &str, name: &str) -> Option<String> {
    let needle = name.to_ascii_lowercase();
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(&needle) {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

#[tokio::test]
async fn get_mcp_requires_auth_before_405() {
    let (addr, handle) = spawn_http(HttpConfig {
        token: Some("secret-token".into()),
        public_url: Some("https://mcp.example.test".into()),
    })
    .await;

    let (status, head, _) = raw_http_request(
        addr,
        "GET /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 401);
    assert!(head.to_ascii_lowercase().contains("www-authenticate:"));

    let (status, _, _) = raw_http_request(
        addr,
        "GET /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 405);

    handle.abort();
}

#[tokio::test]
async fn http_empty_batch_and_oversized_batch_return_400_32600() {
    let (addr, handle) = spawn_http(HttpConfig::default()).await;

    let empty_body = "[]";
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{empty_body}",
        empty_body.len()
    );
    let (status, _, body) = raw_http_request(addr, &req).await;
    assert_eq!(status, 400);
    let parsed: Value = serde_json::from_str(&body).expect("json body");
    assert_eq!(parsed["error"]["code"], -32600);
    assert_eq!(parsed["error"]["message"], "invalid request: empty batch");

    let items: Vec<Value> = (0..65)
        .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "ping"}))
        .collect();
    let big_body = serde_json::to_string(&items).expect("serialize batch");
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
        big_body.len()
    );
    let (status, _, body) = raw_http_request(addr, &req).await;
    assert_eq!(status, 400);
    let parsed: Value = serde_json::from_str(&body).expect("json body");
    assert_eq!(parsed["error"]["code"], -32600);

    handle.abort();
}

#[tokio::test]
async fn http_session_fixation_prevented_and_deleted_session_returns_404() {
    let (addr, handle) = spawn_http(HttpConfig::default()).await;

    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
    let init_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: attacker-fixed-session\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
        init_body.len()
    );
    let (status, head, body) = raw_http_request(addr, &init_req).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).expect("init json");
    assert!(parsed["result"].is_object());

    let issued_sid = extract_header(&head, "mcp-session-id").expect("issued mcp-session-id");
    assert_ne!(issued_sid, "attacker-fixed-session");
    assert_eq!(issued_sid.len(), 36);

    // Valid session works for non-initialize request
    let ping_body = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
    let ping_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: {issued_sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let (status, _, _) = raw_http_request(addr, &ping_req).await;
    assert_eq!(status, 200);

    // DELETE removes the session
    let del_req = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: {issued_sid}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = raw_http_request(addr, &del_req).await;
    assert_eq!(status, 204);

    // Subsequent non-initialize request with deleted session returns 404
    let (status, _, body) = raw_http_request(addr, &ping_req).await;
    assert_eq!(status, 404);
    let parsed: Value = serde_json::from_str(&body).expect("404 json");
    assert_eq!(parsed["error"], "session_not_found");

    handle.abort();
}

#[tokio::test]
async fn http_untrusted_origin_rejected_without_auth_and_loopback_allowed() {
    let (addr, handle) = spawn_http(HttpConfig {
        token: None,
        public_url: Some("https://trusted.example.test/mcp".into()),
    })
    .await;

    let ping_body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    // Untrusted Origin -> 403 on POST, GET, DELETE
    let evil_post = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let (status, _, _) = raw_http_request(addr, &evil_post).await;
    assert_eq!(status, 403);

    let (status, _, _) = raw_http_request(
        addr,
        "GET /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 403);

    let (status, _, _) = raw_http_request(
        addr,
        "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 403);

    // Lookalike loopback origin -> 403
    let lookalike_post = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost.evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let (status, _, _) = raw_http_request(addr, &lookalike_post).await;
    assert_eq!(status, 403);

    // Loopback origin -> allowed (200)
    let loopback_post = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: http://127.0.0.1:3000\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let (status, _, _) = raw_http_request(addr, &loopback_post).await;
    assert_eq!(status, 200);

    // Matching public_url origin -> allowed (200)
    let public_post = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://trusted.example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let (status, _, _) = raw_http_request(addr, &public_post).await;
    assert_eq!(status, 200);

    handle.abort();
}

#[tokio::test]
async fn run_http_rejects_whitespace_token() {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("addr");
    let res = run_http(
        test_server(),
        bind,
        HttpConfig {
            token: Some("   ".into()),
            public_url: None,
        },
    )
    .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn stdio_bounded_line_batch_and_error_codes() {
    let server = test_server();
    let oversized = format!("{}\n", "a".repeat(MAX_LINE_BYTES + 16));
    let input = format!(
        "{oversized}\
not-json\n\
{{\"foo\":1}}\n\
[]\n\
[{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}]\n\
[{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}},{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}]\n"
    );

    let mut output = Vec::new();
    run_stdio_io(server, input.as_bytes(), &mut output)
        .await
        .expect("stdio ok");

    let text = String::from_utf8(output).expect("utf8 output");
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json line"))
        .collect();

    // 1: oversized line -> -32600
    // 2: invalid json syntax -> -32700
    // 3: valid json but invalid request -> -32600
    // 4: empty batch [] -> -32600
    // (notification-only batch emits NO output)
    // 5: mixed batch -> array with 1 response for id 1
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0]["error"]["code"], -32600);
    assert_eq!(lines[1]["error"]["code"], -32700);
    assert_eq!(lines[2]["error"]["code"], -32600);
    assert_eq!(lines[3]["error"]["code"], -32600);
    assert!(lines[4].is_array());
    assert_eq!(lines[4].as_array().expect("batch").len(), 1);
    assert_eq!(lines[4][0]["id"], 1);
}

#[tokio::test]
async fn root_route_serves_mcp_initialize() {
    let (addr, handle) = spawn_http(HttpConfig {
        token: Some("secret-token".to_string()),
        public_url: None,
    })
    .await;

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
    let req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nAuthorization: Bearer secret-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );

    let (status, _head, resp_body) = raw_http_request(addr, &req).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&resp_body).expect("json");
    assert_eq!(parsed["result"]["serverInfo"]["name"], "baremcp");
    handle.abort();
}

#[tokio::test]
async fn health_redacts_metadata_without_auth_and_returns_full_details_with_bearer() {
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }));
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some("health-secret".to_string()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Unauthenticated GET /health returns only {"status":"ok"}
    let unauth_req = "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let (status, _, body) = raw_http_request(addr, unauth_req).await;
    assert_eq!(status, 200);
    let val: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(val, json!({ "status": "ok" }));

    // 2. Wrong Bearer token also returns only {"status":"ok"}
    let wrong_req = "GET /health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n";
    let (status, _, body) = raw_http_request(addr, wrong_req).await;
    assert_eq!(status, 200);
    let val: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(val, json!({ "status": "ok" }));

    // 3. Valid Bearer token returns full diagnostic payload
    let auth_req = "GET /health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer health-secret\r\nConnection: close\r\n\r\n";
    let (status, _, body) = raw_http_request(addr, auth_req).await;
    assert_eq!(status, 200);
    let val: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(val["status"], "ok");
    assert_eq!(val["name"], "baremcp");
    assert_eq!(val["runtime"], "rust");
    assert!(val.get("version").and_then(Value::as_str).is_some());
    assert!(val.get("oauth").and_then(Value::as_bool).is_some());
    assert!(
        val.get("streamableSessions")
            .and_then(Value::as_u64)
            .is_some()
    );
    assert!(val.get("uptimeSec").and_then(Value::as_u64).is_some());

    srv.abort();

    // 4. Open server (no token configured) returns full diagnostic payload
    let open_app = build_router(
        server,
        HttpConfig {
            token: None,
            public_url: None,
        },
    );
    let open_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind open");
    let open_addr = open_listener.local_addr().expect("open addr");
    let open_srv = tokio::spawn(async move {
        let _ = axum::serve(open_listener, open_app).await;
    });

    let (status, _, body) = raw_http_request(open_addr, unauth_req).await;
    assert_eq!(status, 200);
    let val: Value = serde_json::from_str(&body).expect("open json");
    assert_eq!(val["status"], "ok");
    assert_eq!(val["name"], "baremcp");
    assert!(val.get("version").and_then(Value::as_str).is_some());

    open_srv.abort();
}
