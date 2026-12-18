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

#[tokio::test]
async fn mcp_session_persists_across_restart_hashed_and_revoked_on_delete() {
    use baremcp::transport::http::{SessionStore, build_router_with_sessions};

    let dir = std::env::temp_dir().join(format!(
        "baremcp-mcp-sessions-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let sessions_path = dir.join("mcp_sessions.json");

    // 1. Instance 1: initialize creates a persisted Mcp-Session-Id
    let app1 = build_router_with_sessions(
        test_server(),
        HttpConfig::default(),
        SessionStore::with_path(sessions_path.clone()),
    );
    let l1 = TcpListener::bind("127.0.0.1:0").await.expect("bind1");
    let addr1 = l1.local_addr().expect("addr1");
    let srv1 = tokio::spawn(async move {
        let _ = axum::serve(l1, app1).await;
    });

    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1.0" }
        }
    })
    .to_string();
    let init_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        init_body.len(),
        init_body
    );
    let (status, head, _) = raw_http_request(addr1, &init_req).await;
    assert_eq!(status, 200);
    let sid = extract_header(&head, "mcp-session-id").expect("Mcp-Session-Id header");
    assert!(!sid.is_empty());

    // Verify on-disk file stores only SHA-256 hashes (never raw UUID) and has 0o600 permissions
    let raw_disk = std::fs::read_to_string(&sessions_path).expect("read sessions file");
    assert!(
        !raw_disk.contains(&sid),
        "raw Mcp-Session-Id must never be stored on disk"
    );
    let disk_json: Value = serde_json::from_str(&raw_disk).expect("parse sessions json");
    let map = disk_json["sessions"].as_object().expect("sessions object");
    assert_eq!(map.len(), 1);
    let (stored_key, _) = map.iter().next().expect("one entry");
    assert_eq!(
        stored_key.len(),
        64,
        "stored key must be 64-char SHA-256 hex"
    );
    assert!(
        stored_key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "stored key must be lowercase hex"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sessions_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "sessions file must be 0o600");
    }

    srv1.abort();

    // 2. Instance 2 (restarted with same sessions file): session remains valid without 404
    let app2 = build_router_with_sessions(
        test_server(),
        HttpConfig::default(),
        SessionStore::with_path(sessions_path.clone()),
    );
    let l2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
    let addr2 = l2.local_addr().expect("addr2");
    let srv2 = tokio::spawn(async move {
        let _ = axum::serve(l2, app2).await;
    });

    let list_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    })
    .to_string();
    let list_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nMcp-Session-Id: {sid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        list_body.len(),
        list_body
    );
    let (status2, _, body2) = raw_http_request(addr2, &list_req).await;
    assert_eq!(
        status2, 200,
        "persisted session must survive restart, got {status2}: {body2}"
    );

    // 3. DELETE /mcp revokes the session both in memory and on disk
    let del_req = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: {sid}\r\nConnection: close\r\n\r\n"
    );
    let (del_status, _, _) = raw_http_request(addr2, &del_req).await;
    assert_eq!(del_status, 204);
    srv2.abort();

    // 4. Instance 3 (restarted after DELETE): revoked session returns 404
    let app3 = build_router_with_sessions(
        test_server(),
        HttpConfig::default(),
        SessionStore::with_path(sessions_path.clone()),
    );
    let l3 = TcpListener::bind("127.0.0.1:0").await.expect("bind3");
    let addr3 = l3.local_addr().expect("addr3");
    let srv3 = tokio::spawn(async move {
        let _ = axum::serve(l3, app3).await;
    });

    let (status3, _, body3) = raw_http_request(addr3, &list_req).await;
    assert_eq!(
        status3, 404,
        "revoked session must return 404 after restart, got {status3}: {body3}"
    );
    srv3.abort();

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mcp_session_store_discards_expired_and_recovers_corrupt_file() {
    use baremcp::transport::http::SessionStore;

    let dir = std::env::temp_dir().join(format!(
        "baremcp-mcp-sessions-edge-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("mcp_sessions.json");

    // 1. Expired session on disk is discarded on load
    std::fs::write(
        &path,
        json!({
            "sessions": {
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": 1
            }
        })
        .to_string(),
    )
    .expect("write expired");
    let store_expired = SessionStore::with_path(path.clone());
    assert_eq!(store_expired.active_count().await, 0);

    // 2. Corrupt file recovers cleanly without panic and remains writable
    std::fs::write(&path, "{not valid json!!!").expect("write corrupt");
    let store_corrupt = SessionStore::with_path(path.clone());
    assert_eq!(store_corrupt.active_count().await, 0);
    let sid = store_corrupt
        .insert_new()
        .await
        .expect("insert after corrupt recovery");
    assert!(store_corrupt.validate_and_touch(&sid).await);
    assert_eq!(store_corrupt.active_count().await, 1);

    // Reloading confirms clean persisted state
    let store_reloaded = SessionStore::with_path(path.clone());
    assert!(store_reloaded.validate_and_touch(&sid).await);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn session_store_evicts_least_recently_seen_when_full() {
    use baremcp::transport::http::SessionStore;
    let store = SessionStore::with_max_sessions(2);
    let sid1 = store.insert_new().await.expect("sid1");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let sid2 = store.insert_new().await.expect("sid2");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    // Touch sid1 so sid2 becomes the least-recently-seen entry.
    assert!(store.validate_and_touch(&sid1).await);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    // Inserting sid3 must evict sid2 instead of returning None (HTTP 503).
    let sid3 = store.insert_new().await.expect("sid3 should evict LRU");
    assert_eq!(store.active_count().await, 2);
    assert!(store.validate_and_touch(&sid1).await);
    assert!(!store.validate_and_touch(&sid2).await);
    assert!(store.validate_and_touch(&sid3).await);
}

#[tokio::test]
async fn http_host_header_blocks_dns_rebinding_without_auth() {
    let (addr, handle) = spawn_http(HttpConfig {
        token: None,
        public_url: Some("https://trusted.example.test/mcp".into()),
    })
    .await;

    let ping_body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    // Arbitrary Host header (DNS rebinding) -> 403
    let rebind_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: evil.attacker.test:8010\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let (status, _, body) = raw_http_request(addr, &rebind_req).await;
    assert_eq!(status, 403, "unexpected body: {body}");
    let parsed: Value = serde_json::from_str(&body).expect("403 json");
    assert_eq!(parsed["error"], "forbidden_host");

    // Loopback Host with port -> allowed (200)
    let loopback_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8010\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let (status, _, _) = raw_http_request(addr, &loopback_req).await;
    assert_eq!(status, 200);

    // Matching public_url Host -> allowed (200)
    let public_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: trusted.example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let (status, _, _) = raw_http_request(addr, &public_req).await;
    assert_eq!(status, 200);

    handle.abort();
}

#[tokio::test]
async fn http_cors_rejects_untrusted_origin_and_allows_loopback_and_public_url() {
    let (addr, handle) = spawn_http(HttpConfig {
        token: Some("secret-token".into()),
        public_url: Some("https://trusted.example.test/mcp".into()),
    })
    .await;

    // Untrusted Origin preflight must NOT receive Access-Control-Allow-Origin
    let evil_preflight = "OPTIONS /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n";
    let (_status, head, _) = raw_http_request(addr, evil_preflight).await;
    assert!(
        extract_header(&head, "access-control-allow-origin").is_none(),
        "untrusted origin must not receive ACAO header: {head}"
    );

    // Loopback Origin preflight receives reflected ACAO
    let local_preflight = "OPTIONS /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: http://127.0.0.1:6274\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n";
    let (_status, head, _) = raw_http_request(addr, local_preflight).await;
    assert_eq!(
        extract_header(&head, "access-control-allow-origin").as_deref(),
        Some("http://127.0.0.1:6274")
    );

    // Matching public_url Origin preflight receives reflected ACAO
    let pub_preflight = "OPTIONS /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://trusted.example.test\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n";
    let (_status, head, _) = raw_http_request(addr, pub_preflight).await;
    assert_eq!(
        extract_header(&head, "access-control-allow-origin").as_deref(),
        Some("https://trusted.example.test")
    );

    handle.abort();
}

#[tokio::test]
async fn session_store_persists_client_key_across_restart_and_returns_evicted_sids() {
    use baremcp::transport::http::SessionStore;

    let dir = std::env::temp_dir().join(format!(
        "baremcp-mcp-client-key-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let path = dir.join("mcp_sessions.json");

    let store1 = SessionStore::with_path(path.clone());
    let sid = store1
        .insert_new_with_client(Some("ci:gemini/1.0|ua:test".to_string()))
        .await
        .expect("insert");

    // Verify raw sid is never on disk while client_key is persisted across reload
    let raw_disk = std::fs::read_to_string(&path).expect("read disk");
    assert!(!raw_disk.contains(&sid));

    let store2 = SessionStore::with_path(path.clone());
    let restored = store2
        .validate_and_touch_with_client(&sid)
        .await
        .expect("session restored");
    assert_eq!(restored.as_deref(), Some("ci:gemini/1.0|ua:test"));

    // Verify LRU eviction returns the evicted raw sid for ExchangeHub unbinding
    let bounded = SessionStore::with_max_sessions(1);
    let (first, evicted1) = bounded
        .insert_new_with_client_and_evicted(None)
        .await
        .expect("first");
    assert!(evicted1.is_empty());
    let (_second, evicted2) = bounded
        .insert_new_with_client_and_evicted(None)
        .await
        .expect("second");
    assert_eq!(evicted2, vec![first]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_mcp_enforces_explicit_body_limit() {
    use baremcp::transport::http::MAX_MCP_BODY_BYTES;

    let (addr, handle) = spawn_http(HttpConfig::default()).await;
    let oversized = "x".repeat(MAX_MCP_BODY_BYTES + 1024);
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{oversized}",
        oversized.len()
    );
    let (status, _, _) = raw_http_request(addr, &req).await;
    assert_eq!(status, 413);

    handle.abort();
}
