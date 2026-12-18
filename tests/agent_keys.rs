use std::sync::Arc;
use std::time::Duration;

use baremcp::exchange::{DEFAULT_KICK_REASON, ExchangeHub, PollParams, RegisterParams, Role};
use baremcp::executor::ExecConfig;
use baremcp::mcp::McpServer;
use baremcp::transport::{HttpConfig, build_router};
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn test_exec_cfg() -> ExecConfig {
    ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }
}

async fn send_json(
    client: &Client,
    base: &str,
    method: Method,
    path: &str,
    auth_header: Option<&str>,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, String, Value) {
    let mut req = client.request(method, format!("{base}{path}"));
    if let Some(auth) = auth_header {
        req = req.header(header::AUTHORIZATION, auth);
    }
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    if let Some(v) = body {
        req = req
            .header(header::CONTENT_TYPE, "application/json")
            .body(v.to_string());
    }
    let resp = req.send().await.expect("http send");
    let status = resp.status();
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = resp.bytes().await.expect("resp bytes");
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, set_cookie, val)
}

async fn login_admin_cookie(client: &Client, base: &str, master_token: &str) -> String {
    let (status, set_cookie, _) = send_json(
        client,
        base,
        Method::POST,
        "/exchange/api/auth",
        None,
        None,
        Some(json!({ "token": master_token })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    set_cookie
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

#[tokio::test]
async fn agent_keys_scopes_tracking_and_revocation() {
    let dir = std::env::temp_dir().join(format!("baremcp-keys-test-{}", uuid::Uuid::new_v4()));
    let server = Arc::new(McpServer::with_paths(
        test_exec_cfg(),
        None,
        Some(dir.clone()),
    ));
    let master = "master-secret-token";
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some(master.to_string()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = Client::new();

    // 1. Master bearer token cannot manage keys (admin cookie only).
    let (st, _, _) = send_json(
        &client,
        &base,
        Method::GET,
        "/exchange/api/keys",
        Some(&format!("Bearer {master}")),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let admin_cookie = login_admin_cookie(&client, &base, master).await;

    // 2. auth/status reports is_admin = true for admin cookie.
    let (st, _, auth_status) = send_json(
        &client,
        &base,
        Method::GET,
        "/exchange/api/auth/status",
        None,
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        auth_status.get("is_admin").and_then(Value::as_bool),
        Some(true)
    );

    // 3. Invalid/empty scopes rejected.
    let (st, _, _) = send_json(
        &client,
        &base,
        Method::POST,
        "/exchange/api/keys",
        None,
        Some(&admin_cookie),
        Some(json!({ "label": "bad", "scopes": [] })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Create an exchange-only agent key.
    let (st, _, created) = send_json(
        &client,
        &base,
        Method::POST,
        "/exchange/api/keys",
        None,
        Some(&admin_cookie),
        Some(json!({ "label": "subagentes-dev", "scopes": ["exchange"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let key_id = created["key"]["id"].as_str().unwrap_or("").to_string();
    let key_token = created["token"].as_str().unwrap_or("").to_string();
    assert!(key_token.starts_with("bmcp_k_"));
    assert!(!key_id.is_empty());

    // 5. Agent key cannot manage keys (403).
    let (st, _, _) = send_json(
        &client,
        &base,
        Method::GET,
        "/exchange/api/keys",
        Some(&format!("Bearer {key_token}")),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 6. MCP tools/list with exchange-only key only exposes `exchange`.
    let (st, _, list_resp) = send_json(
        &client,
        &base,
        Method::POST,
        "/mcp",
        Some(&format!("Bearer {key_token}")),
        None,
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tools = list_resp["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"].as_str(), Some("exchange"));

    // 7. MCP tools/call for `list_hosts` is denied for exchange-only key.
    let (st, _, deny_resp) = send_json(
        &client,
        &base,
        Method::POST,
        "/mcp",
        Some(&format!("Bearer {key_token}")),
        None,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_hosts", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(deny_resp["error"]["code"].as_i64(), Some(-32602));

    // 8. Register via Exchange HTTP using the agent key -> tracked in active_nicks!
    let (st, _, reg) = send_json(
        &client,
        &base,
        Method::POST,
        "/exchange/api/register",
        Some(&format!("Bearer {key_token}")),
        None,
        Some(json!({ "nick": "worker1", "role": "agent" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let member_token = reg["member_token"].as_str().unwrap_or("").to_string();
    assert!(!member_token.is_empty());

    let (st, _, listed) = send_json(
        &client,
        &base,
        Method::GET,
        "/exchange/api/keys",
        None,
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let keys_arr = listed["keys"].as_array().cloned().unwrap_or_default();
    assert_eq!(keys_arr.len(), 1);
    assert_eq!(keys_arr[0]["active_nicks"], json!(["worker1"]));
    assert!(keys_arr[0].get("token").is_none());

    // 9. Start active poll for worker1, then revoke key -> poll wakes with kicked=true!
    let hub_clone = Arc::clone(&server.exchange);
    let poll_tok = member_token.clone();
    let poll_task = tokio::spawn(async move {
        hub_clone
            .poll(
                PollParams {
                    member_token: Some(poll_tok),
                    timeout_secs: Some(10),
                    ..Default::default()
                },
                false,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (st, _, revoked) = send_json(
        &client,
        &base,
        Method::POST,
        &format!("/exchange/api/keys/{key_id}/revoke"),
        None,
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(revoked["kicked_nicks"], json!(["worker1"]));

    let poll_res = tokio::time::timeout(Duration::from_secs(3), poll_task)
        .await
        .expect("poll woke on revoke")
        .expect("join")
        .expect("poll ok");
    assert!(poll_res.kicked);
    assert!(poll_res.kick_reason.is_some());

    // 10. Revoked key is immediately rejected on MCP and Exchange HTTP.
    let (st, _, _) = send_json(
        &client,
        &base,
        Method::POST,
        "/mcp",
        Some(&format!("Bearer {key_token}")),
        None,
        Some(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = send_json(
        &client,
        &base,
        Method::GET,
        "/exchange/api/state",
        Some(&format!("Bearer {key_token}")),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 11. List-hosts-only key works on MCP `list_hosts`, rejected on Exchange HTTP.
    let (st, _, lh_created) = send_json(
        &client,
        &base,
        Method::POST,
        "/exchange/api/keys",
        None,
        Some(&admin_cookie),
        Some(json!({ "label": "hosts-only", "scopes": ["list_hosts"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let lh_token = lh_created["token"].as_str().unwrap_or("").to_string();

    let (st, _, lh_call) = send_json(
        &client,
        &base,
        Method::POST,
        "/mcp",
        Some(&format!("Bearer {lh_token}")),
        None,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "list_hosts", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(lh_call.get("error").is_none());

    let (st, _, _) = send_json(
        &client,
        &base,
        Method::GET,
        "/exchange/api/state",
        Some(&format!("Bearer {lh_token}")),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 12. Keys persist across hub reload.
    let reloaded = ExchangeHub::new(Some(dir.clone()));
    assert!(reloaded.authenticate_agent_key(&key_token).is_none());
    assert!(reloaded.authenticate_agent_key(&lh_token).is_some());

    srv_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn kick_wakes_active_poll_with_default_and_custom_reason_without_ban() {
    let hub = Arc::new(ExchangeHub::new_in_memory());
    let reg = hub
        .register(RegisterParams {
            nick: "sleepybot".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec!["general".into()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register agent");

    // Start compact poll and kick with default reason.
    let hub_clone = Arc::clone(&hub);
    let tok = reg.member_token.clone();
    let poll_task = tokio::spawn(async move {
        hub_clone
            .poll(
                PollParams {
                    member_token: Some(tok),
                    timeout_secs: Some(10),
                    compact: true,
                    ..Default::default()
                },
                false,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (kicked_nick, reason) = hub
        .kick_with_reason("sleepybot", None, true, None)
        .expect("kick");
    assert_eq!(kicked_nick, "sleepybot");
    assert_eq!(reason, DEFAULT_KICK_REASON);

    let poll_res = tokio::time::timeout(Duration::from_secs(3), poll_task)
        .await
        .expect("poll woke")
        .expect("join")
        .expect("poll ok");
    assert!(poll_res.kicked);
    assert_eq!(poll_res.kick_reason.as_deref(), Some(DEFAULT_KICK_REASON));
    let compact_json = poll_res.to_json(true, None).expect("compact json");
    assert_eq!(compact_json["kicked"].as_bool(), Some(true));
    assert_eq!(
        compact_json["kick_reason"].as_str(),
        Some(DEFAULT_KICK_REASON)
    );

    // No ban: nick can cleanly register again later, and custom reason works.
    let reg2 = hub
        .register(RegisterParams {
            nick: "sleepybot".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec!["general".into()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("re-register without ban");

    let hub_clone2 = Arc::clone(&hub);
    let tok2 = reg2.member_token.clone();
    let poll_task2 = tokio::spawn(async move {
        hub_clone2
            .poll(
                PollParams {
                    member_token: Some(tok2),
                    timeout_secs: Some(10),
                    ..Default::default()
                },
                false,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (_, custom) = hub
        .kick_with_reason("sleepybot", None, true, Some("descansa por hoy"))
        .expect("custom kick");
    assert_eq!(custom, "descansa por hoy");

    let poll_res2 = tokio::time::timeout(Duration::from_secs(3), poll_task2)
        .await
        .expect("poll2 woke")
        .expect("join2")
        .expect("poll2 ok");
    assert!(poll_res2.kicked);
    assert_eq!(poll_res2.kick_reason.as_deref(), Some("descansa por hoy"));
}
