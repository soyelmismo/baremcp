use std::sync::Arc;

use baremcp::exchange::{ExchangeHub, RegisterParams, Role, SendParams};
use baremcp::executor::ExecConfig;
use baremcp::mcp::McpServer;
use baremcp::transport::{HttpConfig, build_router};
use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn spawn_exchange_server() -> (String, Arc<ExchangeHub>, tokio::task::JoinHandle<()>) {
    let server = Arc::new(McpServer::with_paths(
        ExecConfig {
            default_cwd: std::env::temp_dir(),
            default_timeout_secs: 10,
            max_output_bytes: 65536,
        },
        None,
        None,
    ));
    let hub = Arc::clone(&server.exchange);
    let router = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some("master-secret".to_string()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), hub, handle)
}

#[allow(clippy::too_many_arguments)]
async fn api_call(
    client: &Client,
    base: &str,
    method: Method,
    path: &str,
    auth: Option<&str>,
    cookie: Option<&str>,
    member_token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, String, Value) {
    let mut req = client.request(method, format!("{base}{path}"));
    if let Some(a) = auth {
        req = req.header(header::AUTHORIZATION, a);
    }
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    if let Some(m) = member_token {
        req = req.header("x-exchange-member-token", m);
    }
    if let Some(v) = body {
        req = req
            .header(header::CONTENT_TYPE, "application/json")
            .body(v.to_string());
    }
    let resp = req.send().await.expect("send");
    let status = resp.status();
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = resp.bytes().await.expect("bytes");
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, set_cookie, val)
}

async fn admin_cookie(client: &Client, base: &str) -> String {
    let (status, set_cookie, _) = api_call(
        client,
        base,
        Method::POST,
        "/exchange/api/auth",
        None,
        None,
        None,
        Some(json!({ "token": "master-secret" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string()
}

#[tokio::test]
async fn room_topic_edit_and_private_uninvite_work_end_to_end() {
    let (base, hub, handle) = spawn_exchange_server().await;
    let client = Client::new();
    let cookie = admin_cookie(&client, &base).await;
    let bearer = "Bearer master-secret";

    let agent = hub
        .register(RegisterParams {
            nick: "worker".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: Vec::new(),
            ttl_secs: Some(300),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register agent");

    // 1. Create private room and invite worker
    let (status, _, created) = api_call(
        &client,
        &base,
        Method::POST,
        "/exchange/api/rooms",
        None,
        Some(&cookie),
        None,
        Some(json!({
            "name": "ops-priv",
            "topic": "initial topic",
            "private": true,
            "allowed_members": ["worker"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["topic"], "initial topic");

    hub.join(&agent.member_token, "ops-priv")
        .expect("worker joins ops-priv");

    // 2. Empty PATCH rejected (400)
    let (status, _, _) = api_call(
        &client,
        &base,
        Method::PATCH,
        "/exchange/api/rooms/ops-priv",
        None,
        Some(&cookie),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. Agent cannot edit topic (403)
    let (status, _, _) = api_call(
        &client,
        &base,
        Method::PATCH,
        "/exchange/api/rooms/ops-priv",
        Some(bearer),
        None,
        Some(&agent.member_token),
        Some(json!({ "topic": "hijacked" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 4. Admin updates topic only
    let (status, _, updated) = api_call(
        &client,
        &base,
        Method::PATCH,
        "/exchange/api/rooms/ops-priv",
        None,
        Some(&cookie),
        None,
        Some(json!({ "topic": "release coordination" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["name"], "ops-priv");
    assert_eq!(updated["topic"], "release coordination");

    // 5. Admin renames + updates topic in a single PATCH
    let (status, _, renamed) = api_call(
        &client,
        &base,
        Method::PATCH,
        "/exchange/api/rooms/ops-priv",
        None,
        Some(&cookie),
        None,
        Some(json!({ "new_name": "ops-sec", "topic": "security triage" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(renamed["name"], "ops-sec");
    assert_eq!(renamed["topic"], "security triage");

    // 6. Non-private room rejects uninvite (400)
    let (status, _, _) = api_call(
        &client,
        &base,
        Method::POST,
        "/exchange/api/rooms/general/uninvite",
        None,
        Some(&cookie),
        None,
        Some(json!({ "target_nick": "worker" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 7. Agent cannot uninvite (403)
    let (status, _, _) = api_call(
        &client,
        &base,
        Method::POST,
        "/exchange/api/rooms/ops-sec/uninvite",
        Some(bearer),
        None,
        Some(&agent.member_token),
        Some(json!({ "target_nick": "worker" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 8. Admin uninvites worker -> removed from allowed_members & loses access immediately
    let (status, _, after_uninvite) = api_call(
        &client,
        &base,
        Method::POST,
        "/exchange/api/rooms/ops-sec/uninvite",
        None,
        Some(&cookie),
        None,
        Some(json!({ "target_nick": "worker" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let allowed = after_uninvite["allowed_members"]
        .as_array()
        .expect("allowed_members");
    assert!(!allowed.iter().any(|v| v.as_str() == Some("worker")));

    let (status, _, _) = api_call(
        &client,
        &base,
        Method::GET,
        "/exchange/api/rooms/ops-sec/messages",
        Some(bearer),
        None,
        Some(&agent.member_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    handle.abort();
}

#[tokio::test]
async fn room_and_dm_history_support_before_seq_pagination() {
    let (base, hub, handle) = spawn_exchange_server().await;
    let client = Client::new();
    let bearer = "Bearer master-secret";

    let alice = hub
        .register(RegisterParams {
            nick: "alice".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: Vec::new(),
            ttl_secs: Some(300),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("alice");
    let bob = hub
        .register(RegisterParams {
            nick: "bob".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: Vec::new(),
            ttl_secs: Some(300),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("bob");

    for i in 1..=5 {
        hub.send(SendParams {
            member_token: alice.member_token.clone(),
            room: Some("general".to_string()),
            text: format!("msg-{i}"),
            reply_to: None,
        })
        .expect("send room");
    }

    // Latest 2 messages in room
    let (status, _, page1) = api_call(
        &client,
        &base,
        Method::GET,
        "/exchange/api/rooms/general/messages?limit=2",
        Some(bearer),
        None,
        Some(&bob.member_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let m1 = page1["messages"].as_array().expect("m1");
    assert_eq!(m1.len(), 2);
    assert_eq!(m1[0]["text"], "msg-4");
    assert_eq!(m1[1]["text"], "msg-5");
    let oldest_seq = m1[0]["seq"].as_u64().expect("seq");

    // Previous 2 messages using before_seq
    let (status, _, page2) = api_call(
        &client,
        &base,
        Method::GET,
        &format!("/exchange/api/rooms/general/messages?limit=2&before_seq={oldest_seq}"),
        Some(bearer),
        None,
        Some(&bob.member_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let m2 = page2["messages"].as_array().expect("m2");
    assert_eq!(m2.len(), 2);
    assert_eq!(m2[0]["text"], "msg-2");
    assert_eq!(m2[1]["text"], "msg-3");

    // DM before_seq pagination
    let (dm_room, _) = hub
        .send_dm(&alice.member_token, "bob", "dm-1", None)
        .expect("dm-1");
    hub.send_dm(&bob.member_token, "alice", "dm-2", None)
        .expect("dm-2");
    let (_, dm3) = hub
        .send_dm(&alice.member_token, "bob", "dm-3", None)
        .expect("dm-3");

    let (status, _, dm_page) = api_call(
        &client,
        &base,
        Method::GET,
        &format!(
            "/exchange/api/dms/{}/messages?limit=2&before_seq={}",
            dm_room.name, dm3.seq
        ),
        Some(bearer),
        None,
        Some(&bob.member_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dms = dm_page["messages"].as_array().expect("dms");
    assert_eq!(dms.len(), 2);
    assert_eq!(dms[0]["text"], "dm-1");
    assert_eq!(dms[1]["text"], "dm-2");

    handle.abort();
}

#[tokio::test]
async fn delete_dm_conversation_enforces_access_and_clears_history() {
    let (base, hub, handle) = spawn_exchange_server().await;
    let client = Client::new();
    let cookie = admin_cookie(&client, &base).await;
    let bearer = "Bearer master-secret";

    let human = hub
        .register_with_options(
            RegisterParams {
                nick: "miguel".to_string(),
                role: Role::Human,
                tags: vec![],
                rooms: vec!["general".to_string()],
                assigned_role: None,
                ttl_secs: None,
                member_token: None,
                recent_limit: None,
            },
            true,
            true,
        )
        .expect("register human");
    let agent = hub
        .register(RegisterParams {
            nick: "siroco".to_string(),
            role: Role::Agent,
            tags: vec![],
            rooms: vec!["general".to_string()],
            assigned_role: None,
            ttl_secs: None,
            member_token: None,
            recent_limit: None,
        })
        .expect("register agent");
    let outsider = hub
        .register(RegisterParams {
            nick: "outsider".to_string(),
            role: Role::Agent,
            tags: vec![],
            rooms: vec!["general".to_string()],
            assigned_role: None,
            ttl_secs: None,
            member_token: None,
            recent_limit: None,
        })
        .expect("register outsider");

    let (dm_room, _) = hub
        .send_dm(&human.member_token, "siroco", "secret dm msg", None)
        .expect("send dm");
    let dm_id = dm_room.name;

    // Non-participant agent gets 404 (no existence leak)
    let (status, _, _) = api_call(
        &client,
        &base,
        Method::DELETE,
        &format!("/exchange/api/dms/{dm_id}"),
        Some(bearer),
        None,
        Some(&outsider.member_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Participant agent (non-admin) gets 403
    let (status, _, _) = api_call(
        &client,
        &base,
        Method::DELETE,
        &format!("/exchange/api/dms/{dm_id}"),
        Some(bearer),
        None,
        Some(&agent.member_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Non-DM room name rejected with 400
    let (status, _, _) = api_call(
        &client,
        &base,
        Method::DELETE,
        "/exchange/api/dms/general",
        None,
        Some(&cookie),
        Some(&human.member_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Human participant (admin cookie) deletes DM -> 200
    let (status, _, body) = api_call(
        &client,
        &base,
        Method::DELETE,
        &format!("/exchange/api/dms/{dm_id}"),
        None,
        Some(&cookie),
        Some(&human.member_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["deleted"], dm_id);

    // DM is gone from list_dms and history returns 404
    let dms = hub.list_dms(&human.member_token).expect("list dms");
    assert!(dms.is_empty(), "expected no DMs left, got {dms:?}");

    let (status, _, _) = api_call(
        &client,
        &base,
        Method::GET,
        &format!("/exchange/api/dms/{dm_id}/messages"),
        None,
        Some(&cookie),
        Some(&human.member_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Re-opening DM starts fresh with empty history
    let reopened = hub
        .open_dm(&human.member_token, "siroco")
        .expect("reopen dm");
    assert_eq!(reopened.name, dm_id);
    let hist = hub
        .dm_history(&human.member_token, &dm_id, 20, None, None)
        .expect("reopened history");
    assert!(hist.is_empty());

    handle.abort();
}
