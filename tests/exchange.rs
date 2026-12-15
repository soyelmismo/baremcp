use std::sync::Arc;
use std::time::{Duration, Instant};

use baremcp::exchange::model::{extract_mentions, normalize_nick, normalize_room};
use baremcp::exchange::{
    CreateRoomParams, ExchangeError, ExchangeHub, HistoryParams, PollParams, RegisterParams, Role,
    SearchParams, SendParams,
};
use baremcp::executor::ExecConfig;
use baremcp::mcp::{JsonRpcRequest, McpServer, RequestIdField};
use baremcp::transport::{HttpConfig, build_router};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "baremcp-exchange-test-{label}-{}",
        uuid::Uuid::new_v4().simple()
    ))
}

#[test]
fn normalization_and_mention_extraction_handle_edge_cases() {
    assert_eq!(normalize_nick("@Miguel").expect("nick"), "miguel");
    assert!(normalize_nick("all").is_err());
    assert!(normalize_nick("system").is_err());
    assert!(normalize_nick("bad nick!").is_err());

    assert_eq!(normalize_room("#General").expect("room"), "general");
    assert!(normalize_room("..").is_err());
    assert!(normalize_room("room/slash").is_err());

    let mentions = extract_mentions("hi @Agent1, cc @all and email foo@bar.com plus @agent1.");
    assert_eq!(mentions, vec!["agent1".to_string(), "all".to_string()]);
}

#[test]
fn register_prevents_hijacking_and_allows_token_renewal() {
    let hub = ExchangeHub::new_in_memory();

    let first = hub
        .register(RegisterParams {
            nick: "coder".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec!["rust".into()],
            ttl_secs: Some(120),
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("first register");
    assert_eq!(first.nick, "coder");
    assert_eq!(first.role, Role::Agent);
    assert_eq!(first.rooms, vec!["general"]);
    assert!(first.guide.contains("poll(member_token, timeout_secs=45)"));

    let conflict = hub.register(RegisterParams {
        nick: "CODER".into(),
        role: Role::Agent,
        assigned_role: None,
        tags: vec![],
        ttl_secs: None,
        rooms: vec![],
        recent_limit: None,
        member_token: None,
    });
    assert!(matches!(conflict, Err(ExchangeError::Conflict(_))));

    let renewed = hub
        .register(RegisterParams {
            nick: "coder".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec!["rust".into(), "reviewer".into()],
            ttl_secs: Some(240),
            rooms: vec![],
            member_token: Some(first.member_token.clone()),
            recent_limit: None,
        })
        .expect("renewal with same token");
    assert_eq!(renewed.member_token, first.member_token);
    assert_eq!(renewed.tags, vec!["rust", "reviewer"]);

    hub.leave(&first.member_token).expect("leave");

    let reclaimed = hub
        .register(RegisterParams {
            nick: "coder".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("reclaim after leave");
    assert_ne!(reclaimed.member_token, first.member_token);
}

#[test]
fn kick_requires_human_or_admin_and_private_rooms_enforce_invites() {
    let hub = ExchangeHub::new_in_memory();

    let agent_a = hub
        .register(RegisterParams {
            nick: "agent-a".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register agent-a");
    let agent_b = hub
        .register(RegisterParams {
            nick: "agent-b".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register agent-b");
    let human = hub
        .register(RegisterParams {
            nick: "miguel".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec!["owner".into()],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register human");

    // Agents cannot kick each other.
    let err = hub.kick("agent-b", Some(&agent_a.member_token), false);
    assert!(matches!(err, Err(ExchangeError::Forbidden(_))));

    // Human can create a private room with only agent-a.
    hub.create_room(
        CreateRoomParams {
            name: "secret".into(),
            topic: "Private ops".into(),
            private: true,
            allowed_members: vec!["agent-a".into()],
        },
        Some(&human.member_token),
        false,
    )
    .expect("create private room");

    // agent-b cannot join or read private room.
    assert!(matches!(
        hub.join(&agent_b.member_token, "secret"),
        Err(ExchangeError::Forbidden(_))
    ));
    assert!(matches!(
        hub.history(
            HistoryParams {
                member_token: Some(agent_b.member_token.clone()),
                room: Some("secret".into()),
                limit: None,
                since_seq: None,
                before_seq: None,
            },
            false
        ),
        Err(ExchangeError::Forbidden(_))
    ));

    // Invite agent-b -> now allowed.
    hub.invite("secret", "agent-b", Some(&human.member_token), false)
        .expect("invite agent-b");
    hub.join(&agent_b.member_token, "secret")
        .expect("join after invite");

    // Human can kick agent-b.
    let kicked = hub
        .kick("agent-b", Some(&human.member_token), false)
        .expect("human kick");
    assert_eq!(kicked, "agent-b");
    assert!(hub.heartbeat(&agent_b.member_token).is_err());
}

#[tokio::test]
async fn long_poll_wakes_immediately_and_filters_mentions() {
    let hub = Arc::new(ExchangeHub::new_in_memory());

    let alice = hub
        .register(RegisterParams {
            nick: "alice".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register alice");
    let bob = hub
        .register(RegisterParams {
            nick: "bob".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register bob");

    let hub_clone = Arc::clone(&hub);
    let alice_tok = alice.member_token.clone();
    let start = Instant::now();
    let poller = tokio::spawn(async move {
        hub_clone
            .poll(
                PollParams {
                    member_token: Some(alice_tok),
                    since_seq: Some(0),
                    rooms: vec![],
                    timeout_secs: Some(10),
                    mentions_only: true,
                    limit: None,
                    include_state: false,
                    wake_on_state: false,
                    all_rooms: false,
                    include_self: false,
                    ..Default::default()
                },
                false,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    // Unmentioned message should NOT wake mentions_only poller.
    hub.send(SendParams {
        member_token: bob.member_token.clone(),
        room: Some("general".into()),
        text: "just chatting without pings".into(),
        reply_to: None,
    })
    .expect("send unmentioned");

    tokio::time::sleep(Duration::from_millis(40)).await;
    // Mentioned message SHOULD wake immediately.
    let ping = hub
        .send(SendParams {
            member_token: bob.member_token.clone(),
            room: Some("general".into()),
            text: "hey @alice please review".into(),
            reply_to: None,
        })
        .expect("send mentioned");

    let res = poller.await.expect("join poller").expect("poll result");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "long-poll should wake immediately, took {:?}",
        start.elapsed()
    );
    assert_eq!(res.messages.len(), 1);
    assert_eq!(res.messages[0].seq, ping.seq);
    assert_eq!(res.messages[0].role, Role::Human);
    assert_eq!(res.messages[0].mentions, vec!["alice"]);
}

#[test]
fn persistence_survives_restart_with_monotonic_seq() {
    let dir = unique_temp_dir("persist");
    {
        let hub = ExchangeHub::new(Some(dir.clone()));
        let human = hub
            .register(RegisterParams {
                nick: "miguel".into(),
                role: Role::Human,
                assigned_role: None,
                tags: vec![],
                ttl_secs: None,
                rooms: vec![],
                recent_limit: None,
                member_token: None,
            })
            .expect("register");
        hub.create_room(
            CreateRoomParams {
                name: "baremcp".into(),
                topic: "MCP dev".into(),
                private: false,
                allowed_members: vec![],
            },
            Some(&human.member_token),
            false,
        )
        .expect("create room");
        let m1 = hub
            .send(SendParams {
                member_token: human.member_token.clone(),
                room: Some("baremcp".into()),
                text: "first persisted message".into(),
                reply_to: None,
            })
            .expect("send m1");
        assert_eq!(m1.seq, 1);
    }

    // Restart hub against same directory.
    let hub2 = ExchangeHub::new(Some(dir.clone()));
    let hist = hub2
        .history(
            HistoryParams {
                member_token: None,
                room: Some("baremcp".into()),
                limit: None,
                since_seq: None,
                before_seq: None,
            },
            true,
        )
        .expect("history after restart");
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].text, "first persisted message");

    let agent = hub2
        .register(RegisterParams {
            nick: "worker".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register after restart");
    assert_eq!(agent.global_seq, 1);
    let m2 = hub2
        .send(SendParams {
            member_token: agent.member_token,
            room: Some("baremcp".into()),
            text: "second after restart".into(),
            reply_to: None,
        })
        .expect("send m2");
    assert_eq!(m2.seq, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mcp_tool_exchange_end_to_end() {
    let server = McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    });

    let reg = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(1)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exchange",
                "arguments": {
                    "action": "register",
                    "nick": "sub-1",
                    "role": "agent",
                    "tags": ["rust"]
                }
            })),
        })
        .await
        .expect("register response");
    assert!(reg.error.is_none());
    let reg_text = reg.result.expect("result")["content"][0]["text"]
        .as_str()
        .expect("text")
        .to_string();
    let reg_val: Value = serde_json::from_str(&reg_text).expect("json");
    let token = reg_val["member_token"].as_str().expect("token").to_string();

    let send = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(2)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exchange",
                "arguments": {
                    "action": "send",
                    "member_token": token,
                    "text": "hello @all from mcp"
                }
            })),
        })
        .await
        .expect("send response");
    assert!(send.error.is_none());
    assert_eq!(send.result.expect("send res")["isError"], json!(false));

    let bad = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(3)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exchange",
                "arguments": {
                    "action": "who",
                    "unexpected": 123
                }
            })),
        })
        .await
        .expect("bad response");
    assert_eq!(bad.error.expect("invalid params").code, -32602);
}

async fn raw_http_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.expect("write");

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("http split");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status");
    (status, head.to_string(), resp_body.to_string())
}

fn extract_set_cookie(head: &str) -> Option<String> {
    for line in head.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("set-cookie:") {
            let val = line.split_once(':')?.1.trim();
            let pair = val.split(';').next()?.trim();
            return Some(pair.to_string());
        }
    }
    None
}

#[tokio::test]
async fn http_ui_cookie_auth_and_token_rotation_work() {
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }));
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some("secret-token-v1".into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Unauthenticated /exchange serves neutral gate (no baremcp/Exchange leakage); /exchange/guide requires auth.
    let (status, _, gate_html) = raw_http_request(addr, "GET", "/exchange", &[], "").await;
    assert_eq!(status, 200);
    assert!(!gate_html.contains("baremcp"));
    assert!(!gate_html.contains("Exchange"));
    let (gstatus, _, _) = raw_http_request(addr, "GET", "/exchange/guide", &[], "").await;
    assert_eq!(gstatus, 401);

    // 2. API requires auth.
    let (status, _, _) = raw_http_request(addr, "GET", "/exchange/api/state", &[], "").await;
    assert_eq!(status, 401);

    // 3. Wrong token rejected.
    let (status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[("Content-Type", "application/json")],
        r#"{"token":"wrong"}"#,
    )
    .await;
    assert_eq!(status, 401);

    // 4. Valid token sets HttpOnly cookie.
    let (status, head, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[("Content-Type", "application/json")],
        r#"{"token":"secret-token-v1"}"#,
    )
    .await;
    assert_eq!(status, 200);
    assert!(head.contains("HttpOnly"));
    let cookie = extract_set_cookie(&head).expect("cookie present");

    // 5. Cookie unlocks full UI, guide, and API calls.
    let (ui_status, _, full_html) =
        raw_http_request(addr, "GET", "/exchange", &[("Cookie", &cookie)], "").await;
    assert_eq!(ui_status, 200);
    assert!(full_html.contains("baremcp · Exchange"));
    let (g_ok, _, guide) =
        raw_http_request(addr, "GET", "/exchange/guide", &[("Cookie", &cookie)], "").await;
    assert_eq!(g_ok, 200);
    assert!(guide.contains("timeout_secs"));

    let (status, _, body) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/state",
        &[("Cookie", &cookie)],
        "",
    )
    .await;
    assert_eq!(status, 200);
    let snap: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(snap["rooms"][0]["name"], json!("general"));

    // 6. Bearer token also works directly (for CLI agents).
    let (status, _, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/rooms",
        &[("Authorization", "Bearer secret-token-v1")],
        "",
    )
    .await;
    assert_eq!(status, 200);

    srv_task.abort();

    // 7. Token rotation invalidates old browser cookie immediately.
    let app_v2 = build_router(
        server,
        HttpConfig {
            token: Some("secret-token-v2".into()),
            public_url: None,
        },
    );
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind v2");
    let addr2 = listener2.local_addr().expect("addr v2");
    let srv_task2 = tokio::spawn(async move {
        let _ = axum::serve(listener2, app_v2).await;
    });

    let (status, _, _) = raw_http_request(
        addr2,
        "GET",
        "/exchange/api/state",
        &[("Cookie", &cookie)],
        "",
    )
    .await;
    assert_eq!(status, 401);

    srv_task2.abort();
}

#[test]
fn persistent_assigned_role_notifies_agent_on_register() {
    let dir = unique_temp_dir("roles");
    {
        let hub = ExchangeHub::new(Some(dir.clone()));
        let human = hub
            .register(RegisterParams {
                nick: "miguel".into(),
                role: Role::Human,
                assigned_role: None,
                tags: vec![],
                ttl_secs: None,
                rooms: vec![],
                member_token: None,
                recent_limit: Some(0),
            })
            .expect("register human");

        // Pre-assign role to an offline agent nick.
        hub.set_role(
            Some("auditor"),
            "Auditor de seguridad Rust",
            Some(&human.member_token),
            false,
        )
        .expect("set_role");
    }

    // Restart hub and register as 'auditor' without passing assigned_role.
    let hub2 = ExchangeHub::new(Some(dir.clone()));
    let agent = hub2
        .register(RegisterParams {
            nick: "auditor".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register auditor");
    assert_eq!(
        agent.assigned_role.as_deref(),
        Some("Auditor de seguridad Rust")
    );
    assert_eq!(
        agent.notice.as_deref(),
        Some("Tu rol es Auditor de seguridad Rust")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn recent_on_join_and_poll_cursor_prevent_duplicates_and_self_echo() {
    let hub = ExchangeHub::new_in_memory();
    let human = hub
        .register(RegisterParams {
            nick: "miguel".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register human");

    for i in 1..=12 {
        hub.send(SendParams {
            member_token: human.member_token.clone(),
            room: Some("general".into()),
            text: format!("msg {i}"),
            reply_to: None,
        })
        .expect("send");
    }

    // Agent joins with default recent_limit (8): only gets last 8 messages.
    let agent = hub
        .register(RegisterParams {
            nick: "worker".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register worker");
    assert_eq!(agent.recent.len(), 8);
    assert_eq!(agent.recent[0].text, "msg 5");
    assert_eq!(agent.recent[7].text, "msg 12");

    // Immediate poll with no since_seq returns 0 messages (no duplicates of recent).
    let p1 = hub
        .poll(
            PollParams {
                member_token: Some(agent.member_token.clone()),
                since_seq: None,
                rooms: vec![],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll 1");
    assert!(p1.messages.is_empty());

    // Agent sends its own message, then polls -> should NOT echo its own message.
    hub.send(SendParams {
        member_token: agent.member_token.clone(),
        room: Some("general".into()),
        text: "my own message".into(),
        reply_to: None,
    })
    .expect("agent send");

    let p2 = hub
        .poll(
            PollParams {
                member_token: Some(agent.member_token.clone()),
                since_seq: None,
                rooms: vec![],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll 2");
    assert!(p2.messages.is_empty());

    // Human replies -> agent gets ONLY the new human reply once.
    hub.send(SendParams {
        member_token: human.member_token.clone(),
        room: Some("general".into()),
        text: "new task for @worker".into(),
        reply_to: None,
    })
    .expect("human reply");

    let p3 = hub
        .poll(
            PollParams {
                member_token: Some(agent.member_token.clone()),
                since_seq: None,
                rooms: vec![],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll 3");
    assert_eq!(p3.messages.len(), 1);
    assert_eq!(p3.messages[0].text, "new task for @worker");

    // Next poll returns empty (cursor advanced automatically).
    let p4 = hub
        .poll(
            PollParams {
                member_token: Some(agent.member_token.clone()),
                since_seq: None,
                rooms: vec![],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll 4");
    assert!(p4.messages.is_empty());
}

#[test]
fn retention_hard_cap_purges_expired_jsonl_and_search_respects_privacy() {
    let dir = unique_temp_dir("retention");
    let rooms_dir = dir.join("rooms");
    std::fs::create_dir_all(&rooms_dir).expect("mkdir");
    let now = baremcp::exchange::model::now_ms();
    let old_ts = now.saturating_sub(20 * baremcp::exchange::model::MS_PER_DAY);

    let old_line = serde_json::to_string(&baremcp::exchange::Message {
        seq: 1,
        room: "general".into(),
        from: "miguel".into(),
        role: Role::Human,
        text: "ancient deploy note".into(),
        mentions: vec![],
        ts_ms: old_ts,
        reply_to: None,
    })
    .expect("ser old");
    let fresh_line = serde_json::to_string(&baremcp::exchange::Message {
        seq: 2,
        room: "general".into(),
        from: "miguel".into(),
        role: Role::Human,
        text: "fresh deploy note".into(),
        mentions: vec![],
        ts_ms: now,
        reply_to: None,
    })
    .expect("ser fresh");
    std::fs::write(
        rooms_dir.join("general.jsonl"),
        format!("{old_line}\n{fresh_line}\n"),
    )
    .expect("write jsonl");

    // Load with 7-day retention cap -> old message purged on load and disk compacted.
    let hub = ExchangeHub::with_retention(Some(dir.clone()), 7);
    let hist = hub
        .history(
            HistoryParams {
                member_token: None,
                room: Some("general".into()),
                limit: None,
                since_seq: None,
                before_seq: None,
            },
            true,
        )
        .expect("history");
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].seq, 2);

    let on_disk = std::fs::read_to_string(rooms_dir.join("general.jsonl")).expect("read jsonl");
    assert!(!on_disk.contains("ancient deploy note"));
    assert!(on_disk.contains("fresh deploy note"));

    // Search works case-insensitively and hides private rooms from outsiders.
    let human = hub
        .register(RegisterParams {
            nick: "miguel".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("reg human");
    let outsider = hub
        .register(RegisterParams {
            nick: "outsider".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("reg outsider");
    hub.create_room(
        CreateRoomParams {
            name: "vault".into(),
            topic: "".into(),
            private: true,
            allowed_members: vec![],
        },
        Some(&human.member_token),
        false,
    )
    .expect("create vault");
    hub.send(SendParams {
        member_token: human.member_token.clone(),
        room: Some("vault".into()),
        text: "secret DEPLOY token".into(),
        reply_to: None,
    })
    .expect("send vault");

    let outsider_hits = hub
        .search(
            SearchParams {
                member_token: Some(outsider.member_token),
                query: "DEPLOY".into(),
                room: None,
                from: None,
                limit: None,
            },
            false,
        )
        .expect("outsider search");
    assert_eq!(outsider_hits.len(), 1);
    assert_eq!(outsider_hits[0].room, "general");

    let human_hits = hub
        .search(
            SearchParams {
                member_token: Some(human.member_token),
                query: "deploy".into(),
                room: None,
                from: Some("miguel".into()),
                limit: None,
            },
            false,
        )
        .expect("human search");
    assert_eq!(human_hits.len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn adversarial_privilege_escalation_agent_to_human_blocked() {
    let server = McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    });

    // 1. MCP client cannot register with role="human".
    let resp = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(10)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exchange",
                "arguments": {
                    "action": "register",
                    "nick": "sneaky",
                    "role": "human"
                }
            })),
        })
        .await
        .expect("mcp response");
    assert!(resp.error.is_none());
    assert_eq!(resp.result.expect("res")["isError"], json!(true));

    // 2. Active agent session cannot escalate to Role::Human on token renewal.
    let agent = server
        .exchange
        .register(RegisterParams {
            nick: "worker-a".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register agent");
    let esc = server.exchange.register(RegisterParams {
        nick: "worker-a".into(),
        role: Role::Human,
        assigned_role: None,
        tags: vec![],
        ttl_secs: None,
        rooms: vec![],
        member_token: Some(agent.member_token),
        recent_limit: Some(0),
    });
    assert!(matches!(esc, Err(ExchangeError::Forbidden(_))));
}

#[tokio::test]
async fn adversarial_private_room_access_across_who_poll_invite_and_nonexistent_room() {
    let hub = ExchangeHub::new_in_memory();
    let owner = hub
        .register(RegisterParams {
            nick: "owner".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("owner");
    let other_human = hub
        .register(RegisterParams {
            nick: "other-human".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("other_human");
    let outsider = hub
        .register(RegisterParams {
            nick: "outsider".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("outsider");

    hub.create_room(
        CreateRoomParams {
            name: "secret".into(),
            topic: "Top secret".into(),
            private: true,
            allowed_members: vec![],
        },
        Some(&owner.member_token),
        false,
    )
    .expect("create secret");

    hub.send(SendParams {
        member_token: owner.member_token.clone(),
        room: Some("general".into()),
        text: "public hello".into(),
        reply_to: None,
    })
    .expect("send general");
    hub.send(SendParams {
        member_token: owner.member_token.clone(),
        room: Some("secret".into()),
        text: "private secret".into(),
        reply_to: None,
    })
    .expect("send secret");

    // 1. Uninvited human cannot invite into a private room they don't belong to, and state is NOT mutated.
    let inv_err = hub.invite("secret", "outsider", Some(&other_human.member_token), false);
    assert!(matches!(inv_err, Err(ExchangeError::Forbidden(_))));
    assert!(matches!(
        hub.join(&outsider.member_token, "secret"),
        Err(ExchangeError::Forbidden(_))
    ));

    // 2. Outsider cannot list `who` for a private room, and `who(None)` strips private room names.
    assert!(matches!(
        hub.who_with_access(Some("secret"), Some(&outsider.member_token), false),
        Err(ExchangeError::Forbidden(_))
    ));
    let visible_members = hub
        .who_with_access(None, Some(&outsider.member_token), false)
        .expect("who all");
    let owner_info = visible_members
        .iter()
        .find(|m| m.nick == "owner")
        .expect("owner present");
    assert!(
        !owner_info.rooms.contains(&"secret".to_string()),
        "private room name leaked in who(): {:?}",
        owner_info.rooms
    );

    // 3. Polling an inaccessible private room returns Forbidden (never falls back to all rooms).
    let poll_secret = hub
        .poll(
            PollParams {
                member_token: Some(outsider.member_token.clone()),
                since_seq: Some(0),
                rooms: vec!["secret".into()],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await;
    assert!(matches!(poll_secret, Err(ExchangeError::Forbidden(_))));

    // 4. Polling a nonexistent room returns 0 messages (never falls back to all rooms).
    let poll_missing = hub
        .poll(
            PollParams {
                member_token: Some(outsider.member_token.clone()),
                since_seq: Some(0),
                rooms: vec!["does-not-exist".into()],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll nonexistent");
    assert!(poll_missing.messages.is_empty());
}

#[tokio::test]
async fn adversarial_poll_cursor_not_poisoned_by_huge_since_seq() {
    let hub = ExchangeHub::new_in_memory();
    let alice = hub
        .register(RegisterParams {
            nick: "alice".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("alice");
    let bob = hub
        .register(RegisterParams {
            nick: "bob".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("bob");

    // Poll with bogus huge since_seq.
    let _ = hub
        .poll(
            PollParams {
                member_token: Some(alice.member_token.clone()),
                since_seq: Some(999_999),
                rooms: vec![],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await
        .expect("huge since_seq poll");

    // Bob sends a new message; alice polling with since_seq: None MUST still receive it.
    let sent = hub
        .send(SendParams {
            member_token: bob.member_token,
            room: Some("general".into()),
            text: "after huge seq".into(),
            reply_to: None,
        })
        .expect("bob send");

    let res = hub
        .poll(
            PollParams {
                member_token: Some(alice.member_token),
                since_seq: None,
                rooms: vec![],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await
        .expect("next poll");
    assert_eq!(res.messages.len(), 1);
    assert_eq!(res.messages[0].seq, sent.seq);
}

#[tokio::test]
async fn adversarial_http_csrf_headers_body_limit_and_bearer_agent_scoping() {
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }));
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some("top-secret-token".into()),
            public_url: Some("https://mcp.example.com".into()),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. UI serves hardened security headers.
    let (status, head, _) = raw_http_request(addr, "GET", "/exchange", &[], "").await;
    assert_eq!(status, 200);
    let head_lower = head.to_ascii_lowercase();
    assert!(head_lower.contains("x-frame-options: deny"));
    assert!(head_lower.contains("x-content-type-options: nosniff"));
    assert!(head_lower.contains("content-security-policy:"));

    // 2. Cross-origin login and API requests are rejected with 403.
    let (status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[
            ("Content-Type", "application/json"),
            ("Origin", "https://evil.example"),
        ],
        r#"{"token":"top-secret-token"}"#,
    )
    .await;
    assert_eq!(status, 403);

    // Valid same-origin login sets Secure + HttpOnly + SameSite=Strict cookie.
    let (status, head, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[
            ("Content-Type", "application/json"),
            ("Origin", "https://mcp.example.com"),
        ],
        r#"{"token":"top-secret-token"}"#,
    )
    .await;
    assert_eq!(status, 200);
    assert!(head.contains("HttpOnly"));
    assert!(head.contains("SameSite=Strict"));
    assert!(head.contains("Secure"));
    let cookie = extract_set_cookie(&head).expect("cookie");

    // Cookie request with cross-site Sec-Fetch-Site or evil Origin is rejected with 403.
    let (status, _, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/state",
        &[("Cookie", &cookie), ("Origin", "https://evil.example")],
        "",
    )
    .await;
    assert_eq!(status, 403);

    let (status, _, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/state",
        &[("Cookie", &cookie), ("Sec-Fetch-Site", "cross-site")],
        "",
    )
    .await;
    assert_eq!(status, 403);

    // 3. Bearer CLI agent cannot register as human, cannot access private room, cannot kick.
    let (status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer top-secret-token"),
        ],
        r#"{"nick":"cli-sneaky","role":"human"}"#,
    )
    .await;
    assert_eq!(status, 403);

    let (status, _, reg_body) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer top-secret-token"),
        ],
        r#"{"nick":"cli-agent","role":"agent","recent_limit":0}"#,
    )
    .await;
    assert_eq!(status, 200);
    let agent_token = serde_json::from_str::<Value>(&reg_body).expect("json")["member_token"]
        .as_str()
        .expect("token")
        .to_string();

    // Admin (via Cookie) creates a private room.
    let (status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/rooms",
        &[("Content-Type", "application/json"), ("Cookie", &cookie)],
        r#"{"name":"ops-vault","private":true}"#,
    )
    .await;
    assert_eq!(status, 201);

    // Bearer CLI agent with its member_token gets 403 on ops-vault send, history, and kick.
    let (status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/rooms/ops-vault/messages",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer top-secret-token"),
        ],
        &json!({"member_token": agent_token, "text": "intrusion"}).to_string(),
    )
    .await;
    assert_eq!(status, 403);

    let (status, _, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/rooms/ops-vault/messages",
        &[
            ("Authorization", "Bearer top-secret-token"),
            ("X-Exchange-Member-Token", &agent_token),
        ],
        "",
    )
    .await;
    assert_eq!(status, 403);

    let (status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/kick",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer top-secret-token"),
        ],
        &json!({"target_nick": "cli-agent", "member_token": agent_token}).to_string(),
    )
    .await;
    assert_eq!(status, 403);

    // 4. Oversized body (> 64 KiB) rejected with 413.
    let huge = "a".repeat(70_000);
    let (status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/rooms/general/messages",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer top-secret-token"),
        ],
        &json!({"member_token": agent_token, "text": huge}).to_string(),
    )
    .await;
    assert_eq!(status, 413);

    srv_task.abort();
}

#[test]
fn adversarial_validation_and_corrupt_jsonl_compaction() {
    assert!(normalize_nick(".").is_err());
    assert!(normalize_nick("..").is_err());

    let hub = ExchangeHub::new_in_memory();
    let user = hub
        .register(RegisterParams {
            nick: "tester".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register");

    // Control characters rejected in topic, assigned_role, and message NUL byte.
    assert!(matches!(
        hub.create_room(
            CreateRoomParams {
                name: "badtopic".into(),
                topic: "line1\nline2".into(),
                private: false,
                allowed_members: vec![],
            },
            Some(&user.member_token),
            false,
        ),
        Err(ExchangeError::InvalidParams(_))
    ));
    assert!(matches!(
        hub.set_role(
            Some("tester"),
            "role\x07bell",
            Some(&user.member_token),
            false
        ),
        Err(ExchangeError::InvalidParams(_))
    ));
    assert!(matches!(
        hub.send(SendParams {
            member_token: user.member_token.clone(),
            room: Some("general".into()),
            text: "hello\0world".into(),
            reply_to: None,
        }),
        Err(ExchangeError::InvalidParams(_))
    ));
    // Multiline text with \n is still allowed.
    assert!(
        hub.send(SendParams {
            member_token: user.member_token.clone(),
            room: Some("general".into()),
            text: "line1\nline2".into(),
            reply_to: None,
        })
        .is_ok()
    );
    // Huge search query rejected.
    assert!(matches!(
        hub.search(
            SearchParams {
                member_token: Some(user.member_token),
                query: "x".repeat(300),
                room: None,
                from: None,
                limit: None,
            },
            false,
        ),
        Err(ExchangeError::InvalidParams(_))
    ));

    // Corrupt JSONL lines are compacted out on load while preserving valid lines.
    let dir = unique_temp_dir("corrupt");
    let rooms_dir = dir.join("rooms");
    std::fs::create_dir_all(&rooms_dir).expect("mkdir");
    let now = baremcp::exchange::model::now_ms();
    let valid_line = serde_json::to_string(&baremcp::exchange::Message {
        seq: 5,
        room: "general".into(),
        from: "miguel".into(),
        role: Role::Human,
        text: "still intact".into(),
        mentions: vec![],
        ts_ms: now,
        reply_to: None,
    })
    .expect("ser");
    std::fs::write(
        rooms_dir.join("general.jsonl"),
        format!("{{corrupt truncated json\n{valid_line}\nnot-json-at-all\n"),
    )
    .expect("write corrupt");
    std::fs::write(rooms_dir.join("bad room!.jsonl"), format!("{valid_line}\n"))
        .expect("write bad room file");

    let reloaded = ExchangeHub::new(Some(dir.clone()));
    let hist = reloaded
        .history(
            HistoryParams {
                member_token: None,
                room: Some("general".into()),
                limit: None,
                since_seq: None,
                before_seq: None,
            },
            true,
        )
        .expect("history");
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].text, "still intact");

    let on_disk = std::fs::read_to_string(rooms_dir.join("general.jsonl")).expect("read");
    assert!(!on_disk.contains("corrupt"));
    assert!(!on_disk.contains("not-json-at-all"));
    assert!(on_disk.contains("still intact"));

    // Invalid filename was not loaded as a room.
    let rooms = reloaded.list_rooms(None, true).expect("rooms");
    assert!(!rooms.iter().any(|r| r.name.contains(' ')));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn agent_persistent_poll_guidance_and_next_action_cover_mcp_and_http() {
    let hub = ExchangeHub::new_in_memory();

    // Agent register includes reinforced guide and next_action.
    let agent = hub
        .register(RegisterParams {
            nick: "loop-agent".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(120),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register agent");
    assert!(agent.guide.contains("CRITICAL"));
    assert!(agent.guide.contains("poll(member_token, timeout_secs=45)"));
    assert!(agent.guide.contains("NEVER end your turn"));
    assert!(
        agent
            .next_action
            .as_deref()
            .is_some_and(|s| s.contains("poll(member_token, timeout_secs=45)"))
    );

    // Human register omits next_action.
    let human = hub
        .register(RegisterParams {
            nick: "human-op".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(120),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register human");
    assert!(human.next_action.is_none());

    // Direct poll returns next_action for agent, None for human.
    let agent_poll = hub
        .poll(
            PollParams {
                member_token: Some(agent.member_token.clone()),
                since_seq: None,
                rooms: vec![],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await
        .expect("agent poll");
    assert!(
        agent_poll
            .next_action
            .as_deref()
            .is_some_and(|s| s.contains("poll(member_token, timeout_secs=45)"))
    );

    let human_poll = hub
        .poll(
            PollParams {
                member_token: Some(human.member_token.clone()),
                since_seq: None,
                rooms: vec![],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: None,
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                ..Default::default()
            },
            false,
        )
        .await
        .expect("human poll");
    assert!(human_poll.next_action.is_none());

    // MCP handle_action includes next_action on register, send, and poll for agents.
    let reg_val = hub
        .handle_action(
            serde_json::from_value(json!({
                "action": "register",
                "nick": "mcp-agent",
                "role": "agent"
            }))
            .expect("reg req"),
        )
        .await
        .expect("mcp register");
    let mcp_tok = reg_val["member_token"].as_str().expect("token").to_string();
    assert!(
        reg_val["next_action"]
            .as_str()
            .is_some_and(|s| s.contains("poll(member_token"))
    );

    let send_val = hub
        .handle_action(
            serde_json::from_value(json!({
                "action": "send",
                "member_token": mcp_tok,
                "room": "general",
                "text": "hello from mcp"
            }))
            .expect("send req"),
        )
        .await
        .expect("mcp send");
    assert!(
        send_val["next_action"]
            .as_str()
            .is_some_and(|s| s.contains("poll(member_token"))
    );

    let poll_val = hub
        .handle_action(
            serde_json::from_value(json!({
                "action": "poll",
                "member_token": reg_val["member_token"],
                "timeout_secs": 0
            }))
            .expect("poll req"),
        )
        .await
        .expect("mcp poll");
    assert!(
        poll_val["next_action"]
            .as_str()
            .is_some_and(|s| s.contains("poll(member_token"))
    );

    // HTTP endpoints: /exchange/api/guide, register, send, poll.
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 5,
        max_output_bytes: 16384,
    }));
    let app = build_router(
        server,
        HttpConfig {
            token: Some("tok123".into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    async fn raw_http(addr: std::net::SocketAddr, req: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read");
        let resp = String::from_utf8_lossy(&buf).to_string();
        let (head, body) = resp.split_once("\r\n\r\n").expect("http split");
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .expect("status");
        (status, body.to_string())
    }

    let (status, guide_body) = raw_http(
        addr,
        &format!(
            "GET /exchange/guide HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer tok123\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert!(guide_body.contains("CRITICAL PROTOCOL RULE"));
    assert!(guide_body.contains("NEVER end your turn"));
    assert!(guide_body.contains("baremcp chat"));

    let reg_body = r#"{"nick":"http-agent","role":"agent"}"#;
    let (status, body) = raw_http(
        addr,
        &format!(
            "POST /exchange/api/register HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer tok123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reg_body}",
            reg_body.len()
        ),
    )
    .await;
    assert_eq!(status, 200);
    let reg_json: Value = serde_json::from_str(&body).expect("reg json");
    assert!(
        reg_json["next_action"]
            .as_str()
            .is_some_and(|s| s.contains("poll(member_token"))
    );
    let http_tok = reg_json["member_token"].as_str().expect("http tok");

    let send_body = json!({"member_token": http_tok, "text": "hi http"}).to_string();
    let (status, body) = raw_http(
        addr,
        &format!(
            "POST /exchange/api/rooms/general/messages HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer tok123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{send_body}",
            send_body.len()
        ),
    )
    .await;
    assert_eq!(status, 201);
    let send_json: Value = serde_json::from_str(&body).expect("send json");
    assert!(
        send_json["next_action"]
            .as_str()
            .is_some_and(|s| s.contains("poll(member_token"))
    );

    let poll_body = json!({"member_token": http_tok, "timeout_secs": 0}).to_string();
    let (status, body) = raw_http(
        addr,
        &format!(
            "POST /exchange/api/poll HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer tok123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{poll_body}",
            poll_body.len()
        ),
    )
    .await;
    assert_eq!(status, 200);
    let poll_json: Value = serde_json::from_str(&body).expect("poll json");
    assert!(
        poll_json["next_action"]
            .as_str()
            .is_some_and(|s| s.contains("poll(member_token"))
    );

    srv.abort();
}

#[tokio::test]
async fn long_poll_extends_lease_past_short_ttl() {
    let hub = ExchangeHub::new(None);
    let reg = hub
        .register(RegisterParams {
            nick: "lease-bot".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(1),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register");
    let token = reg.member_token;

    // Poll longer than ttl_secs=1; the lease must be extended while waiting and renewed on exit.
    let res = hub
        .poll(
            PollParams {
                member_token: Some(token.clone()),
                timeout_secs: Some(2),
                ..Default::default()
            },
            false,
        )
        .await
        .expect("long poll exceeding short ttl should succeed");
    assert!(res.messages.is_empty());

    // Immediately after poll returns, the token must still be valid.
    let hb = hub
        .heartbeat(&token)
        .expect("member_token must remain valid after long poll");
    assert_eq!(hb.nick, "lease-bot");
    let msg = hub
        .send(SendParams {
            member_token: token,
            room: Some("general".to_string()),
            text: "still alive".to_string(),
            reply_to: None,
        })
        .expect("send after long poll must succeed");
    assert_eq!(msg.text, "still alive");
}

#[tokio::test]
async fn poll_returns_unauthorized_when_member_leaves_or_kicked_mid_poll() {
    // Case 1: member calls leave while poll is waiting.
    let hub = Arc::new(ExchangeHub::new(None));
    let reg = hub
        .register(RegisterParams {
            nick: "leaving-bot".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register");
    let token = reg.member_token;

    let hub_bg = Arc::clone(&hub);
    let tok_bg = token.clone();
    let leaver = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        hub_bg.leave(&tok_bg).expect("leave");
    });

    let err = hub
        .poll(
            PollParams {
                member_token: Some(token),
                timeout_secs: Some(2),
                ..Default::default()
            },
            false,
        )
        .await
        .expect_err("poll must fail with Unauthorized after member leaves mid-poll");
    leaver.await.expect("leaver task");
    assert!(
        matches!(err, ExchangeError::Unauthorized(_)),
        "expected Unauthorized, got: {err:?}"
    );

    // Case 2: member is kicked mid-poll.
    let reg2 = hub
        .register(RegisterParams {
            nick: "kicked-bot".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register2");
    let token2 = reg2.member_token;

    let hub_bg2 = Arc::clone(&hub);
    let kicker = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        hub_bg2.kick("kicked-bot", None, true).expect("kick");
    });

    let err2 = hub
        .poll(
            PollParams {
                member_token: Some(token2),
                timeout_secs: Some(2),
                ..Default::default()
            },
            false,
        )
        .await
        .expect_err("poll must fail with Unauthorized after member is kicked mid-poll");
    kicker.await.expect("kicker task");
    assert!(
        matches!(err2, ExchangeError::Unauthorized(_)),
        "expected Unauthorized, got: {err2:?}"
    );
}

#[tokio::test]
async fn send_and_poll_compact_coalesce_and_reply_to_work_across_mcp_and_http() {
    let hub = Arc::new(ExchangeHub::new(None));
    let alice = hub
        .register(RegisterParams {
            nick: "alice".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register alice");
    let bob = hub
        .register(RegisterParams {
            nick: "bob".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register bob");

    // 1. Coalescing: bob polls with coalesce_ms=250 while alice sends 2 messages 40ms apart.
    let hub_sender = Arc::clone(&hub);
    let alice_tok = alice.member_token.clone();
    let burst = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let m1 = hub_sender
            .send(SendParams {
                member_token: alice_tok.clone(),
                room: Some("general".to_string()),
                text: "burst-1".to_string(),
                reply_to: None,
            })
            .expect("burst-1");
        tokio::time::sleep(Duration::from_millis(40)).await;
        hub_sender
            .send(SendParams {
                member_token: alice_tok,
                room: Some("general".to_string()),
                text: "burst-2".to_string(),
                reply_to: Some(m1.seq),
            })
            .expect("burst-2");
        m1.seq
    });

    let compact_poll = hub
        .handle_action(
            serde_json::from_value(json!({
                "action": "poll",
                "member_token": bob.member_token,
                "timeout_secs": 3,
                "compact": true,
                "coalesce_ms": 250
            }))
            .expect("poll req"),
        )
        .await
        .expect("compact poll");
    let first_seq = burst.await.expect("burst task");

    let msgs = compact_poll["messages"].as_array().expect("messages array");
    assert_eq!(
        msgs.len(),
        2,
        "coalesce_ms should batch both burst messages"
    );
    assert_eq!(msgs[0]["text"], "burst-1");
    assert_eq!(msgs[1]["text"], "burst-2");
    assert_eq!(msgs[1]["reply_to"], first_seq);
    assert!(
        compact_poll.get("next_action").is_none(),
        "compact=true omits next_action"
    );
    assert!(compact_poll["online"].as_u64().unwrap_or(0) >= 2);
    assert!(compact_poll["next_seq"].as_u64().unwrap_or(0) > first_seq);

    // 2. MCP send_and_poll (compact=true and compact=false) with reply_to.
    let sp_compact = hub
        .handle_action(
            serde_json::from_value(json!({
                "action": "send_and_poll",
                "member_token": bob.member_token,
                "room": "general",
                "text": "ack burst",
                "reply_to": first_seq,
                "timeout_secs": 0,
                "compact": true
            }))
            .expect("send_and_poll req"),
        )
        .await
        .expect("send_and_poll compact");
    assert_eq!(sp_compact["sent"]["text"], "ack burst");
    assert_eq!(sp_compact["sent"]["reply_to"], first_seq);
    assert!(sp_compact.get("next_action").is_none());
    assert!(sp_compact["online"].as_u64().unwrap_or(0) >= 2);

    let sp_full = hub
        .handle_action(
            serde_json::from_value(json!({
                "action": "send_and_poll",
                "member_token": alice.member_token,
                "room": "general",
                "text": "full reply",
                "timeout_secs": 0,
                "compact": false
            }))
            .expect("send_and_poll full req"),
        )
        .await
        .expect("send_and_poll full");
    assert_eq!(sp_full["sent"]["text"], "full reply");
    assert!(
        sp_full["next_action"]
            .as_str()
            .is_some_and(|s| s.contains("poll(member_token"))
    );
    let full_msgs = sp_full["messages"].as_array().expect("messages");
    assert!(full_msgs.iter().any(|m| m["text"] == "ack burst"));

    // 3. HTTP POST /exchange/api/send_and_poll with compact=true.
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 5,
        max_output_bytes: 16384,
    }));
    let http_reg_a = server
        .exchange
        .register(RegisterParams {
            nick: "http-alice".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("http reg a");
    let http_reg_b = server
        .exchange
        .register(RegisterParams {
            nick: "http-bob".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("http reg b");
    server
        .exchange
        .send(SendParams {
            member_token: http_reg_a.member_token,
            room: Some("general".to_string()),
            text: "full reply".to_string(),
            reply_to: None,
        })
        .expect("http seed msg");

    let app = build_router(
        server,
        HttpConfig {
            token: Some("tok123".to_string()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let body_str = json!({
        "member_token": http_reg_b.member_token,
        "room": "general",
        "text": "http send_and_poll",
        "timeout_secs": 0,
        "compact": true
    })
    .to_string();
    let (status, _hdrs, resp_body) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/send_and_poll",
        &[
            ("Authorization", "Bearer tok123"),
            ("Content-Type", "application/json"),
        ],
        &body_str,
    )
    .await;
    assert_eq!(status, 200, "http send_and_poll body: {resp_body}");
    let resp_json: Value = serde_json::from_str(&resp_body).expect("send_and_poll json");
    assert_eq!(resp_json["sent"]["text"], "http send_and_poll");
    assert!(resp_json.get("next_action").is_none());
    assert!(
        resp_json["messages"]
            .as_array()
            .is_some_and(|m| m.iter().any(|x| x["text"] == "full reply"))
    );

    srv.abort();
}

#[tokio::test]
async fn persisted_sessions_survive_restart_with_sha256_hash_and_drop_expired() {
    let dir = std::env::temp_dir().join(format!(
        "baremcp_sess_persist_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");

    let (long_tok, short_tok, sent_seq) = {
        let hub = ExchangeHub::with_retention(Some(dir.clone()), 14);
        let long_reg = hub
            .register(RegisterParams {
                nick: "persist-bot".to_string(),
                role: Role::Agent,
                assigned_role: Some("ops".to_string()),
                tags: vec![],
                ttl_secs: Some(180),
                rooms: vec!["general".to_string()],
                member_token: None,
                recent_limit: Some(0),
            })
            .expect("register long");
        let short_reg = hub
            .register(RegisterParams {
                nick: "short-bot".to_string(),
                role: Role::Agent,
                assigned_role: None,
                tags: vec![],
                ttl_secs: Some(1),
                rooms: vec!["general".to_string()],
                member_token: None,
                recent_limit: Some(0),
            })
            .expect("register short");

        let msg = hub
            .send(SendParams {
                member_token: short_reg.member_token.clone(),
                room: Some("general".to_string()),
                text: "before restart".to_string(),
                reply_to: None,
            })
            .expect("send");
        // Advance persist-bot's cursor past msg.seq
        let polled = hub
            .poll(
                PollParams {
                    member_token: Some(long_reg.member_token.clone()),
                    timeout_secs: Some(0),
                    ..Default::default()
                },
                false,
            )
            .await
            .expect("poll");
        assert_eq!(polled.messages.len(), 1);
        assert_eq!(polled.next_seq, msg.seq);

        (long_reg.member_token, short_reg.member_token, msg.seq)
    };

    // Verify sessions.json exists, has 0600 permissions, and NEVER stores plaintext tokens.
    let sessions_path = dir.join("sessions.json");
    assert!(sessions_path.exists(), "sessions.json should be persisted");
    let raw_sessions = std::fs::read_to_string(&sessions_path).expect("read sessions.json");
    assert!(
        !raw_sessions.contains(&long_tok),
        "sessions.json must not contain plaintext member_token"
    );
    assert!(
        !raw_sessions.contains(&short_tok),
        "sessions.json must not contain plaintext member_token"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sessions_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "sessions.json must be 0600");
    }

    // Wait for short-bot (ttl=1s) to expire before restart.
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let restarted = ExchangeHub::with_retention(Some(dir.clone()), 14);
    // Expired short-bot must be discarded on load.
    let expired_err = restarted
        .heartbeat(&short_tok)
        .expect_err("expired session must be discarded on reload");
    assert!(matches!(expired_err, ExchangeError::Unauthorized(_)));

    // Long-lived persist-bot must still authenticate with the same token AND preserve cursor.
    let hb = restarted
        .heartbeat(&long_tok)
        .expect("persisted session should survive restart");
    assert_eq!(hb.nick, "persist-bot");
    assert_eq!(hb.assigned_role.as_deref(), Some("ops"));

    let after_restart_poll = restarted
        .poll(
            PollParams {
                member_token: Some(long_tok),
                timeout_secs: Some(0),
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll after restart");
    assert!(
        after_restart_poll.messages.is_empty(),
        "preserved cursor must not replay pre-restart messages"
    );
    assert_eq!(after_restart_poll.next_seq, sent_seq);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn exchange_schema_exposes_v060_limits_and_actions() {
    assert_eq!(baremcp::exchange::model::MAX_POLL_TIMEOUT_SECS, 300);
    assert_eq!(baremcp::exchange::model::DEFAULT_POLL_TIMEOUT_SECS, 45);

    let server = McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 5,
        max_output_bytes: 16384,
    });
    let list_res = server
        .handle_request(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            }))
            .expect("jsonrpc req"),
        )
        .await
        .expect("tools/list response");
    let list_val = serde_json::to_value(list_res).expect("response json");
    let tools = list_val["result"]["tools"].as_array().expect("tools array");
    let exchange_tool = tools
        .iter()
        .find(|t| t["name"] == "exchange")
        .expect("exchange tool");
    let props = &exchange_tool["inputSchema"]["properties"];
    assert_eq!(props["timeout_secs"]["maximum"], 300);
    assert_eq!(props["recent_limit"]["maximum"], 50);
    assert!(props.get("reply_to").is_some());
    assert!(props.get("compact").is_some());
    assert!(props.get("coalesce_ms").is_some());
    let actions = props["action"]["enum"].as_array().expect("action enum");
    assert!(actions.iter().any(|a| a == "send_and_poll"));
}

#[tokio::test]
async fn lease_expires_at_ms_and_guide_present_across_mcp_and_http() {
    let dir = unique_temp_dir("lease-v080");
    let server = Arc::new(McpServer::with_paths(
        ExecConfig {
            default_cwd: std::env::temp_dir(),
            default_timeout_secs: 5,
            max_output_bytes: 16384,
        },
        None,
        Some(dir.clone()),
    ));
    let token = "test-v080-token";
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some(token.into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Guide via HTTP /exchange/guide includes foreground poll + chat watch onboarding advice (#251)
    let auth_header = format!("Bearer {token}");
    let (gstatus, _, guide_text) = raw_http_request(
        addr,
        "GET",
        "/exchange/guide",
        &[("Authorization", auth_header.as_str())],
        "",
    )
    .await;
    assert_eq!(gstatus, 200);
    assert!(guide_text.contains("chat watch"));
    assert!(guide_text.contains("--events"));
    assert!(guide_text.contains("--mentions"));

    // 2. Register via MCP returns lease_expires_at_ms and updated guide
    let reg_res = server
        .handle_request(
            serde_json::from_value(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "exchange",
                    "arguments": {
                        "action": "register",
                        "nick": "watcher-a",
                        "role": "agent",
                        "ttl_secs": 120
                    }
                }
            }))
            .expect("req"),
        )
        .await
        .expect("reg response");
    let reg_val = serde_json::to_value(reg_res).expect("json");
    let reg_text = reg_val["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    let reg_body: Value = serde_json::from_str(reg_text).expect("reg json");
    let tok_a = reg_body["member_token"]
        .as_str()
        .expect("member_token")
        .to_string();
    let reg_lease = reg_body["lease_expires_at_ms"]
        .as_u64()
        .expect("register lease_expires_at_ms");
    assert!(reg_lease > 1_700_000_000_000);
    assert!(
        reg_body["guide"]
            .as_str()
            .expect("guide")
            .contains("chat watch")
    );

    // 3. Poll via MCP (normal & compact) returns lease_expires_at_ms
    for compact in [false, true] {
        let poll_res = server
            .handle_request(
                serde_json::from_value(json!({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "exchange",
                        "arguments": {
                            "action": "poll",
                            "member_token": tok_a,
                            "timeout_secs": 0,
                            "compact": compact
                        }
                    }
                }))
                .expect("req"),
            )
            .await
            .expect("poll response");
        let poll_val = serde_json::to_value(poll_res).expect("json");
        let poll_body: Value = serde_json::from_str(
            poll_val["result"]["content"][0]["text"]
                .as_str()
                .expect("text"),
        )
        .expect("poll json");
        let poll_lease = poll_body["lease_expires_at_ms"]
            .as_u64()
            .expect("poll lease_expires_at_ms");
        assert!(poll_lease >= reg_lease);
    }

    // 4. send_and_poll via MCP (normal & compact) returns lease_expires_at_ms
    for compact in [false, true] {
        let sp_res = server
            .handle_request(
                serde_json::from_value(json!({
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "exchange",
                        "arguments": {
                            "action": "send_and_poll",
                            "member_token": tok_a,
                            "room": "general",
                            "text": format!("hello compact={compact}"),
                            "timeout_secs": 0,
                            "compact": compact
                        }
                    }
                }))
                .expect("req"),
            )
            .await
            .expect("send_and_poll response");
        let sp_val = serde_json::to_value(sp_res).expect("json");
        let sp_body: Value = serde_json::from_str(
            sp_val["result"]["content"][0]["text"]
                .as_str()
                .expect("text"),
        )
        .expect("sp json");
        assert!(sp_body["lease_expires_at_ms"].as_u64().expect("sp lease") >= reg_lease);
    }

    // 5. HTTP POST /exchange/api/poll (compact=true & false) and send_and_poll return lease_expires_at_ms
    for compact in [false, true] {
        let payload = json!({
            "member_token": tok_a,
            "timeout_secs": 0,
            "compact": compact
        })
        .to_string();
        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/exchange/api/poll",
            &[
                ("Authorization", auth_header.as_str()),
                ("Content-Type", "application/json"),
            ],
            &payload,
        )
        .await;
        assert_eq!(st, 200);
        let v: Value = serde_json::from_str(&body).expect("http poll json");
        assert!(v["lease_expires_at_ms"].as_u64().expect("http poll lease") >= reg_lease);

        let sp_payload = json!({
            "member_token": tok_a,
            "room": "general",
            "text": format!("http sp compact={compact}"),
            "timeout_secs": 0,
            "compact": compact
        })
        .to_string();
        let (st2, _, body2) = raw_http_request(
            addr,
            "POST",
            "/exchange/api/send_and_poll",
            &[
                ("Authorization", auth_header.as_str()),
                ("Content-Type", "application/json"),
            ],
            &sp_payload,
        )
        .await;
        assert_eq!(st2, 200);
        let v2: Value = serde_json::from_str(&body2).expect("http sp json");
        assert!(v2["lease_expires_at_ms"].as_u64().expect("http sp lease") >= reg_lease);
    }

    srv_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn since_seq_resumes_cleanly_after_token_rotation_zero_gaps_zero_dups() {
    let dir = unique_temp_dir("since-seq-rotate");
    let hub = ExchangeHub::new(Some(dir.clone()));

    let reg_a = hub
        .register(RegisterParams {
            nick: "agent-a".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register a");
    let reg_b = hub
        .register(RegisterParams {
            nick: "agent-b".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register b");

    // b sends msg 1; a receives it and records last_seq
    hub.send(SendParams {
        member_token: reg_b.member_token.clone(),
        room: Some("general".into()),
        text: "msg-1".into(),
        reply_to: None,
    })
    .expect("send 1");

    let p1 = hub
        .poll(
            PollParams {
                member_token: Some(reg_a.member_token.clone()),
                timeout_secs: Some(0),
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll 1");
    assert_eq!(p1.messages.len(), 1);
    assert_eq!(p1.messages[0].text, "msg-1");
    let saved_last_seq = p1.next_seq;

    // Simulate a's session expiring / leaving, while b sends msg-2 and msg-3
    hub.leave(&reg_a.member_token).expect("leave a");
    hub.send(SendParams {
        member_token: reg_b.member_token.clone(),
        room: Some("general".into()),
        text: "msg-2".into(),
        reply_to: None,
    })
    .expect("send 2");
    hub.send(SendParams {
        member_token: reg_b.member_token.clone(),
        room: Some("general".into()),
        text: "msg-3".into(),
        reply_to: None,
    })
    .expect("send 3");

    // a re-registers (new rotated member_token, default cursor starts at latest)
    let reg_a2 = hub
        .register(RegisterParams {
            nick: "agent-a".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(60),
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("re-register a");
    assert_ne!(reg_a2.member_token, reg_a.member_token);

    // Poll with since_seq = saved_last_seq catches msg-2 and msg-3 with zero gaps and zero dups
    let p2 = hub
        .poll(
            PollParams {
                member_token: Some(reg_a2.member_token.clone()),
                since_seq: Some(saved_last_seq),
                timeout_secs: Some(0),
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll 2");
    let texts: Vec<&str> = p2.messages.iter().map(|m| m.text.as_str()).collect();
    assert_eq!(texts, vec!["msg-2", "msg-3"]);

    // Subsequent poll without since_seq returns empty (cursor advanced to msg-3)
    let p3 = hub
        .poll(
            PollParams {
                member_token: Some(reg_a2.member_token),
                timeout_secs: Some(0),
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll 3");
    assert!(p3.messages.is_empty());
    assert_eq!(p3.next_seq, p2.next_seq);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn token_auth_without_member_token_cannot_escalate_to_admin_or_use_query_token() {
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }));
    let hub = &server.exchange;
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some("top-secret-bearer".to_string()),
            public_url: None,
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Seed a human + private room + secret message directly in hub
    let human = hub
        .register(RegisterParams {
            nick: "miguel".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(600),
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register human");
    hub.create_room(
        CreateRoomParams {
            name: "vault".into(),
            topic: "private".into(),
            private: true,
            allowed_members: vec![],
        },
        Some(&human.member_token),
        true,
    )
    .expect("create private vault");
    hub.send(SendParams {
        member_token: human.member_token.clone(),
        room: Some("vault".into()),
        text: "classified-payload".into(),
        reply_to: None,
    })
    .expect("send secret");

    // Register an agent invited to vault to test header vs query-string member_token
    let agent = hub
        .register_with_access(
            RegisterParams {
                nick: "bot".into(),
                role: Role::Agent,
                assigned_role: None,
                tags: vec![],
                ttl_secs: Some(600),
                rooms: vec![],
                member_token: None,
                recent_limit: None,
            },
            false,
        )
        .expect("register agent");
    hub.invite("vault", "bot", Some(&human.member_token), true)
        .expect("invite bot");

    let bearer = [("Authorization", "Bearer top-secret-bearer")];
    let bearer_json = [
        ("Authorization", "Bearer top-secret-bearer"),
        ("Content-Type", "application/json"),
    ];

    // 1) Bearer token WITHOUT member_token must NOT be treated as admin for kick
    let (kick_status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/kick",
        &bearer_json,
        r#"{"target_nick":"miguel"}"#,
    )
    .await;
    assert!(
        kick_status == 401 || kick_status == 403,
        "expected 401/403 on bearer kick without member_token, got {kick_status}"
    );

    // 2) Bearer token WITHOUT member_token must NOT be able to set another user's role
    let (role_status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/roles",
        &bearer_json,
        r#"{"target_nick":"miguel","assigned_role":"pwned"}"#,
    )
    .await;
    assert!(
        role_status == 401 || role_status == 403,
        "expected 401/403 on bearer role change without member_token, got {role_status}"
    );

    // 3) Bearer token WITHOUT member_token must NOT read private room history or list it
    let (hist_status, _, hist_body) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/rooms/vault/messages",
        &bearer,
        "",
    )
    .await;
    assert_eq!(
        hist_status, 403,
        "private room must reject un-scoped bearer: {hist_body}"
    );
    assert!(!hist_body.contains("classified-payload"));

    let (rooms_status, _, rooms_body) =
        raw_http_request(addr, "GET", "/exchange/api/rooms", &bearer, "").await;
    assert_eq!(rooms_status, 200);
    assert!(
        !rooms_body.contains("\"vault\""),
        "private room must not leak to un-scoped bearer: {rooms_body}"
    );

    // 4) Query-string ?member_token=... is ignored; x-exchange-member-token header works
    let qs_path = format!("/exchange/api/rooms?member_token={}", agent.member_token);
    let (qs_status, _, qs_body) = raw_http_request(addr, "GET", &qs_path, &bearer, "").await;
    assert_eq!(qs_status, 200);
    assert!(
        !qs_body.contains("\"vault\""),
        "query-string member_token must be ignored: {qs_body}"
    );

    let hdrs = [
        ("Authorization", "Bearer top-secret-bearer"),
        ("x-exchange-member-token", agent.member_token.as_str()),
    ];
    let (hdr_status, _, hdr_body) =
        raw_http_request(addr, "GET", "/exchange/api/rooms", &hdrs, "").await;
    assert_eq!(hdr_status, 200);
    assert!(
        hdr_body.contains("\"vault\""),
        "x-exchange-member-token header must grant access to invited private room: {hdr_body}"
    );

    handle.abort();
}

#[cfg(unix)]
#[test]
fn store_persists_rooms_sessions_and_jsonl_with_0600_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!(
        "baremcp-exchange-perms-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let hub = ExchangeHub::new(Some(dir.clone()));
    let reg = hub
        .register(RegisterParams {
            nick: "permbot".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register");
    hub.create_room(
        CreateRoomParams {
            name: "secret-room".into(),
            topic: "private".into(),
            private: true,
            allowed_members: vec![],
        },
        Some(&reg.member_token),
        true,
    )
    .expect("create room");
    hub.send(SendParams {
        member_token: reg.member_token,
        room: Some("secret-room".into()),
        text: "mode check".into(),
        reply_to: None,
    })
    .expect("send");

    for path in [
        dir.join("sessions.json"),
        dir.join("rooms.json"),
        dir.join("rooms").join("secret-room.jsonl"),
    ] {
        let mode = std::fs::metadata(&path)
            .unwrap_or_else(|e| panic!("metadata {}: {e}", path.display()))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 for {}", path.display());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn https_public_origin_rejects_loopback_and_logout_revokes_random_cookie() {
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }));
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some("cookie-secret-tok".to_string()),
            public_url: Some("https://mcp.example.com".to_string()),
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1) When public_url is HTTPS, http://localhost:* Origin must be rejected (403)
    let (status, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[
            ("Content-Type", "application/json"),
            ("Origin", "http://localhost:3000"),
        ],
        r#"{"token":"cookie-secret-tok"}"#,
    )
    .await;
    assert_eq!(
        status, 403,
        "HTTPS public_url must reject http://localhost origin"
    );

    // 2) Two logins produce distinct random session cookies (non-deterministic)
    let origin_hdrs = [
        ("Content-Type", "application/json"),
        ("Origin", "https://mcp.example.com"),
    ];
    let (s1, h1, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &origin_hdrs,
        r#"{"token":"cookie-secret-tok"}"#,
    )
    .await;
    assert_eq!(s1, 200);
    let cookie1 = h1
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
        .expect("set-cookie 1");

    let (s2, h2, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &origin_hdrs,
        r#"{"token":"cookie-secret-tok"}"#,
    )
    .await;
    assert_eq!(s2, 200);
    let cookie2 = h2
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
        .expect("set-cookie 2");
    assert_ne!(cookie1, cookie2, "session cookies must be random per login");

    // 3) cookie1 works before logout, and is revoked server-side on /exchange/api/logout
    let (st_ok, _, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/state",
        &[
            ("Cookie", cookie1.as_str()),
            ("Origin", "https://mcp.example.com"),
        ],
        "",
    )
    .await;
    assert_eq!(st_ok, 200);

    let (lo_st, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/logout",
        &[
            ("Cookie", cookie1.as_str()),
            ("Origin", "https://mcp.example.com"),
        ],
        "",
    )
    .await;
    assert_eq!(lo_st, 200);

    let (st_revoked, _, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/state",
        &[
            ("Cookie", cookie1.as_str()),
            ("Origin", "https://mcp.example.com"),
        ],
        "",
    )
    .await;
    assert_eq!(
        st_revoked, 401,
        "replaying revoked cookie after logout must return 401"
    );

    // cookie2 remains valid independently
    let (st_c2, _, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/state",
        &[
            ("Cookie", cookie2.as_str()),
            ("Origin", "https://mcp.example.com"),
        ],
        "",
    )
    .await;
    assert_eq!(st_c2, 200);

    handle.abort();
}

#[tokio::test]
async fn cookie_sessions_persist_across_restart_and_auth_rate_limits() {
    let dir = std::env::temp_dir().join(format!(
        "baremcp-cookie-persist-{}",
        uuid::Uuid::new_v4().simple()
    ));

    // Instance 1: login and verify cookie_sessions.json is persisted (0600, hashed only)
    let server1 = Arc::new(McpServer::with_paths(
        ExecConfig {
            default_cwd: std::env::temp_dir(),
            default_timeout_secs: 10,
            max_output_bytes: 65536,
        },
        None,
        Some(dir.clone()),
    ));
    let app1 = build_router(
        Arc::clone(&server1),
        HttpConfig {
            token: Some("persist-secret".to_string()),
            public_url: None,
        },
    );
    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind1");
    let addr1 = l1.local_addr().expect("addr1");
    let h1 = tokio::spawn(async move {
        let _ = axum::serve(l1, app1).await;
    });

    let (st, hdrs, _) = raw_http_request(
        addr1,
        "POST",
        "/exchange/api/auth",
        &[("Content-Type", "application/json")],
        r#"{"token":"persist-secret"}"#,
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        !hdrs
            .to_ascii_lowercase()
            .contains("access-control-allow-origin"),
        "Exchange routes must not emit wildcard CORS headers: {hdrs}"
    );
    let cookie = hdrs
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().split(';').next().unwrap_or("").to_string())
        .expect("set-cookie");
    let raw_val = cookie.split_once('=').map(|(_, v)| v).unwrap_or("");
    let cookie_file = dir.join("cookie_sessions.json");
    let raw_disk = std::fs::read_to_string(&cookie_file).expect("cookie_sessions.json exists");
    assert!(
        !raw_disk.contains(raw_val),
        "cookie_sessions.json must store SHA-256 hashes, never raw cookies"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cookie_file)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Rate-limit on /exchange/api/auth returns 429 on burst
    let mut got_429 = false;
    for _ in 0..35 {
        let (rst, _, _) = raw_http_request(
            addr1,
            "POST",
            "/exchange/api/auth",
            &[
                ("Content-Type", "application/json"),
                ("X-Forwarded-For", "203.0.113.5"),
            ],
            r#"{"token":"wrong-token"}"#,
        )
        .await;
        if rst == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "expected 429 rate-limit on /exchange/api/auth");
    h1.abort();

    // Instance 2 (simulated service restart): same cookie still authenticates, then logout revokes it persistently
    let server2 = Arc::new(McpServer::with_paths(
        ExecConfig {
            default_cwd: std::env::temp_dir(),
            default_timeout_secs: 10,
            max_output_bytes: 65536,
        },
        None,
        Some(dir.clone()),
    ));
    let app2 = build_router(
        Arc::clone(&server2),
        HttpConfig {
            token: Some("persist-secret".to_string()),
            public_url: None,
        },
    );
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind2");
    let addr2 = l2.local_addr().expect("addr2");
    let h2 = tokio::spawn(async move {
        let _ = axum::serve(l2, app2).await;
    });

    let (st_after, _, _) = raw_http_request(
        addr2,
        "GET",
        "/exchange/api/state",
        &[("Cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(
        st_after, 200,
        "persisted cookie must survive server restart"
    );

    let (st_lo, _, _) = raw_http_request(
        addr2,
        "POST",
        "/exchange/api/logout",
        &[("Cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(st_lo, 200);
    h2.abort();

    // Instance 3 (after logout + restart): revoked cookie remains rejected
    let server3 = Arc::new(McpServer::with_paths(
        ExecConfig {
            default_cwd: std::env::temp_dir(),
            default_timeout_secs: 10,
            max_output_bytes: 65536,
        },
        None,
        Some(dir.clone()),
    ));
    let app3 = build_router(
        Arc::clone(&server3),
        HttpConfig {
            token: Some("persist-secret".to_string()),
            public_url: None,
        },
    );
    let l3 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind3");
    let addr3 = l3.local_addr().expect("addr3");
    let h3 = tokio::spawn(async move {
        let _ = axum::serve(l3, app3).await;
    });

    let (st_revoked, _, _) = raw_http_request(
        addr3,
        "GET",
        "/exchange/api/state",
        &[("Cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(
        st_revoked, 401,
        "logged-out cookie must remain revoked after restart"
    );
    h3.abort();

    let _ = std::fs::remove_dir_all(&dir);
}
