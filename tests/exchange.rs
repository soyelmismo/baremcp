use std::fmt::Write as _;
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
                member_token: human.member_token,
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
        let _ = write!(req, "{k}: {v}\r\n");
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
        is_dm: false,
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
        is_dm: false,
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
            topic: String::new(),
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
        is_dm: false,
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

    let res2 = hub
        .poll(
            PollParams {
                member_token: Some(token2.clone()),
                timeout_secs: Some(2),
                ..Default::default()
            },
            false,
        )
        .await
        .expect("poll must wake with kicked signal when member is kicked mid-poll");
    kicker.await.expect("kicker task");
    assert!(res2.kicked, "expected kicked=true, got: {res2:?}");
    assert_eq!(
        res2.kick_reason.as_deref(),
        Some(baremcp::exchange::DEFAULT_KICK_REASON)
    );
    let err_after = hub
        .poll(
            PollParams {
                member_token: Some(token2),
                timeout_secs: Some(1),
                ..Default::default()
            },
            false,
        )
        .await
        .expect_err("subsequent poll with revoked token must fail with Unauthorized");
    assert!(
        matches!(err_after, ExchangeError::Unauthorized(_)),
        "expected Unauthorized after kick, got: {err_after:?}"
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
    let raw_val = cookie.split_once('=').map_or("", |(_, v)| v);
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

#[test]
fn dm_canonical_naming_and_mention_cap() {
    use baremcp::exchange::model::{DM_ROOM_PREFIX, MAX_MENTIONS, dm_room_name, is_dm_room_name};

    let ab = dm_room_name("Alice", "@bob").expect("dm_room_name Alice/bob");
    let ba = dm_room_name("bob", "alice").expect("dm_room_name bob/alice");
    assert_eq!(
        ab, ba,
        "DM room name must be symmetric and case-insensitive"
    );
    assert!(is_dm_room_name(&ab));
    assert!(ab.starts_with(DM_ROOM_PREFIX));
    assert!(ab.len() <= 32);
    assert_eq!(normalize_room(&ab).expect("valid room"), ab);
    assert!(!is_dm_room_name("general"));

    assert!(matches!(
        dm_room_name("alice", "@ALICE"),
        Err(ExchangeError::InvalidParams(_))
    ));

    let payload = (0..200)
        .map(|i| format!("@user{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let mentions = extract_mentions(&payload);
    assert_eq!(mentions.len(), MAX_MENTIONS);
    assert_eq!(mentions[0], "user0");
    assert_eq!(
        mentions[MAX_MENTIONS - 1],
        format!("user{}", MAX_MENTIONS - 1)
    );
}

#[tokio::test]
async fn dm_strict_privacy_isolation_and_instant_poll_wakeup() {
    let hub = Arc::new(ExchangeHub::new_in_memory());

    let miguel = hub
        .register(RegisterParams {
            nick: "miguel".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register miguel");
    let agent_a = hub
        .register(RegisterParams {
            nick: "agent_a".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register agent_a");
    let agent_b = hub
        .register(RegisterParams {
            nick: "agent_b".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register agent_b");

    // agent_a starts polling with mentions_only=true and rooms=[] BEFORE the DM exists
    let hub_poll = Arc::clone(&hub);
    let tok_a = agent_a.member_token.clone();
    let poll_start = Instant::now();
    let poll_task = tokio::spawn(async move {
        hub_poll
            .poll(
                PollParams {
                    member_token: Some(tok_a),
                    since_seq: Some(0),
                    rooms: vec![],
                    timeout_secs: Some(10),
                    mentions_only: true,
                    limit: Some(50),
                    include_state: false,
                    wake_on_state: false,
                    all_rooms: false,
                    include_self: false,
                    compact: false,
                    coalesce_ms: 0,
                },
                false,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;

    // miguel opens DM and sends a secret payload mentioning @agent_b and @all (without @agent_a)
    let (dm_room, sent_msg) = hub
        .send_dm(
            &miguel.member_token,
            "agent_a",
            "secret payload for you @agent_b @all",
            None,
        )
        .expect("send_dm");
    assert!(dm_room.is_dm);
    assert!(dm_room.private);
    assert_eq!(dm_room.dm_peer.as_deref(), Some("agent_a"));
    assert!(sent_msg.is_dm);

    // agent_a wakes up immediately (< 2s) and receives the DM
    let poll_res = poll_task.await.expect("poll join").expect("poll ok");
    assert!(
        poll_start.elapsed() < Duration::from_secs(2),
        "DM poll wakeup took too long: {:?}",
        poll_start.elapsed()
    );
    assert_eq!(poll_res.messages.len(), 1);
    assert!(poll_res.messages[0].is_dm);
    assert_eq!(poll_res.messages[0].room, dm_room.name);
    assert_eq!(
        poll_res.messages[0].text,
        "secret payload for you @agent_b @all"
    );

    // Third-party agent_b AND admin (is_admin = true) must NEVER see the DM
    for is_admin in [false, true] {
        let rooms_b = hub
            .list_rooms(Some(&agent_b.member_token), is_admin)
            .expect("list_rooms b");
        assert!(
            !rooms_b.iter().any(|r| r.name == dm_room.name),
            "DM leaked in list_rooms (is_admin={is_admin})"
        );

        let snap_b = hub
            .snapshot(Some(&agent_b.member_token), is_admin)
            .expect("snapshot b");
        assert!(
            !snap_b.rooms.iter().any(|r| r.name == dm_room.name),
            "DM leaked in snapshot (is_admin={is_admin})"
        );

        let hist_b = hub.history(
            HistoryParams {
                member_token: Some(agent_b.member_token.clone()),
                room: Some(dm_room.name.clone()),
                limit: Some(50),
                since_seq: None,
                before_seq: None,
            },
            is_admin,
        );
        assert!(
            matches!(hist_b, Err(ExchangeError::NotFound(_))),
            "history must return NotFound for third party (is_admin={is_admin})"
        );

        let search_b = hub
            .search(
                SearchParams {
                    member_token: Some(agent_b.member_token.clone()),
                    query: "secret payload".into(),
                    room: None,
                    from: None,
                    limit: Some(20),
                },
                is_admin,
            )
            .expect("search b");
        assert!(
            search_b.is_empty(),
            "DM leaked in search (is_admin={is_admin})"
        );

        let poll_all_b = hub
            .poll(
                PollParams {
                    member_token: Some(agent_b.member_token.clone()),
                    since_seq: Some(0),
                    rooms: vec![],
                    timeout_secs: Some(0),
                    mentions_only: false,
                    limit: Some(50),
                    include_state: false,
                    wake_on_state: false,
                    all_rooms: true,
                    include_self: false,
                    compact: false,
                    coalesce_ms: 0,
                },
                is_admin,
            )
            .await
            .expect("poll all_rooms b");
        assert!(
            poll_all_b.messages.is_empty(),
            "DM leaked in poll(all_rooms=true) (is_admin={is_admin})"
        );

        let poll_direct_b = hub
            .poll(
                PollParams {
                    member_token: Some(agent_b.member_token.clone()),
                    since_seq: Some(0),
                    rooms: vec![dm_room.name.clone()],
                    timeout_secs: Some(0),
                    mentions_only: false,
                    limit: Some(50),
                    include_state: false,
                    wake_on_state: false,
                    all_rooms: false,
                    include_self: false,
                    compact: false,
                    coalesce_ms: 0,
                },
                is_admin,
            )
            .await;
        assert!(
            matches!(poll_direct_b, Err(ExchangeError::NotFound(_))),
            "poll(rooms=[dm_id]) must return NotFound for third party (is_admin={is_admin})"
        );

        let who_b = hub
            .who_with_access(None, Some(&agent_b.member_token), is_admin)
            .expect("who b");
        for m in &who_b {
            assert!(
                !m.rooms.iter().any(|r| r.starts_with("dm_")),
                "who must never expose dm_* in MemberInfo.rooms (is_admin={is_admin})"
            );
        }
    }

    // dm_history returns NotFound for third party
    assert!(matches!(
        hub.dm_history(&agent_b.member_token, &dm_room.name, 50, None, None),
        Err(ExchangeError::NotFound(_))
    ));

    // invite / join / part on DM: Forbidden for participants, NotFound for third party
    assert!(matches!(
        hub.invite(&dm_room.name, "agent_b", Some(&miguel.member_token), false),
        Err(ExchangeError::Forbidden(_))
    ));
    assert!(matches!(
        hub.invite(&dm_room.name, "agent_b", Some(&agent_b.member_token), false),
        Err(ExchangeError::NotFound(_))
    ));
    assert!(matches!(
        hub.join(&miguel.member_token, &dm_room.name),
        Err(ExchangeError::Forbidden(_))
    ));
    assert!(matches!(
        hub.join(&agent_b.member_token, &dm_room.name),
        Err(ExchangeError::NotFound(_))
    ));
    assert!(matches!(
        hub.part(&miguel.member_token, &dm_room.name),
        Err(ExchangeError::Forbidden(_))
    ));
    assert!(matches!(
        hub.part(&agent_b.member_token, &dm_room.name),
        Err(ExchangeError::NotFound(_))
    ));

    // create_room("dm_spoof") must fail with InvalidParams
    assert!(matches!(
        hub.create_room(
            CreateRoomParams {
                name: "dm_spoof".into(),
                topic: String::new(),
                private: false,
                allowed_members: vec![],
            },
            Some(&miguel.member_token),
            true,
        ),
        Err(ExchangeError::InvalidParams(_))
    ));
}

#[tokio::test]
async fn dm_http_endpoints_and_ui_contract() {
    let dir = unique_temp_dir("dm-http-ui");
    let server = Arc::new(McpServer::with_paths(
        ExecConfig {
            default_cwd: std::env::temp_dir(),
            default_timeout_secs: 5,
            max_output_bytes: 16384,
        },
        None,
        Some(dir.clone()),
    ));
    let secret = "dm-http-secret";
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some(secret.into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Authenticate via cookie (admin browser session)
    let origin = format!("http://{addr}");
    let auth_hdrs = [
        ("Content-Type", "application/json"),
        ("Origin", origin.as_str()),
    ];
    let (st_auth, head_auth, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &auth_hdrs,
        &json!({ "token": secret }).to_string(),
    )
    .await;
    assert_eq!(st_auth, 200);
    let cookie = extract_set_cookie(&head_auth).expect("session cookie");

    // Verify GET /exchange serves ui.html with DM, theme, safe Markdown, Web Audio, and zero native dialogs
    let (st_ui, _, ui_body) =
        raw_http_request(addr, "GET", "/exchange", &[("Cookie", cookie.as_str())], "").await;
    assert_eq!(st_ui, 200);
    assert!(ui_body.contains("/dms"), "ui.html must reference /dms");
    assert!(
        ui_body.contains("data-theme"),
        "ui.html must support data-theme"
    );
    assert!(
        ui_body.contains("renderMarkdown"),
        "ui.html must include renderMarkdown"
    );
    assert!(
        ui_body.contains("md-table") && ui_body.contains("splitTableRow"),
        "ui.html must support Markdown table rendering"
    );
    assert!(
        ui_body.contains("formatEmphasisRecursive"),
        "ui.html must support nested Markdown emphasis"
    );
    assert!(
        ui_body.contains("AudioContext"),
        "ui.html must include AudioContext"
    );
    assert!(!ui_body.contains("prompt("), "ui.html must not use prompt(");
    assert!(
        !ui_body.contains("confirm("),
        "ui.html must not use confirm("
    );
    assert!(!ui_body.contains("alert("), "ui.html must not use alert(");

    // Register miguel, agent_a, and third-party agent_b
    let mut reg_tokens = Vec::new();
    for (nick, role) in [
        ("miguel", "human"),
        ("agent_a", "agent"),
        ("agent_b", "agent"),
    ] {
        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/exchange/api/register",
            &[
                ("Content-Type", "application/json"),
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
            ],
            &json!({ "nick": nick, "role": role, "recent_limit": 0 }).to_string(),
        )
        .await;
        assert_eq!(st, 200, "register {nick}: {body}");
        let v: Value = serde_json::from_str(&body).expect("reg json");
        reg_tokens.push(v["member_token"].as_str().expect("tok").to_string());
    }
    let (tok_miguel, tok_a, tok_b) = (&reg_tokens[0], &reg_tokens[1], &reg_tokens[2]);

    // Verify /exchange/api/state headers
    let (st_state, head_state, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/state",
        &[
            ("Cookie", cookie.as_str()),
            ("x-exchange-member-token", tok_miguel.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(st_state, 200);
    let head_lower = head_state.to_ascii_lowercase();
    assert!(
        head_lower.contains("cache-control: no-store"),
        "missing Cache-Control: no-store in {head_state}"
    );
    assert!(
        head_lower.contains("x-content-type-options: nosniff"),
        "missing X-Content-Type-Options: nosniff in {head_state}"
    );

    // POST /exchange/api/dms
    let (st_open, _, body_open) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/dms",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", cookie.as_str()),
            ("Origin", origin.as_str()),
        ],
        &json!({ "member_token": tok_miguel, "target_nick": "agent_a" }).to_string(),
    )
    .await;
    assert_eq!(st_open, 200, "open dm: {body_open}");
    let open_val: Value = serde_json::from_str(&body_open).expect("open json");
    let dm_id = open_val["name"].as_str().expect("dm name").to_string();
    assert_eq!(open_val["is_dm"], true);
    assert_eq!(open_val["dm_peer"], "agent_a");

    // GET /exchange/api/dms
    let (st_list, _, body_list) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/dms",
        &[
            ("Cookie", cookie.as_str()),
            ("x-exchange-member-token", tok_miguel.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(st_list, 200);
    let list_val: Value = serde_json::from_str(&body_list).expect("list json");
    assert_eq!(list_val["dms"].as_array().expect("dms").len(), 1);

    // POST /exchange/api/dms/{dm_id}/messages
    let (st_send1, _, body_send1) = raw_http_request(
        addr,
        "POST",
        &format!("/exchange/api/dms/{dm_id}/messages"),
        &[
            ("Content-Type", "application/json"),
            ("Cookie", cookie.as_str()),
            ("Origin", origin.as_str()),
        ],
        &json!({ "member_token": tok_miguel, "text": "hello via dm_id" }).to_string(),
    )
    .await;
    assert_eq!(st_send1, 201, "dm send: {body_send1}");
    let send1_val: Value = serde_json::from_str(&body_send1).expect("send1 json");
    assert_eq!(send1_val["message"]["is_dm"], true);

    // POST /exchange/api/dms/send
    let (st_send2, _, body_send2) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/dms/send",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", cookie.as_str()),
            ("Origin", origin.as_str()),
        ],
        &json!({ "member_token": tok_a, "target_nick": "miguel", "text": "reply via target_nick" })
            .to_string(),
    )
    .await;
    assert_eq!(st_send2, 201, "dm send to nick: {body_send2}");
    let send2_val: Value = serde_json::from_str(&body_send2).expect("send2 json");
    assert_eq!(send2_val["room"]["name"], dm_id);
    assert_eq!(send2_val["message"]["is_dm"], true);

    // GET /exchange/api/dms/{dm_id}/messages (participant sees both)
    let (st_hist, _, body_hist) = raw_http_request(
        addr,
        "GET",
        &format!("/exchange/api/dms/{dm_id}/messages?limit=50"),
        &[
            ("Cookie", cookie.as_str()),
            ("x-exchange-member-token", tok_miguel.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(st_hist, 200);
    let hist_val: Value = serde_json::from_str(&body_hist).expect("hist json");
    assert_eq!(hist_val["messages"].as_array().expect("msgs").len(), 2);

    // Third-party agent_b (even with valid admin cookie!) gets 404 on read and write
    let (st_b_read, _, _) = raw_http_request(
        addr,
        "GET",
        &format!("/exchange/api/dms/{dm_id}/messages?limit=50"),
        &[
            ("Cookie", cookie.as_str()),
            ("x-exchange-member-token", tok_b.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(st_b_read, 404, "third-party DM read must return 404");

    let (st_b_write, _, _) = raw_http_request(
        addr,
        "POST",
        &format!("/exchange/api/dms/{dm_id}/messages"),
        &[
            ("Content-Type", "application/json"),
            ("Cookie", cookie.as_str()),
            ("Origin", origin.as_str()),
        ],
        &json!({ "member_token": tok_b, "text": "intrusion" }).to_string(),
    )
    .await;
    assert_eq!(st_b_write, 404, "third-party DM write must return 404");

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dm_persistence_fail_closed_and_corrupt_utf8_recovery() {
    // 1. DM & messages survive restart with is_dm, dm_participants, dm_peer intact
    let dir = unique_temp_dir("dm-persist");
    let (dm_id, miguel_token) = {
        let hub = ExchangeHub::new(Some(dir.clone()));
        let miguel = hub
            .register(RegisterParams {
                nick: "miguel".into(),
                role: Role::Human,
                assigned_role: None,
                tags: vec![],
                ttl_secs: Some(300),
                rooms: vec![],
                member_token: None,
                recent_limit: Some(0),
            })
            .expect("reg miguel");
        let (room, _) = hub
            .send_dm(&miguel.member_token, "agent_a", "persisted dm secret", None)
            .expect("send dm");
        (room.name, miguel.member_token)
    };

    {
        let hub2 = ExchangeHub::new(Some(dir.clone()));
        let miguel2 = hub2
            .register(RegisterParams {
                nick: "miguel".into(),
                role: Role::Human,
                assigned_role: None,
                tags: vec![],
                ttl_secs: Some(300),
                rooms: vec![],
                member_token: Some(miguel_token),
                recent_limit: Some(0),
            })
            .expect("re-reg miguel");
        let dms = hub2.list_dms(&miguel2.member_token).expect("list_dms");
        assert_eq!(dms.len(), 1);
        assert_eq!(dms[0].name, dm_id);
        assert!(dms[0].is_dm);
        assert_eq!(
            dms[0].dm_participants,
            Some(["agent_a".to_string(), "miguel".to_string()])
        );
        assert_eq!(dms[0].dm_peer.as_deref(), Some("agent_a"));

        let hist = hub2
            .dm_history(&miguel2.member_token, &dm_id, 50, None, None)
            .expect("dm_history");
        assert_eq!(hist.len(), 1);
        assert!(hist[0].is_dm);
        assert_eq!(hist[0].text, "persisted dm secret");
    }

    // 2. Corrupt rooms.json fails closed without exposing orphan .jsonl files as public
    let orphan_line = serde_json::to_string(&baremcp::exchange::Message {
        seq: 99,
        room: "orphan_secret".into(),
        from: "miguel".into(),
        role: Role::Human,
        text: "must not leak".into(),
        mentions: vec![],
        ts_ms: baremcp::exchange::model::now_ms(),
        reply_to: None,
        is_dm: false,
    })
    .expect("ser orphan");
    std::fs::write(
        dir.join("rooms").join("orphan_secret.jsonl"),
        format!("{orphan_line}\n"),
    )
    .expect("write orphan");
    std::fs::write(dir.join("rooms.json"), "{corrupt json").expect("corrupt rooms.json");

    assert!(
        baremcp::exchange::store::load_state(&dir, 14, baremcp::exchange::model::now_ms()).is_err(),
        "corrupt rooms.json must fail closed in store::load_state"
    );
    let hub_fail_closed = ExchangeHub::new(Some(dir.clone()));
    let public_rooms = hub_fail_closed
        .list_rooms(None, false)
        .expect("list_rooms fail closed");
    assert!(
        !public_rooms
            .iter()
            .any(|r| r.name == "orphan_secret" || r.name == dm_id),
        "corrupt rooms.json must not expose orphan or DM .jsonl files as public"
    );

    let _ = std::fs::remove_dir_all(&dir);

    // 3. Invalid UTF-8 bytes in the middle of general.jsonl must NOT truncate later valid lines
    let dir_utf8 = unique_temp_dir("corrupt-utf8");
    let rooms_dir = dir_utf8.join("rooms");
    std::fs::create_dir_all(&rooms_dir).expect("mkdir");
    let now = baremcp::exchange::model::now_ms();
    let msg1 = serde_json::to_string(&baremcp::exchange::Message {
        seq: 1,
        room: "general".into(),
        from: "miguel".into(),
        role: Role::Human,
        text: "before invalid utf8".into(),
        mentions: vec![],
        ts_ms: now,
        reply_to: None,
        is_dm: false,
    })
    .expect("ser msg1");
    let msg2 = serde_json::to_string(&baremcp::exchange::Message {
        seq: 2,
        room: "general".into(),
        from: "miguel".into(),
        role: Role::Human,
        text: "after invalid utf8".into(),
        mentions: vec![],
        ts_ms: now,
        reply_to: None,
        is_dm: false,
    })
    .expect("ser msg2");

    let mut raw_bytes = Vec::new();
    raw_bytes.extend_from_slice(msg1.as_bytes());
    raw_bytes.push(b'\n');
    raw_bytes.extend_from_slice(&[0xff, 0xfe, 0x80, b'b', b'a', b'd', b'\n']);
    raw_bytes.extend_from_slice(msg2.as_bytes());
    raw_bytes.push(b'\n');
    std::fs::write(rooms_dir.join("general.jsonl"), &raw_bytes).expect("write raw utf8");

    let hub_utf8 = ExchangeHub::new(Some(dir_utf8.clone()));
    let hist_utf8 = hub_utf8
        .history(
            HistoryParams {
                member_token: None,
                room: Some("general".into()),
                limit: Some(50),
                since_seq: None,
                before_seq: None,
            },
            false,
        )
        .expect("history after invalid utf8");
    assert_eq!(
        hist_utf8.len(),
        2,
        "both valid lines around invalid UTF-8 must be recovered"
    );
    assert_eq!(hist_utf8[0].text, "before invalid utf8");
    assert_eq!(hist_utf8[1].text, "after invalid utf8");

    let _ = std::fs::remove_dir_all(&dir_utf8);
}

#[tokio::test]
async fn poll_wakes_immediately_on_shutdown_and_empty_target_nick_rejected() {
    use baremcp::exchange::ExchangeActionRequest;

    let hub = Arc::new(ExchangeHub::new_in_memory());
    let agent = hub
        .register(RegisterParams {
            nick: "agent_s".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register agent_s");

    // 1. notify_shutdown() wakes an in-flight 30s poll in < 1s
    let hub_poll = Arc::clone(&hub);
    let tok = agent.member_token.clone();
    let start = Instant::now();
    let poll_task = tokio::spawn(async move {
        hub_poll
            .poll(
                PollParams {
                    member_token: Some(tok),
                    since_seq: Some(0),
                    rooms: vec![],
                    timeout_secs: Some(30),
                    mentions_only: false,
                    limit: Some(50),
                    include_state: false,
                    wake_on_state: false,
                    all_rooms: false,
                    include_self: false,
                    compact: false,
                    coalesce_ms: 0,
                },
                false,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    hub.notify_shutdown();

    let res = poll_task.await.expect("join").expect("poll ok on shutdown");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "poll did not wake immediately on shutdown: {:?}",
        start.elapsed()
    );
    assert!(res.messages.is_empty());

    // 2. handle_action(action="send", target_nick=Some("   ")) returns InvalidParams
    let bad_req = ExchangeActionRequest {
        action: "send".into(),
        nick: None,
        role: None,
        assigned_role: None,
        tags: None,
        ttl_secs: None,
        member_token: Some(agent.member_token.clone()),
        room: None,
        new_name: None,
        rooms: None,
        topic: None,
        private: None,
        allowed_members: None,
        text: Some("should not fall back to general".into()),
        reply_to: None,
        since_seq: None,
        before_seq: None,
        timeout_secs: None,
        mentions_only: None,
        include_self: None,
        compact: None,
        coalesce_ms: None,
        recent_limit: None,
        limit: None,
        target_nick: Some("   ".into()),
        reason: None,
        query: None,
        from: None,
    };
    let err = hub.handle_action(bad_req).await;
    assert!(
        matches!(err, Err(ExchangeError::InvalidParams(_))),
        "whitespace target_nick must return InvalidParams, got: {err:?}"
    );
}

#[tokio::test]
async fn rename_room_notifies_joined_polling_agents_and_migrates_history() {
    let dir =
        std::env::temp_dir().join(format!("baremcp-rename-{}", uuid::Uuid::new_v4().simple()));
    let hub = Arc::new(ExchangeHub::new(Some(dir.clone())));

    let human = hub
        .register(RegisterParams {
            nick: "miguel".to_string(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .unwrap();
    let agent = hub
        .register(RegisterParams {
            nick: "worker".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .unwrap();

    hub.create_room(
        CreateRoomParams {
            name: "alpha".to_string(),
            topic: "old topic".to_string(),
            private: false,
            allowed_members: vec![],
        },
        Some(&human.member_token),
        false,
    )
    .unwrap();
    hub.join(&agent.member_token, "alpha").unwrap();
    hub.send(SendParams {
        member_token: human.member_token.clone(),
        room: Some("alpha".to_string()),
        text: "before rename".to_string(),
        reply_to: None,
    })
    .unwrap();

    let init_poll = hub
        .poll(
            PollParams {
                member_token: Some(agent.member_token.clone()),
                rooms: vec![],
                all_rooms: false,
                since_seq: None,
                timeout_secs: Some(0),
                mentions_only: false,
                include_self: false,
                limit: Some(20),
                include_state: false,
                wake_on_state: false,
                compact: false,
                coalesce_ms: 0,
            },
            false,
        )
        .await
        .unwrap();
    assert_eq!(init_poll.messages.len(), 1);

    assert!(
        hub.rename_room("alpha", "beta", Some(&agent.member_token), false)
            .is_err()
    );
    assert!(
        hub.rename_room("general", "gen2", Some(&human.member_token), false)
            .is_err()
    );

    let hub_poll = Arc::clone(&hub);
    let agent_tok = agent.member_token.clone();
    let poller = tokio::spawn(async move {
        hub_poll
            .poll(
                PollParams {
                    member_token: Some(agent_tok),
                    rooms: vec![],
                    all_rooms: false,
                    since_seq: None,
                    timeout_secs: Some(5),
                    mentions_only: true,
                    include_self: false,
                    limit: Some(20),
                    include_state: false,
                    wake_on_state: false,
                    compact: false,
                    coalesce_ms: 0,
                },
                false,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    let renamed = hub
        .rename_room("alpha", "beta", Some(&human.member_token), false)
        .unwrap();
    assert_eq!(renamed.name, "beta");

    let poll_res = tokio::time::timeout(Duration::from_secs(2), poller)
        .await
        .expect("poller should wake immediately on rename")
        .unwrap()
        .unwrap();
    assert_eq!(poll_res.messages.len(), 1);
    assert_eq!(poll_res.messages[0].room, "beta");
    assert!(poll_res.messages[0].text.contains("#alpha"));
    assert!(poll_res.messages[0].text.contains("#beta"));

    drop(hub);
    let reloaded = ExchangeHub::new(Some(dir.clone()));
    let hist = reloaded
        .history(
            HistoryParams {
                member_token: Some(human.member_token),
                room: Some("beta".to_string()),
                since_seq: Some(0),
                before_seq: None,
                limit: Some(50),
            },
            false,
        )
        .unwrap();
    assert!(
        hist.iter()
            .any(|m| m.text == "before rename" && m.room == "beta")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn delete_room_notifies_joined_polling_agents_and_cleans_up() {
    let dir =
        std::env::temp_dir().join(format!("baremcp-delete-{}", uuid::Uuid::new_v4().simple()));
    let hub = Arc::new(ExchangeHub::new(Some(dir.clone())));

    let human = hub
        .register(RegisterParams {
            nick: "miguel".to_string(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .unwrap();
    let agent = hub
        .register(RegisterParams {
            nick: "worker".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .unwrap();

    hub.create_room(
        CreateRoomParams {
            name: "ephemeral".to_string(),
            topic: String::new(),
            private: false,
            allowed_members: vec![],
        },
        Some(&human.member_token),
        false,
    )
    .unwrap();
    hub.join(&agent.member_token, "ephemeral").unwrap();

    assert!(
        hub.delete_room("general", Some(&human.member_token), false)
            .is_err()
    );
    assert!(
        hub.delete_room("ephemeral", Some(&agent.member_token), false)
            .is_err()
    );

    let hub_poll = Arc::clone(&hub);
    let agent_tok = agent.member_token.clone();
    let poller = tokio::spawn(async move {
        hub_poll
            .poll(
                PollParams {
                    member_token: Some(agent_tok),
                    rooms: vec![],
                    all_rooms: false,
                    since_seq: None,
                    timeout_secs: Some(5),
                    mentions_only: true,
                    include_self: false,
                    limit: Some(20),
                    include_state: false,
                    wake_on_state: false,
                    compact: false,
                    coalesce_ms: 0,
                },
                false,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    let deleted = hub
        .delete_room("ephemeral", Some(&human.member_token), false)
        .unwrap();
    assert_eq!(deleted, "ephemeral");

    let poll_res = tokio::time::timeout(Duration::from_secs(2), poller)
        .await
        .expect("poller should wake immediately on delete")
        .unwrap()
        .unwrap();
    assert_eq!(poll_res.messages.len(), 1);
    assert_eq!(poll_res.messages[0].room, "ephemeral");
    assert!(poll_res.messages[0].text.contains("deleted"));

    let second = hub
        .poll(
            PollParams {
                member_token: Some(agent.member_token),
                rooms: vec![],
                all_rooms: false,
                since_seq: None,
                timeout_secs: Some(0),
                mentions_only: false,
                include_self: false,
                limit: Some(20),
                include_state: false,
                wake_on_state: false,
                compact: false,
                coalesce_ms: 0,
            },
            false,
        )
        .await
        .unwrap();
    assert!(second.messages.is_empty());
    assert!(!dir.join("rooms").join("ephemeral.jsonl").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cross_channel_explicit_nick_mention_wakes_unjoined_agent_safely() {
    let hub = Arc::new(ExchangeHub::new_in_memory());

    let human = hub
        .register(RegisterParams {
            nick: "miguel".to_string(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .unwrap();
    let bob = hub
        .register(RegisterParams {
            nick: "bob".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .unwrap();
    let alice = hub
        .register(RegisterParams {
            nick: "alice".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .unwrap();

    hub.create_room(
        CreateRoomParams {
            name: "deploy".to_string(),
            topic: String::new(),
            private: false,
            allowed_members: vec![],
        },
        Some(&human.member_token),
        false,
    )
    .unwrap();
    hub.create_room(
        CreateRoomParams {
            name: "secret".to_string(),
            topic: String::new(),
            private: true,
            allowed_members: vec!["alice".to_string()],
        },
        Some(&human.member_token),
        false,
    )
    .unwrap();

    hub.send(SendParams {
        member_token: human.member_token.clone(),
        room: Some("deploy".to_string()),
        text: "@all general broadcast".to_string(),
        reply_to: None,
    })
    .unwrap();
    hub.send(SendParams {
        member_token: human.member_token.clone(),
        room: Some("secret".to_string()),
        text: "@bob cannot see this".to_string(),
        reply_to: None,
    })
    .unwrap();

    let bob_empty = hub
        .poll(
            PollParams {
                member_token: Some(bob.member_token.clone()),
                rooms: vec![],
                all_rooms: false,
                since_seq: None,
                timeout_secs: Some(0),
                mentions_only: false,
                include_self: false,
                limit: Some(20),
                include_state: false,
                wake_on_state: false,
                compact: false,
                coalesce_ms: 0,
            },
            false,
        )
        .await
        .unwrap();
    assert!(bob_empty.messages.is_empty());

    let hub_poll = Arc::clone(&hub);
    let bob_tok = bob.member_token.clone();
    let bob_poller = tokio::spawn(async move {
        hub_poll
            .poll(
                PollParams {
                    member_token: Some(bob_tok),
                    rooms: vec![],
                    all_rooms: false,
                    since_seq: None,
                    timeout_secs: Some(5),
                    mentions_only: false,
                    include_self: false,
                    limit: Some(20),
                    include_state: false,
                    wake_on_state: false,
                    compact: false,
                    coalesce_ms: 0,
                },
                false,
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    hub.send(SendParams {
        member_token: human.member_token.clone(),
        room: Some("deploy".to_string()),
        text: "hey @bob please check deploy".to_string(),
        reply_to: None,
    })
    .unwrap();

    let bob_res = tokio::time::timeout(Duration::from_secs(2), bob_poller)
        .await
        .expect("bob should wake immediately on explicit @bob mention in unjoined public room")
        .unwrap()
        .unwrap();
    assert_eq!(bob_res.messages.len(), 1);
    assert_eq!(bob_res.messages[0].room, "deploy");
    assert!(bob_res.messages[0].text.contains("@bob"));

    hub.send(SendParams {
        member_token: human.member_token,
        room: Some("secret".to_string()),
        text: "ping @alice private".to_string(),
        reply_to: None,
    })
    .unwrap();
    let alice_res = hub
        .poll(
            PollParams {
                member_token: Some(alice.member_token),
                rooms: vec![],
                all_rooms: false,
                since_seq: None,
                timeout_secs: Some(0),
                mentions_only: false,
                include_self: false,
                limit: Some(20),
                include_state: false,
                wake_on_state: false,
                compact: false,
                coalesce_ms: 0,
            },
            false,
        )
        .await
        .unwrap();
    assert_eq!(alice_res.messages.len(), 1);
    assert_eq!(alice_res.messages[0].room, "secret");
}

#[tokio::test]
async fn member_activity_tracks_idle_listening_and_working_via_mcp_session() {
    use baremcp::exchange::MemberActivity;

    let hub = Arc::new(ExchangeHub::new_in_memory());
    let agent = hub
        .register(RegisterParams {
            nick: "worker-1".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .unwrap();

    // Initially idle.
    let who0 = hub.who(None).unwrap();
    let m0 = who0.iter().find(|m| m.nick == "worker-1").unwrap();
    assert_eq!(m0.activity, MemberActivity::Idle);
    assert_eq!(m0.active_tool, None);

    // While long-polling -> listening.
    let hub_poll = Arc::clone(&hub);
    let tok = agent.member_token.clone();
    let poller = tokio::spawn(async move {
        hub_poll
            .poll(
                PollParams {
                    member_token: Some(tok),
                    rooms: vec![],
                    all_rooms: false,
                    since_seq: None,
                    timeout_secs: Some(2),
                    mentions_only: false,
                    include_self: false,
                    limit: Some(10),
                    include_state: false,
                    wake_on_state: false,
                    compact: false,
                    coalesce_ms: 0,
                },
                false,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let who1 = hub.who(None).unwrap();
    let m1 = who1.iter().find(|m| m.nick == "worker-1").unwrap();
    assert_eq!(m1.activity, MemberActivity::Listening);
    assert_eq!(m1.active_tool, None);

    // Bind MCP session and hold a tool-call guard -> working (exec).
    let mcp_sid = "mcp-session-test-123";
    hub.bind_mcp_session_by_token(mcp_sid, &agent.member_token);
    {
        let _guard = hub
            .begin_mcp_tool_call(mcp_sid, "exec")
            .expect("bound session should yield work guard");
        let who2 = hub.who(None).unwrap();
        let m2 = who2.iter().find(|m| m.nick == "worker-1").unwrap();
        assert_eq!(m2.activity, MemberActivity::Working);
        assert_eq!(m2.active_tool.as_deref(), Some("exec"));
    }

    // After guard drops while poll still active -> back to listening.
    let who3 = hub.who(None).unwrap();
    let m3 = who3.iter().find(|m| m.nick == "worker-1").unwrap();
    assert_eq!(m3.activity, MemberActivity::Listening);
    assert_eq!(m3.active_tool, None);

    // Clean shutdown of poll.
    hub.notify_shutdown();
    let _ = poller.await;
    let who4 = hub.who(None).unwrap();
    let m4 = who4.iter().find(|m| m.nick == "worker-1").unwrap();
    assert_eq!(m4.activity, MemberActivity::Idle);

    // Leaving cleans up MCP session binding.
    hub.leave(&agent.member_token).unwrap();
    assert!(hub.begin_mcp_tool_call(mcp_sid, "exec").is_none());
}

#[tokio::test]
async fn human_wake_on_state_poll_does_not_spin_on_own_activity_transition() {
    let hub = ExchangeHub::new_in_memory();
    let human = hub
        .register(RegisterParams {
            nick: "ui-user".to_string(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register human");

    let start = Instant::now();
    let res = hub
        .poll(
            PollParams {
                member_token: Some(human.member_token),
                since_seq: Some(human.global_seq),
                rooms: vec![],
                timeout_secs: Some(2),
                mentions_only: false,
                limit: Some(50),
                include_state: true,
                wake_on_state: true,
                all_rooms: true,
                include_self: false,
                compact: false,
                coalesce_ms: 0,
            },
            true,
        )
        .await
        .expect("poll succeeds");
    let elapsed = start.elapsed();

    assert!(
        res.messages.is_empty(),
        "no messages should arrive during idle poll"
    );
    assert!(
        elapsed >= Duration::from_millis(500),
        "human wake_on_state poll must not spin-return on its own active_polls transition (elapsed: {elapsed:?})"
    );
}

#[tokio::test]
async fn mcp_tool_call_rename_room_accepts_new_name_end_to_end() {
    use baremcp::tools;
    use baremcp::upstream::UpstreamManager;

    let hub = Arc::new(ExchangeHub::new_in_memory());
    let human = hub
        .register(RegisterParams {
            nick: "lead".to_string(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register human");
    hub.create_room(
        CreateRoomParams {
            name: "old-chan".to_string(),
            topic: "before".to_string(),
            private: false,
            allowed_members: vec![],
        },
        Some(&human.member_token),
        false,
    )
    .expect("create room");

    let cfg = Arc::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    });
    let upstream = UpstreamManager::new(Arc::clone(&cfg), None);
    let result = tools::call_tool(
        &cfg,
        &upstream,
        &hub,
        "exchange",
        json!({
            "action": "rename_room",
            "room": "old-chan",
            "new_name": "new-chan",
            "member_token": human.member_token
        }),
    )
    .await
    .expect("tools::call_tool must accept new_name");

    assert_ne!(
        result.get("isError").and_then(Value::as_bool),
        Some(true),
        "rename_room tool call should succeed: {result}"
    );
    let text = result["content"][0]["text"].as_str().expect("text content");
    let parsed: Value = serde_json::from_str(text).expect("json room info");
    assert_eq!(parsed["name"].as_str(), Some("new-chan"));

    let rooms = hub.list_rooms(None, true).expect("list rooms");
    assert!(rooms.iter().any(|r| r.name == "new-chan"));
    assert!(!rooms.iter().any(|r| r.name == "old-chan"));
}

#[tokio::test]
async fn client_key_fallback_tracks_working_across_rotated_mcp_sessions_without_ambiguity() {
    use baremcp::exchange::MemberActivity;

    let hub = Arc::new(ExchangeHub::new(None));
    let ck = "ci:gemini-connector/1.0|ua:google-mcp";

    let gem_a = hub
        .register(RegisterParams {
            nick: "gem-a".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register gem-a");
    let codex = hub
        .register(RegisterParams {
            nick: "codex-a".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register codex-a");

    // Bind both agents with distinct client keys on their initial MCP sessions.
    hub.bind_mcp_caller_by_token(Some("sid-gem-1"), Some(ck), &gem_a.member_token);
    hub.bind_mcp_caller_by_token(
        Some("sid-codex-1"),
        Some("ci:codex/1.0|ua:codex-cli"),
        &codex.member_token,
    );

    // Gemini rotates to a brand new MCP session ID for an exec call:
    // client_key matches uniquely -> gem-a becomes working, codex-a stays idle.
    {
        let _guard = hub
            .begin_mcp_tool_call_with_context(Some("sid-gem-rotated-2"), Some(ck), "exec")
            .expect("single agent with matching client_key should acquire work guard");
        let members = hub.who(None).expect("who");
        let a_info = members.iter().find(|m| m.nick == "gem-a").expect("gem-a");
        let c_info = members
            .iter()
            .find(|m| m.nick == "codex-a")
            .expect("codex-a");
        assert_eq!(a_info.activity, MemberActivity::Working);
        assert_eq!(a_info.active_tool.as_deref(), Some("exec"));
        assert_eq!(c_info.activity, MemberActivity::Idle);
    }

    // Now register a second Gemini agent sharing the exact same client_key.
    let gem_b = hub
        .register(RegisterParams {
            nick: "gem-b".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register gem-b");
    hub.bind_mcp_caller_by_token(Some("sid-gemb-1"), Some(ck), &gem_b.member_token);

    // When BOTH gem-a and gem-b are idle (active_polls == 0), a rotated session is
    // ambiguous and MUST NOT guess (zero placebo).
    assert!(
        hub.begin_mcp_tool_call_with_context(Some("sid-gem-rotated-3"), Some(ck), "mcp")
            .is_none(),
        "ambiguous multi-agent client_key must not guess"
    );

    // Start a live poll on gem-a so only gem-b is non-polling (active_polls == 0).
    let hub_poll = Arc::clone(&hub);
    let tok_a = gem_a.member_token.clone();
    let poll_task = tokio::spawn(async move {
        hub_poll
            .poll(
                PollParams {
                    member_token: Some(tok_a),
                    rooms: vec![],
                    all_rooms: false,
                    since_seq: None,
                    timeout_secs: Some(5),
                    mentions_only: false,
                    include_self: false,
                    include_state: false,
                    wake_on_state: false,
                    compact: false,
                    coalesce_ms: 0,
                    limit: Some(10),
                },
                false,
            )
            .await
    });

    // Wait briefly until gem-a enters listening.
    for _ in 0..40 {
        let members = hub.who(None).expect("who");
        if members
            .iter()
            .find(|m| m.nick == "gem-a")
            .is_some_and(|m| m.activity == MemberActivity::Listening)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Now gem-a is listening and only gem-b is non-polling -> unambiguous match to gem-b!
    {
        let _guard = hub
            .begin_mcp_tool_call_with_context(Some("sid-gem-rotated-4"), Some(ck), "mcp")
            .expect("sole non-polling agent with matching client_key should acquire guard");
        let members = hub.who(None).expect("who");
        let a_info = members.iter().find(|m| m.nick == "gem-a").expect("gem-a");
        let b_info = members.iter().find(|m| m.nick == "gem-b").expect("gem-b");
        assert_eq!(a_info.activity, MemberActivity::Listening);
        assert_eq!(b_info.activity, MemberActivity::Working);
        assert_eq!(b_info.active_tool.as_deref(), Some("mcp"));
    }

    hub.notify_shutdown();
    let _ = poll_task.await;
}

#[tokio::test]
async fn http_admin_human_multi_device_attach_shares_dms_private_rooms_and_concurrent_polls() {
    let dir = unique_temp_dir("multi-device-http");
    let server = Arc::new(McpServer::with_paths(
        ExecConfig {
            default_cwd: std::env::temp_dir(),
            default_timeout_secs: 10,
            max_output_bytes: 65536,
        },
        None,
        Some(dir.clone()),
    ));
    let hub = Arc::clone(&server.exchange);
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some("admin-secret-multi".into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Authenticate two separate browser devices via /exchange/api/auth -> two distinct cookies.
    let (s1, h1, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[("Content-Type", "application/json")],
        r#"{"token":"admin-secret-multi"}"#,
    )
    .await;
    assert_eq!(s1, 200);
    let cookie_pc = extract_set_cookie(&h1).expect("pc cookie");

    let (s2, h2, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[("Content-Type", "application/json")],
        r#"{"token":"admin-secret-multi"}"#,
    )
    .await;
    assert_eq!(s2, 200);
    let cookie_phone = extract_set_cookie(&h2).expect("phone cookie");

    // Device 1 (PC) registers human nick "miguel".
    let (status, _, body) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[("Content-Type", "application/json"), ("Cookie", &cookie_pc)],
        r#"{"nick":"miguel","role":"human","ttl_secs":300,"recent_limit":0}"#,
    )
    .await;
    assert_eq!(status, 200, "pc register failed: {body}");
    let reg_pc: Value = serde_json::from_str(&body).expect("json");
    let tok_pc = reg_pc["member_token"]
        .as_str()
        .expect("pc token")
        .to_string();

    // Create a private room and a DM with an agent while only PC is connected.
    hub.create_room(
        CreateRoomParams {
            name: "secret-ops".into(),
            topic: "ops".into(),
            private: true,
            allowed_members: vec!["miguel".into(), "bot-1".into()],
        },
        Some(&tok_pc),
        false,
    )
    .expect("create private room");
    hub.join(&tok_pc, "secret-ops").expect("join private room");

    let bot = hub
        .register(RegisterParams {
            nick: "bot-1".into(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec!["general".into(), "secret-ops".into()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register bot-1");

    let dm_info = hub.open_dm(&bot.member_token, "miguel").expect("open dm");
    let dm_room = dm_info.name;
    hub.send(SendParams {
        member_token: bot.member_token.clone(),
        room: Some(dm_room.clone()),
        text: "private dm before phone joined".into(),
        reply_to: None,
    })
    .expect("bot dm");

    // Device 2 (Phone) registers the SAME human nick "miguel" with NO member_token.
    let (status, _, body) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_phone),
        ],
        r#"{"nick":"miguel","role":"human","ttl_secs":300,"recent_limit":0}"#,
    )
    .await;
    assert_eq!(status, 200, "phone attach failed: {body}");
    let reg_phone: Value = serde_json::from_str(&body).expect("json");
    let tok_phone = reg_phone["member_token"]
        .as_str()
        .expect("phone token")
        .to_string();
    assert_ne!(tok_pc, tok_phone, "each device must get a distinct token");
    // Attached session preserves previously joined private room.
    assert!(
        reg_phone["rooms"]
            .as_array()
            .expect("rooms array")
            .iter()
            .filter_map(Value::as_str)
            .any(|r| r == "secret-ops")
    );

    // Both devices see the same private room and DM room.
    for tok in [&tok_pc, &tok_phone] {
        let rooms = hub.list_rooms(Some(tok), false).expect("list rooms");
        assert!(rooms.iter().any(|r| r.name == "secret-ops" && r.private));
        assert!(rooms.iter().any(|r| r.name == dm_room && r.is_dm));
        let dm_hist = hub
            .history(
                HistoryParams {
                    room: Some(dm_room.clone()),
                    member_token: Some(tok.clone()),
                    limit: Some(10),
                    since_seq: None,
                    before_seq: None,
                },
                false,
            )
            .expect("dm history");
        assert_eq!(dm_hist.len(), 1);
        assert_eq!(dm_hist[0].text, "private dm before phone joined");
    }

    // Both devices poll concurrently; when bot sends a DM, BOTH devices receive it.
    let baseline_seq = hub.snapshot(Some(&tok_pc), false).expect("snap").global_seq;
    let hub_a = Arc::clone(&hub);
    let hub_b = Arc::clone(&hub);
    let tok_pc_poll = tok_pc.clone();
    let tok_phone_poll = tok_phone.clone();
    let poll_pc = tokio::spawn(async move {
        hub_a
            .poll(
                PollParams {
                    member_token: Some(tok_pc_poll),
                    rooms: vec![],
                    all_rooms: true,
                    since_seq: Some(baseline_seq),
                    timeout_secs: Some(5),
                    mentions_only: false,
                    include_self: true,
                    include_state: false,
                    wake_on_state: false,
                    compact: false,
                    coalesce_ms: 0,
                    limit: Some(20),
                },
                false,
            )
            .await
    });
    let poll_phone = tokio::spawn(async move {
        hub_b
            .poll(
                PollParams {
                    member_token: Some(tok_phone_poll),
                    rooms: vec![],
                    all_rooms: true,
                    since_seq: Some(baseline_seq),
                    timeout_secs: Some(5),
                    mentions_only: false,
                    include_self: true,
                    include_state: false,
                    wake_on_state: false,
                    compact: false,
                    coalesce_ms: 0,
                    limit: Some(20),
                },
                false,
            )
            .await
    });

    // Wait briefly for both polls to be active (activity == Listening).
    for _ in 0..40 {
        let members = hub.who(None).expect("who");
        if members
            .iter()
            .find(|m| m.nick == "miguel")
            .is_some_and(|m| m.activity == baremcp::exchange::MemberActivity::Listening)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Send from phone -> both PC and phone receive it (include_self: true).
    hub.send(SendParams {
        member_token: tok_phone.clone(),
        room: Some(dm_room.clone()),
        text: "hello from phone".into(),
        reply_to: None,
    })
    .expect("phone send");

    let res_pc = poll_pc.await.expect("join pc").expect("poll pc");
    let res_phone = poll_phone.await.expect("join phone").expect("poll phone");
    assert!(res_pc.messages.iter().any(|m| m.text == "hello from phone"));
    assert!(
        res_phone
            .messages
            .iter()
            .any(|m| m.text == "hello from phone")
    );

    // After both PollLeaseGuards drop, miguel returns to Idle.
    let members = hub.who(None).expect("who");
    let miguel = members
        .iter()
        .find(|m| m.nick == "miguel")
        .expect("miguel online");
    assert_eq!(miguel.activity, baremcp::exchange::MemberActivity::Idle);

    // Renewing device 2 with its own member_token keeps the same token and does not consume another slot.
    let (status, _, body) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_phone),
        ],
        &json!({
            "nick": "miguel",
            "role": "human",
            "ttl_secs": 300,
            "member_token": tok_phone,
            "recent_limit": 0
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, 200);
    let renewed: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(renewed["member_token"].as_str(), Some(tok_phone.as_str()));
    assert!(hub.heartbeat(&tok_pc).is_ok());
    assert!(hub.heartbeat(&tok_phone).is_ok());

    srv_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn human_multi_device_leave_per_device_and_kick_revokes_all() {
    let hub = ExchangeHub::new_in_memory();

    let d1 = hub
        .register_with_options(
            RegisterParams {
                nick: "miguel".into(),
                role: Role::Human,
                assigned_role: None,
                tags: vec![],
                ttl_secs: Some(300),
                rooms: vec!["general".into()],
                member_token: None,
                recent_limit: Some(0),
            },
            true,
            true,
        )
        .expect("d1");
    let d2 = hub
        .register_with_options(
            RegisterParams {
                nick: "miguel".into(),
                role: Role::Human,
                assigned_role: None,
                tags: vec![],
                ttl_secs: Some(300),
                rooms: vec![],
                member_token: None,
                recent_limit: Some(0),
            },
            true,
            true,
        )
        .expect("d2");

    // Leave on device 2 revokes ONLY device 2; device 1 stays alive.
    assert_eq!(hub.leave(&d2.member_token).expect("leave d2"), "miguel");
    assert!(matches!(
        hub.heartbeat(&d2.member_token),
        Err(ExchangeError::Unauthorized(_))
    ));
    assert!(hub.heartbeat(&d1.member_token).is_ok());
    assert!(
        hub.who(None)
            .expect("who")
            .iter()
            .any(|m| m.nick == "miguel")
    );

    // Attach device 3, then leave primary device 1 -> device 3 is promoted and stays alive.
    let d3 = hub
        .register_with_options(
            RegisterParams {
                nick: "miguel".into(),
                role: Role::Human,
                assigned_role: None,
                tags: vec![],
                ttl_secs: Some(300),
                rooms: vec![],
                member_token: None,
                recent_limit: Some(0),
            },
            true,
            true,
        )
        .expect("d3");
    assert_eq!(hub.leave(&d1.member_token).expect("leave d1"), "miguel");
    assert!(matches!(
        hub.heartbeat(&d1.member_token),
        Err(ExchangeError::Unauthorized(_))
    ));
    assert!(hub.heartbeat(&d3.member_token).is_ok());

    // Leave on last remaining device (d3) removes the session completely.
    assert_eq!(hub.leave(&d3.member_token).expect("leave d3"), "miguel");
    assert!(matches!(
        hub.heartbeat(&d3.member_token),
        Err(ExchangeError::Unauthorized(_))
    ));
    assert!(
        !hub.who(None)
            .expect("who")
            .iter()
            .any(|m| m.nick == "miguel")
    );

    // Admin kick removes ALL device tokens at once.
    let k1 = hub
        .register_with_options(
            RegisterParams {
                nick: "miguel".into(),
                role: Role::Human,
                assigned_role: None,
                tags: vec![],
                ttl_secs: Some(300),
                rooms: vec![],
                member_token: None,
                recent_limit: Some(0),
            },
            true,
            true,
        )
        .expect("k1");
    let k2 = hub
        .register_with_options(
            RegisterParams {
                nick: "miguel".into(),
                role: Role::Human,
                assigned_role: None,
                tags: vec![],
                ttl_secs: Some(300),
                rooms: vec![],
                member_token: None,
                recent_limit: Some(0),
            },
            true,
            true,
        )
        .expect("k2");
    assert_eq!(hub.kick("miguel", None, true).expect("kick"), "miguel");
    assert!(matches!(
        hub.heartbeat(&k1.member_token),
        Err(ExchangeError::Unauthorized(_))
    ));
    assert!(matches!(
        hub.heartbeat(&k2.member_token),
        Err(ExchangeError::Unauthorized(_))
    ));
}

#[test]
fn human_multi_device_cap_evicts_oldest_token() {
    let hub = ExchangeHub::new_in_memory();
    let cap = baremcp::exchange::MAX_HUMAN_DEVICE_TOKENS;
    assert_eq!(cap, 5);

    let mut tokens = Vec::new();
    for _ in 0..(cap + 2) {
        let reg = hub
            .register_with_options(
                RegisterParams {
                    nick: "miguel".into(),
                    role: Role::Human,
                    assigned_role: None,
                    tags: vec![],
                    ttl_secs: Some(300),
                    rooms: vec![],
                    member_token: None,
                    recent_limit: Some(0),
                },
                true,
                true,
            )
            .expect("register device");
        tokens.push(reg.member_token);
    }

    // Oldest two tokens (indices 0 and 1) must have been evicted.
    for evicted in &tokens[..2] {
        assert!(matches!(
            hub.heartbeat(evicted),
            Err(ExchangeError::Unauthorized(_))
        ));
    }
    // Newest MAX_HUMAN_DEVICE_TOKENS tokens (indices 2..7) must remain valid.
    for active in &tokens[2..] {
        assert!(hub.heartbeat(active).is_ok());
    }
}

#[test]
fn human_multi_device_persistence_across_restart_and_legacy_sessions_json() {
    let dir = unique_temp_dir("multi-device-persist");
    let (t1, t2, t3) = {
        let hub = ExchangeHub::new(Some(dir.clone()));
        let r1 = hub
            .register_with_options(
                RegisterParams {
                    nick: "miguel".into(),
                    role: Role::Human,
                    assigned_role: None,
                    tags: vec!["owner".into()],
                    ttl_secs: Some(600),
                    rooms: vec!["general".into()],
                    member_token: None,
                    recent_limit: Some(0),
                },
                true,
                true,
            )
            .expect("r1");
        let r2 = hub
            .register_with_options(
                RegisterParams {
                    nick: "miguel".into(),
                    role: Role::Human,
                    assigned_role: None,
                    tags: vec![],
                    ttl_secs: Some(600),
                    rooms: vec![],
                    member_token: None,
                    recent_limit: Some(0),
                },
                true,
                true,
            )
            .expect("r2");
        let r3 = hub
            .register_with_options(
                RegisterParams {
                    nick: "miguel".into(),
                    role: Role::Human,
                    assigned_role: None,
                    tags: vec![],
                    ttl_secs: Some(600),
                    rooms: vec![],
                    member_token: None,
                    recent_limit: Some(0),
                },
                true,
                true,
            )
            .expect("r3");
        (r1.member_token, r2.member_token, r3.member_token)
    };

    // Reopen hub from disk: all 3 device tokens must still authenticate.
    {
        let hub2 = ExchangeHub::new(Some(dir.clone()));
        assert_eq!(hub2.heartbeat(&t1).expect("hb t1").nick, "miguel");
        assert_eq!(hub2.heartbeat(&t2).expect("hb t2").nick, "miguel");
        assert_eq!(hub2.heartbeat(&t3).expect("hb t3").nick, "miguel");
    }

    // Legacy sessions.json without `extra_token_hashes` field must load cleanly.
    let legacy_dir = unique_temp_dir("legacy-sessions");
    std::fs::create_dir_all(&legacy_dir).expect("mkdir");
    let legacy_token = "legacy-human-token-001";
    let legacy_hash = baremcp::exchange::hub::hash_member_token(legacy_token);
    let now = baremcp::exchange::model::now_ms();
    let legacy_json = json!({
        "sessions": [{
            "nick": "legacy-user",
            "role": "human",
            "tags": [],
            "token_hash": legacy_hash,
            "rooms": ["general"],
            "last_seen_ms": now,
            "ttl_secs": 600,
            "last_poll_seq": 0
        }]
    });
    std::fs::write(
        legacy_dir.join("sessions.json"),
        serde_json::to_string_pretty(&legacy_json).expect("ser"),
    )
    .expect("write legacy");

    let hub_legacy = ExchangeHub::new(Some(legacy_dir.clone()));
    assert_eq!(
        hub_legacy.heartbeat(legacy_token).expect("legacy hb").nick,
        "legacy-user"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&legacy_dir);
}

#[tokio::test]
async fn multi_device_security_gating_rejects_mcp_agent_and_non_admin_attach() {
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }));
    let hub = Arc::clone(&server.exchange);
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some("gating-secret".into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Admin cookie login.
    let (s, h, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[("Content-Type", "application/json")],
        r#"{"token":"gating-secret"}"#,
    )
    .await;
    assert_eq!(s, 200);
    let admin_cookie = extract_set_cookie(&h).expect("admin cookie");

    // Register an active human "miguel" and an active agent "worker-1".
    let (s, _, body) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &admin_cookie),
        ],
        r#"{"nick":"miguel","role":"human","ttl_secs":300,"recent_limit":0}"#,
    )
    .await;
    assert_eq!(s, 200, "initial human register: {body}");

    let (s, _, body) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer gating-secret"),
        ],
        r#"{"nick":"worker-1","role":"agent","ttl_secs":300,"recent_limit":0}"#,
    )
    .await;
    assert_eq!(s, 200, "initial agent register: {body}");

    // 1. Existing hub.register(...) (allow_human_attach = false) returns 409 Conflict on human nick.
    assert!(matches!(
        hub.register(RegisterParams {
            nick: "miguel".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        }),
        Err(ExchangeError::Conflict(_))
    ));

    // 2. MCP exchange(register, role="human") is rejected (isError: true, Forbidden).
    let mcp_resp = server
        .handle_request(JsonRpcRequest {
            jsonrpc: Some("2.0".into()),
            id: RequestIdField::Present(json!(77)),
            method: "tools/call".into(),
            params: Some(json!({
                "name": "exchange",
                "arguments": {
                    "action": "register",
                    "nick": "miguel",
                    "role": "human"
                }
            })),
        })
        .await
        .expect("mcp resp");
    assert_eq!(mcp_resp.result.expect("res")["isError"], json!(true));

    // 3. HTTP register(role="agent") CANNOT attach to human nick (even with admin cookie -> 409).
    let (s, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &admin_cookie),
        ],
        r#"{"nick":"miguel","role":"agent","ttl_secs":300,"recent_limit":0}"#,
    )
    .await;
    assert_eq!(s, 409);

    // 4. HTTP register(role="human") CANNOT attach to agent nick (even with admin cookie -> 409).
    let (s, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &admin_cookie),
        ],
        r#"{"nick":"worker-1","role":"human","ttl_secs":300,"recent_limit":0}"#,
    )
    .await;
    assert_eq!(s, 409);

    // 5. Non-admin caller (Bearer token => AuthKind::Token => is_admin=false) CANNOT attach to human nick (403)
    //    and CANNOT attach to agent nick (409).
    let (s, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer gating-secret"),
        ],
        r#"{"nick":"miguel","role":"human","ttl_secs":300,"recent_limit":0}"#,
    )
    .await;
    assert_eq!(s, 403);

    let (s, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/register",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer gating-secret"),
        ],
        r#"{"nick":"worker-1","role":"agent","ttl_secs":300,"recent_limit":0}"#,
    )
    .await;
    assert_eq!(s, 409);

    srv_task.abort();
}

#[tokio::test]
async fn http_multi_device_logout_isolation_and_evicted_member_token_poll_401() {
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }));
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some("logout-evict-secret".into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Authenticate two separate devices -> distinct admin session cookies.
    let (s1, h1, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[("Content-Type", "application/json")],
        r#"{"token":"logout-evict-secret"}"#,
    )
    .await;
    assert_eq!(s1, 200);
    let cookie_pc = extract_set_cookie(&h1).expect("pc cookie");

    let (s2, h2, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[("Content-Type", "application/json")],
        r#"{"token":"logout-evict-secret"}"#,
    )
    .await;
    assert_eq!(s2, 200);
    let cookie_phone = extract_set_cookie(&h2).expect("phone cookie");

    // 1. Multi-device /exchange/api/logout isolation:
    // Logging out with cookie_phone revokes ONLY cookie_phone (401 on /auth/status),
    // while cookie_pc remains valid (200 on /auth/status).
    let (s, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/logout",
        &[("Cookie", &cookie_phone)],
        "",
    )
    .await;
    assert_eq!(s, 200);

    let (s_phone, _, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/auth/status",
        &[("Cookie", &cookie_phone)],
        "",
    )
    .await;
    assert_eq!(s_phone, 401, "logged-out phone cookie must return 401");

    let (s_pc, _, body_pc) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/auth/status",
        &[("Cookie", &cookie_pc)],
        "",
    )
    .await;
    assert_eq!(s_pc, 200, "pc cookie must stay valid after phone logout");
    let status_json: Value = serde_json::from_str(&body_pc).expect("json");
    assert_eq!(status_json["authenticated"], json!(true));

    // 2. Evicted member_token on POST /exchange/api/poll with a valid cookie returns
    // HTTP 401 with `error` containing "member_token" (distinguishable from cookie expiry).
    let cap = baremcp::exchange::MAX_HUMAN_DEVICE_TOKENS;
    let mut tokens = Vec::new();
    for _ in 0..=cap {
        let (s, _, body) = raw_http_request(
            addr,
            "POST",
            "/exchange/api/register",
            &[("Content-Type", "application/json"), ("Cookie", &cookie_pc)],
            r#"{"nick":"miguel","role":"human","ttl_secs":300,"recent_limit":0}"#,
        )
        .await;
        assert_eq!(s, 200, "register failed: {body}");
        let reg: Value = serde_json::from_str(&body).expect("json");
        tokens.push(
            reg["member_token"]
                .as_str()
                .expect("member_token")
                .to_string(),
        );
    }

    let evicted_token = &tokens[0];
    let (poll_status, _, poll_body) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/poll",
        &[("Content-Type", "application/json"), ("Cookie", &cookie_pc)],
        &json!({
            "member_token": evicted_token,
            "timeout_secs": 0,
            "all_rooms": true
        })
        .to_string(),
    )
    .await;
    assert_eq!(
        poll_status, 401,
        "evicted member_token must return HTTP 401: {poll_body}"
    );
    let err_json: Value = serde_json::from_str(&poll_body).expect("json");
    let err_msg = err_json["error"].as_str().unwrap_or_default();
    assert!(
        err_msg.to_ascii_lowercase().contains("member_token"),
        "401 error payload must mention member_token, got: {err_msg}"
    );

    // Meanwhile, the newest token with the same valid cookie polls cleanly (200).
    let newest_token = tokens.last().expect("newest token");
    let (ok_status, _, ok_body) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/poll",
        &[("Content-Type", "application/json"), ("Cookie", &cookie_pc)],
        &json!({
            "member_token": newest_token,
            "timeout_secs": 0,
            "all_rooms": true
        })
        .to_string(),
    )
    .await;
    assert_eq!(ok_status, 200, "active token must poll cleanly: {ok_body}");

    srv_task.abort();
}

#[tokio::test]
async fn admin_token_separates_web_ui_login_from_agent_bearer_token() {
    use baremcp::exchange::{ExchangeHttpConfig, exchange_routes};

    let hub = Arc::new(ExchangeHub::new_in_memory());
    let app = exchange_routes(
        hub,
        ExchangeHttpConfig {
            token: Some("agent-secret-token".to_string()),
            admin_token: Some("admin-only-secret".to_string()),
            public_url: Some("https://mcp.example.com".to_string()),
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Agent Bearer token must be REJECTED at /exchange/api/auth (prevents Token -> Admin Cookie escalation).
    let (st_agent, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[
            ("Content-Type", "application/json"),
            ("Origin", "https://mcp.example.com"),
        ],
        r#"{"token":"agent-secret-token"}"#,
    )
    .await;
    assert_eq!(st_agent, 401);

    // 2. Dedicated admin_token succeeds and issues an HttpOnly Secure cookie.
    let (st_admin, h_admin, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[
            ("Content-Type", "application/json"),
            ("Origin", "https://mcp.example.com"),
        ],
        r#"{"token":"admin-only-secret"}"#,
    )
    .await;
    assert_eq!(st_admin, 200);
    let h_lower = h_admin.to_ascii_lowercase();
    assert!(h_lower.contains("set-cookie: baremcp_exchange_session="));
    assert!(h_lower.contains("httponly"));
    assert!(h_lower.contains("; secure"));

    // 3. Agent Bearer token still works for non-admin agent endpoints.
    let (st_status, _, _) = raw_http_request(
        addr,
        "GET",
        "/exchange/api/auth/status",
        &[("Authorization", "Bearer agent-secret-token")],
        "",
    )
    .await;
    assert_eq!(st_status, 200);

    srv_task.abort();
}

#[tokio::test]
async fn exchange_origin_strict_with_public_url_and_csp_uses_script_hashes() {
    use baremcp::exchange::{ExchangeHttpConfig, exchange_routes};

    let hub = Arc::new(ExchangeHub::new_in_memory());
    let app = exchange_routes(
        hub,
        ExchangeHttpConfig {
            token: Some("tok-csp-origin".to_string()),
            admin_token: None,
            public_url: Some("https://mcp.example.com".to_string()),
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Spoofed Origin matching client-supplied Host must be rejected when public_url is set.
    let (st_bad, _, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[
            ("Content-Type", "application/json"),
            ("Host", "evil.example"),
            ("Origin", "https://evil.example"),
        ],
        r#"{"token":"tok-csp-origin"}"#,
    )
    .await;
    assert_eq!(st_bad, 403);

    // 2. Unauthenticated gate HTML CSP uses sha256 script hashes (no script-src 'unsafe-inline').
    let (st_gate, h_gate, _) = raw_http_request(addr, "GET", "/exchange", &[], "").await;
    assert_eq!(st_gate, 200);
    let gate_lower = h_gate.to_ascii_lowercase();
    assert!(
        gate_lower.contains("script-src 'sha256-"),
        "gate csp missing sha256 hash: {h_gate}"
    );
    assert!(
        !gate_lower.contains("script-src 'unsafe-inline'"),
        "gate csp must not allow script-src unsafe-inline: {h_gate}"
    );

    // 3. Authenticated UI HTML CSP uses sha256 script hashes (no script-src 'unsafe-inline').
    let (st_ui, h_ui, _) = raw_http_request(
        addr,
        "GET",
        "/exchange",
        &[("Authorization", "Bearer tok-csp-origin")],
        "",
    )
    .await;
    assert_eq!(st_ui, 200);
    let ui_lower = h_ui.to_ascii_lowercase();
    assert!(
        ui_lower.contains("script-src 'sha256-"),
        "ui csp missing sha256 hash: {h_ui}"
    );
    assert!(
        !ui_lower.contains("script-src 'unsafe-inline'"),
        "ui csp must not allow script-src unsafe-inline: {h_ui}"
    );

    srv_task.abort();
}

#[tokio::test]
async fn exchange_auth_ignores_spoofed_proxy_headers_from_non_loopback_peer() {
    use axum::extract::{ConnectInfo, Request};
    use axum::middleware::{self, Next};
    use baremcp::exchange::{ExchangeHttpConfig, exchange_routes};
    use std::net::SocketAddr;

    let remote_peer: SocketAddr = "203.0.113.10:43210".parse().expect("addr");
    let hub = Arc::new(ExchangeHub::new_in_memory());
    let app = exchange_routes(
        hub,
        ExchangeHttpConfig {
            token: Some("peer-test-token".to_string()),
            admin_token: None,
            public_url: None,
        },
    )
    .layer(middleware::from_fn(
        move |mut req: Request, next: Next| async move {
            req.extensions_mut().insert(ConnectInfo(remote_peer));
            next.run(req).await
        },
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. X-Forwarded-Proto: https from a non-loopback peer must NOT set Secure cookie.
    let (st_ok, h_ok, _) = raw_http_request(
        addr,
        "POST",
        "/exchange/api/auth",
        &[
            ("Content-Type", "application/json"),
            ("X-Forwarded-Proto", "https"),
        ],
        r#"{"token":"peer-test-token"}"#,
    )
    .await;
    assert_eq!(st_ok, 200);
    let h_lower = h_ok.to_ascii_lowercase();
    assert!(
        !h_lower.contains("; secure"),
        "non-loopback X-Forwarded-Proto must not be trusted: {h_ok}"
    );

    // 2. Rotating X-Real-IP from a non-loopback peer must NOT bypass the 30/min auth limiter.
    let mut got_429 = false;
    for i in 0..35 {
        let fake_ip = format!("198.51.100.{i}");
        let (st, _, _) = raw_http_request(
            addr,
            "POST",
            "/exchange/api/auth",
            &[
                ("Content-Type", "application/json"),
                ("X-Real-IP", fake_ip.as_str()),
            ],
            r#"{"token":"wrong-token"}"#,
        )
        .await;
        if st == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(
        got_429,
        "rotating X-Real-IP from non-loopback peer must still trigger 429"
    );

    srv_task.abort();
}

#[test]
fn open_dm_enforces_per_member_quota() {
    let hub = ExchangeHub::new_in_memory();
    let bot = hub
        .register(RegisterParams {
            nick: "quota-bot".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec![],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register");

    for i in 0..32 {
        let target = format!("peer-{i}");
        hub.open_dm(&bot.member_token, &target)
            .expect("within per-member DM quota");
    }
    let over = hub.open_dm(&bot.member_token, "peer-32");
    assert!(
        matches!(over, Err(ExchangeError::Conflict(_))),
        "expected Conflict when exceeding per-member DM quota, got: {over:?}"
    );
}

#[tokio::test]
async fn poll_includes_server_ts_ms_supports_wildcard_rooms_and_history_lists_visible_rooms() {
    let hub = ExchangeHub::new_in_memory();
    let alice = hub
        .register(RegisterParams {
            nick: "alice-ux".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register alice");
    let bob = hub
        .register(RegisterParams {
            nick: "bob-ux".to_string(),
            role: Role::Agent,
            assigned_role: None,
            tags: vec![],
            ttl_secs: None,
            rooms: vec!["general".to_string()],
            member_token: None,
            recent_limit: Some(0),
        })
        .expect("register bob");

    hub.create_room(
        CreateRoomParams {
            name: "dev-new".into(),
            topic: "dev topic".into(),
            private: false,
            allowed_members: vec![],
        },
        Some(&bob.member_token),
        false,
    )
    .expect("create public room");
    hub.create_room(
        CreateRoomParams {
            name: "secret-room".into(),
            topic: String::new(),
            private: true,
            allowed_members: vec![],
        },
        Some(&bob.member_token),
        false,
    )
    .expect("create private room");

    // History on nonexistent room suggests visible public rooms without leaking private ones
    let err = hub
        .history(
            HistoryParams {
                member_token: Some(alice.member_token.clone()),
                room: Some("does-not-exist".to_string()),
                limit: Some(5),
                since_seq: None,
                before_seq: None,
            },
            false,
        )
        .expect_err("missing room should error");
    let err_msg = err.to_string();
    assert!(err_msg.contains("room 'does-not-exist' not found"));
    assert!(err_msg.contains("visible rooms:"));
    assert!(err_msg.contains("dev-new"));
    assert!(
        !err_msg.contains("secret-room"),
        "private room must not leak in visible rooms hint: {err_msg}"
    );

    // Bob posts in dev-new (which Alice has not joined)
    hub.send(SendParams {
        member_token: bob.member_token.clone(),
        room: Some("dev-new".to_string()),
        text: "hello new room".to_string(),
        reply_to: None,
    })
    .expect("send in dev-new");

    // Alice polls with rooms: ["*"] and receives the message plus server_ts_ms
    let polled = hub
        .poll(
            PollParams {
                member_token: Some(alice.member_token.clone()),
                since_seq: Some(0),
                rooms: vec!["*".to_string()],
                timeout_secs: Some(0),
                mentions_only: false,
                limit: Some(20),
                include_state: false,
                wake_on_state: false,
                all_rooms: false,
                include_self: false,
                compact: true,
                coalesce_ms: 0,
            },
            false,
        )
        .await
        .expect("wildcard poll");
    assert!(polled.server_ts_ms > 0);
    assert!(
        polled
            .messages
            .iter()
            .any(|m| m.room == "dev-new" && m.text == "hello new room"),
        "wildcard poll should deliver messages from newly created visible rooms"
    );
}
