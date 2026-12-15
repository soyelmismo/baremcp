use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_baremcp")
}

#[test]
fn cli_rejects_non_loopback_bind_without_token() {
    let out = Command::new(bin())
        .args(["--bind", "0.0.0.0:8010"])
        .env_remove("BAREMCP_TOKEN")
        .env_remove("BAREMCP_PUBLIC_URL")
        .output()
        .expect("spawn baremcp");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("token") || stderr.contains("BAREMCP_TOKEN"));
}

#[test]
fn cli_rejects_public_url_without_token() {
    let out = Command::new(bin())
        .args(["--public-url", "https://mcp.example.test"])
        .env_remove("BAREMCP_TOKEN")
        .output()
        .expect("spawn baremcp");
    assert!(!out.status.success());
}

#[test]
fn cli_rejects_empty_token_and_zero_limits() {
    let empty_tok = Command::new(bin())
        .args(["--token", "   "])
        .output()
        .expect("spawn baremcp");
    assert!(!empty_tok.status.success());

    let zero_timeout = Command::new(bin())
        .args(["--timeout-secs", "0"])
        .output()
        .expect("spawn baremcp");
    assert!(!zero_timeout.status.success());

    let zero_bytes = Command::new(bin())
        .args(["--max-output-bytes", "0"])
        .output()
        .expect("spawn baremcp");
    assert!(!zero_bytes.status.success());
}

#[test]
fn stdio_binary_end_to_end_initialize_list_and_exec() {
    let mut child = Command::new(bin())
        .args(["--stdio", "--cwd", "/tmp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn baremcp --stdio");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize"}}"#).expect("write init");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .expect("write notif");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"exec","arguments":{{"command":"printf 'e2e-ok' | tr a-z A-Z"}}}}}}"#
        )
        .expect("write exec");
    }

    let output = child.wait_with_output().expect("wait baremcp");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 JSON-RPC responses: {stdout}");

    let init: Value = serde_json::from_str(lines[0]).expect("init json");
    assert_eq!(init["result"]["serverInfo"]["name"], "baremcp");

    let exec_res: Value = serde_json::from_str(lines[1]).expect("exec json");
    assert_eq!(exec_res["result"]["isError"], false);
    let text = exec_res["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(text.contains("E2E-OK"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_cli_client_and_chat_subcommands_work_end_to_end() {
    use baremcp::executor::ExecConfig;
    use baremcp::mcp::McpServer;
    use baremcp::transport::{HttpConfig, build_router};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 32768,
    }));
    let app = build_router(
        server,
        HttpConfig {
            token: Some("cli-secret-tok".into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let xdg_dir = std::env::temp_dir().join(format!(
        "baremcp-cli-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let cfg_dir = xdg_dir.join("baremcp");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    std::fs::write(
        cfg_dir.join("client.env"),
        format!(
            "BAREMCP_URL='http://{addr}/mcp'
BAREMCP_TOKEN='cli-secret-tok'
"
        ),
    )
    .expect("write client.env");

    let run_cli = |args: &[&str], stdin_data: Option<&str>| -> std::process::Output {
        let mut cmd = Command::new(bin());
        cmd.args(args)
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .env_remove("BAREMCP_URL")
            .env_remove("BAREMCP_TOKEN")
            .env_remove("BAREMCP_CLIENT_ENV")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(input) = stdin_data {
            cmd.stdin(Stdio::piped());
            let mut child = cmd.spawn().expect("spawn cli");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(input.as_bytes())
                .expect("write stdin");
            child.wait_with_output().expect("wait cli")
        } else {
            cmd.output().expect("run cli")
        }
    };

    // 1. health
    let out = run_cli(&["health"], None);
    assert!(
        out.status.success(),
        "health failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("HTTP 200"));

    // 2. tools
    let out = run_cli(&["tools"], None);
    assert!(
        out.status.success(),
        "tools failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tools_out = String::from_utf8_lossy(&out.stdout);
    assert!(tools_out.contains("exchange"));
    assert!(tools_out.contains("exec"));

    // 3. hosts
    let out = run_cli(&["hosts"], None);
    assert!(
        out.status.success(),
        "hosts failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("local"));

    // 4. sh
    let out = run_cli(
        &[
            "sh",
            "printf 'cli-sh-ok'",
            "--cwd",
            "/tmp",
            "--timeout",
            "10",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "sh failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "cli-sh-ok");

    // 5. call
    let out = run_cli(&["call", "exec", "command=printf 'cli-call-ok'"], None);
    assert!(
        out.status.success(),
        "call failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("cli-call-ok"));

    // 6. chat join (persists 0600 exchange-session.json)
    let out = run_cli(
        &[
            "chat",
            "join",
            "cli-agent",
            "--role",
            "tester",
            "--recent",
            "0",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "chat join failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let join_out = String::from_utf8_lossy(&out.stdout);
    assert!(join_out.contains("@cli-agent"));
    assert!(join_out.contains("CRITICAL"));

    let sess_file = cfg_dir.join("exchange-session.json");
    assert!(sess_file.exists(), "exchange-session.json must exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sess_file)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "exchange-session.json must be 0600");
    }

    // 7. chat send (direct + stdin)
    let out = run_cli(
        &["chat", "send", "hello from cli", "--room", "general"],
        None,
    );
    assert!(
        out.status.success(),
        "chat send failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("hello from cli"));

    let out = run_cli(
        &["chat", "send", "-", "--room", "general"],
        Some("stdin message"),
    );
    assert!(
        out.status.success(),
        "chat send stdin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("stdin message"));

    // 8. chat rooms, who, history, search, role, poll --json
    let out = run_cli(&["chat", "rooms"], None);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("#general"));

    let out = run_cli(&["chat", "who"], None);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("@cli-agent"));

    let out = run_cli(&["chat", "history", "general", "--limit", "5"], None);
    assert!(out.status.success());
    let hist_out = String::from_utf8_lossy(&out.stdout);
    assert!(hist_out.contains("hello from cli"));
    assert!(hist_out.contains("stdin message"));

    let out = run_cli(
        &[
            "chat",
            "search",
            "stdin",
            "--room",
            "general",
            "--from",
            "cli-agent",
        ],
        None,
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("stdin message"));

    let out = run_cli(&["chat", "role", "senior tester"], None);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("senior tester"));

    let out = run_cli(&["chat", "poll", "--timeout", "0", "--json"], None);
    assert!(
        out.status.success(),
        "chat poll failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let poll_json: Value = serde_json::from_slice(&out.stdout).expect("poll json");
    assert!(
        poll_json["next_action"]
            .as_str()
            .is_some_and(|s| s.contains("poll(member_token"))
    );

    // 9. chat leave removes exchange-session.json
    let out = run_cli(&["chat", "leave"], None);
    assert!(
        out.status.success(),
        "chat leave failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !sess_file.exists(),
        "exchange-session.json must be removed after leave"
    );

    srv.abort();
    let _ = std::fs::remove_dir_all(&xdg_dir);
}

#[test]
fn poll_backoff_and_invalid_token_detection() {
    use baremcp::client::{is_invalid_member_token_error, next_backoff_secs};

    let mut b = 0;
    let mut seq = Vec::new();
    for _ in 0..7 {
        b = next_backoff_secs(b);
        seq.push(b);
    }
    assert_eq!(seq, vec![1, 2, 4, 8, 15, 15, 15]);

    assert!(is_invalid_member_token_error(
        "invalid or expired member_token; register again"
    ));
    assert!(is_invalid_member_token_error("Invalid member_token"));
    assert!(!is_invalid_member_token_error(
        "HTTP request failed: connection refused"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chat_auto_reregisters_once_on_expired_member_token() {
    use baremcp::executor::ExecConfig;
    use baremcp::mcp::McpServer;
    use baremcp::transport::{HttpConfig, build_router};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 32768,
    }));
    let app = build_router(
        server,
        HttpConfig {
            token: Some("rereg-tok".into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let xdg_dir = std::env::temp_dir().join(format!(
        "baremcp-rereg-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let cfg_dir = xdg_dir.join("baremcp");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    std::fs::write(
        cfg_dir.join("client.env"),
        format!(
            "BAREMCP_URL='http://{addr}/mcp'
BAREMCP_TOKEN='rereg-tok'
"
        ),
    )
    .expect("write client.env");

    // Simulate a stale exchange-session.json left over after a daemon restart
    // (nick is not registered on the fresh server, and member_token is invalid).
    let sess_file = cfg_dir.join("exchange-session.json");
    std::fs::write(
        &sess_file,
        serde_json::json!({
            "url": format!("http://{addr}/mcp"),
            "nick": "auto-bot",
            "member_token": "stale-expired-token",
            "rooms": ["general"],
            "assigned_role": "watcher"
        })
        .to_string(),
    )
    .expect("write stale session");

    let run_cli = |args: &[&str]| -> std::process::Output {
        Command::new(bin())
            .args(args)
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .env_remove("BAREMCP_URL")
            .env_remove("BAREMCP_TOKEN")
            .env_remove("BAREMCP_CLIENT_ENV")
            .output()
            .expect("run cli")
    };

    // 1. poll should transparently re-register once and persist a fresh 0600 token.
    let poll_out = run_cli(&["chat", "poll", "--timeout", "0", "--json"]);
    assert!(
        poll_out.status.success(),
        "poll after stale token failed: {}",
        String::from_utf8_lossy(&poll_out.stderr)
    );
    let poll_json: Value = serde_json::from_slice(&poll_out.stdout).expect("poll json");
    assert!(poll_json["next_action"].as_str().is_some());

    let updated_raw = std::fs::read_to_string(&sess_file).expect("read updated session");
    let updated: Value = serde_json::from_str(&updated_raw).expect("parse session");
    let new_token = updated["member_token"].as_str().expect("new token");
    assert_ne!(new_token, "stale-expired-token");
    assert_eq!(updated["nick"], "auto-bot");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sess_file)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. Subsequent send with the persisted refreshed token succeeds.
    let send_out = run_cli(&[
        "chat",
        "send",
        "recovered-after-restart",
        "--room",
        "general",
    ]);
    assert!(
        send_out.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    assert!(String::from_utf8_lossy(&send_out.stdout).contains("recovered-after-restart"));

    srv.abort();
    let _ = std::fs::remove_dir_all(&xdg_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_profile_session_ttl_and_300s_poll_ceiling_work_end_to_end() {
    use baremcp::executor::ExecConfig;
    use baremcp::mcp::McpServer;
    use baremcp::transport::{HttpConfig, build_router};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 32768,
    }));
    let app = build_router(
        server,
        HttpConfig {
            token: None,
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    let url = format!("http://{addr}/mcp");
    let xdg_dir = std::env::temp_dir().join(format!(
        "baremcp_cli_profiles_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&xdg_dir).expect("mkdir xdg");
    let custom_session = xdg_dir.join("custom-beta.json");
    let bin = env!("CARGO_BIN_EXE_baremcp");

    let run_cli = |args: &[&str]| {
        Command::new(bin)
            .env_remove("BAREMCP_URL")
            .env_remove("BAREMCP_TOKEN")
            .env_remove("BAREMCP_CLIENT_ENV")
            .env_remove("BAREMCP_SESSION")
            .env_remove("BAREMCP_PROFILE")
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .arg("--url")
            .arg(&url)
            .args(args)
            .output()
            .expect("spawn baremcp")
    };

    // 1. --profile alpha without positional nick defaults nick to alpha, honors --ttl 60,
    // and stores session at <xdg>/baremcp/sessions/alpha.json (0600).
    let join_alpha = run_cli(&[
        "--profile",
        "alpha",
        "chat",
        "join",
        "--ttl",
        "60",
        "--json",
    ]);
    assert!(
        join_alpha.status.success(),
        "join alpha failed: {}",
        String::from_utf8_lossy(&join_alpha.stderr)
    );
    let alpha_json: Value = serde_json::from_slice(&join_alpha.stdout).expect("alpha json");
    assert_eq!(alpha_json["nick"], "alpha");
    assert_eq!(alpha_json["ttl_secs"], 60);

    let alpha_sess = xdg_dir.join("baremcp").join("sessions").join("alpha.json");
    assert!(alpha_sess.exists(), "profile session file should exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&alpha_sess)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. --session <custom> isolates a second agent (beta) on the same host.
    let custom_str = custom_session.to_string_lossy().to_string();
    let join_beta = run_cli(&[
        "--session",
        &custom_str,
        "chat",
        "join",
        "beta",
        "--ttl",
        "45",
        "--json",
    ]);
    assert!(
        join_beta.status.success(),
        "join beta failed: {}",
        String::from_utf8_lossy(&join_beta.stderr)
    );
    let beta_json: Value = serde_json::from_slice(&join_beta.stdout).expect("beta json");
    assert_eq!(beta_json["nick"], "beta");
    assert_eq!(beta_json["ttl_secs"], 45);
    assert!(custom_session.exists());

    // 3. Alpha sends a message; beta receives it via its isolated --session file.
    let send_alpha = run_cli(&["--profile", "alpha", "chat", "send", "hi from alpha"]);
    assert!(
        send_alpha.status.success(),
        "send alpha failed: {}",
        String::from_utf8_lossy(&send_alpha.stderr)
    );

    let poll_beta = run_cli(&["--session", &custom_str, "chat", "poll", "--timeout", "0"]);
    assert!(
        poll_beta.status.success(),
        "poll beta failed: {}",
        String::from_utf8_lossy(&poll_beta.stderr)
    );
    let beta_out = String::from_utf8_lossy(&poll_beta.stdout);
    assert!(
        beta_out.contains("hi from alpha"),
        "expected alpha message in beta poll, got: {beta_out}"
    );

    // 4. Timeout ceiling check: 301 must be rejected by clap.
    let bad_timeout = run_cli(&["--profile", "alpha", "chat", "poll", "--timeout", "301"]);
    assert!(!bad_timeout.status.success());

    srv.abort();
    let _ = std::fs::remove_dir_all(&xdg_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_baremcp_home_doctor_and_quiet_empty_work_end_to_end() {
    use baremcp::executor::ExecConfig;
    use baremcp::mcp::McpServer;
    use baremcp::transport::{HttpConfig, build_router};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let secret_bearer = "super-secret-bearer-token-999";
    let secret_proxy_pw = "proxy-secret-777";

    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 32768,
    }));
    let app = build_router(
        server,
        HttpConfig {
            token: Some(secret_bearer.to_string()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let bm_home = std::env::temp_dir().join(format!(
        "baremcp_home_doctor_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&bm_home).expect("mkdir bm_home");
    std::fs::write(
        bm_home.join("client.env"),
        format!("BAREMCP_URL='http://{addr}/mcp'\nBAREMCP_TOKEN='{secret_bearer}'\n"),
    )
    .expect("write client.env");

    let bin = env!("CARGO_BIN_EXE_baremcp");
    let run_in_home = |args: &[&str]| {
        Command::new(bin)
            .env_remove("BAREMCP_URL")
            .env_remove("BAREMCP_TOKEN")
            .env_remove("BAREMCP_CLIENT_ENV")
            .env_remove("BAREMCP_SESSION")
            .env_remove("BAREMCP_PROFILE")
            .env("BAREMCP_HOME", &bm_home)
            .env(
                "HTTPS_PROXY",
                format!("http://alice:{secret_proxy_pw}@proxy.invalid:8080"),
            )
            .env("NO_PROXY", "127.0.0.1,localhost")
            .args(args)
            .output()
            .expect("spawn baremcp")
    };

    // 1. Join stores session at $BAREMCP_HOME/session.json (0600)
    let join_out = run_in_home(&["chat", "join", "doc-bot", "--ttl", "90"]);
    assert!(
        join_out.status.success(),
        "join failed: {}",
        String::from_utf8_lossy(&join_out.stderr)
    );
    let sess_file = bm_home.join("session.json");
    assert!(sess_file.exists(), "BAREMCP_HOME/session.json must exist");
    let sess_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&sess_file).expect("read session"))
            .expect("parse session");
    let member_tok = sess_json["member_token"]
        .as_str()
        .expect("member_token")
        .to_string();

    // 2. chat poll --quiet-empty prints nothing on empty poll
    let poll_out = run_in_home(&["chat", "poll", "--timeout", "0", "--quiet-empty"]);
    assert!(
        poll_out.status.success(),
        "poll --quiet-empty failed: {}",
        String::from_utf8_lossy(&poll_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&poll_out.stdout).trim().is_empty(),
        "expected empty stdout with --quiet-empty, got: {}",
        String::from_utf8_lossy(&poll_out.stdout)
    );

    // 3. baremcp doctor prints diagnostics, redacts all secrets, and exits 0
    let doc_out = run_in_home(&["doctor"]);
    assert!(
        doc_out.status.success(),
        "doctor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_stdout.contains(env!("CARGO_PKG_VERSION")));
    assert!(doc_stdout.contains("configured (redacted)"));
    assert!(doc_stdout.contains("nick=@doc-bot"));
    assert!(doc_stdout.contains("HTTP 200"));
    assert!(doc_stdout.contains("http://***@proxy.invalid:8080"));
    assert!(
        !doc_stdout.contains(secret_bearer),
        "doctor leaked bearer token!"
    );
    assert!(
        !doc_stdout.contains(secret_proxy_pw),
        "doctor leaked proxy password!"
    );
    assert!(
        !doc_stdout.contains(&member_tok),
        "doctor leaked member_token!"
    );

    // 4. baremcp doctor without URL exits non-zero and prints <unset>
    let empty_home = std::env::temp_dir().join(format!(
        "baremcp_home_empty_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&empty_home).expect("mkdir empty_home");
    let bad_doc = Command::new(bin)
        .env_remove("BAREMCP_URL")
        .env_remove("BAREMCP_TOKEN")
        .env_remove("BAREMCP_CLIENT_ENV")
        .env_remove("BAREMCP_SESSION")
        .env_remove("BAREMCP_PROFILE")
        .env("BAREMCP_HOME", &empty_home)
        .arg("doctor")
        .output()
        .expect("spawn doctor unset");
    assert!(!bad_doc.status.success());
    let bad_stdout = String::from_utf8_lossy(&bad_doc.stdout);
    assert!(bad_stdout.contains("url:        <unset>"));
    assert!(bad_stdout.contains("health:     skipped"));

    srv.abort();
    let _ = std::fs::remove_dir_all(&bm_home);
    let _ = std::fs::remove_dir_all(&empty_home);
}

#[test]
fn baremcp_home_path_resolution_and_precedence() {
    use baremcp::client::{resolve_client_env_path_from, resolve_session_context_from};
    use std::path::PathBuf;

    // client.env precedence: BAREMCP_CLIENT_ENV > BAREMCP_HOME > XDG_CONFIG_HOME > HOME
    assert_eq!(
        resolve_client_env_path_from(
            Some("/explicit/client.env"),
            Some("/bmhome"),
            Some("/xdg"),
            Some("/home/u")
        ),
        PathBuf::from("/explicit/client.env")
    );
    assert_eq!(
        resolve_client_env_path_from(None, Some("/bmhome"), Some("/xdg"), Some("/home/u")),
        PathBuf::from("/bmhome/client.env")
    );
    assert_eq!(
        resolve_client_env_path_from(None, None, Some("/xdg"), Some("/home/u")),
        PathBuf::from("/xdg/baremcp/client.env")
    );
    assert_eq!(
        resolve_client_env_path_from(None, None, None, Some("/home/u")),
        PathBuf::from("/home/u/.config/baremcp/client.env")
    );

    // Session precedence: explicit --session > --profile > BAREMCP_HOME/session.json > XDG/HOME exchange-session.json
    let s1 = resolve_session_context_from(
        Some(PathBuf::from("/tmp/custom.json")),
        Some("worker".to_string()),
        Some("/bmhome"),
        Some("/xdg"),
        Some("/home/u"),
    )
    .expect("explicit session");
    assert_eq!(s1.path, PathBuf::from("/tmp/custom.json"));
    assert_eq!(s1.default_nick.as_deref(), Some("worker"));

    let s2 = resolve_session_context_from(
        None,
        Some("worker-1".to_string()),
        Some("/bmhome"),
        Some("/xdg"),
        Some("/home/u"),
    )
    .expect("profile under BAREMCP_HOME");
    assert_eq!(s2.path, PathBuf::from("/bmhome/sessions/worker-1.json"));
    assert_eq!(s2.default_nick.as_deref(), Some("worker-1"));

    let s3 =
        resolve_session_context_from(None, None, Some("/bmhome"), Some("/xdg"), Some("/home/u"))
            .expect("default under BAREMCP_HOME");
    assert_eq!(s3.path, PathBuf::from("/bmhome/session.json"));
    assert_eq!(s3.default_nick, None);

    let s4 = resolve_session_context_from(None, None, None, Some("/xdg"), Some("/home/u"))
        .expect("default under XDG");
    assert_eq!(s4.path, PathBuf::from("/xdg/baremcp/exchange-session.json"));
}

#[test]
fn chat_poll_quiet_empty_flag_parses_single_and_loop() {
    use baremcp::client::{ChatArgs, ChatSubcommand, ClientCommand};
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        cmd: ClientCommand,
    }

    let parsed = TestCli::try_parse_from(["baremcp", "chat", "poll", "--quiet-empty"])
        .expect("single-shot --quiet-empty");
    match parsed.cmd {
        ClientCommand::Chat(ChatArgs {
            command:
                ChatSubcommand::Poll {
                    quiet_empty,
                    loop_mode,
                    ..
                },
        }) => {
            assert!(quiet_empty);
            assert!(!loop_mode);
        }
        other => panic!("unexpected cmd: {other:?}"),
    }

    let parsed_loop =
        TestCli::try_parse_from(["baremcp", "chat", "poll", "--loop", "--quiet-empty"])
            .expect("loop --quiet-empty");
    match parsed_loop.cmd {
        ClientCommand::Chat(ChatArgs {
            command:
                ChatSubcommand::Poll {
                    quiet_empty,
                    loop_mode,
                    ..
                },
        }) => {
            assert!(quiet_empty);
            assert!(loop_mode);
        }
        other => panic!("unexpected cmd: {other:?}"),
    }
}

#[test]
fn doctor_report_and_proxy_redaction_never_leak_secrets() {
    use baremcp::client::{
        DoctorReport, collect_proxy_env_redacted, format_doctor_report, redact_url_credentials,
    };
    use std::path::PathBuf;

    assert_eq!(
        redact_url_credentials("http://alice:s3cr3t@proxy.corp:8080/path"),
        "http://***@proxy.corp:8080/path"
    );
    assert_eq!(
        redact_url_credentials("https://mcp.example/mcp"),
        "https://mcp.example/mcp"
    );

    let proxies = collect_proxy_env_redacted([
        ("HTTPS_PROXY", "http://bob:topsecret@proxy.internal:3128"),
        ("http_proxy", "http://onlyuser@127.0.0.1:8888"),
        ("NO_PROXY", "127.0.0.1,localhost"),
        ("BAREMCP_TOKEN", "bearer-must-never-appear"),
        ("OTHER_VAR", "ignored"),
    ]);
    assert_eq!(proxies.len(), 3);
    assert!(
        proxies
            .iter()
            .any(|(k, v)| k == "HTTPS_PROXY" && v == "http://***@proxy.internal:3128")
    );
    assert!(
        proxies
            .iter()
            .any(|(k, v)| k == "http_proxy" && v == "http://***@127.0.0.1:8888")
    );
    assert!(
        proxies
            .iter()
            .any(|(k, v)| k == "NO_PROXY" && v == "127.0.0.1,localhost")
    );

    let report = DoctorReport {
        version: "0.7.0".to_string(),
        url: Some("https://mcp.example/mcp".to_string()),
        client_env_path: PathBuf::from("/tmp/bm/client.env"),
        client_env_exists: true,
        token_configured: true,
        session_path: PathBuf::from("/tmp/bm/session.json"),
        session_summary: "exists; nick=@agent1, rooms=general, ttl=180s".to_string(),
        proxies,
        health_status: "HTTP 200 (https://mcp.example/health)".to_string(),
        healthy: true,
    };
    let rendered = format_doctor_report(&report);
    assert!(rendered.contains("version:    0.7.0"));
    assert!(rendered.contains("token:      configured (redacted)"));
    assert!(rendered.contains("http://***@proxy.internal:3128"));
    assert!(rendered.contains("HTTP 200"));
    assert!(!rendered.contains("topsecret"));
    assert!(!rendered.contains("onlyuser"));
    assert!(!rendered.contains("bearer-must-never-appear"));
}

#[test]
fn network_error_chain_classification_and_redaction() {
    use baremcp::client::{classify_error_cause, format_error_chain};
    use std::fmt;

    #[derive(Debug)]
    struct ChainErr {
        msg: String,
        source: Option<Box<ChainErr>>,
    }

    impl fmt::Display for ChainErr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.msg)
        }
    }

    impl std::error::Error for ChainErr {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source
                .as_deref()
                .map(|e| e as &(dyn std::error::Error + 'static))
        }
    }

    let leaf = ChainErr {
        msg: "failed to lookup address information: Name or service not known".to_string(),
        source: None,
    };
    let mid = ChainErr {
        msg: "dns error via http://user:pw123@proxy.local:8080".to_string(),
        source: Some(Box::new(leaf)),
    };
    let top = ChainErr {
        msg: "error sending request".to_string(),
        source: Some(Box::new(mid)),
    };

    let chain = format_error_chain(&top);
    assert!(chain.contains("error sending request"));
    assert!(chain.contains("http://***@proxy.local:8080"));
    assert!(chain.contains("Name or service not known"));
    assert!(!chain.contains("pw123"));

    assert_eq!(
        classify_error_cause(&chain.to_ascii_lowercase(), false, true, false, false),
        "proxy"
    );
    assert_eq!(
        classify_error_cause(
            "failed to lookup address information",
            false,
            true,
            false,
            false
        ),
        "dns"
    );
    assert_eq!(
        classify_error_cause(
            "invalid peer certificate: unknownissuer",
            false,
            true,
            false,
            false
        ),
        "tls"
    );
    assert_eq!(
        classify_error_cause("operation timed out", true, false, false, false),
        "timeout"
    );
    assert_eq!(
        classify_error_cause("connection refused", false, true, false, false),
        "connect"
    );
}
