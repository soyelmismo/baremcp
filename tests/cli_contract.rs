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
fn invalid_token_detection_matches_exchange_errors() {
    use baremcp::client::is_invalid_member_token_error;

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

    let parsed = TestCli::try_parse_from(["baremcp", "chat", "poll", "--quiet-empty", "--json"])
        .expect("single-shot --quiet-empty --json");
    match parsed.cmd {
        ClientCommand::Chat(ChatArgs {
            json,
            command: ChatSubcommand::Poll { quiet_empty, .. },
        }) => {
            assert!(quiet_empty);
            assert!(json);
        }
        other => panic!("unexpected cmd: {other:?}"),
    }

    // --loop was pruned in v0.9.0 in favor of `baremcp chat watch`
    assert!(
        TestCli::try_parse_from(["baremcp", "chat", "poll", "--loop"]).is_err(),
        "poll --loop must be rejected after v0.9.0 pruning"
    );

    // `chat history` accepts both positional [ROOM] and `--room <ROOM>` (and rejects both together)
    let hist_pos = TestCli::try_parse_from(["baremcp", "chat", "history", "dev"])
        .expect("history positional room");
    match hist_pos.cmd {
        ClientCommand::Chat(ChatArgs {
            command: ChatSubcommand::History {
                room, room_flag, ..
            },
            ..
        }) => {
            assert_eq!(room.as_deref(), Some("dev"));
            assert!(room_flag.is_none());
        }
        other => panic!("unexpected cmd: {other:?}"),
    }
    let hist_flag =
        TestCli::try_parse_from(["baremcp", "chat", "--json", "history", "--room", "ops"])
            .expect("history --room flag + global --json");
    match hist_flag.cmd {
        ClientCommand::Chat(ChatArgs {
            json,
            command: ChatSubcommand::History {
                room, room_flag, ..
            },
        }) => {
            assert!(json);
            assert!(room.is_none());
            assert_eq!(room_flag.as_deref(), Some("ops"));
        }
        other => panic!("unexpected cmd: {other:?}"),
    }
    assert!(
        TestCli::try_parse_from(["baremcp", "chat", "history", "dev", "--room", "ops"]).is_err(),
        "positional room and --room must conflict"
    );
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

#[test]
fn watch_and_poll_since_seq_cli_arg_parsing() {
    use baremcp::client::{ChatSubcommand, ClientCommand, DEFAULT_AUTO_ACK_REPLY};
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        cmd: ClientCommand,
    }

    let parsed_poll = TestCli::try_parse_from([
        "baremcp",
        "chat",
        "poll",
        "--since-seq",
        "42",
        "--timeout",
        "10",
    ])
    .expect("parse chat poll --since-seq");
    match parsed_poll.cmd {
        ClientCommand::Chat(chat) => match chat.command {
            ChatSubcommand::Poll {
                since_seq, timeout, ..
            } => {
                assert_eq!(since_seq, Some(42));
                assert_eq!(timeout, 10);
            }
            other => panic!("expected Poll, got {other:?}"),
        },
        other => panic!("expected Chat, got {other:?}"),
    }

    let parsed_defaults =
        TestCli::try_parse_from(["baremcp", "chat", "watch"]).expect("parse chat watch defaults");
    match parsed_defaults.cmd {
        ClientCommand::Chat(chat) => match chat.command {
            ChatSubcommand::Watch(w) => {
                assert_eq!(w.timeout, 45);
                assert!(!w.auto_ack);
                assert_eq!(w.auto_ack_reply, DEFAULT_AUTO_ACK_REPLY);
                assert_eq!(w.auto_ack_cooldown, 60);
                assert!(!w.status);
                assert!(!w.stop);
                assert!(!w.quiet_empty);
            }
            other => panic!("expected Watch, got {other:?}"),
        },
        other => panic!("expected Chat, got {other:?}"),
    }

    let parsed_full = TestCli::try_parse_from([
        "baremcp",
        "chat",
        "watch",
        "--timeout",
        "120",
        "--quiet-empty",
        "--rooms",
        "general,ops",
        "--events",
        "/tmp/ev.jsonl",
        "--mentions",
        "/tmp/mn.jsonl",
        "--heartbeat",
        "/tmp/hb.json",
        "--pid-file",
        "/tmp/w.pid",
        "--auto-ack",
        "--auto-ack-from",
        "miguel",
        "--auto-ack-reply",
        "ACK custom",
        "--auto-ack-cooldown",
        "90",
        "--json",
    ])
    .expect("parse chat watch full");
    match parsed_full.cmd {
        ClientCommand::Chat(chat) => match chat.command {
            ChatSubcommand::Watch(w) => {
                assert_eq!(w.timeout, 120);
                assert!(w.quiet_empty);
                assert_eq!(w.rooms.as_deref(), Some("general,ops"));
                assert_eq!(
                    w.events.as_deref(),
                    Some(std::path::Path::new("/tmp/ev.jsonl"))
                );
                assert_eq!(
                    w.mentions.as_deref(),
                    Some(std::path::Path::new("/tmp/mn.jsonl"))
                );
                assert_eq!(
                    w.heartbeat.as_deref(),
                    Some(std::path::Path::new("/tmp/hb.json"))
                );
                assert_eq!(
                    w.pid_file.as_deref(),
                    Some(std::path::Path::new("/tmp/w.pid"))
                );
                assert!(w.auto_ack);
                assert_eq!(w.auto_ack_from.as_deref(), Some("miguel"));
                assert_eq!(w.auto_ack_reply, "ACK custom");
                assert_eq!(w.auto_ack_cooldown, 90);
                assert!(chat.json);
            }
            other => panic!("expected Watch, got {other:?}"),
        },
        other => panic!("expected Chat, got {other:?}"),
    }
}

#[test]
fn watch_helpers_backoff_mentions_auto_ack_and_0600_files() {
    use baremcp::client::{
        AUTO_ACK_MAX_AGE_SECS, append_jsonl_0600, classify_mention, next_watch_backoff_secs,
        should_auto_ack, write_heartbeat_0600,
    };
    use serde_json::json;

    // 1. Backoff ladder: 2 -> 4 -> 8 -> 16 -> 32 -> 60 -> 60
    assert_eq!(next_watch_backoff_secs(0), 2);
    assert_eq!(next_watch_backoff_secs(2), 4);
    assert_eq!(next_watch_backoff_secs(4), 8);
    assert_eq!(next_watch_backoff_secs(8), 16);
    assert_eq!(next_watch_backoff_secs(16), 32);
    assert_eq!(next_watch_backoff_secs(32), 60);
    assert_eq!(next_watch_backoff_secs(60), 60);

    // 2. Mention classification
    let direct = json!({"from": "miguel", "text": "hola @qwen", "mentions": ["qwen"]});
    let broadcast = json!({"from": "miguel", "text": "@all status?", "mentions": ["all"]});
    let both = json!({"from": "miguel", "text": "@all @qwen ping", "mentions": ["all", "qwen"]});
    let self_msg = json!({"from": "qwen", "text": "@qwen self", "mentions": ["qwen"]});
    let unrelated = json!({"from": "miguel", "text": "hello world", "mentions": []});
    assert_eq!(classify_mention(&direct, "qwen"), Some(true));
    assert_eq!(classify_mention(&broadcast, "qwen"), Some(false));
    assert_eq!(classify_mention(&both, "qwen"), Some(true));
    assert_eq!(classify_mention(&self_msg, "qwen"), None);
    assert_eq!(classify_mention(&unrelated, "qwen"), None);

    // 3. Auto-ack strict matcher
    let now_ms: u64 = 1_700_000_600_000;
    let fresh_ts = now_ms - 5_000;
    let stale_ts = now_ms - (AUTO_ACK_MAX_AGE_SECS + 5) * 1000;

    let msg_ping =
        json!({"from": "miguel", "text": "@qwen ping", "mentions": ["qwen"], "ts_ms": fresh_ts});
    let msg_quien = json!({"from": "miguel", "text": "@all ¿Quién sigue online?", "mentions": ["all"], "ts_ms": fresh_ts});
    let msg_non_rollcall = json!({"from": "miguel", "text": "@qwen review PR #42", "mentions": ["qwen"], "ts_ms": fresh_ts});
    let msg_self =
        json!({"from": "qwen", "text": "@qwen ping", "mentions": ["qwen"], "ts_ms": fresh_ts});
    let msg_stale =
        json!({"from": "miguel", "text": "@qwen ping", "mentions": ["qwen"], "ts_ms": stale_ts});

    assert!(should_auto_ack(
        now_ms,
        &msg_ping,
        "qwen",
        None,
        None,
        60,
        AUTO_ACK_MAX_AGE_SECS
    ));
    assert!(should_auto_ack(
        now_ms,
        &msg_quien,
        "qwen",
        Some("miguel"),
        None,
        60,
        AUTO_ACK_MAX_AGE_SECS
    ));
    assert!(!should_auto_ack(
        now_ms,
        &msg_ping,
        "qwen",
        Some("other"),
        None,
        60,
        AUTO_ACK_MAX_AGE_SECS
    ));
    assert!(!should_auto_ack(
        now_ms,
        &msg_non_rollcall,
        "qwen",
        None,
        None,
        60,
        AUTO_ACK_MAX_AGE_SECS
    ));
    assert!(!should_auto_ack(
        now_ms,
        &msg_self,
        "qwen",
        None,
        None,
        60,
        AUTO_ACK_MAX_AGE_SECS
    ));
    assert!(!should_auto_ack(
        now_ms,
        &msg_stale,
        "qwen",
        None,
        None,
        60,
        AUTO_ACK_MAX_AGE_SECS
    ));
    // Cooldown enforced when last_ack_ms is within 60s
    assert!(!should_auto_ack(
        now_ms,
        &msg_ping,
        "qwen",
        None,
        Some(now_ms - 30_000),
        60,
        AUTO_ACK_MAX_AGE_SECS
    ));
    assert!(should_auto_ack(
        now_ms,
        &msg_ping,
        "qwen",
        None,
        Some(now_ms - 61_000),
        60,
        AUTO_ACK_MAX_AGE_SECS
    ));

    // 4. append_jsonl_0600 & write_heartbeat_0600 permissions + schema
    let dir = std::env::temp_dir().join(format!(
        "baremcp-watch-helpers-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let ev_path = dir.join("events.jsonl");
    let hb_path = dir.join("heartbeat.json");
    append_jsonl_0600(&ev_path, &json!({"seq": 1, "text": "one"})).expect("append 1");
    append_jsonl_0600(&ev_path, &json!({"seq": 2, "text": "two"})).expect("append 2");
    let lines: Vec<String> = std::fs::read_to_string(&ev_path)
        .expect("read jsonl")
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        serde_json::from_str::<Value>(&lines[1]).expect("json")["seq"],
        2
    );

    write_heartbeat_0600(
        &hb_path,
        12345,
        "qwen",
        Some(9),
        now_ms,
        Some(now_ms + 60_000),
        Some(3),
    )
    .expect("write heartbeat");
    let hb: Value = serde_json::from_str(&std::fs::read_to_string(&hb_path).expect("read hb"))
        .expect("hb json");
    assert_eq!(hb["pid"], 12345);
    assert_eq!(hb["nick"], "qwen");
    assert_eq!(hb["last_seq"], 9);
    assert_eq!(hb["updated_at_ms"], now_ms);
    assert_eq!(hb["lease_expires_at_ms"], now_ms + 60_000);
    assert_eq!(hb["online"], 3);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&ev_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&hb_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_poll_since_seq_and_watch_e2e_lifecycle() {
    use std::sync::Arc;
    use std::time::Duration;

    use baremcp::client::DEFAULT_AUTO_ACK_REPLY;
    use baremcp::exchange::hub::{HistoryParams, RegisterParams, SendParams};
    use baremcp::exchange::model::Role;
    use baremcp::executor::ExecConfig;
    use baremcp::mcp::McpServer;
    use baremcp::transport::{HttpConfig, build_router};
    use tokio::net::TcpListener;

    let work_dir = std::env::temp_dir().join(format!(
        "baremcp-watch-e2e-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let exchange_dir = work_dir.join("exchange");
    let home_dir = work_dir.join("home");
    std::fs::create_dir_all(&home_dir).expect("create home");

    let server = Arc::new(McpServer::with_paths(
        ExecConfig {
            default_cwd: std::env::temp_dir(),
            default_timeout_secs: 5,
            max_output_bytes: 16384,
        },
        None,
        Some(exchange_dir),
    ));
    let token = "e2e-v080-secret";
    let app = build_router(
        Arc::clone(&server),
        HttpConfig {
            token: Some(token.into()),
            public_url: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mcp_url = format!("http://{addr}/mcp");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Helper sender in the hub
    let sender = server
        .exchange
        .register(RegisterParams {
            nick: "miguel".into(),
            role: Role::Human,
            assigned_role: None,
            tags: vec![],
            ttl_secs: Some(300),
            rooms: vec![],
            member_token: None,
            recent_limit: None,
        })
        .expect("register miguel");

    // 1. CLI joins as watcher
    let join_out = Command::new(bin())
        .args(["chat", "join", "watcher", "--ttl", "120", "--json"])
        .env("BAREMCP_HOME", &home_dir)
        .env("BAREMCP_URL", &mcp_url)
        .env("BAREMCP_TOKEN", token)
        .output()
        .expect("chat join");
    assert!(
        join_out.status.success(),
        "join failed: {}",
        String::from_utf8_lossy(&join_out.stderr)
    );

    // 2. Sender posts msg-1; CLI polls and persists last_seq
    server
        .exchange
        .send(SendParams {
            member_token: sender.member_token.clone(),
            room: Some("general".into()),
            text: "msg-1".into(),
            reply_to: None,
        })
        .expect("send msg-1");

    let poll1 = Command::new(bin())
        .args(["chat", "poll", "--timeout", "0", "--json"])
        .env("BAREMCP_HOME", &home_dir)
        .env("BAREMCP_URL", &mcp_url)
        .env("BAREMCP_TOKEN", token)
        .output()
        .expect("poll 1");
    assert!(poll1.status.success());
    let poll1_json: Value = serde_json::from_slice(&poll1.stdout).expect("poll1 json");
    assert_eq!(poll1_json["messages"].as_array().expect("arr").len(), 1);
    assert_eq!(poll1_json["messages"][0]["text"], "msg-1");
    let saved_seq = poll1_json["next_seq"].as_u64().expect("next_seq");

    // Verify last_seq was persisted in exchange-session.json
    let sess_path = home_dir.join("session.json");
    let mut sess_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&sess_path).expect("read sess"))
            .expect("sess json");
    assert_eq!(sess_val["last_seq"].as_u64(), Some(saved_seq));

    // 3. Corrupt member_token (simulate restart/expiry), send msg-2, poll auto-rejoins & resumes via last_seq
    let old_tok = sess_val["member_token"].as_str().expect("tok").to_string();
    let _ = server.exchange.leave(&old_tok);
    sess_val["member_token"] = serde_json::json!("expired-token-deadbeef");
    std::fs::write(
        &sess_path,
        serde_json::to_string_pretty(&sess_val).expect("ser"),
    )
    .expect("write corrupted sess");

    server
        .exchange
        .send(SendParams {
            member_token: sender.member_token.clone(),
            room: Some("general".into()),
            text: "msg-2-after-expiry".into(),
            reply_to: None,
        })
        .expect("send msg-2");

    let poll2 = Command::new(bin())
        .args(["chat", "poll", "--timeout", "0", "--json"])
        .env("BAREMCP_HOME", &home_dir)
        .env("BAREMCP_URL", &mcp_url)
        .env("BAREMCP_TOKEN", token)
        .output()
        .expect("poll 2");
    assert!(
        poll2.status.success(),
        "poll 2 failed: {}",
        String::from_utf8_lossy(&poll2.stderr)
    );
    let poll2_json: Value = serde_json::from_slice(&poll2.stdout).expect("poll2 json");
    let msgs2 = poll2_json["messages"].as_array().expect("msgs2");
    assert_eq!(msgs2.len(), 1);
    assert_eq!(msgs2[0]["text"], "msg-2-after-expiry");

    // 4. Start `baremcp chat watch` with events, mentions, heartbeat, pid-file, auto-ack
    let ev_path = work_dir.join("events.jsonl");
    let mn_path = work_dir.join("mentions.jsonl");
    let hb_path = work_dir.join("heartbeat.json");
    let pid_path = work_dir.join("watch.pid");

    let mut child = Command::new(bin())
        .args([
            "chat",
            "watch",
            "--timeout",
            "2",
            "--quiet-empty",
            "--events",
            ev_path.to_str().expect("ev"),
            "--mentions",
            mn_path.to_str().expect("mn"),
            "--heartbeat",
            hb_path.to_str().expect("hb"),
            "--pid-file",
            pid_path.to_str().expect("pid"),
            "--auto-ack",
            "--auto-ack-from",
            "miguel",
            "--auto-ack-cooldown",
            "60",
        ])
        .env("BAREMCP_HOME", &home_dir)
        .env("BAREMCP_URL", &mcp_url)
        .env("BAREMCP_TOKEN", token)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn watch");

    // Wait up to 4s for pid-file and heartbeat to appear
    let mut ready = false;
    for _ in 0..40 {
        if pid_path.exists() && hb_path.exists() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "watch did not create pid-file and heartbeat in time");

    // 5. `--status` reports running (exit 0)
    let st_running = Command::new(bin())
        .args([
            "chat",
            "watch",
            "--pid-file",
            pid_path.to_str().expect("pid"),
            "--heartbeat",
            hb_path.to_str().expect("hb"),
            "--status",
        ])
        .output()
        .expect("watch --status");
    assert!(st_running.status.success());

    // 6. Send a roll-call mention and wait for events, mentions, and auto-ack reply
    server
        .exchange
        .send(SendParams {
            member_token: sender.member_token.clone(),
            room: Some("general".into()),
            text: "@watcher ping quien sigue?".into(),
            reply_to: None,
        })
        .expect("send roll-call");

    let mut got_ack = false;
    for _ in 0..50 {
        if mn_path.exists() {
            let hist = server
                .exchange
                .history(
                    HistoryParams {
                        member_token: Some(sender.member_token.clone()),
                        room: Some("general".into()),
                        limit: Some(10),
                        before_seq: None,
                        since_seq: None,
                    },
                    false,
                )
                .expect("history");
            if hist
                .iter()
                .any(|m| m.from == "watcher" && m.text == DEFAULT_AUTO_ACK_REPLY)
            {
                got_ack = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(got_ack, "watcher did not send expected auto-ack reply");

    let ev_raw = std::fs::read_to_string(&ev_path).expect("read events");
    assert!(ev_raw.contains("@watcher ping quien sigue?"));
    let mn_raw = std::fs::read_to_string(&mn_path).expect("read mentions");
    let mn_first: Value = serde_json::from_str(mn_raw.lines().next().expect("line")).expect("mn");
    assert_eq!(mn_first["urgent"], true);

    // 7. `--stop` sends SIGTERM and cleans up pid-file
    let stop_out = Command::new(bin())
        .args([
            "chat",
            "watch",
            "--pid-file",
            pid_path.to_str().expect("pid"),
            "--stop",
        ])
        .output()
        .expect("watch --stop");
    assert!(
        stop_out.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    let _ = child.wait();
    assert!(!pid_path.exists(), "pid-file should be removed after stop");

    // 8. `--status` now reports stopped (exit 1)
    let st_stopped = Command::new(bin())
        .args([
            "chat",
            "watch",
            "--pid-file",
            pid_path.to_str().expect("pid"),
            "--status",
        ])
        .output()
        .expect("watch --status after stop");
    assert!(!st_stopped.status.success());

    srv_task.abort();
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn chat_ux_cli_subcommands_parse_args() {
    use baremcp::client::{ChatSubcommand, ClientCommand};
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        cmd: ClientCommand,
    }

    let reg = TestCli::try_parse_from([
        "baremcp",
        "chat",
        "register",
        "sancocho",
        "--rooms",
        "general,dev",
        "--force",
    ])
    .expect("parse register");
    match reg.cmd {
        ClientCommand::Chat(chat) => match chat.command {
            ChatSubcommand::Register {
                nick, rooms, force, ..
            } => {
                assert_eq!(nick.as_deref(), Some("sancocho"));
                assert_eq!(rooms.as_deref(), Some("general,dev"));
                assert!(force);
            }
            other => panic!("expected Register, got {other:?}"),
        },
        other => panic!("expected Chat, got {other:?}"),
    }

    let poll = TestCli::try_parse_from([
        "baremcp",
        "chat",
        "poll",
        "--mentions-only",
        "--coalesce-ms",
        "250",
        "--compact",
        "--rooms",
        "*",
    ])
    .expect("parse poll flags");
    match poll.cmd {
        ClientCommand::Chat(chat) => match chat.command {
            ChatSubcommand::Poll {
                mentions,
                coalesce_ms,
                compact,
                rooms,
                ..
            } => {
                assert!(mentions);
                assert_eq!(coalesce_ms, Some(250));
                assert!(compact);
                assert_eq!(rooms.as_deref(), Some("*"));
            }
            other => panic!("expected Poll, got {other:?}"),
        },
        other => panic!("expected Chat, got {other:?}"),
    }

    let sap = TestCli::try_parse_from([
        "baremcp",
        "chat",
        "send-and-poll",
        "hola",
        "--room",
        "dev",
        "--reply-to",
        "42",
        "--timeout",
        "5",
        "--coalesce-ms",
        "100",
        "--compact",
    ])
    .expect("parse send-and-poll");
    match sap.cmd {
        ClientCommand::Chat(chat) => match chat.command {
            ChatSubcommand::SendAndPoll {
                text,
                room,
                reply_to,
                timeout,
                coalesce_ms,
                compact,
                ..
            } => {
                assert_eq!(text, "hola");
                assert_eq!(room.as_deref(), Some("dev"));
                assert_eq!(reply_to, Some(42));
                assert_eq!(timeout, 5);
                assert_eq!(coalesce_ms, Some(100));
                assert!(compact);
            }
            other => panic!("expected SendAndPoll, got {other:?}"),
        },
        other => panic!("expected Chat, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_chat_register_room_parity_and_overwrite_guard_e2e() {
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
    let xdg_dir =
        std::env::temp_dir().join(format!("baremcp_cli_ux_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&xdg_dir).expect("mkdir xdg");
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

    // 1. chat register creates session for @alice
    let reg = run_cli(&["--profile", "alice", "chat", "register", "alice"]);
    assert!(
        reg.status.success(),
        "register failed: {}",
        String::from_utf8_lossy(&reg.stderr)
    );

    // 2. Accidental `chat join dev` on existing @alice profile is refused without --force
    let accidental = run_cli(&["--profile", "alice", "chat", "join", "dev"]);
    assert!(!accidental.status.success());
    let err_txt = String::from_utf8_lossy(&accidental.stderr);
    assert!(
        err_txt.contains("join-room dev") && err_txt.contains("@alice"),
        "expected overwrite guard hint, got: {err_txt}"
    );

    // 3. create-room, join-room, rename-room, send --reply-to, send-and-poll, poll rooms=..., part
    let create = run_cli(&[
        "--profile",
        "alice",
        "chat",
        "create-room",
        "dev",
        "--topic",
        "UX",
    ]);
    assert!(
        create.status.success(),
        "create-room failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    let poll_empty = run_cli(&[
        "--profile",
        "alice",
        "chat",
        "poll",
        "--timeout",
        "0",
        "--coalesce-ms",
        "10",
        "--compact",
    ]);
    assert!(poll_empty.status.success());
    let poll_out = String::from_utf8_lossy(&poll_empty.stdout);
    assert!(
        poll_out.contains("rooms=general,dev"),
        "expected rooms in empty poll line, got: {poll_out}"
    );

    let send1 = run_cli(&[
        "--profile",
        "alice",
        "chat",
        "send",
        "--room",
        "dev",
        "--json",
        "first msg",
    ]);
    assert!(send1.status.success());
    let send1_json: Value = serde_json::from_slice(&send1.stdout).expect("parse send1 json");
    let seq1 = send1_json["seq"].as_u64().expect("seq1");

    let sap = run_cli(&[
        "--profile",
        "alice",
        "chat",
        "send-and-poll",
        "--room",
        "dev",
        "--rooms",
        "*",
        "--reply-to",
        &seq1.to_string(),
        "--timeout",
        "0",
        "--compact",
        "--json",
        "reply msg",
    ]);
    assert!(
        sap.status.success(),
        "send-and-poll failed: {}",
        String::from_utf8_lossy(&sap.stderr)
    );
    let sap_json: Value = serde_json::from_slice(&sap.stdout).expect("parse sap json");
    assert_eq!(sap_json["sent"]["reply_to"].as_u64(), Some(seq1));

    let rename = run_cli(&["--profile", "alice", "chat", "rename-room", "dev", "dev-ux"]);
    assert!(!rename.status.success());
    let rename_err = String::from_utf8_lossy(&rename.stderr);
    assert!(
        rename_err.contains("only human members or admin can rename a channel"),
        "unexpected rename-room stderr: {rename_err}"
    );

    // Passing "#DEV" should still sync sess.rooms from authoritative server response and remove "dev".
    let part = run_cli(&["--profile", "alice", "chat", "part", "#DEV"]);
    assert!(
        part.status.success(),
        "part failed: {}",
        String::from_utf8_lossy(&part.stderr)
    );
    let poll_after_part = run_cli(&["--profile", "alice", "chat", "poll", "--timeout", "0"]);
    assert!(poll_after_part.status.success());
    let poll_after_part_out = String::from_utf8_lossy(&poll_after_part.stdout);
    assert!(
        poll_after_part_out.contains("rooms=general,"),
        "expected dev removed from sess.rooms after part #DEV, got: {poll_after_part_out}"
    );

    let rejoin = run_cli(&["--profile", "alice", "chat", "join-room", "#DEV"]);
    assert!(
        rejoin.status.success(),
        "join-room failed: {}",
        String::from_utf8_lossy(&rejoin.stderr)
    );
    let poll_after_rejoin = run_cli(&["--profile", "alice", "chat", "poll", "--timeout", "0"]);
    assert!(poll_after_rejoin.status.success());
    let poll_after_rejoin_out = String::from_utf8_lossy(&poll_after_rejoin.stdout);
    assert!(
        poll_after_rejoin_out.contains("rooms=dev,general")
            || poll_after_rejoin_out.contains("rooms=general,dev"),
        "expected normalized dev restored in sess.rooms after join-room #DEV, got: {poll_after_rejoin_out}"
    );

    srv.abort();
    let _ = std::fs::remove_dir_all(&xdg_dir);
}
