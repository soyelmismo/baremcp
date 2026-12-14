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
