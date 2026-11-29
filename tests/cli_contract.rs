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
