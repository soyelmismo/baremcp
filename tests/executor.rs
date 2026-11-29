use baremcp::executor::{ExecConfig, ExecRequest, run_exec};
use baremcp::shell::{shell_quote, ssh_control_socket_path, validate_ssh_host};

#[test]
fn shell_quote_handles_single_quotes() {
    assert_eq!(shell_quote("hello"), "'hello'");
    assert_eq!(shell_quote("a'b"), "'a'\\''b'");
}

#[test]
fn ssh_host_validation_and_socket_path_work() {
    assert!(validate_ssh_host("root@listo.click").is_ok());
    assert!(validate_ssh_host("pc").is_ok());
    assert!(validate_ssh_host("100.109.155.87").is_ok());
    assert!(validate_ssh_host("").is_err());
    assert!(validate_ssh_host("-oProxyCommand=evil").is_err());
    assert!(validate_ssh_host("host with spaces").is_err());
    assert!(validate_ssh_host("host;rm -rf /").is_err());

    let sock = ssh_control_socket_path("root@listo.click").expect("socket path");
    assert!(sock.to_string_lossy().ends_with(".sock"));
    assert!(sock.parent().expect("parent").exists());
}

#[tokio::test]
async fn local_exec_supports_pipes_and_redirects() {
    let cfg = ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    };
    let out = run_exec(
        &cfg,
        ExecRequest {
            command: "printf 'hello world' | tr a-z A-Z".to_string(),
            host: None,
            cwd: None,
            timeout_secs: Some(5),
            env: None,
        },
    )
    .await
    .expect("exec should succeed");

    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, "HELLO WORLD");
    assert!(!out.timed_out);
    assert!(!out.truncated);
}

#[tokio::test]
async fn local_exec_enforces_timeout() {
    let cfg = ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    };
    let out = run_exec(
        &cfg,
        ExecRequest {
            command: "sleep 5".to_string(),
            host: Some("local".to_string()),
            cwd: None,
            timeout_secs: Some(1),
            env: None,
        },
    )
    .await
    .expect("exec should return timeout output");

    assert!(out.timed_out);
    assert_eq!(out.exit_code, -1);
}
