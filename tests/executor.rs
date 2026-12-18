use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use baremcp::executor::{ExecConfig, ExecRequest, run_exec};
use baremcp::shell::{shell_quote, ssh_control_socket_path, validate_ssh_host};

#[test]
fn shell_quote_handles_single_quotes() {
    assert_eq!(shell_quote("hello"), "'hello'");
    assert_eq!(shell_quote("a'b"), "'a'\\''b'");
}

#[test]
fn ssh_host_validation_and_socket_path_work() {
    assert!(validate_ssh_host("root@example.tld").is_ok());
    assert!(validate_ssh_host("pc").is_ok());
    assert!(validate_ssh_host("100.109.155.87").is_ok());
    assert!(validate_ssh_host("").is_err());
    assert!(validate_ssh_host("-oProxyCommand=evil").is_err());
    assert!(validate_ssh_host("host with spaces").is_err());
    assert!(validate_ssh_host("host;rm -rf /").is_err());

    let sock = ssh_control_socket_path("root@example.tld").expect("socket path");
    assert!(sock.to_string_lossy().ends_with(".sock"));
    assert!(sock.parent().expect("parent").exists());
}

#[test]
fn exec_request_rejects_unknown_fields() {
    let raw = r#"{"command":"echo hi","extra_field":123}"#;
    let res: Result<ExecRequest, _> = serde_json::from_str(raw);
    assert!(res.is_err());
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

#[tokio::test]
async fn local_exec_large_stdin_and_simultaneous_output_no_deadlock() {
    let cfg = ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 256 * 1024,
    };

    // Build a >120KB script that emits output continuously while being read on stdin.
    let mut script = String::with_capacity(140_000);
    for i in 0..2500 {
        let _ = writeln!(
            script,
            "echo 'line_{i:04}_0123456789abcdef0123456789abcdef'"
        );
    }
    assert!(script.len() > 100_000);

    let out = run_exec(
        &cfg,
        ExecRequest {
            command: script,
            host: None,
            cwd: None,
            timeout_secs: Some(10),
            env: None,
        },
    )
    .await
    .expect("large stdin script should complete without deadlock");

    assert_eq!(out.exit_code, 0);
    assert!(!out.timed_out);
    assert!(out.stdout.contains("line_0000_"));
    assert!(out.stdout.contains("line_2499_"));
}

#[tokio::test]
async fn local_exec_timeout_kills_background_child_holding_stdout() {
    let cfg = ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    };

    let start = Instant::now();
    let out = run_exec(
        &cfg,
        ExecRequest {
            command: "sleep 10 & sleep 10".to_string(),
            host: Some("local".to_string()),
            cwd: None,
            timeout_secs: Some(1),
            env: None,
        },
    )
    .await
    .expect("timeout with background child should return promptly");
    let elapsed = start.elapsed();

    assert!(out.timed_out);
    assert_eq!(out.exit_code, -1);
    assert!(
        elapsed < Duration::from_secs(4),
        "expected fast return after timeout, took {elapsed:?}"
    );
}

#[tokio::test]
async fn local_exec_nonexistent_cwd_returns_explicit_error() {
    let cfg = ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    };

    let err = run_exec(
        &cfg,
        ExecRequest {
            command: "pwd".to_string(),
            host: None,
            cwd: Some("baremcp_definitely_missing_dir_9f8e7d6c".to_string()),
            timeout_secs: Some(5),
            env: None,
        },
    )
    .await
    .expect_err("nonexistent cwd should return an error");

    assert!(
        err.contains("cwd"),
        "expected error to mention cwd, got: {err}"
    );
}

#[tokio::test]
async fn local_exec_relative_cwd_resolves_against_default_cwd() {
    let base = std::env::temp_dir().join(format!("baremcp-rel-cwd-{}", std::process::id()));
    let sub = base.join("nested");
    std::fs::create_dir_all(&sub).expect("create nested dir");

    let cfg = ExecConfig {
        default_cwd: base.clone(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    };

    let out = run_exec(
        &cfg,
        ExecRequest {
            command: "pwd -P".to_string(),
            host: None,
            cwd: Some("nested".to_string()),
            timeout_secs: Some(5),
            env: None,
        },
    )
    .await
    .expect("relative cwd should resolve against default_cwd");

    let expected = std::fs::canonicalize(&sub).expect("canonicalize nested dir");
    let _ = std::fs::remove_dir_all(&base);

    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.trim(), expected.to_string_lossy());
}

#[tokio::test]
async fn local_exec_relative_default_cwd_works_without_double_entry() {
    let cfg = ExecConfig {
        default_cwd: PathBuf::from("."),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    };

    let out = run_exec(
        &cfg,
        ExecRequest {
            command: "pwd -P".to_string(),
            host: None,
            cwd: None,
            timeout_secs: Some(5),
            env: None,
        },
    )
    .await
    .expect("relative default_cwd should succeed");

    let expected = std::fs::canonicalize(".").expect("canonicalize dot");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.trim(), expected.to_string_lossy());
}

#[tokio::test]
async fn local_exec_detached_child_holding_fd_preserves_partial_stdout() {
    let cfg = ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    };

    let start = Instant::now();
    let out = run_exec(
        &cfg,
        ExecRequest {
            command: "printf 'partial-ok\\n'; (sleep 5 &)".to_string(),
            host: None,
            cwd: None,
            timeout_secs: Some(5),
            env: None,
        },
    )
    .await
    .expect("detached child holding fd should still return captured stdout");
    let elapsed = start.elapsed();

    assert_eq!(out.exit_code, 0);
    assert!(!out.timed_out);
    assert!(
        out.stdout.contains("partial-ok"),
        "expected stdout to preserve 'partial-ok', got: {:?}",
        out.stdout
    );
    assert!(out.truncated);
    assert!(
        elapsed < Duration::from_secs(3),
        "expected fast return despite open fd, took {elapsed:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn local_exec_signal_termination_returns_128_plus_signal() {
    let cfg = ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    };

    let out = run_exec(
        &cfg,
        ExecRequest {
            command: "kill -9 $$".to_string(),
            host: None,
            cwd: None,
            timeout_secs: Some(5),
            env: None,
        },
    )
    .await
    .expect("signal-terminated process should return ExecOutput");

    assert!(!out.timed_out);
    assert_eq!(out.exit_code, 137);
}

#[test]
fn ssh_master_lock_map_prunes_idle_entries_at_capacity() {
    use baremcp::executor::ssh_master_lock_for_bounded;
    use std::collections::HashMap;
    use std::sync::Arc;

    let mut map: HashMap<String, Arc<tokio::sync::Mutex<()>>> = HashMap::new();
    let active = ssh_master_lock_for_bounded(&mut map, "active-host", 2);
    let idle_dropped = ssh_master_lock_for_bounded(&mut map, "idle-host", 2);
    drop(idle_dropped);
    assert_eq!(map.len(), 2);

    // Inserting a third key prunes the idle entry while preserving the active one.
    let _third = ssh_master_lock_for_bounded(&mut map, "third-host", 2);
    assert_eq!(map.len(), 2);
    assert!(map.contains_key("active-host"));
    assert!(!map.contains_key("idle-host"));
    assert!(map.contains_key("third-host"));

    // If all slots are actively held, map does not grow past max_entries.
    let _fourth = ssh_master_lock_for_bounded(&mut map, "fourth-host", 2);
    assert_eq!(map.len(), 2);
    assert!(Arc::ptr_eq(
        &active,
        map.get("active-host").expect("active")
    ));
}

#[tokio::test]
async fn local_exec_reports_duration_byte_counts_and_head_tail_truncation() {
    let cfg = ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 160,
    };
    let out = run_exec(
        &cfg,
        ExecRequest {
            command: "printf 'START_MARKER\n'; head -c 500 /dev/zero | tr '\0' 'A'; printf '\nEND_MARKER'".to_string(),
            host: None,
            cwd: None,
            timeout_secs: Some(5),
            env: None,
        },
    )
    .await
    .expect("exec should succeed");

    assert_eq!(out.exit_code, 0);
    assert!(out.truncated);
    assert!(out.stdout_bytes >= 500);
    assert_eq!(out.stderr_bytes, 0);
    assert!(out.duration_ms < 5_000);
    assert!(out.stdout.starts_with("START_MARKER"));
    assert!(out.stdout.ends_with("END_MARKER"));
    assert!(out.stdout.contains("bytes omitted"));
}
