use std::collections::BTreeMap;
use std::io::Cursor;

use baremcp::shell::{
    build_stdin_script, is_local_host, is_valid_env_key, read_capped, shell_quote,
    validate_ssh_host,
};

#[test]
fn validate_ssh_host_accepts_valid_hosts_and_ipv6() {
    let valid_hosts = [
        "prod-1",
        "example.com",
        "192.168.1.10",
        "user@host",
        "user.name_1-a@prod_1.example.com",
        "::1",
        "[::1]",
        "2001:db8::1",
        "[2001:db8::1]",
        "root@::1",
        "root@[2001:db8::1]",
    ];

    for host in valid_hosts {
        assert!(
            validate_ssh_host(host).is_ok(),
            "expected valid host '{host}' to pass"
        );
    }
}

#[test]
fn validate_ssh_host_rejects_malformed_and_dangerous_hosts() {
    let invalid_hosts = [
        "",
        "-oProxyCommand=id",
        "user@-hostname",
        "-user@host",
        "@host",
        "user@",
        "a@b@c",
        "[::1",
        "::1]",
        "[example.com]",
        "[[::1]]",
        "host:22",
        "user@host:22",
        ".",
        "..",
        "user@.",
        "user@..",
        "host with space",
        "host;id",
        "user!@host",
    ];

    for host in invalid_hosts {
        assert!(
            validate_ssh_host(host).is_err(),
            "expected invalid host '{host}' to fail"
        );
    }
}

#[tokio::test]
async fn read_capped_trims_incomplete_multibyte_utf8_on_truncation() {
    // 2-byte UTF-8: 'é' = [0xC3, 0xA9]
    let (out, trunc) = read_capped(Cursor::new("aé".as_bytes()), 2).await.unwrap();
    assert_eq!(out, "a");
    assert!(trunc);

    // 3-byte UTF-8: '€' = [0xE2, 0x82, 0xAC]
    let (out, trunc) = read_capped(Cursor::new("a€".as_bytes()), 3).await.unwrap();
    assert_eq!(out, "a");
    assert!(trunc);

    // 4-byte UTF-8: '😀' = [0xF0, 0x9F, 0x98, 0x80]
    let (out, trunc) = read_capped(Cursor::new("a😀".as_bytes()), 4).await.unwrap();
    assert_eq!(out, "a");
    assert!(trunc);

    // Exact char boundary followed by more data keeps the complete char
    let (out, trunc) = read_capped(Cursor::new("€x".as_bytes()), 3).await.unwrap();
    assert_eq!(out, "€");
    assert!(trunc);

    // Earlier invalid byte preserved while trailing incomplete sequence is trimmed
    let data = [0xFFu8, 0xE2, 0x82, 0xAC];
    let (out, trunc) = read_capped(Cursor::new(&data[..]), 3).await.unwrap();
    assert_eq!(out, "\u{FFFD}");
    assert!(trunc);

    // Zero cap does not panic
    let (out, trunc) = read_capped(Cursor::new("hello".as_bytes()), 0)
        .await
        .unwrap();
    assert_eq!(out, "");
    assert!(trunc);

    // Non-truncated full read
    let (out, trunc) = read_capped(Cursor::new("a€😀".as_bytes()), 64)
        .await
        .unwrap();
    assert_eq!(out, "a€😀");
    assert!(!trunc);
}

#[test]
fn basic_shell_helpers_behave_as_expected() {
    assert!(is_local_host(None));
    assert!(is_local_host(Some("")));
    assert!(is_local_host(Some("local")));
    assert!(is_local_host(Some("localhost")));
    assert!(!is_local_host(Some("prod-1")));

    assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    assert!(is_valid_env_key("_FOO_1"));
    assert!(!is_valid_env_key("1FOO"));
    assert!(!is_valid_env_key("FOO-BAR"));

    let mut env = BTreeMap::new();
    env.insert("VALID_KEY".to_string(), "val'1".to_string());
    env.insert("BAD-KEY".to_string(), "ignored".to_string());
    let script = build_stdin_script("echo hi", Some("/tmp/a b"), Some(&env), true);
    assert!(script.contains("export VALID_KEY='val'\\''1'\n"));
    assert!(!script.contains("BAD-KEY"));
    assert!(script.contains("cd -- '/tmp/a b' || exit 1\n"));
    assert!(script.ends_with("echo hi\n"));
}

#[cfg(unix)]
mod unix_socket_tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use baremcp::shell::ssh_control_socket_path;
    use uuid::Uuid;

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run_child_test(test_name: &str, xdg_runtime_dir: &Path) {
        let exe = std::env::current_exe().unwrap();
        let output = Command::new(exe)
            .arg("--exact")
            .arg(test_name)
            .arg("--nocapture")
            .env("BAREMCP_SOCKET_CHILD", "1")
            .env("XDG_RUNTIME_DIR", xdg_runtime_dir)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child test {test_name} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn ssh_control_socket_path_uses_xdg_runtime_dir_with_0700() {
        let test_name = "unix_socket_tests::ssh_control_socket_path_uses_xdg_runtime_dir_with_0700";
        if std::env::var_os("BAREMCP_SOCKET_CHILD").is_none() {
            let xdg = PathBuf::from(format!(
                "/tmp/bm-xdg-{}",
                &Uuid::new_v4().simple().to_string()[..8]
            ));
            fs::create_dir_all(&xdg).unwrap();
            run_child_test(test_name, &xdg);
            let _ = fs::remove_dir_all(&xdg);
            return;
        }

        let xdg = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
        let sock = ssh_control_socket_path("prod-1").unwrap();
        let sock_str = sock.to_str().unwrap();
        assert!(sock_str.len() <= 88);
        assert!(!sock_str.contains('%'));
        assert!(!sock_str.chars().any(char::is_whitespace));
        assert!(sock.starts_with(xdg.join("baremcp-ssh")));

        let parent = sock.parent().unwrap();
        let meta = fs::symlink_metadata(parent).unwrap();
        assert!(!meta.file_type().is_symlink());
        assert!(meta.file_type().is_dir());
        assert_eq!(meta.mode() & 0o777, 0o700);
        let my_uid = fs::metadata("/proc/self").unwrap().uid();
        assert_eq!(meta.uid(), my_uid);
    }

    #[test]
    fn ssh_control_socket_path_falls_back_on_long_percent_or_space_xdg() {
        let test_name =
            "unix_socket_tests::ssh_control_socket_path_falls_back_on_long_percent_or_space_xdg";
        if std::env::var_os("BAREMCP_SOCKET_CHILD").is_none() {
            let long_dir = make_temp_dir(&format!("long-{}", "a".repeat(70)));
            run_child_test(test_name, &long_dir);
            let _ = fs::remove_dir_all(&long_dir);

            let pct_dir = make_temp_dir("pct%dir");
            run_child_test(test_name, &pct_dir);
            let _ = fs::remove_dir_all(&pct_dir);

            let space_dir = make_temp_dir("space dir");
            run_child_test(test_name, &space_dir);
            let _ = fs::remove_dir_all(&space_dir);
            return;
        }

        let my_uid = fs::metadata("/proc/self").unwrap().uid();
        let sock = ssh_control_socket_path("prod-1").unwrap();
        let sock_str = sock.to_str().unwrap();
        assert!(sock_str.len() <= 88);
        assert!(!sock_str.contains('%'));
        assert!(!sock_str.chars().any(char::is_whitespace));
        assert!(
            sock.starts_with(format!("/tmp/bm-{my_uid}")),
            "expected fallback to /tmp/bm-{my_uid}, got {sock_str}"
        );
    }

    #[test]
    fn ssh_control_socket_path_rejects_symlink_dir() {
        let test_name = "unix_socket_tests::ssh_control_socket_path_rejects_symlink_dir";
        if std::env::var_os("BAREMCP_SOCKET_CHILD").is_none() {
            let xdg = PathBuf::from(format!(
                "/tmp/bm-sym-{}",
                &Uuid::new_v4().simple().to_string()[..8]
            ));
            let target = PathBuf::from(format!(
                "/tmp/bm-tgt-{}",
                &Uuid::new_v4().simple().to_string()[..8]
            ));
            fs::create_dir_all(&xdg).unwrap();
            fs::create_dir_all(&target).unwrap();
            symlink(&target, xdg.join("baremcp-ssh")).unwrap();
            run_child_test(test_name, &xdg);
            let _ = fs::remove_dir_all(&xdg);
            let _ = fs::remove_dir_all(&target);
            return;
        }

        let err = ssh_control_socket_path("prod-1").unwrap_err();
        assert!(
            err.contains("symlink"),
            "expected symlink error, got: {err}"
        );
    }

    #[test]
    fn ssh_control_socket_path_rejects_non_0700_dir() {
        let test_name = "unix_socket_tests::ssh_control_socket_path_rejects_non_0700_dir";
        if std::env::var_os("BAREMCP_SOCKET_CHILD").is_none() {
            let xdg = PathBuf::from(format!(
                "/tmp/bm-mod-{}",
                &Uuid::new_v4().simple().to_string()[..8]
            ));
            let sock_dir = xdg.join("baremcp-ssh");
            fs::create_dir_all(&sock_dir).unwrap();
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755)).unwrap();
            run_child_test(test_name, &xdg);
            let _ = fs::remove_dir_all(&xdg);
            return;
        }

        let err = ssh_control_socket_path("prod-1").unwrap_err();
        assert!(err.contains("0700"), "expected mode 0700 error, got: {err}");
    }
}

#[test]
fn ssh_strict_host_key_checking_defaults_to_accept_new_and_supports_yes() {
    use baremcp::shell::ssh_strict_host_key_checking_from;

    assert_eq!(
        ssh_strict_host_key_checking_from(None),
        "StrictHostKeyChecking=accept-new"
    );
    assert_eq!(
        ssh_strict_host_key_checking_from(Some("no")),
        "StrictHostKeyChecking=accept-new"
    );
    assert_eq!(
        ssh_strict_host_key_checking_from(Some("yes")),
        "StrictHostKeyChecking=yes"
    );
    assert_eq!(
        ssh_strict_host_key_checking_from(Some(" 1 ")),
        "StrictHostKeyChecking=yes"
    );
    assert_eq!(
        ssh_strict_host_key_checking_from(Some("TRUE")),
        "StrictHostKeyChecking=yes"
    );
}

#[tokio::test]
async fn read_head_tail_preserves_head_and_tail_with_utf8_boundaries() {
    use baremcp::shell::read_head_tail_cancelable;

    let (_tx, rx) = tokio::sync::watch::channel(false);
    let payload = format!("HEADER-START\n{}\nFINAL-ERROR-LINE", "x".repeat(400));
    let res = read_head_tail_cancelable(Cursor::new(payload.as_bytes()), 120, rx.clone())
        .await
        .expect("read_head_tail_cancelable");
    assert!(res.truncated);
    assert_eq!(res.total_bytes, payload.len());
    assert!(res.text.starts_with("HEADER-START"));
    assert!(res.text.ends_with("FINAL-ERROR-LINE"));
    assert!(res.text.contains("bytes omitted"));

    // Multibyte UTF-8 at cut boundaries does not produce replacement chars
    let utf8_payload = "é".repeat(100);
    let res_utf8 = read_head_tail_cancelable(Cursor::new(utf8_payload.as_bytes()), 41, rx.clone())
        .await
        .expect("utf8 head tail");
    assert!(res_utf8.truncated);
    assert_eq!(res_utf8.total_bytes, utf8_payload.len());
    assert!(!res_utf8.text.contains('\u{FFFD}'));

    // Non-truncated read keeps full text without marker
    let short = "short-ok";
    let res_short = read_head_tail_cancelable(Cursor::new(short.as_bytes()), 64, rx)
        .await
        .expect("short read");
    assert!(!res_short.truncated);
    assert_eq!(res_short.text, short);
    assert_eq!(res_short.total_bytes, short.len());
}
