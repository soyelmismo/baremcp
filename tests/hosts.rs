use std::fs;
use std::path::PathBuf;
use std::process::Command;

use baremcp::hosts::{list_hosts, parse_ssh_config_hosts};
use uuid::Uuid;

#[test]
fn parses_ssh_config_aliases_without_wildcards() {
    let cfg = r#"
# comment
Host *
    ServerAliveInterval 60

Host lampara prod-1
    HostName listo.click
    User root

Host dev-* !dev-bad staging
    User deploy
"#;
    assert_eq!(
        parse_ssh_config_hosts(cfg),
        vec!["lampara", "prod-1", "staging"]
    );
}

#[test]
fn parses_equals_syntax_inline_comments_quotes_and_filters_invalid_aliases() {
    let cfg = r#"
Host=eq-only
Host = eq-spaced eq-second # inline comment should be stripped
Host "quoted-1" 'quoted-2' "bad space"
Host -leading-dash user@-bad @nouser nouser@ a@b@c . .. host:22
Host local localhost valid-host # local aliases must be filtered
Host=inline-comment#trailing
HostName should-not-match
Host valid-host eq-only
"#;
    assert_eq!(
        parse_ssh_config_hosts(cfg),
        vec![
            "eq-only",
            "eq-spaced",
            "eq-second",
            "quoted-1",
            "quoted-2",
            "valid-host",
            "inline-comment",
        ]
    );
}

#[tokio::test]
async fn list_hosts_does_not_duplicate_local() {
    let test_name = "list_hosts_does_not_duplicate_local";
    if std::env::var_os("BAREMCP_HOSTS_CHILD").is_none() {
        let fake_home: PathBuf =
            std::env::temp_dir().join(format!("baremcp-home-{}", Uuid::new_v4()));
        let ssh_dir = fake_home.join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(
            ssh_dir.join("config"),
            "Host local localhost prod-1\nHost=prod-2 # comment\nHost prod-1\n",
        )
        .unwrap();

        let exe = std::env::current_exe().unwrap();
        let output = Command::new(exe)
            .arg("--exact")
            .arg(test_name)
            .arg("--nocapture")
            .env("BAREMCP_HOSTS_CHILD", "1")
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        let _ = fs::remove_dir_all(&fake_home);
        assert!(
            output.status.success(),
            "child test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let hosts = list_hosts().await;
    assert_eq!(hosts, vec!["local", "prod-1", "prod-2"]);
}
