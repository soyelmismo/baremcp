use baremcp::hosts::parse_ssh_config_hosts;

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
