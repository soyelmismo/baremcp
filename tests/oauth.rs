use std::sync::Arc;

use baremcp::executor::ExecConfig;
use baremcp::mcp::McpServer;
use baremcp::oauth::{
    base64url_encode, constant_time_eq, html_escape, is_safe_redirect_uri, verify_pkce,
};
use baremcp::transport::{HttpConfig, build_router};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn pkce_s256_and_plain_verify_correctly() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = base64url_encode(&Sha256::digest(verifier.as_bytes()));
    assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    assert!(verify_pkce(verifier, &challenge, "S256"));
    assert!(!verify_pkce("wrong-verifier", &challenge, "S256"));
    assert!(verify_pkce("plain-code", "plain-code", "plain"));
    assert!(!verify_pkce("other", "plain-code", "plain"));
}

#[test]
fn security_helpers_handle_edge_cases() {
    assert!(constant_time_eq(b"secret", b"secret"));
    assert!(!constant_time_eq(b"secret", b"secrex"));
    assert!(!constant_time_eq(b"short", b"longer"));

    assert_eq!(
        html_escape("<script>alert(\"x\")</script>"),
        "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"
    );

    assert!(is_safe_redirect_uri("https://claude.ai/api/mcp/callback"));
    assert!(is_safe_redirect_uri("http://localhost:3000/cb"));
    assert!(is_safe_redirect_uri("http://127.0.0.1:8080/cb"));
    assert!(!is_safe_redirect_uri("javascript:alert(1)"));
    assert!(!is_safe_redirect_uri("http://evil.example/cb"));
}

async fn raw_http_request(addr: std::net::SocketAddr, req: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("valid http response");
    let status = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("numeric status");
    (status, head.to_string(), body.to_string())
}

#[tokio::test]
async fn full_oauth_pkce_flow_and_mcp_auth_work_end_to_end() {
    let server = Arc::new(McpServer::new(ExecConfig {
        default_cwd: std::env::temp_dir(),
        default_timeout_secs: 10,
        max_output_bytes: 65536,
    }));
    let app = build_router(
        server,
        HttpConfig {
            token: Some("test-secret-key".into()),
            public_url: Some("https://mcp.example.test".into()),
        },
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. /mcp without token returns 401 + WWW-Authenticate resource_metadata
    let (status, head, _) = raw_http_request(
        addr,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert_eq!(status, 401);
    assert!(head.contains("https://mcp.example.test/.well-known/oauth-protected-resource"));

    // 2. Discovery metadata
    let (status, _, body) = raw_http_request(
        addr,
        "GET /.well-known/oauth-authorization-server HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    let meta: Value = serde_json::from_str(&body).expect("discovery json");
    assert_eq!(
        meta["token_endpoint"],
        "https://mcp.example.test/oauth/token"
    );

    // 3. Authorize with PKCE S256 & approve=1
    let verifier = "verifier-1234567890-abcdef";
    let challenge = base64url_encode(&Sha256::digest(verifier.as_bytes()));
    let auth_req = format!(
        "GET /oauth/authorize?client_id=pc&redirect_uri=https://client.test/cb&state=xyz&code_challenge={challenge}&code_challenge_method=S256&approve=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (status, head, _) = raw_http_request(addr, &auth_req).await;
    assert_eq!(status, 303);
    let location = head
        .lines()
        .find_map(|l| l.strip_prefix("location: "))
        .expect("location header");
    let code = location
        .split("code=")
        .nth(1)
        .expect("code param")
        .split('&')
        .next()
        .expect("code value");

    // 4. Exchange code for access_token
    let form = format!("grant_type=authorization_code&code={code}&code_verifier={verifier}");
    let tok_req = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    );
    let (status, _, body) = raw_http_request(addr, &tok_req).await;
    assert_eq!(status, 200);
    let tok: Value = serde_json::from_str(&body).expect("token json");
    assert_eq!(tok["access_token"], "test-secret-key");

    // 5. Call /mcp initialize with Bearer token
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
    let mcp_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-secret-key\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
        init_body.len()
    );
    let (status, _, body) = raw_http_request(addr, &mcp_req).await;
    assert_eq!(status, 200);
    let init: Value = serde_json::from_str(&body).expect("init json");
    assert_eq!(init["result"]["serverInfo"]["name"], "baremcp");

    handle.abort();
}
