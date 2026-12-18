use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue};
use baremcp::executor::ExecConfig;
use baremcp::mcp::McpServer;
use baremcp::oauth::{
    FixedWindowRateLimiter, base64url_encode, constant_time_eq, html_escape, is_safe_redirect_uri,
    rate_limit_bucket_key_for_peer, verify_pkce,
};
use baremcp::transport::{HttpConfig, build_router};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const VALID_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const VALID_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[test]
fn pkce_s256_enforced_and_plain_rejected() {
    let challenge = base64url_encode(&Sha256::digest(VALID_VERIFIER.as_bytes()));
    assert_eq!(challenge, VALID_CHALLENGE);
    assert!(verify_pkce(VALID_VERIFIER, &challenge, "S256"));
    assert!(!verify_pkce(
        "wrong-verifier-with-sufficient-length-1234567890",
        &challenge,
        "S256"
    ));
    // Empty challenge, short verifier, and plain/unknown methods must be rejected.
    assert!(!verify_pkce(VALID_VERIFIER, "", "S256"));
    assert!(!verify_pkce("too-short", &challenge, "S256"));
    assert!(!verify_pkce(VALID_VERIFIER, VALID_VERIFIER, "plain"));
    assert!(!verify_pkce(VALID_VERIFIER, VALID_VERIFIER, "unknown"));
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
    assert!(is_safe_redirect_uri("http://[::1]:8080/cb"));

    assert!(!is_safe_redirect_uri("javascript:alert(1)"));
    assert!(!is_safe_redirect_uri("http://evil.example/cb"));
    assert!(!is_safe_redirect_uri("http://localhost.evil.com/cb"));
    assert!(!is_safe_redirect_uri("http://127.0.0.1.evil.com/cb"));
    assert!(!is_safe_redirect_uri("http://localhost@evil.com/cb"));
    assert!(!is_safe_redirect_uri("https://client.test/cb#frag"));
    assert!(!is_safe_redirect_uri("https://"));
    assert!(!is_safe_redirect_uri("https://client.test/cb\r\nX: 1"));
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

fn extract_csrf_token(html: &str) -> String {
    let marker = r#"name="csrf_token" value=""#;
    let rest = html.split_once(marker).expect("csrf hidden input").1;
    rest.split_once('"').expect("closing quote").0.to_string()
}

fn extract_code_from_location(head: &str) -> String {
    let location = head
        .lines()
        .find_map(|l| l.strip_prefix("location: "))
        .expect("location header");
    location
        .split("code=")
        .nth(1)
        .expect("code param")
        .split('&')
        .next()
        .expect("code value")
        .to_string()
}

async fn spawn_test_app() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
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
    (addr, handle)
}

#[tokio::test]
async fn full_oauth_pkce_flow_refresh_rotation_and_mcp_auth_work_end_to_end() {
    let (addr, handle) = spawn_test_app().await;

    // 1. /mcp without token returns 401 + WWW-Authenticate resource_metadata
    let (status, head, _) = raw_http_request(
        addr,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert_eq!(status, 401);
    assert!(head.contains("https://mcp.example.test/.well-known/oauth-protected-resource"));

    // 2. Discovery metadata advertises only S256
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
    assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));

    // 3. Dynamic client registration persists redirect_uris
    let reg_body = r#"{"client_name":"Test Client","redirect_uris":["https://client.test/cb"]}"#;
    let reg_req = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reg_body}",
        reg_body.len()
    );
    let (status, _, body) = raw_http_request(addr, &reg_req).await;
    assert_eq!(status, 201);
    let reg: Value = serde_json::from_str(&body).expect("register json");
    let client_id = reg["client_id"].as_str().expect("client_id").to_string();

    // 4. GET /oauth/authorize?approve=1 does NOT auto-approve; returns form with security headers
    let auth_req = format!(
        "GET /oauth/authorize?client_id={client_id}&redirect_uri=https://client.test/cb&state=xyz&code_challenge={VALID_CHALLENGE}&code_challenge_method=S256&approve=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (status, head, body) = raw_http_request(addr, &auth_req).await;
    assert_eq!(status, 200);
    let head_lower = head.to_ascii_lowercase();
    assert!(head_lower.contains("x-frame-options: deny"));
    assert!(head_lower.contains("content-security-policy: frame-ancestors 'none'"));
    assert!(head_lower.contains("cache-control: no-store"));
    let csrf = extract_csrf_token(&body);

    // 5. POST /oauth/authorize with valid csrf_token + owner_token issues code
    let approve_form = format!("csrf_token={csrf}&owner_token=test-secret-key");
    let approve_req = format!(
        "POST /oauth/authorize HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{approve_form}",
        approve_form.len()
    );
    let (status, head, _) = raw_http_request(addr, &approve_req).await;
    assert_eq!(status, 303);
    let code = extract_code_from_location(&head);

    // Reusing the same CSRF token must fail
    let (status, _, _) = raw_http_request(addr, &approve_req).await;
    assert_eq!(status, 403);

    // 6. Exchange code for access_token + refresh_token
    let form = format!(
        "grant_type=authorization_code&code={code}&code_verifier={VALID_VERIFIER}&client_id={client_id}&redirect_uri=https%3A%2F%2Fclient.test%2Fcb"
    );
    let tok_req = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    );
    let (status, _, body) = raw_http_request(addr, &tok_req).await;
    assert_eq!(status, 200);
    let tok: Value = serde_json::from_str(&body).expect("token json");
    assert_eq!(tok["access_token"], "test-secret-key");
    let refresh_1 = tok["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_string();

    // 7. Refresh token rotates and rejects reuse or wrong client_id
    let ref_form =
        format!("grant_type=refresh_token&refresh_token={refresh_1}&client_id={client_id}");
    let ref_req = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ref_form}",
        ref_form.len()
    );
    let (status, _, body) = raw_http_request(addr, &ref_req).await;
    assert_eq!(status, 200);
    let tok2: Value = serde_json::from_str(&body).expect("refresh json");
    assert_eq!(tok2["access_token"], "test-secret-key");
    let refresh_2 = tok2["refresh_token"]
        .as_str()
        .expect("rotated refresh")
        .to_string();
    assert_ne!(refresh_1, refresh_2);

    // Reusing old refresh_1 must fail
    let (status, _, _) = raw_http_request(addr, &ref_req).await;
    assert_eq!(status, 400);

    // 8. Call /mcp initialize with Bearer token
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

#[tokio::test]
async fn oauth_rejects_auth_bypasses_mismatches_and_downgrades() {
    let (addr, handle) = spawn_test_app().await;

    // 1. Refresh token without valid token must fail (prevents unauthenticated bypass)
    let bad_ref = "grant_type=refresh_token";
    let req = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_ref}",
        bad_ref.len()
    );
    let (status, _, _) = raw_http_request(addr, &req).await;
    assert_eq!(status, 400);

    let forged_ref = "grant_type=refresh_token&refresh_token=ref_forged&client_id=pc";
    let req = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{forged_ref}",
        forged_ref.len()
    );
    let (status, _, _) = raw_http_request(addr, &req).await;
    assert_eq!(status, 400);

    // 2. Missing PKCE or plain PKCE must fail at /oauth/authorize
    let (status, _, _) = raw_http_request(
        addr,
        "GET /oauth/authorize?client_id=pc&redirect_uri=https://client.test/cb HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 400);

    let plain_req = format!(
        "GET /oauth/authorize?client_id=pc&redirect_uri=https://client.test/cb&code_challenge={VALID_CHALLENGE}&code_challenge_method=plain HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = raw_http_request(addr, &plain_req).await;
    assert_eq!(status, 400);

    // 3. Register rejects unsafe redirect_uri; authorize rejects unregistered redirect_uri for registered client
    let bad_reg = r#"{"client_name":"Evil","redirect_uris":["http://localhost.evil.com/cb"]}"#;
    let req = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_reg}",
        bad_reg.len()
    );
    let (status, _, _) = raw_http_request(addr, &req).await;
    assert_eq!(status, 400);

    let ok_reg = r#"{"client_name":"Good","redirect_uris":["https://good.test/cb"]}"#;
    let req = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok_reg}",
        ok_reg.len()
    );
    let (status, _, body) = raw_http_request(addr, &req).await;
    assert_eq!(status, 201);
    let reg: Value = serde_json::from_str(&body).expect("reg json");
    let client_id = reg["client_id"].as_str().expect("client_id");

    let mismatch_reg_req = format!(
        "GET /oauth/authorize?client_id={client_id}&redirect_uri=https://other.test/cb&code_challenge={VALID_CHALLENGE}&code_challenge_method=S256 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = raw_http_request(addr, &mismatch_reg_req).await;
    assert_eq!(status, 400);

    // 4. Wrong owner_token returns 403
    let auth_req = format!(
        "GET /oauth/authorize?client_id={client_id}&redirect_uri=https://good.test/cb&code_challenge={VALID_CHALLENGE}&code_challenge_method=S256 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (status, _, body) = raw_http_request(addr, &auth_req).await;
    assert_eq!(status, 200);
    let csrf = extract_csrf_token(&body);

    let bad_owner = format!("csrf_token={csrf}&owner_token=wrong-secret");
    let req = format!(
        "POST /oauth/authorize HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_owner}",
        bad_owner.len()
    );
    let (status, _, _) = raw_http_request(addr, &req).await;
    assert_eq!(status, 403);

    // 5. Mismatched redirect_uri or client_id at /oauth/token must fail
    let (status, _, body) = raw_http_request(addr, &auth_req).await;
    assert_eq!(status, 200);
    let csrf = extract_csrf_token(&body);

    let ok_owner = format!("csrf_token={csrf}&owner_token=test-secret-key");
    let req = format!(
        "POST /oauth/authorize HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok_owner}",
        ok_owner.len()
    );
    let (status, head, _) = raw_http_request(addr, &req).await;
    assert_eq!(status, 303);
    let code = extract_code_from_location(&head);

    let bad_tok = format!(
        "grant_type=authorization_code&code={code}&code_verifier={VALID_VERIFIER}&client_id=wrong-client&redirect_uri=https%3A%2F%2Fgood.test%2Fcb"
    );
    let req = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_tok}",
        bad_tok.len()
    );
    let (status, _, _) = raw_http_request(addr, &req).await;
    assert_eq!(status, 400);

    handle.abort();
}

#[tokio::test]
async fn oauth_enforces_map_capacity_limits() {
    let (addr, handle) = spawn_test_app().await;

    // Register a valid client first (fail-closed in v0.9.1)
    let reg_body = r#"{"client_name":"Cap","redirect_uris":["https://client.test/cb"]}"#;
    let reg_req = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reg_body}",
        reg_body.len()
    );
    let (status, _, body) = raw_http_request(addr, &reg_req).await;
    assert_eq!(status, 201);
    let reg_json: Value = serde_json::from_str(&body).expect("reg json");
    let cid = reg_json["client_id"].as_str().expect("client_id");

    // Fill MAX_CSRF_TOKENS (1024) entries across distinct IP buckets, then verify 1025th returns 503
    for i in 0..1024 {
        let auth_req = format!(
            "GET /oauth/authorize?client_id={cid}&redirect_uri=https://client.test/cb&code_challenge={VALID_CHALLENGE}&code_challenge_method=S256 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.1.{}.{}\r\nConnection: close\r\n\r\n",
            i / 256,
            i % 256
        );
        let (status, _, _) = raw_http_request(addr, &auth_req).await;
        assert_eq!(status, 200);
    }
    let overflow_req = format!(
        "GET /oauth/authorize?client_id={cid}&redirect_uri=https://client.test/cb&code_challenge={VALID_CHALLENGE}&code_challenge_method=S256 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.9.9.9\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = raw_http_request(addr, &overflow_req).await;
    assert_eq!(status, 503);

    handle.abort();
}

#[tokio::test]
async fn register_rejects_malformed_json_empty_uris_rate_limits_and_rejects_when_full() {
    let (addr, handle) = spawn_test_app().await;

    // 1. Malformed JSON returns 400 invalid_client_metadata
    let malformed = "{not-valid-json";
    let req = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{malformed}",
        malformed.len()
    );
    let (status, _, body) = raw_http_request(addr, &req).await;
    assert_eq!(status, 400);
    let err: Value = serde_json::from_str(&body).expect("error json");
    assert_eq!(err["error"], "invalid_client_metadata");

    // 2. Empty redirect_uris returns 400 invalid_client_metadata
    let empty_uris = r#"{"client_name":"No URIs","redirect_uris":[]}"#;
    let req = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.2\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{empty_uris}",
        empty_uris.len()
    );
    let (status, _, body) = raw_http_request(addr, &req).await;
    assert_eq!(status, 400);
    let err: Value = serde_json::from_str(&body).expect("error json");
    assert_eq!(err["error"], "invalid_client_metadata");

    // 3. Valid registration emits public PKCE client without decorative client_secret
    let first_body = r#"{"client_name":"First","redirect_uris":["https://first.test/cb"]}"#;
    let first_req = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.3\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{first_body}",
        first_body.len()
    );
    let (status, headers, body) = raw_http_request(addr, &first_req).await;
    assert_eq!(status, 201);
    assert!(
        !headers
            .to_ascii_lowercase()
            .contains("access-control-allow-origin"),
        "OAuth routes must not emit wildcard CORS headers: {headers}"
    );
    let first_json: Value = serde_json::from_str(&body).expect("first client json");
    assert!(first_json.get("client_secret").is_none());
    assert_eq!(first_json["token_endpoint_auth_method"], "none");
    let first_client_id = first_json["client_id"]
        .as_str()
        .expect("first client_id")
        .to_string();

    // 4. Rate-limit kicks in (429) on burst from a single IP
    let burst_body = r#"{"client_name":"Burst","redirect_uris":["https://burst.test/cb"]}"#;
    let mut got_429 = false;
    for _ in 0..65 {
        let req = format!(
            "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.77\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{burst_body}",
            burst_body.len()
        );
        let (st, _, _) = raw_http_request(addr, &req).await;
        if st == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "expected 429 rate-limit on /oauth/register burst");

    // 5. Filling MAX_CLIENTS (1024) across distinct IPs rejects (503) instead of evicting first_client_id
    let other_body = r#"{"client_name":"Other","redirect_uris":["https://other.test/cb"]}"#;
    let mut got_503 = false;
    for i in 0..1030 {
        let req = format!(
            "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.2.{}.{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{other_body}",
            i / 256,
            i % 256,
            other_body.len()
        );
        let (st, _, _) = raw_http_request(addr, &req).await;
        if st == 503 {
            got_503 = true;
            break;
        }
        assert_eq!(st, 201);
    }
    assert!(got_503, "expected 503 when MAX_CLIENTS is full");

    // First client was NOT evicted and still rejects mismatched redirect_uri
    let mismatch = format!(
        "GET /oauth/authorize?client_id={first_client_id}&redirect_uri=https://different.test/cb&code_challenge={VALID_CHALLENGE}&code_challenge_method=S256 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.99\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = raw_http_request(addr, &mismatch).await;
    assert_eq!(status, 400);

    handle.abort();
}

#[tokio::test]
async fn oauth_v091_hardening_fail_closed_origin_body_limit_and_no_query_token() {
    let (addr, handle) = spawn_test_app().await;

    // 1. Unregistered client_id is rejected (fail-closed)
    let unreg = format!(
        "GET /oauth/authorize?client_id=unknown-client&redirect_uri=https://evil.test/cb&code_challenge={VALID_CHALLENGE}&code_challenge_method=S256 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (st, _, _) = raw_http_request(addr, &unreg).await;
    assert_eq!(st, 400);

    // 2. Missing client_id is rejected (no mcp-client fallback)
    let missing_cid = format!(
        "GET /oauth/authorize?redirect_uri=https://evil.test/cb&code_challenge={VALID_CHALLENGE}&code_challenge_method=S256 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (st, _, _) = raw_http_request(addr, &missing_cid).await;
    assert_eq!(st, 400);

    // 3. Cross-origin POST /oauth/authorize is rejected (403)
    let post_body = "csrf_token=fake&owner_token=test-oauth-secret";
    let cross_origin = format!(
        "POST /oauth/authorize HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{post_body}",
        post_body.len()
    );
    let (st, _, _) = raw_http_request(addr, &cross_origin).await;
    assert_eq!(st, 403);

    let cross_site = format!(
        "POST /oauth/authorize HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{post_body}",
        post_body.len()
    );
    let (st, _, _) = raw_http_request(addr, &cross_site).await;
    assert_eq!(st, 403);

    // 4. Oversized (>64 KiB) /oauth/register body is rejected (413)
    let big = "a".repeat(70 * 1024);
    let big_req = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
        big.len()
    );
    let (st, _, _) = raw_http_request(addr, &big_req).await;
    assert_eq!(st, 413);

    // 5. Query-string ?token= and ?api_key= are rejected on /mcp (401)
    let qs_tok =
        "GET /mcp?token=test-oauth-secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let (st, _, _) = raw_http_request(addr, qs_tok).await;
    assert_eq!(st, 401);

    let qs_key = "GET /mcp?api_key=test-oauth-secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let (st, _, _) = raw_http_request(addr, qs_key).await;
    assert_eq!(st, 401);

    handle.abort();
}

#[test]
fn rate_limit_bucket_key_ignores_spoofed_headers_from_non_loopback_peer() {
    let mut headers = HeaderMap::new();
    headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.99"));
    headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.42"));

    let remote_peer: std::net::SocketAddr = "192.0.2.10:54321".parse().expect("remote addr");
    assert_eq!(
        rate_limit_bucket_key_for_peer(&headers, Some(remote_peer)),
        "192.0.2.10"
    );

    let loopback_peer: std::net::SocketAddr = "127.0.0.1:54321".parse().expect("loopback addr");
    assert_eq!(
        rate_limit_bucket_key_for_peer(&headers, Some(loopback_peer)),
        "203.0.113.99"
    );

    // IPv6 addresses in the same /64 must share one rate-limit bucket
    let v6_a: std::net::SocketAddr = "[2001:db8:abcd:1234::1]:443".parse().expect("v6 a");
    let v6_b: std::net::SocketAddr = "[2001:db8:abcd:1234:ffff::99]:443".parse().expect("v6 b");
    assert_eq!(
        rate_limit_bucket_key_for_peer(&headers, Some(v6_a)),
        "2001:db8:abcd:1234::/64"
    );
    assert_eq!(
        rate_limit_bucket_key_for_peer(&headers, Some(v6_b)),
        "2001:db8:abcd:1234::/64"
    );
}

#[test]
fn rate_limiter_evicts_oldest_bucket_instead_of_global_lockout() {
    let limiter =
        FixedWindowRateLimiter::with_max_buckets(std::time::Duration::from_secs(60), 2, 2);
    assert!(limiter.check("ip-a"));
    assert!(limiter.check("ip-b"));
    // Filling beyond max_buckets must evict the oldest bucket instead of globally locking out ip-c.
    assert!(limiter.check("ip-c"));
    assert!(limiter.check("ip-c"));
    assert!(!limiter.check("ip-c"));
}

#[tokio::test]
async fn refresh_token_client_mismatch_preserves_token_and_token_endpoint_is_rate_limited() {
    let (addr, handle) = spawn_test_app().await;

    // Register client
    let reg_body = r#"{"client_name":"Test","redirect_uris":["https://client.test/cb"]}"#;
    let reg_req = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.11\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reg_body}",
        reg_body.len()
    );
    let (st, _, body) = raw_http_request(addr, &reg_req).await;
    assert_eq!(st, 201);
    let client_id = serde_json::from_str::<Value>(&body).expect("json")["client_id"]
        .as_str()
        .expect("client_id")
        .to_string();

    // GET + POST /oauth/authorize
    let get_auth = format!(
        "GET /oauth/authorize?client_id={client_id}&redirect_uri=https://client.test/cb&code_challenge={VALID_CHALLENGE}&code_challenge_method=S256 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.11\r\nConnection: close\r\n\r\n"
    );
    let (st, _, html) = raw_http_request(addr, &get_auth).await;
    assert_eq!(st, 200);
    let csrf = extract_csrf_token(&html);

    let approve_form = format!("csrf_token={csrf}&owner_token=test-secret-key");
    let post_auth = format!(
        "POST /oauth/authorize HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.11\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{approve_form}",
        approve_form.len()
    );
    let (st, head, _) = raw_http_request(addr, &post_auth).await;
    assert_eq!(st, 303);
    let code = extract_code_from_location(&head);

    // Exchange code for refresh token
    let tok_form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=https://client.test/cb&client_id={client_id}&code_verifier={VALID_VERIFIER}"
    );
    let tok_req = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.11\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tok_form}",
        tok_form.len()
    );
    let (st, _, body) = raw_http_request(addr, &tok_req).await;
    assert_eq!(st, 200);
    let refresh_1 = serde_json::from_str::<Value>(&body).expect("json")["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_string();

    // Wrong client_id must fail (400) WITHOUT destroying refresh_1
    let bad_client =
        format!("grant_type=refresh_token&refresh_token={refresh_1}&client_id=wrong-client-id");
    let bad_req = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.11\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_client}",
        bad_client.len()
    );
    let (st, _, _) = raw_http_request(addr, &bad_req).await;
    assert_eq!(st, 400);

    // Correct client_id must still succeed with refresh_1
    let good_client =
        format!("grant_type=refresh_token&refresh_token={refresh_1}&client_id={client_id}");
    let good_req = format!(
        "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.11\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{good_client}",
        good_client.len()
    );
    let (st, _, _) = raw_http_request(addr, &good_req).await;
    assert_eq!(
        st, 200,
        "valid refresh token must survive a mismatched client_id attempt"
    );

    // Burst on /oauth/token from a single IP must trigger 429
    let mut got_429 = false;
    let probe = "grant_type=refresh_token&refresh_token=ref_probe&client_id=c";
    for _ in 0..70 {
        let req = format!(
            "POST /oauth/token HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.88\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{probe}",
            probe.len()
        );
        let (st, _, _) = raw_http_request(addr, &req).await;
        if st == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "expected 429 rate-limit on /oauth/token burst");

    handle.abort();
}
