use std::collections::HashMap;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

use super::crypto::random_hex;

const CODE_TTL: Duration = Duration::from_secs(600);
const CSRF_TTL: Duration = Duration::from_secs(600);
const CLIENT_TTL: Duration = Duration::from_secs(86_400);
const REFRESH_TOKEN_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

pub(crate) const TOKEN_TTL_SECS: u64 = 315_360_000;
const MAX_PENDING_CODES: usize = 1024;
const MAX_CSRF_TOKENS: usize = 1024;
const MAX_REFRESH_TOKENS: usize = 1024;
const MAX_CLIENTS: usize = 1024;
pub(crate) const MAX_REDIRECT_URIS_PER_CLIENT: usize = 16;
pub(crate) const MAX_CLIENT_ID_LEN: usize = 256;
pub(crate) const MAX_STATE_LEN: usize = 4096;

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub token: String,
    pub public_url: String,
}

impl OAuthConfig {
    pub fn normalized_issuer(&self) -> String {
        self.public_url.trim_end_matches('/').to_string()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AuthCode {
    pub(crate) client_id: String,
    pub(crate) redirect_uri: String,
    pub(crate) code_challenge: String,
    pub(crate) code_challenge_method: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct CsrfEntry {
    pub(crate) client_id: String,
    pub(crate) redirect_uri: String,
    pub(crate) state: Option<String>,
    pub(crate) code_challenge: String,
    pub(crate) code_challenge_method: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct RefreshTokenEntry {
    client_id: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct ClientEntry {
    redirect_uris: Vec<String>,
    expires_at: Instant,
}

pub(crate) enum RefreshRotateError {
    InvalidOrExpired,
    ClientMismatch,
    StoreFull,
}

pub(crate) struct OAuthState {
    issuer: String,
    token: String,
    codes: RwLock<HashMap<String, AuthCode>>,
    csrf_tokens: RwLock<HashMap<String, CsrfEntry>>,
    refresh_tokens: RwLock<HashMap<String, RefreshTokenEntry>>,
    clients: RwLock<HashMap<String, ClientEntry>>,
}

impl OAuthState {
    pub(crate) fn new(cfg: OAuthConfig) -> Self {
        Self {
            issuer: cfg.normalized_issuer(),
            token: cfg.token,
            codes: RwLock::new(HashMap::new()),
            csrf_tokens: RwLock::new(HashMap::new()),
            refresh_tokens: RwLock::new(HashMap::new()),
            clients: RwLock::new(HashMap::new()),
        }
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    pub(crate) async fn register_client(&self, redirect_uris: Vec<String>) -> String {
        let client_id = format!("mcp_{}", random_hex());
        let now = Instant::now();

        let mut clients = self.clients.write().await;
        clients.retain(|_, v| v.expires_at > now);
        while clients.len() >= MAX_CLIENTS {
            let oldest_key = clients
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(k, _)| k.clone());
            if let Some(key) = oldest_key {
                clients.remove(&key);
            } else {
                break;
            }
        }
        clients.insert(
            client_id.clone(),
            ClientEntry {
                redirect_uris,
                expires_at: now + CLIENT_TTL,
            },
        );
        client_id
    }

    pub(crate) async fn check_client_redirect_uri(
        &self,
        client_id: &str,
        redirect_uri: &str,
    ) -> bool {
        let now = Instant::now();
        let mut expired_client = false;
        {
            let clients = self.clients.read().await;
            if let Some(entry) = clients.get(client_id) {
                if entry.expires_at <= now {
                    expired_client = true;
                } else if entry.redirect_uris.is_empty()
                    || !entry.redirect_uris.iter().any(|u| u == redirect_uri)
                {
                    return false;
                }
            }
        }
        if expired_client {
            let mut clients = self.clients.write().await;
            clients.retain(|_, v| v.expires_at > now);
        }
        true
    }

    pub(crate) async fn create_csrf(
        &self,
        client_id: String,
        redirect_uri: String,
        state: Option<String>,
        code_challenge: String,
    ) -> Option<String> {
        let csrf_token = format!("csrf_{}", random_hex());
        let now = Instant::now();
        let mut csrf_tokens = self.csrf_tokens.write().await;
        csrf_tokens.retain(|_, v| v.expires_at > now);
        if csrf_tokens.len() >= MAX_CSRF_TOKENS {
            return None;
        }
        csrf_tokens.insert(
            csrf_token.clone(),
            CsrfEntry {
                client_id,
                redirect_uri,
                state,
                code_challenge,
                code_challenge_method: "S256".to_string(),
                expires_at: now + CSRF_TTL,
            },
        );
        Some(csrf_token)
    }

    pub(crate) async fn consume_csrf(&self, token: &str) -> Option<CsrfEntry> {
        let now = Instant::now();
        let mut csrf_tokens = self.csrf_tokens.write().await;
        csrf_tokens.retain(|_, v| v.expires_at > now);
        csrf_tokens.remove(token)
    }

    pub(crate) async fn create_auth_code(&self, entry: &CsrfEntry) -> Option<String> {
        let code = format!("code_{}", random_hex());
        let now = Instant::now();
        let mut codes = self.codes.write().await;
        codes.retain(|_, v| v.expires_at > now);
        if codes.len() >= MAX_PENDING_CODES {
            return None;
        }
        codes.insert(
            code.clone(),
            AuthCode {
                client_id: entry.client_id.clone(),
                redirect_uri: entry.redirect_uri.clone(),
                code_challenge: entry.code_challenge.clone(),
                code_challenge_method: entry.code_challenge_method.clone(),
                expires_at: now + CODE_TTL,
            },
        );
        Some(code)
    }

    pub(crate) async fn consume_auth_code(&self, code: &str) -> Option<AuthCode> {
        let now = Instant::now();
        let mut codes = self.codes.write().await;
        codes.retain(|_, v| v.expires_at > now);
        codes.remove(code)
    }

    pub(crate) async fn create_refresh_token(&self, client_id: String) -> Option<String> {
        let refresh_token = format!("ref_{}", random_hex());
        let now = Instant::now();
        let mut refresh_tokens = self.refresh_tokens.write().await;
        refresh_tokens.retain(|_, v| v.expires_at > now);
        if refresh_tokens.len() >= MAX_REFRESH_TOKENS {
            return None;
        }
        refresh_tokens.insert(
            refresh_token.clone(),
            RefreshTokenEntry {
                client_id,
                expires_at: now + REFRESH_TOKEN_TTL,
            },
        );
        Some(refresh_token)
    }

    pub(crate) async fn rotate_refresh_token(
        &self,
        token: &str,
        client_id: &str,
    ) -> Result<String, RefreshRotateError> {
        let now = Instant::now();
        let mut refresh_tokens = self.refresh_tokens.write().await;
        refresh_tokens.retain(|_, v| v.expires_at > now);
        let Some(entry) = refresh_tokens.remove(token) else {
            return Err(RefreshRotateError::InvalidOrExpired);
        };
        if client_id != entry.client_id {
            return Err(RefreshRotateError::ClientMismatch);
        }
        if refresh_tokens.len() >= MAX_REFRESH_TOKENS {
            return Err(RefreshRotateError::StoreFull);
        }
        let next_refresh = format!("ref_{}", random_hex());
        refresh_tokens.insert(
            next_refresh.clone(),
            RefreshTokenEntry {
                client_id: entry.client_id,
                expires_at: now + REFRESH_TOKEN_TTL,
            },
        );
        Ok(next_refresh)
    }
}
