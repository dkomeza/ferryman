//! Dashboard login with GitHub OAuth and server-side sessions (DESIGN.md §4 "Dashboard login").
//!
//! `/auth/login` redirects to GitHub with a random `state` (also kept in a short-lived
//! cookie); `/auth/callback` exchanges the code, reads `/user`, and admits only IDs listed in
//! `admin_github_ids`. The GitHub token is used once and dropped. The session cookie holds
//! 256 random bits; only their SHA-256 is stored, next to a per-session CSRF token that
//! every `/ui-api` call must echo in `X-Ferryman-Csrf`.

use std::sync::LazyLock;

use anyhow::{Context, Result, bail};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{AppendHeaders, Html, IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use subtle::ConstantTimeEq;

use crate::{config::Config, db::now_s, server::AppState};

pub const SESSION_COOKIE: &str = "__Host-fm_session";
const STATE_COOKIE: &str = "__Host-fm_oauth_state";
const SESSION_TTL_S: i64 = 7 * 86_400;

static HTTP: LazyLock<reqwest::Client> = LazyLock::new(crate::github::http_client);

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::fill(&mut buf[..]);
    hex::encode(buf)
}

fn hash(v: &str) -> Vec<u8> {
    Sha256::digest(v.as_bytes()).to_vec()
}

/// Value of cookie `name` from the request's `Cookie` headers.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn set_cookie(name: &str, value: &str, same_site: &str, max_age: i64) -> String {
    format!("{name}={value}; Path=/; HttpOnly; Secure; SameSite={same_site}; Max-Age={max_age}")
}

/// `https://<dashboard_host>`, or plain http for local development on localhost.
fn dashboard_origin(cfg: &Config) -> String {
    let host = &cfg.dashboard_host;
    let local = host == "localhost" || host.starts_with("localhost:") || host.starts_with("127.");
    format!("{}://{host}", if local { "http" } else { "https" })
}

fn page(status: StatusCode, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>Ferryman</title>\
         <body style=\"font-family:system-ui;max-width:32rem;margin:4rem auto\">\
         <h1>{title}</h1><p>{body}</p><p><a href=\"/\">Back to Ferryman</a></p>"
    );
    (status, Html(html)).into_response()
}

// ---------------------------------------------------------------------------
// OAuth

pub async fn login(State(st): State<AppState>) -> Response {
    let Some((client_id, _)) = &st.cfg.github_oauth else {
        return page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Login is not configured",
            "Set FERRYMAN_GITHUB_CLIENT_ID and FERRYMAN_GITHUB_CLIENT_SECRET.",
        );
    };
    let state = random_hex(16);
    let redirect_uri = format!("{}/auth/callback", dashboard_origin(&st.cfg));
    let mut url = reqwest::Url::parse(&format!("{}/login/oauth/authorize", st.cfg.github_web_url))
        .expect("valid github_web_url");
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("state", &state)
        .append_pair("allow_signup", "false");
    // Lax, not Strict: the callback is a top-level navigation coming from github.com.
    (
        [(
            header::SET_COOKIE,
            set_cookie(STATE_COOKIE, &state, "Lax", 600),
        )],
        Redirect::to(url.as_str()),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct GitHubUser {
    id: u64,
    login: String,
}

pub async fn callback(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<Callback>,
) -> Response {
    let clear_state = (header::SET_COOKIE, set_cookie(STATE_COOKIE, "", "Lax", 0));
    if let Some(e) = q.error_description {
        return page(StatusCode::BAD_REQUEST, "Login failed", &html_escape(&e));
    }
    let expected = cookie(&headers, STATE_COOKIE).unwrap_or_default();
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return page(
            StatusCode::BAD_REQUEST,
            "Login failed",
            "Missing code or state.",
        );
    };
    if expected.is_empty() || !bool::from(expected.as_bytes().ct_eq(state.as_bytes())) {
        return page(
            StatusCode::BAD_REQUEST,
            "Login failed",
            "The login link expired or was opened in another browser. Try again.",
        );
    }
    let user = match github_user(&st.cfg, &code).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "github login failed");
            return page(
                StatusCode::BAD_GATEWAY,
                "Login failed",
                "GitHub didn't accept the login. Try again.",
            );
        }
    };
    if !st.cfg.admin_github_ids.contains(&user.id) {
        tracing::warn!(github_id = user.id, login = %user.login, "dashboard login refused");
        return page(
            StatusCode::FORBIDDEN,
            "Not allowed",
            &format!(
                "GitHub user {} isn't allowed into this Ferryman.",
                html_escape(&user.login)
            ),
        );
    }
    let cookie_value = match start_session(&st.db, user.id, &user.login).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "creating session failed");
            return page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Login failed",
                "Internal error.",
            );
        }
    };
    tracing::info!(github_id = user.id, login = %user.login, "dashboard login");
    // A same-origin page, not a redirect: a SameSite=Strict cookie set during a navigation
    // that started on github.com isn't sent on the redirect that follows it.
    (
        AppendHeaders([
            (
                header::SET_COOKIE,
                set_cookie(SESSION_COOKIE, &cookie_value, "Strict", SESSION_TTL_S),
            ),
            clear_state,
        ]),
        Html("<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=\"0;url=/\"><title>Ferryman</title><a href=\"/\">Continue</a>"),
    )
        .into_response()
}

async fn github_user(cfg: &Config, code: &str) -> Result<GitHubUser> {
    #[derive(Deserialize)]
    struct TokenResponse {
        access_token: Option<String>,
        error: Option<String>,
    }
    let (client_id, client_secret) = cfg.github_oauth.as_ref().context("login not configured")?;
    let tok: TokenResponse = HTTP
        .post(format!("{}/login/oauth/access_token", cfg.github_web_url))
        .header(header::ACCEPT, "application/json")
        .json(&serde_json::json!({
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let Some(token) = tok.access_token else {
        bail!("token exchange failed: {}", tok.error.unwrap_or_default());
    };
    Ok(HTTP
        .get(format!("{}/user", cfg.github_api_url))
        .bearer_auth(token)
        .header(header::ACCEPT, "application/vnd.github+json")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ---------------------------------------------------------------------------
// Sessions

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Session {
    #[serde(skip)]
    pub user_id: i64,
    pub github_id: i64,
    pub login: String,
    pub csrf_token: String,
}

/// Record a login for `github_id` and return the new session's cookie value.
pub async fn start_session(pool: &SqlitePool, github_id: u64, login: &str) -> Result<String> {
    let gid = i64::try_from(github_id)?;
    let user_id: i64 = sqlx::query_scalar(
        "INSERT INTO users (github_id, login, last_login_at) VALUES (?, ?, ?)
         ON CONFLICT (github_id) DO UPDATE SET login = excluded.login, last_login_at = excluded.last_login_at
         RETURNING id",
    )
    .bind(gid)
    .bind(login)
    .bind(now_s())
    .fetch_one(pool)
    .await?;
    let value = random_hex(32);
    sqlx::query(
        "INSERT INTO sessions (id_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(hash(&value))
    .bind(user_id)
    .bind(random_hex(16))
    .bind(now_s() + SESSION_TTL_S)
    .execute(pool)
    .await?;
    Ok(value)
}

/// The live session for the request's cookie, if any. Users removed from
/// `admin_github_ids` lose their sessions on their next request.
pub async fn session(st: &AppState, headers: &HeaderMap) -> Result<Option<Session>> {
    let Some(value) = cookie(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    let s: Option<Session> = sqlx::query_as(
        "SELECT s.user_id, u.github_id, u.login, s.csrf_token
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.id_hash = ? AND s.expires_at > ?",
    )
    .bind(hash(value))
    .bind(now_s())
    .fetch_optional(&st.db)
    .await?;
    Ok(s.filter(|s| {
        u64::try_from(s.github_id).is_ok_and(|id| st.cfg.admin_github_ids.contains(&id))
    }))
}

pub async fn end_session(pool: &SqlitePool, headers: &HeaderMap) -> Result<()> {
    if let Some(value) = cookie(headers, SESSION_COOKIE) {
        sqlx::query("DELETE FROM sessions WHERE id_hash = ?")
            .bind(hash(value))
            .execute(pool)
            .await?;
    }
    Ok(())
}

pub fn clear_session_cookie() -> (header::HeaderName, String) {
    (
        header::SET_COOKIE,
        set_cookie(SESSION_COOKIE, "", "Strict", 0),
    )
}

pub async fn prune_sessions(pool: &SqlitePool) -> Result<u64> {
    Ok(sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
        .bind(now_s())
        .execute(pool)
        .await?
        .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_cookies() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            "a=1; __Host-fm_session=abc".parse().unwrap(),
        );
        h.append(header::COOKIE, "b=2".parse().unwrap());
        assert_eq!(cookie(&h, SESSION_COOKIE), Some("abc"));
        assert_eq!(cookie(&h, "b"), Some("2"));
        assert_eq!(cookie(&h, "c"), None);
    }
}
