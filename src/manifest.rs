//! Creating an identity with GitHub's App manifest flow (DESIGN.md §9 "Identities").
//!
//! 1. The dashboard calls `POST /ui-api/identities/manifest` (CSRF-protected) and gets back a
//!    GitHub URL, a manifest and a one-time `state`. It auto-submits them as a form to GitHub.
//! 2. The admin confirms on GitHub, which redirects the browser to
//!    `GET /app-manifest/callback?code=…&state=…` on the dashboard host.
//! 3. Ferryman checks `state`, exchanges `code` for the App's credentials
//!    (`POST /app-manifests/{code}/conversions`), stores them encrypted and redirects to the
//!    identities page.
//!
//! The callback is a top-level navigation, so it can't carry the CSRF header; the one-time
//! `state`, which only the CSRF-protected step can create, plays that role.

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{identities, server::AppState, ui_api::ApiError};

const STATE_TTL: Duration = Duration::from_secs(15 * 60);

/// Pending flows: state → when it was issued. Process-local: a restart mid-flow just means
/// starting again.
static PENDING: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Default::default);

#[derive(Deserialize)]
pub struct StartReq {
    /// The App's name on GitHub, e.g. "ferryman-dev". GitHub requires it to be unique.
    name: String,
    /// Create the App under this organization instead of the admin's own account.
    #[serde(default)]
    org: Option<String>,
}

pub async fn start(
    State(st): State<AppState>,
    Json(req): Json<StartReq>,
) -> Result<Json<Value>, ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 34 {
        return Err(ApiError::Invalid("App names are 1–34 characters".into()));
    }
    let valid_login = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if let Some(org) = &req.org
        && (org.is_empty() || !valid_login(org))
    {
        return Err(ApiError::Invalid("invalid organization name".into()));
    }

    let mut raw = [0u8; 24];
    rand::fill(&mut raw);
    let state = hex::encode(raw);
    {
        let mut p = PENDING.lock().unwrap();
        p.retain(|_, t| t.elapsed() < STATE_TTL);
        p.insert(state.clone(), Instant::now());
    }

    let base = format!("https://{}", st.cfg.dashboard_host);
    let action = match &req.org {
        Some(org) => {
            format!("https://github.com/organizations/{org}/settings/apps/new?state={state}")
        }
        None => format!("https://github.com/settings/apps/new?state={state}"),
    };
    Ok(Json(json!({
        "action_url": action,
        "state": state,
        "manifest": manifest(name, &base),
    })))
}

/// The App's permissions are the ceiling; each environment's tokens ask for a subset.
fn manifest(name: &str, base: &str) -> Value {
    json!({
        "name": name,
        "url": base,
        "description": "Ferryman gateway identity for AI agents",
        "redirect_url": format!("{base}/app-manifest/callback"),
        "callback_urls": [format!("{base}/auth/callback")],
        "setup_url": format!("{base}/identities"),
        "public": false,
        "hook_attributes": { "url": format!("{base}/hooks/github"), "active": false },
        "default_events": [],
        "default_permissions": {
            "metadata": "read",
            "contents": "write",
            "issues": "write",
            "pull_requests": "write",
            // Only granted to an environment's token when its git rules allow workflow edits.
            "workflows": "write",
            "actions": "read",
            "checks": "read",
            "statuses": "read"
        }
    })
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: String,
    state: String,
}

pub async fn callback(State(st): State<AppState>, Query(q): Query<CallbackQuery>) -> Response {
    let fresh = PENDING
        .lock()
        .unwrap()
        .remove(&q.state)
        .is_some_and(|t| t.elapsed() < STATE_TTL);
    if !fresh {
        return (
            StatusCode::BAD_REQUEST,
            "This App setup link has expired or was already used. Start again from the dashboard.\n",
        )
            .into_response();
    }
    match convert(&st, &q.code).await {
        Ok(app_id) => {
            tracing::info!(app_id, "identity created via manifest flow");
            Redirect::to(&format!("/identities?created={app_id}")).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "manifest conversion failed");
            (
                StatusCode::BAD_GATEWAY,
                "GitHub didn't hand over the new App's credentials. Start again from the dashboard.\n",
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
struct Conversion {
    id: i64,
    slug: String,
    name: String,
    pem: String,
    client_id: String,
    client_secret: String,
}

async fn convert(st: &AppState, code: &str) -> Result<i64> {
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!("malformed code");
    }
    let res = st
        .http
        .post(format!(
            "{}/app-manifests/{code}/conversions",
            st.cfg.github_api_url
        ))
        .header("accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(30))
        .send()
        .await?;
    if !res.status().is_success() {
        bail!("GitHub answered {}", res.status());
    }
    let c: Conversion = res.json().await.context("conversion response")?;
    let id = identities::create(
        &st.db,
        &st.cfg.master_key,
        identities::NewIdentity {
            app_id: c.id,
            slug: &c.slug,
            name: &c.name,
            private_key_pem: c.pem.as_bytes(),
        },
    )
    .await?;
    identities::set_oauth(
        &st.db,
        &st.cfg.master_key,
        id,
        &c.client_id,
        &c.client_secret,
    )
    .await?;
    Ok(c.id)
}
