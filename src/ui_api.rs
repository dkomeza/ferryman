//! `/ui-api`: the dashboard's JSON API (DESIGN.md §9).
//!
//! Every route except `GET /session` needs a signed-in session (see `auth.rs`) and the
//! session's CSRF token in `X-Ferryman-Csrf`. `GET /session` returns that token.

use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::SqlitePool;
use subtle::ConstantTimeEq;

use crate::{
    auth, db, environments, keys, policy_edit::PolicyUpdate, server::AppState, ui_identities,
    ui_log, ui_stats,
};

pub const CSRF_HEADER: &str = "x-ferryman-csrf";

pub fn router(state: AppState) -> Router<AppState> {
    let protected = Router::new()
        .route("/logout", post(logout))
        .route("/settings", get(settings))
        .route("/environments", get(list_envs).post(create_env))
        .route(
            "/environments/{name}",
            get(get_env).patch(patch_env).delete(delete_env),
        )
        .route("/environments/{name}/policy", put(put_policy))
        .route("/environments/{name}/keys", get(list_keys).post(create_key))
        .route("/environments/{name}/keys/{id}", delete(revoke_key))
        .route("/identities", get(list_identities))
        .merge(ui_identities::routes())
        .merge(ui_log::routes())
        .merge(ui_stats::routes())
        .route(
            "/identities/manifest",
            axum::routing::post(crate::manifest::start),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));
    Router::new()
        .route("/session", get(current_session))
        .merge(protected)
        .fallback(|| async { ApiError::NotFound("no such endpoint") })
        .with_state(state)
}

async fn require_session(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let session = match auth::session(&st, req.headers()).await {
        Ok(Some(s)) => s,
        Ok(None) => return ApiError::Unauthorized.into_response(),
        Err(e) => return ApiError::Internal(e).into_response(),
    };
    let sent = req
        .headers()
        .get(CSRF_HEADER)
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    if !bool::from(sent.ct_eq(session.csrf_token.as_bytes())) {
        return ApiError::Forbidden("missing or wrong X-Ferryman-Csrf header").into_response();
    }
    req.extensions_mut().insert(session);
    next.run(req).await
}

/// Who is signed in, plus the CSRF token for later calls. `401` when nobody is.
async fn current_session(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<auth::Session> {
    auth::session(&st, &headers)
        .await?
        .map(Json)
        .ok_or(ApiError::Unauthorized)
}

/// Deployment facts the setup page needs to write snippets.
async fn settings(State(st): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "agent_host": st.cfg.agent_host,
        "dashboard_host": st.cfg.dashboard_host,
    }))
}

async fn logout(State(st): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    auth::end_session(&st.db, &headers).await?;
    Ok(([auth::clear_session_cookie()], StatusCode::NO_CONTENT).into_response())
}

// ---------------------------------------------------------------------------
// Errors

#[derive(Debug)]
pub enum ApiError {
    Unauthorized,
    NotFound(&'static str),
    Forbidden(&'static str),
    Invalid(String),
    Conflict(String),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "login required".to_string()),
            Self::NotFound(m) => (StatusCode::NOT_FOUND, m.to_string()),
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, m.to_string()),
            Self::Invalid(m) => (StatusCode::UNPROCESSABLE_ENTITY, m),
            Self::Conflict(m) => (StatusCode::CONFLICT, m),
            Self::Internal(e) => {
                tracing::error!(error = %e, "ui-api error");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
            }
        };
        (status, Json(json!({ "message": message }))).into_response()
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

fn is_unique_violation(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref::<sqlx::Error>(), Some(sqlx::Error::Database(d)) if d.is_unique_violation())
}

async fn env_or_404(pool: &SqlitePool, name: &str) -> Result<environments::Detail, ApiError> {
    environments::get(pool, name)
        .await?
        .ok_or(ApiError::NotFound("no such environment"))
}

// ---------------------------------------------------------------------------
// Environments

#[derive(Serialize, sqlx::FromRow)]
struct EnvRow {
    id: i64,
    name: String,
    description: String,
    preset: String,
    frozen: bool,
    identity: Option<String>,
    repos: i64,
    active_keys: i64,
}

async fn list_envs(State(st): State<AppState>) -> ApiResult<Vec<EnvRow>> {
    let rows = sqlx::query_as(
        "SELECT e.id, e.name, e.description, e.preset, e.frozen, i.slug AS identity,
                (SELECT COUNT(*) FROM env_repos r WHERE r.environment_id = e.id) AS repos,
                (SELECT COUNT(*) FROM keys k WHERE k.environment_id = e.id AND k.revoked_at IS NULL
                   AND (k.expires_at IS NULL OR k.expires_at > ?)) AS active_keys
         FROM environments e LEFT JOIN identities i ON i.id = e.identity_id
         ORDER BY e.name",
    )
    .bind(db::now_s())
    .fetch_all(&st.db)
    .await
    .map_err(anyhow::Error::from)?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct CreateEnv {
    name: String,
    #[serde(default)]
    description: String,
}

async fn create_env(
    State(st): State<AppState>,
    Json(body): Json<CreateEnv>,
) -> Result<(StatusCode, Json<environments::Detail>), ApiError> {
    // Validate before inserting so a rejected request leaves nothing behind.
    if body.description.len() > 500 {
        return Err(ApiError::Invalid(
            "description is limited to 500 bytes".into(),
        ));
    }
    let id = match environments::create(&st.db, &body.name).await {
        Ok(id) => id,
        Err(e) if is_unique_violation(&e) => {
            return Err(ApiError::Conflict(format!("{} already exists", body.name)));
        }
        Err(e) if e.downcast_ref::<sqlx::Error>().is_none() => {
            return Err(ApiError::Invalid(e.to_string()));
        }
        Err(e) => return Err(e.into()),
    };
    if !body.description.is_empty() {
        environments::set_description(&st.db, id, &body.description)
            .await
            .map_err(|e| ApiError::Invalid(e.to_string()))?;
    }
    Ok((
        StatusCode::CREATED,
        Json(env_or_404(&st.db, &body.name).await?),
    ))
}

async fn get_env(
    State(st): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<environments::Detail> {
    Ok(Json(env_or_404(&st.db, &name).await?))
}

/// Fields the dashboard can change today. Policy editing arrives with the policy engine.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchEnv {
    description: Option<String>,
    frozen: Option<bool>,
}

async fn patch_env(
    State(st): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<PatchEnv>,
) -> ApiResult<environments::Detail> {
    let env = env_or_404(&st.db, &name).await?;
    if let Some(d) = &body.description {
        environments::set_description(&st.db, env.id, d)
            .await
            .map_err(|e| ApiError::Invalid(e.to_string()))?;
    }
    if let Some(f) = body.frozen {
        environments::set_frozen(&st.db, env.id, f).await?;
    }
    Ok(Json(env_or_404(&st.db, &name).await?))
}

async fn delete_env(
    State(st): State<AppState>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let env = env_or_404(&st.db, &name).await?;
    environments::delete(&st.db, env.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_policy(
    State(st): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<PolicyUpdate>,
) -> ApiResult<environments::Detail> {
    let env = env_or_404(&st.db, &name).await?;
    let update = body
        .validate()
        .map_err(|e| ApiError::Invalid(e.to_string()))?;
    update.save(&st.db, env.id).await.map_err(|e| {
        if e.downcast_ref::<sqlx::Error>().is_some() {
            ApiError::Internal(e)
        } else {
            ApiError::Invalid(e.to_string())
        }
    })?;
    Ok(Json(env_or_404(&st.db, &name).await?))
}

// ---------------------------------------------------------------------------
// Keys

async fn list_keys(
    State(st): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<Vec<keys::Listed>> {
    let env = env_or_404(&st.db, &name).await?;
    Ok(Json(keys::list(&st.db, env.id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateKey {
    #[serde(default)]
    label: String,
    expires_in_days: Option<u32>,
}

#[derive(Serialize)]
struct CreatedKey {
    id: i64,
    prefix: String,
    /// Shown once; Ferryman keeps only its hash.
    key: String,
    expires_at: Option<i64>,
}

async fn create_key(
    State(st): State<AppState>,
    Path(name): Path<String>,
    Json(body): Json<CreateKey>,
) -> Result<(StatusCode, Json<CreatedKey>), ApiError> {
    let env = env_or_404(&st.db, &name).await?;
    if body.label.len() > 100 {
        return Err(ApiError::Invalid("label is limited to 100 bytes".into()));
    }
    if body.expires_in_days.is_some_and(|d| d == 0 || d > 3650) {
        return Err(ApiError::Invalid(
            "expires_in_days must be between 1 and 3650".into(),
        ));
    }
    let expires_at = body
        .expires_in_days
        .map(|d| db::now_s() + i64::from(d) * 86_400);
    let k = keys::create(&st.db, env.id, &body.label, expires_at).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedKey {
            id: k.id,
            prefix: k.prefix,
            key: k.plaintext,
            expires_at,
        }),
    ))
}

async fn revoke_key(
    State(st): State<AppState>,
    Path((name, id)): Path<(String, i64)>,
) -> Result<StatusCode, ApiError> {
    let env = env_or_404(&st.db, &name).await?;
    if keys::revoke_in(&st.db, env.id, id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound("no active key with that id"))
    }
}

// ---------------------------------------------------------------------------
// Identities (read-only here; creating them is the identities slice's job)

#[derive(Serialize, sqlx::FromRow)]
struct IdentityRow {
    id: i64,
    app_id: i64,
    slug: String,
    name: String,
    private_key_set: bool,
    client_id: Option<String>,
    created_at: i64,
    #[sqlx(skip)]
    installations: Vec<InstallationRow>,
}

#[derive(Serialize, sqlx::FromRow)]
struct InstallationRow {
    #[serde(skip)]
    identity_id: i64,
    installation_id: i64,
    account_login: String,
    account_type: String,
    repository_selection: String,
    suspended: bool,
}

async fn list_identities(State(st): State<AppState>) -> ApiResult<Vec<IdentityRow>> {
    let mut ids: Vec<IdentityRow> = sqlx::query_as(
        "SELECT id, app_id, slug, name, private_key_enc IS NOT NULL AS private_key_set,
                client_id, created_at
         FROM identities ORDER BY name",
    )
    .fetch_all(&st.db)
    .await
    .map_err(anyhow::Error::from)?;
    let installs: Vec<InstallationRow> = sqlx::query_as(
        "SELECT identity_id, installation_id, account_login, account_type,
                repository_selection, suspended
         FROM installations ORDER BY account_login",
    )
    .fetch_all(&st.db)
    .await
    .map_err(anyhow::Error::from)?;
    for inst in installs {
        if let Some(i) = ids.iter_mut().find(|i| i.id == inst.identity_id) {
            i.installations.push(inst);
        }
    }
    Ok(Json(ids))
}
