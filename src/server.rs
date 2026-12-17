//! HTTP server: one listener, two hostnames routed by `Host` (DESIGN.md §3).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use serde_json::json;
use sqlx::SqlitePool;
use tower::ServiceExt;
use tower_http::trace::TraceLayer;

use crate::{
    auth,
    config::{Config, normalize_host},
    dashboard, db,
    error::{Deny, unauthorized},
    keys::{self, AuthError, Caller},
    rest,
    tokens::TokenBroker,
    ui_api,
};

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub db: SqlitePool,
    pub http: reqwest::Client,
    pub tokens: Arc<TokenBroker>,
}

impl AppState {
    pub fn new(cfg: Arc<Config>, db: SqlitePool) -> Self {
        let http = crate::github::http_client();
        let tokens = Arc::new(TokenBroker::new(
            db.clone(),
            cfg.master_key.clone(),
            http.clone(),
            &cfg.github_api_url,
        ));
        Self {
            cfg,
            db,
            http,
            tokens,
        }
    }
}

pub fn app(state: AppState) -> Router {
    let agent = agent_router(state.clone());
    let dashboard = dashboard_router(state.clone());
    let agent_host = state.cfg.agent_host.clone();
    let dashboard_host = state.cfg.dashboard_host.clone();

    Router::new()
        .fallback(move |req: Request| {
            let agent = agent.clone();
            let dashboard = dashboard.clone();
            let agent_host = agent_host.clone();
            let dashboard_host = dashboard_host.clone();
            async move {
                let host = request_host(&req).map(|h| normalize_host(&h));
                let router = match host.as_deref() {
                    Some(h) if h == agent_host => agent,
                    Some(h) if h == dashboard_host => dashboard,
                    _ => {
                        return (StatusCode::MISDIRECTED_REQUEST, "unknown host\n").into_response();
                    }
                };
                router.oneshot(req).await.into_response()
            }
        })
        .layer(TraceLayer::new_for_http())
}

fn request_host(req: &Request) -> Option<String> {
    req.headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.to_string()))
}

async fn healthz() -> &'static str {
    "ok\n"
}

// ---------------------------------------------------------------------------
// Agent host: REST, GraphQL, git smart-HTTP. Nothing else.

fn agent_router(state: AppState) -> Router {
    let authed = Router::new()
        .route("/api/v3", any(rest::handle))
        .route("/api/v3/{*path}", any(rest::handle))
        .route("/api/graphql", any(not_yet))
        .route("/{owner}/{repo}/{*rest}", any(git_entry))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_key))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            crate::audit::log_requests,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .merge(authed)
        .fallback(not_found)
        .with_state(state)
}

/// Authenticate the environment key and attach the [`Caller`] to the request.
async fn require_key(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(key) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(keys::from_authorization)
        .map(str::to_string)
    else {
        return unauthorized("Requires authentication");
    };
    let caller = match keys::authenticate(&st.db, &key).await {
        Ok(c) => c,
        Err(AuthError::Missing) => return unauthorized("Requires authentication"),
        Err(AuthError::Invalid) => return unauthorized("Bad credentials"),
    };
    if caller.frozen {
        let mut res = Deny::new("environment_frozen", "this environment is frozen")
            .env(&caller.environment)
            .docs(&st.cfg.dashboard_host)
            .into_response();
        res.extensions_mut().insert(caller);
        return res;
    }
    req.extensions_mut().insert(caller.clone());
    let mut res = next.run(req).await;
    // For the request log, which runs outside this middleware.
    res.extensions_mut().insert(caller);
    res
}

async fn git_entry(
    State(st): State<AppState>,
    axum::extract::Path((_owner, repo, _rest)): axum::extract::Path<(String, String, String)>,
    axum::Extension(caller): axum::Extension<Caller>,
) -> Response {
    if !repo.ends_with(".git") {
        return not_found().await.into_response();
    }
    not_implemented(&st, &caller)
}

async fn not_yet(
    State(st): State<AppState>,
    axum::Extension(caller): axum::Extension<Caller>,
) -> Response {
    not_implemented(&st, &caller)
}

fn not_implemented(st: &AppState, caller: &Caller) -> Response {
    Deny::new("not_implemented", "proxying is not implemented yet")
        .status(StatusCode::NOT_IMPLEMENTED)
        .env(&caller.environment)
        .docs(&st.cfg.dashboard_host)
        .into_response()
}

async fn not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "message": "Not Found" })),
    )
}

// ---------------------------------------------------------------------------
// Dashboard host: SPA + /ui-api.

fn dashboard_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/auth/login", get(auth::login))
        .route("/auth/callback", get(auth::callback))
        .nest("/ui-api", ui_api::router(state.clone()))
        .route("/app-manifest/callback", get(crate::manifest::callback))
        .fallback(get(dashboard::asset))
        .layer(middleware::from_fn(dashboard::security_headers))
        .with_state(state)
}

// ---------------------------------------------------------------------------

pub async fn serve(cfg: Config) -> Result<()> {
    let db = db::connect(&cfg.db_path).await?;
    let cfg = Arc::new(cfg);
    spawn_retention(db.clone(), cfg.log_retention_days);

    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    tracing::info!(
        listen = %cfg.listen,
        agent_host = %cfg.agent_host,
        dashboard_host = %cfg.dashboard_host,
        "ferryman listening"
    );
    let app = app(AppState::new(cfg.clone(), db.clone()));
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    db.close().await;
    tracing::info!("bye");
    Ok(())
}

fn spawn_retention(db: SqlitePool, days: u32) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            // Roll up before pruning so no raw row is dropped un-counted.
            if let Err(e) = crate::audit::rollup(&db, days).await {
                tracing::warn!(error = %e, "daily stats rollup failed");
            }
            match db::prune_request_log(&db, days).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(rows = n, "pruned request log"),
                Err(e) => tracing::warn!(error = %e, "request log pruning failed"),
            }
            if let Err(e) = auth::prune_sessions(&db).await {
                tracing::warn!(error = %e, "session pruning failed");
            }
        }
    });
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutting down");
}
