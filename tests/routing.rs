//! End-to-end checks of host routing and key auth through the real router.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use ferryman::{
    config::FileConfig,
    crypto::MasterKey,
    db, environments, keys,
    server::{AppState, app},
};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn setup() -> (axum::Router, AppState) {
    let cfg = FileConfig {
        agent_host: "gh.example.com".into(),
        dashboard_host: "ferryman.example.com".into(),
        master_key: Some(MasterKey::generate_base64()),
        ..Default::default()
    }
    .validate()
    .unwrap();
    let state = AppState::new(Arc::new(cfg), db::connect_memory().await.unwrap());
    (app(state.clone()), state)
}

async fn call(
    app: &axum::Router,
    host: &str,
    path: &str,
    auth: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut b = Request::get(path).header("host", host);
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    let res = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[tokio::test]
async fn health_on_both_hosts_and_unknown_host_rejected() {
    let (app, _) = setup().await;
    assert_eq!(
        call(&app, "gh.example.com", "/healthz", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, "Ferryman.example.com:443", "/healthz", None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, "evil.example.com", "/healthz", None).await.0,
        StatusCode::MISDIRECTED_REQUEST
    );
}

#[tokio::test]
async fn agent_routes_require_a_valid_key() {
    let (app, st) = setup().await;
    for path in ["/api/v3/user", "/api/graphql", "/o/r.git/info/refs"] {
        let (s, body) = call(&app, "gh.example.com", path, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["ferryman"]["rule"], "auth.key");
        let (s, _) = call(&app, "gh.example.com", path, Some("Bearer fm_nope")).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{path}");
    }

    let env = environments::create(&st.db, "bldc-dev").await.unwrap();
    let k = keys::create(&st.db, env, "", None).await.unwrap();

    // `gh` in GHES mode uses the `token` scheme.
    let (s, body) = call(
        &app,
        "gh.example.com",
        "/api/graphql",
        Some(&format!("token {}", k.plaintext)),
    )
    .await;
    // Authenticated; GraphQL only takes POSTs.
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(body["ferryman"]["environment"], "bldc-dev");

    environments::set_frozen(&st.db, env, true).await.unwrap();
    let (s, body) = call(
        &app,
        "gh.example.com",
        "/api/v3/user",
        Some(&format!("Bearer {}", k.plaintext)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(body["ferryman"]["rule"], "environment_frozen");
}

#[tokio::test]
async fn agent_host_serves_nothing_else() {
    let (app, st) = setup().await;
    let env = environments::create(&st.db, "e").await.unwrap();
    let k = keys::create(&st.db, env, "", None).await.unwrap();
    let auth = format!("Bearer {}", k.plaintext);
    assert_eq!(
        call(&app, "gh.example.com", "/", Some(&auth)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, "gh.example.com", "/owner/not-git/x", Some(&auth))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // Dashboard routes are not reachable on the agent host.
    assert_eq!(
        call(&app, "gh.example.com", "/ui-api/environments", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}
