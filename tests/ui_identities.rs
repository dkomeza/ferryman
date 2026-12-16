//! Registering an existing GitHub App from the dashboard, against a fake GitHub.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode},
    routing::get,
};
use base64::Engine;
use ferryman::{
    auth,
    config::FileConfig,
    crypto::MasterKey,
    db,
    server::{AppState, app},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const PEM: &str = include_str!("fixtures/test-app-key.pem");

/// Lists one installation, unless the JWT was issued for App 7, which GitHub "rejects".
async fn fake_github() -> String {
    let gh = Router::new().route(
        "/app/installations",
        get(|h: HeaderMap| async move {
            let jwt = h["authorization"]
                .to_str()
                .unwrap()
                .trim_start_matches("Bearer ");
            let payload = jwt.split('.').nth(1).unwrap();
            let claims: Value = serde_json::from_slice(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload)
                    .unwrap(),
            )
            .unwrap();
            if claims["iss"] == "7" {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"message": "Bad credentials"})),
                );
            }
            (
                StatusCode::OK,
                Json(json!([{"id": 11, "account": {"login": "dkomeza", "type": "User"}}])),
            )
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, gh).await.unwrap() });
    url
}

struct T {
    app: axum::Router,
    cookie: String,
    csrf: String,
}

async fn setup() -> T {
    let cfg = FileConfig {
        agent_host: "gh.example.com".into(),
        dashboard_host: "ferryman.example.com".into(),
        master_key: Some(MasterKey::generate_base64()),
        admin_github_ids: vec![42],
        github_api_url: fake_github().await,
        ..Default::default()
    }
    .validate()
    .unwrap();
    let state = AppState::new(Arc::new(cfg), db::connect_memory().await.unwrap());
    let cookie = auth::start_session(&state.db, 42, "dawid").await.unwrap();
    let csrf = sqlx::query_scalar("SELECT csrf_token FROM sessions")
        .fetch_one(&state.db)
        .await
        .unwrap();
    T {
        app: app(state),
        cookie: format!("{}={cookie}", auth::SESSION_COOKIE),
        csrf,
    }
}

async fn req(t: &T, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let b = Request::builder()
        .method(method)
        .uri(format!("/ui-api{path}"))
        .header("host", "ferryman.example.com")
        .header("cookie", &t.cookie)
        .header("x-ferryman-csrf", &t.csrf)
        .header("content-type", "application/json");
    let body = body.map_or_else(Body::empty, |v| Body::from(v.to_string()));
    let res = t.app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn upload(app_id: i64, pem: &str) -> Option<Value> {
    Some(json!({"app_id": app_id, "slug": "ferryman-dev", "name": "", "private_key_pem": pem}))
}

#[tokio::test]
async fn upload_checks_the_key_with_github_and_syncs() {
    let t = setup().await;
    let (s, b) = req(&t, Method::POST, "/identities", upload(42, PEM)).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["installations"], 1);
    let (_, ids) = req(&t, Method::GET, "/identities", None).await;
    assert_eq!(ids[0]["name"], "ferryman-dev");
    assert_eq!(ids[0]["installations"][0]["account_login"], "dkomeza");
    let id = b["id"].as_i64().unwrap();
    let (s, b) = req(&t, Method::POST, &format!("/identities/{id}/sync"), None).await;
    assert_eq!((s, b["installations"].clone()), (StatusCode::OK, json!(1)));

    let (s, _) = req(&t, Method::POST, "/identities", upload(42, PEM)).await;
    assert_eq!(s, StatusCode::CONFLICT);
}

#[tokio::test]
async fn rejected_or_malformed_keys_are_not_kept() {
    let t = setup().await;
    let (s, b) = req(&t, Method::POST, "/identities", upload(7, PEM)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(b["message"].as_str().unwrap().contains("rejected"), "{b}");
    let (s, _) = req(&t, Method::POST, "/identities", upload(8, "not a key")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = req(&t, Method::POST, "/identities", upload(-1, PEM)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(req(&t, Method::GET, "/identities", None).await.1, json!([]));
}
