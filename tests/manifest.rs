//! The App manifest flow against a fake GitHub.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Body,
    extract::Path,
    http::{Request, StatusCode},
    routing::post,
};
use ferryman::{
    auth,
    config::FileConfig,
    crypto::MasterKey,
    db, identities,
    server::{AppState, app},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const PEM: &str = include_str!("fixtures/test-app-key.pem");
const DASH: &str = "ferryman.example.com";

/// The dashboard app with a signed-in session.
struct Dash {
    app: Router,
    cookie: String,
    csrf: String,
}

async fn setup() -> (Dash, AppState) {
    let gh = Router::new().route(
        "/app-manifests/{code}/conversions",
        post(|Path(code): Path<String>| async move {
            if code != "abc123" {
                return Err(StatusCode::NOT_FOUND);
            }
            Ok(Json(json!({
                "id": 777, "slug": "ferryman-dev", "name": "ferryman-dev",
                "pem": PEM, "client_id": "Iv1.x", "client_secret": "shh",
                "webhook_secret": null
            })))
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, gh).await.unwrap() });

    let cfg = FileConfig {
        agent_host: "gh.example.com".into(),
        dashboard_host: DASH.into(),
        master_key: Some(MasterKey::generate_base64()),
        github_api_url: url,
        admin_github_ids: vec![42],
        ..Default::default()
    }
    .validate()
    .unwrap();
    let st = AppState::new(Arc::new(cfg), db::connect_memory().await.unwrap());
    let cookie = auth::start_session(&st.db, 42, "dawid").await.unwrap();
    let csrf = sqlx::query_scalar("SELECT csrf_token FROM sessions")
        .fetch_one(&st.db)
        .await
        .unwrap();
    let dash = Dash {
        app: app(st.clone()),
        cookie: format!("{}={cookie}", auth::SESSION_COOKIE),
        csrf,
    };
    (dash, st)
}

async fn start(d: &Dash, csrf: bool, body: Value) -> (StatusCode, Value) {
    let mut b = Request::post("/ui-api/identities/manifest")
        .header("host", DASH)
        .header("cookie", &d.cookie)
        .header("content-type", "application/json");
    if csrf {
        b = b.header("x-ferryman-csrf", &d.csrf);
    }
    let res = d
        .app
        .clone()
        .oneshot(b.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let s = res.status();
    let b = res.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn callback(d: &Dash, code: &str, state: &str) -> axum::response::Response {
    let req = Request::get(format!("/app-manifest/callback?code={code}&state={state}"))
        .header("host", DASH)
        .body(Body::empty())
        .unwrap();
    d.app.clone().oneshot(req).await.unwrap()
}

#[tokio::test]
async fn creates_an_identity_from_the_manifest_flow() {
    let (app, st) = setup().await;
    let (s, start_res) = start(
        &app,
        true,
        json!({"name": "ferryman-dev", "org": "CycleIQ"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let state = start_res["state"].as_str().unwrap();
    assert_eq!(
        start_res["action_url"],
        format!("https://github.com/organizations/CycleIQ/settings/apps/new?state={state}")
    );
    let m = &start_res["manifest"];
    assert_eq!(
        m["redirect_url"],
        format!("https://{DASH}/app-manifest/callback")
    );
    assert_eq!(m["public"], false);
    assert!(m["default_permissions"].get("administration").is_none());

    let res = callback(&app, "abc123", state).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()["location"], "/identities?created=777");

    let ident = identities::by_app_id(&st.db, 777).await.unwrap().unwrap();
    assert!(ident.private_key_set);
    let (client_id, secret): (String, Vec<u8>) =
        sqlx::query_as("SELECT client_id, client_secret_enc FROM identities WHERE app_id = 777")
            .fetch_one(&st.db)
            .await
            .unwrap();
    assert_eq!(client_id, "Iv1.x");
    assert!(!secret.windows(3).any(|w| w == b"shh"), "secret encrypted");

    // A state works once.
    assert_eq!(
        callback(&app, "abc123", state).await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn rejects_forged_or_unprotected_starts() {
    let (app, st) = setup().await;
    assert_eq!(
        start(&app, false, json!({"name": "x"})).await.0,
        StatusCode::FORBIDDEN,
        "CSRF header required"
    );
    assert_eq!(
        start(&app, true, json!({"name": "x", "org": "a/b"}))
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        callback(&app, "abc123", "made-up").await.status(),
        StatusCode::BAD_REQUEST
    );
    // A real state with a code GitHub doesn't know fails without storing anything.
    let (_, r) = start(&app, true, json!({"name": "x"})).await;
    let res = callback(&app, "wrong", r["state"].as_str().unwrap()).await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    assert!(identities::list(&st.db).await.unwrap().is_empty());
}
