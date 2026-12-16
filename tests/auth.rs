//! Dashboard GitHub login against a fake GitHub.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use ferryman::{
    config::FileConfig,
    crypto::MasterKey,
    db,
    server::{AppState, app},
};
use serde_json::{Value, json};
use tower::ServiceExt;

const DASH: &str = "ferryman.example.com";

async fn fake_github() -> String {
    let gh = Router::new()
        .route(
            "/login/oauth/access_token",
            post(|Json(b): Json<Value>| async move {
                assert_eq!(b["client_secret"], "s3cret");
                Json(match b["code"].as_str() {
                    Some("good") => json!({"access_token": "gho_admin"}),
                    Some("intruder") => json!({"access_token": "gho_other"}),
                    _ => json!({"error": "bad_verification_code"}),
                })
            }),
        )
        .route(
            "/user",
            get(|h: HeaderMap| async move {
                match h[header::AUTHORIZATION].to_str().unwrap() {
                    "Bearer gho_admin" => Json(json!({"id": 42, "login": "dawid"})),
                    _ => Json(json!({"id": 99, "login": "mallory"})),
                }
            }),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, gh).await.unwrap() });
    url
}

async fn setup(oauth: bool) -> axum::Router {
    let gh = fake_github().await;
    let cfg = FileConfig {
        agent_host: "gh.example.com".into(),
        dashboard_host: DASH.into(),
        master_key: Some(MasterKey::generate_base64()),
        admin_github_ids: vec![42],
        github_api_url: gh.clone(),
        github_web_url: gh,
        github_client_id: oauth.then(|| "Iv1.test".into()),
        github_client_secret: oauth.then(|| "s3cret".into()),
        ..Default::default()
    }
    .validate()
    .unwrap();
    app(AppState {
        cfg: Arc::new(cfg),
        db: db::connect_memory().await.unwrap(),
    })
}

async fn get_(app: &axum::Router, path: &str, cookie: Option<&str>) -> Response {
    let mut b = Request::get(path).header("host", DASH);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    app.clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// `name=value` of the first Set-Cookie for `name`.
fn set_cookie(res: &Response, name: &str) -> Option<String> {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with(&format!("{name}=")))
        .map(|v| v.split(';').next().unwrap().to_string())
}

async fn start_login(app: &axum::Router) -> (String, String) {
    let res = get_(app, "/auth/login", None).await;
    assert!(res.status().is_redirection());
    let loc = res.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string();
    assert!(loc.contains("/login/oauth/authorize?client_id=Iv1.test"));
    assert!(loc.contains("redirect_uri=https%3A%2F%2Fferryman.example.com%2Fauth%2Fcallback"));
    let state = loc
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    (state, set_cookie(&res, "__Host-fm_oauth_state").unwrap())
}

#[tokio::test]
async fn admin_logs_in_and_gets_a_session() {
    let app = setup(true).await;
    let (state, state_cookie) = start_login(&app).await;
    let res = get_(
        &app,
        &format!("/auth/callback?code=good&state={state}"),
        Some(&state_cookie),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let raw = res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .find(|v| v.starts_with("__Host-fm_session="))
        .unwrap();
    assert!(
        raw.contains("HttpOnly") && raw.contains("Secure") && raw.contains("SameSite=Strict"),
        "{raw}"
    );
    let session = set_cookie(&res, "__Host-fm_session").unwrap();
    assert_eq!(
        get_(&app, "/ui-api/session", Some(&session)).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn bad_state_or_code_is_refused() {
    let app = setup(true).await;
    let (state, state_cookie) = start_login(&app).await;
    let res = get_(
        &app,
        &format!("/auth/callback?code=good&state={state}"),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = get_(
        &app,
        "/auth/callback?code=good&state=wrong",
        Some(&state_cookie),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = get_(
        &app,
        &format!("/auth/callback?code=bad&state={state}"),
        Some(&state_cookie),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    assert!(set_cookie(&res, "__Host-fm_session").is_none());
}

#[tokio::test]
async fn non_admins_are_refused() {
    let app = setup(true).await;
    let (state, state_cookie) = start_login(&app).await;
    let res = get_(
        &app,
        &format!("/auth/callback?code=intruder&state={state}"),
        Some(&state_cookie),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(set_cookie(&res, "__Host-fm_session").is_none());
}

#[tokio::test]
async fn login_without_oauth_config_explains() {
    let app = setup(false).await;
    assert_eq!(
        get_(&app, "/auth/login", None).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}
