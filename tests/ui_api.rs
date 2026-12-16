//! The dashboard JSON API through the real router.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use ferryman::{
    auth,
    config::FileConfig,
    crypto::MasterKey,
    db, keys,
    server::{AppState, app},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

struct T {
    app: axum::Router,
    cookie: String,
    csrf: String,
}

async fn setup() -> (T, AppState) {
    setup_with_admins(vec![42]).await
}

async fn setup_with_admins(admins: Vec<u64>) -> (T, AppState) {
    let cfg = FileConfig {
        agent_host: "gh.example.com".into(),
        dashboard_host: "ferryman.example.com".into(),
        master_key: Some(MasterKey::generate_base64()),
        admin_github_ids: admins,
        ..Default::default()
    }
    .validate()
    .unwrap();
    let state = AppState {
        cfg: Arc::new(cfg),
        db: db::connect_memory().await.unwrap(),
    };
    let cookie = auth::start_session(&state.db, 42, "dawid").await.unwrap();
    let csrf: String = sqlx::query_scalar("SELECT csrf_token FROM sessions")
        .fetch_one(&state.db)
        .await
        .unwrap();
    let t = T {
        app: app(state.clone()),
        cookie: format!("{}={cookie}", auth::SESSION_COOKIE),
        csrf,
    };
    (t, state)
}

/// `cookie` / `csrf`: send the session cookie / the right CSRF token.
async fn req_full(
    t: &T,
    method: Method,
    path: &str,
    body: Option<Value>,
    cookie: bool,
    csrf: Option<&str>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(format!("/ui-api{path}"))
        .header("host", "ferryman.example.com");
    if cookie {
        b = b.header("cookie", &t.cookie);
    }
    if let Some(c) = csrf {
        b = b.header("x-ferryman-csrf", c);
    }
    let body = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let res = t.app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn req(t: &T, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    req_full(t, method, path, body, true, Some(&t.csrf)).await
}

#[tokio::test]
async fn session_and_csrf_are_required() {
    let (app, _) = setup().await;
    // No session.
    let (s, _) = req_full(
        &app,
        Method::GET,
        "/environments",
        None,
        false,
        Some(&app.csrf),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = req_full(&app, Method::GET, "/session", None, false, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Session but missing or wrong token.
    for csrf in [None, Some("1")] {
        let (s, b) = req_full(
            &app,
            Method::POST,
            "/environments",
            Some(json!({"name": "x"})),
            true,
            csrf,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(b["message"].as_str().unwrap().contains("X-Ferryman-Csrf"));
    }
    // The session endpoint hands out the token.
    let (s, b) = req_full(&app, Method::GET, "/session", None, true, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["login"], "dawid");
    assert_eq!(b["csrf_token"], app.csrf.as_str());
    assert_eq!(
        req(&app, Method::GET, "/environments", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        req(&app, Method::GET, "/nope", None).await.0,
        StatusCode::NOT_FOUND
    );
    // Logout ends it.
    assert_eq!(
        req(&app, Method::POST, "/logout", None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        req(&app, Method::GET, "/environments", None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn removed_admins_lose_access() {
    let (app, _) = setup_with_admins(vec![7]).await;
    assert_eq!(
        req(&app, Method::GET, "/environments", None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn environment_lifecycle() {
    let (app, _) = setup().await;
    let (s, e) = req(
        &app,
        Method::POST,
        "/environments",
        Some(json!({"name": "bldc-dev", "description": "bldc"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(e["name"], "bldc-dev");
    assert_eq!(e["description"], "bldc");
    assert_eq!(e["preset"], "read-only");
    assert_eq!(e["git_rules"]["branches"], json!(["claude/*"]));

    let (s, _) = req(
        &app,
        Method::POST,
        "/environments",
        Some(json!({"name": "bldc-dev"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, b) = req(
        &app,
        Method::POST,
        "/environments",
        Some(json!({"name": "bad name"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    let (s, e) = req(
        &app,
        Method::PATCH,
        "/environments/bldc-dev",
        Some(json!({"frozen": true, "description": "x"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(e["frozen"], true);
    assert_eq!(e["description"], "x");
    let (s, _) = req(
        &app,
        Method::PATCH,
        "/environments/bldc-dev",
        Some(json!({"preset": "contributor"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, list) = req(&app, Method::GET, "/environments", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list[0]["name"], "bldc-dev");
    assert_eq!(list[0]["active_keys"], 0);

    assert_eq!(
        req(&app, Method::DELETE, "/environments/bldc-dev", None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        req(&app, Method::GET, "/environments/bldc-dev", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn keys_are_shown_once_and_revocable() {
    let (app, st) = setup().await;
    req(
        &app,
        Method::POST,
        "/environments",
        Some(json!({"name": "a"})),
    )
    .await;
    req(
        &app,
        Method::POST,
        "/environments",
        Some(json!({"name": "b"})),
    )
    .await;

    let (s, k) = req(
        &app,
        Method::POST,
        "/environments/a/keys",
        Some(json!({"label": "cloud", "expires_in_days": 30})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let plaintext = k["key"].as_str().unwrap();
    assert!(keys::authenticate(&st.db, plaintext).await.is_ok());
    assert!(k["expires_at"].is_i64());

    let (_, list) = req(&app, Method::GET, "/environments/a/keys", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["label"], "cloud");
    assert!(list[0].get("hash").is_none());
    assert!(!list.to_string().contains(plaintext));
    assert_eq!(
        req(&app, Method::GET, "/environments", None).await.1[0]["active_keys"],
        1
    );

    let (s, _) = req(
        &app,
        Method::POST,
        "/environments/a/keys",
        Some(json!({"expires_in_days": 0})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let id = k["id"].as_i64().unwrap();
    // Wrong environment can't revoke it.
    assert_eq!(
        req(
            &app,
            Method::DELETE,
            &format!("/environments/b/keys/{id}"),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        req(
            &app,
            Method::DELETE,
            &format!("/environments/a/keys/{id}"),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert!(keys::authenticate(&st.db, plaintext).await.is_err());
    assert_eq!(
        req(
            &app,
            Method::DELETE,
            &format!("/environments/a/keys/{id}"),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn identities_never_expose_secrets() {
    let (app, st) = setup().await;
    sqlx::query("INSERT INTO identities (app_id, slug, name, private_key_enc, client_secret_enc) VALUES (1, 'ferryman-dev', 'Ferryman Dev', x'00', x'01')")
        .execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO installations (identity_id, installation_id, account_login, account_type) VALUES (1, 42, 'dkomeza', 'User')")
        .execute(&st.db).await.unwrap();
    let (s, ids) = req(&app, Method::GET, "/identities", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ids[0]["slug"], "ferryman-dev");
    assert_eq!(ids[0]["private_key_set"], true);
    assert_eq!(ids[0]["installations"][0]["account_login"], "dkomeza");
    let text = ids.to_string();
    assert!(!text.contains("_enc") && !text.contains("secret"), "{text}");
}
