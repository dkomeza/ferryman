//! `/api/v3/*` end to end: key → policy → installation token → fake GitHub.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{self, StatusCode},
    routing::{get, post},
};
use ferryman::{
    config::FileConfig,
    crypto::MasterKey,
    db, environments, identities, keys,
    server::{AppState, app},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const PEM: &[u8] = include_bytes!("fixtures/test-app-key.pem");

type Seen = Arc<Mutex<Vec<(String, String, Option<String>)>>>;

async fn fake_github() -> (String, Seen, Arc<Mutex<Vec<Value>>>) {
    let seen: Seen = Arc::default();
    let token_reqs: Arc<Mutex<Vec<Value>>> = Arc::default();
    let tr = token_reqs.clone();
    let app = Router::new()
        .route(
            "/app/installations",
            get(|| async {
                Json(json!([{"id": 11, "account": {"login": "dkomeza", "type": "User"}}]))
            }),
        )
        .route(
            "/app/installations/{id}/access_tokens",
            post(move |Json(b): Json<Value>| async move {
                tr.lock().unwrap().push(b);
                Json(json!({"token": "ghs_inst11", "expires_at": "2099-01-01T00:00:00Z"}))
            }),
        )
        .route(
            "/repos/dkomeza/ferryman",
            get(|| async { Json(json!({"default_branch": "main"})) }),
        )
        .fallback(|State(seen): State<Seen>, req: Request| async move {
            let auth = req
                .headers()
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_string());
            seen.lock()
                .unwrap()
                .push((req.method().to_string(), req.uri().to_string(), auth));
            (
                StatusCode::CREATED,
                [
                    ("x-ratelimit-limit", "5000"),
                    ("x-ratelimit-remaining", "4321"),
                    ("x-ratelimit-used", "679"),
                    ("x-ratelimit-reset", "4102444800"),
                    ("x-ratelimit-resource", "core"),
                ],
                Json(json!({"ok": true})),
            )
        })
        .with_state(seen.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), seen, token_reqs)
}

struct Env {
    app: Router,
    state: AppState,
    db: sqlx::SqlitePool,
    auth: String,
    seen: Seen,
    token_reqs: Arc<Mutex<Vec<Value>>>,
}

async fn setup() -> Env {
    let (url, seen, token_reqs) = fake_github().await;
    let cfg = FileConfig {
        agent_host: "gh.example.com".into(),
        dashboard_host: "ferryman.example.com".into(),
        master_key: Some(MasterKey::generate_base64()),
        github_api_url: url,
        ..Default::default()
    }
    .validate()
    .unwrap();
    let st = AppState::new(Arc::new(cfg), db::connect_memory().await.unwrap());
    let ident = identities::create(
        &st.db,
        &st.cfg.master_key,
        identities::NewIdentity {
            app_id: 1,
            slug: "ferryman-dev",
            name: "dev",
            private_key_pem: PEM,
        },
    )
    .await
    .unwrap();
    let env = environments::create(&st.db, "dev").await.unwrap();
    sqlx::query(
        r#"UPDATE environments SET identity_id = ?, preset = 'contributor',
           capabilities = '{"read":true,"issues":true,"comments":true,"pull_requests":true,"push":true}'
           WHERE id = ?"#,
    )
    .bind(ident)
    .bind(env)
    .execute(&st.db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO env_repos (environment_id, pattern) VALUES (?, 'dkomeza/ferryman')")
        .bind(env)
        .execute(&st.db)
        .await
        .unwrap();
    let k = keys::create(&st.db, env, "", None).await.unwrap();
    Env {
        db: st.db.clone(),
        state: st.clone(),
        app: app(st),
        auth: format!("Bearer {}", k.plaintext),
        seen,
        token_reqs,
    }
}

async fn send(e: &Env, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "gh.example.com")
        .header("authorization", &e.auth)
        .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
        .unwrap();
    let res = e.app.clone().oneshot(req).await.unwrap();
    let s = res.status();
    let b = res.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

#[tokio::test]
async fn allowed_request_is_forwarded_with_a_narrowed_token() {
    let e = setup().await;
    let (s, _) = send(
        &e,
        "POST",
        "/api/v3/repos/dkomeza/ferryman/issues?x=1",
        Some(json!({"title": "hi"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(
        e.seen.lock().unwrap()[0],
        (
            "POST".into(),
            "/repos/dkomeza/ferryman/issues?x=1".into(),
            Some("Bearer ghs_inst11".into())
        )
    );
    let tr = &e.token_reqs.lock().unwrap()[0];
    assert_eq!(tr["repositories"], json!(["ferryman"]));
    assert!(tr["permissions"].get("administration").is_none());
    // The response's rate-limit headers are recorded for installation 11.
    let rl = e.state.rate_limits.for_installation(11, 0);
    assert_eq!(rl.len(), 1);
    assert_eq!(
        (rl[0].resource.as_str(), rl[0].remaining, rl[0].used),
        ("core", 4321, 679)
    );
}

#[tokio::test]
async fn denials_name_the_rule_and_never_reach_github() {
    let e = setup().await;
    let cases = [
        (
            "PUT",
            "/api/v3/repos/dkomeza/ferryman/pulls/1/merge",
            None,
            "never.merge",
        ),
        (
            "GET",
            "/api/v3/repos/dkomeza/other/issues",
            None,
            "repo.not_allowed",
        ),
        (
            "POST",
            "/api/v3/repos/dkomeza/ferryman/pulls",
            Some(json!({"title": "t", "head": "main", "base": "main"})),
            "pull_request.head",
        ),
    ];
    for (m, p, b, rule) in cases {
        let (s, body) = send(&e, m, p, b).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{m} {p}: {body}");
        assert_eq!(body["ferryman"]["rule"], rule, "{m} {p}");
        assert_eq!(
            body["documentation_url"],
            format!("https://ferryman.example.com/docs/rules#{rule}")
        );
    }
    assert!(e.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pr_from_a_feature_branch_passes_the_deferred_check() {
    let e = setup().await;
    let (s, body) = send(
        &e,
        "POST",
        "/api/v3/repos/dkomeza/ferryman/pulls",
        Some(json!({"title": "t", "head": "claude/x", "base": "main"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn bad_json_is_rejected() {
    let e = setup().await;
    let req = http::Request::post("/api/v3/repos/dkomeza/ferryman/issues")
        .header("host", "gh.example.com")
        .header("authorization", &e.auth)
        .body(Body::from("{nope"))
        .unwrap();
    let res = e.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn extra_allow_rule_widens_the_token_for_that_capability() {
    let e = setup().await;
    // Make the env read-only, then open issue comments with an extra allow rule.
    sqlx::query(
        r#"UPDATE environments SET preset = 'custom', capabilities = '{"read":true}' WHERE name = 'dev'"#,
    )
    .execute(&e.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO env_rules (environment_id, position, effect, kind, method, pattern)
         SELECT id, 0, 'allow', 'rest', 'POST', '/repos/*/*/issues/*/comments' FROM environments WHERE name = 'dev'",
    )
    .execute(&e.db)
    .await
    .unwrap();
    let (s, body) = send(
        &e,
        "POST",
        "/api/v3/repos/dkomeza/ferryman/issues/1/comments",
        Some(json!({"body": "hi"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    let tr = e.token_reqs.lock().unwrap();
    assert_eq!(tr.last().unwrap()["permissions"]["issues"], "write");
}

#[tokio::test]
async fn get_user_returns_the_bot() {
    let e = setup().await;
    let (s, _) = send(&e, "GET", "/api/v3/user", None).await;
    assert_eq!(s, StatusCode::CREATED); // the fake answers every forwarded call with 201
    let seen = e.seen.lock().unwrap();
    assert_eq!(seen[0].0, "GET");
    assert_eq!(seen[0].1, "/users/ferryman-dev%5Bbot%5D");
}

#[tokio::test]
async fn api_root_is_forwarded_with_and_without_a_trailing_slash() {
    let e = setup().await;
    for path in ["/api/v3", "/api/v3/", "/api/v3/?x=1"] {
        let (s, body) = send(&e, "GET", path, None).await;
        assert_eq!(s, StatusCode::CREATED, "{path}: {body}");
    }
    let seen = e.seen.lock().unwrap();
    let urls: Vec<&str> = seen.iter().map(|(_, url, _)| url.as_str()).collect();
    assert_eq!(urls, ["/", "/", "/?x=1"]);
}
