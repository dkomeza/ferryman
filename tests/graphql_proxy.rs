//! `/api/graphql` end to end: key → policy → check → installation routing → fake GitHub.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Body,
    extract::Path,
    http::{self, HeaderMap, StatusCode},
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

/// (authorization, body) of every `/graphql` call, Ferryman's own lookups included.
type Seen = Arc<Mutex<Vec<(String, Value)>>>;

/// dkomeza = installation 11, cycleiq = 22. Node IDs starting `D_` live in 11, `C_` in 22.
/// `R_D` is a repository whose default branch is `main`.
async fn fake_github() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let s = seen.clone();
    let app = Router::new()
        .route(
            "/app/installations",
            get(|| async {
                Json(json!([
                    {"id": 11, "account": {"login": "dkomeza", "type": "User"}},
                    {"id": 22, "account": {"login": "CycleIQ", "type": "Organization"}}
                ]))
            }),
        )
        .route(
            "/app/installations/{id}/access_tokens",
            post(|Path(id): Path<i64>| async move {
                Json(
                    json!({"token": format!("ghs_inst{id}"), "expires_at": "2099-01-01T00:00:00Z"}),
                )
            }),
        )
        .route(
            "/graphql",
            post(move |headers: HeaderMap, Json(b): Json<Value>| async move {
                let auth = headers["authorization"].to_str().unwrap().to_string();
                s.lock().unwrap().push((auth.clone(), b.clone()));
                let id = b["variables"]["id"].as_str().unwrap_or("");
                let q = b["query"].as_str().unwrap_or("");
                if q.contains("defaultBranchRef") && id == "R_GONE" {
                    return Json(
                        json!({"data": {"node": null}, "errors": [{"message": "not found"}]}),
                    );
                }
                if q.contains("defaultBranchRef") {
                    return Json(json!({"data": {"node": {
                        "owner": {"login": "dkomeza"},
                        "defaultBranchRef": {"name": "main"}
                    }}}));
                }
                if q.contains("node(id: $id) { id }") {
                    let mine = (auth.ends_with("11") && id.starts_with("D_"))
                        || (auth.ends_with("22") && id.starts_with("C_"));
                    let node = if mine { json!({"id": id}) } else { Value::Null };
                    return Json(json!({"data": {"node": node}}));
                }
                Json(json!({"data": {"ok": true}}))
            }),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), seen)
}

struct Env {
    app: Router,
    db: sqlx::SqlitePool,
    auth: String,
    seen: Seen,
}

async fn setup(repos: &[&str]) -> Env {
    let (url, seen) = fake_github().await;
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
    for r in repos {
        sqlx::query("INSERT INTO env_repos (environment_id, pattern) VALUES (?, ?)")
            .bind(env)
            .bind(r)
            .execute(&st.db)
            .await
            .unwrap();
    }
    let k = keys::create(&st.db, env, "", None).await.unwrap();
    Env {
        db: st.db.clone(),
        app: app(st),
        auth: format!("Bearer {}", k.plaintext),
        seen,
    }
}

async fn send(e: &Env, method: &str, body: Value) -> (StatusCode, Value) {
    let req = http::Request::builder()
        .method(method)
        .uri("/api/graphql")
        .header("host", "gh.example.com")
        .header("authorization", &e.auth)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = e.app.clone().oneshot(req).await.unwrap();
    let s = res.status();
    let b = res.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn forwarded(e: &Env) -> Vec<(String, Value)> {
    e.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, b)| !b["query"].as_str().unwrap().contains("node(id: $id)"))
        .cloned()
        .collect()
}

#[tokio::test]
async fn queries_are_forwarded_reprinted() {
    let e = setup(&["dkomeza/ferryman"]).await;
    let (s, body) = send(
        &e,
        "POST",
        json!({"query": "query   Q { viewer{login} }", "operationName": "Q", "variables": {}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"data": {"ok": true}}));
    let f = forwarded(&e);
    assert_eq!(f[0].0, "Bearer ghs_inst11");
    assert_eq!(
        f[0].1["query"],
        "query Q {\n  viewer {\n    login\n  }\n}\n"
    );
    assert_eq!(f[0].1["operationName"], "Q");
}

#[tokio::test]
async fn denials_never_reach_github() {
    let e = setup(&["dkomeza/ferryman"]).await;
    let cases = [
        (
            json!({"query": "mutation { mergePullRequest(input: {pullRequestId: \"D_1\"}) { clientMutationId } }"}),
            StatusCode::FORBIDDEN,
            "never.merge",
        ),
        (
            json!({"query": "subscription { x }"}),
            StatusCode::FORBIDDEN,
            "graphql.subscription",
        ),
        (
            json!({"query": "{ a }", "extensions": {}}),
            StatusCode::BAD_REQUEST,
            "graphql.invalid",
        ),
        (
            json!({"query": "mutation { createPullRequest(input: {repositoryId: \"R_D\", baseRefName: \"main\", headRefName: \"main\", title: \"t\"}) { clientMutationId } }"}),
            StatusCode::FORBIDDEN,
            "pull_request.head",
        ),
        (
            json!({"query": "mutation { createPullRequest(input: {repositoryId: \"R_GONE\", baseRefName: \"main\", headRefName: \"claude/x\", title: \"t\"}) { clientMutationId } }"}),
            StatusCode::FORBIDDEN,
            "pull_request.head",
        ),
        (
            json!({"query": "mutation { createPullRequest(input: {repositoryId: \"R_D\", baseRefName: \"main\", headRefName: \"someone:develop\", title: \"t\"}) { clientMutationId } }"}),
            StatusCode::FORBIDDEN,
            "pull_request.head",
        ),
    ];
    for (b, status, rule) in cases {
        let (s, body) = send(&e, "POST", b.clone()).await;
        assert_eq!(
            (s, body["ferryman"]["rule"].as_str()),
            (status, Some(rule)),
            "{b}"
        );
    }
    let (s, body) = send(&e, "GET", json!({"query": "{ a }"})).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(body["ferryman"]["rule"], "graphql.method");
    assert!(forwarded(&e).is_empty());
}

#[tokio::test]
async fn pr_from_a_feature_branch_is_forwarded() {
    let e = setup(&["dkomeza/ferryman"]).await;
    let (s, _) = send(
        &e,
        "POST",
        json!({"query": "mutation($i: CreatePullRequestInput!) { createPullRequest(input: $i) { clientMutationId } }",
               "variables": {"i": {"repositoryId": "R_D", "baseRefName": "main", "headRefName": "claude/x", "title": "t"}}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(forwarded(&e).len(), 1);
}

#[tokio::test]
async fn multi_installation_environments_route_by_node_id() {
    let e = setup(&["dkomeza/ferryman", "CycleIQ/*"]).await;
    let comment = |id: &str| {
        json!({"query": "mutation($id: ID!) { addComment(input: {subjectId: $id, body: \"hi\"}) { clientMutationId } }",
               "variables": {"id": id}})
    };
    let (s, body) = send(&e, "POST", comment("C_1")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(forwarded(&e)[0].0, "Bearer ghs_inst22");
    let cached: i64 =
        sqlx::query_scalar("SELECT installation_id FROM node_cache WHERE node_id = 'C_1'")
            .fetch_one(&e.db)
            .await
            .unwrap();
    assert_eq!(cached, 22);

    // The request log names the mutation (written off the request path).
    let mut logged = None;
    for _ in 0..50 {
        logged = sqlx::query_scalar::<_, Option<String>>(
            "SELECT operation FROM request_log WHERE status = 200 ORDER BY id LIMIT 1",
        )
        .fetch_optional(&e.db)
        .await
        .unwrap()
        .flatten();
        if logged.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(logged.as_deref(), Some("addComment"));

    // owner/name arguments route without a lookup.
    let (s, _) = send(
        &e,
        "POST",
        json!({"query": "{ repository(owner: \"dkomeza\", name: \"ferryman\") { id } }"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(forwarded(&e)[1].0, "Bearer ghs_inst11");

    // One request touching both installations.
    let (s, body) = send(
        &e,
        "POST",
        json!({"query": "mutation { a: addComment(input: {subjectId: \"C_1\", body: \"x\"}) { clientMutationId } b: addComment(input: {subjectId: \"D_2\", body: \"x\"}) { clientMutationId } }"}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(body["ferryman"]["rule"], "graphql.cross_installation");
    assert_eq!(forwarded(&e).len(), 2);
}
