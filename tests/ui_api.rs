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
    let state = AppState::new(Arc::new(cfg), db::connect_memory().await.unwrap());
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

fn policy() -> Value {
    json!({
        "identity_id": null,
        "preset": "contributor",
        "capabilities": {"approve": true},
        "repos": ["dkomeza/ferryman", " CycleIQ/* ", ""],
        "git_rules": {"branches": ["claude/*", "bot/**"], "force_push": false, "delete": true, "tags": false, "workflows": false},
        "extra_rules": [{"effect": "deny", "kind": "rest", "method": "delete", "pattern": "/repos/*/*/labels/*"}],
        "max_body": 262144,
        "max_push": 209715200,
        "route_reads": true
    })
}

#[tokio::test]
async fn policy_is_validated_and_saved() {
    let (app, st) = setup().await;
    req(
        &app,
        Method::POST,
        "/environments",
        Some(json!({"name": "dev"})),
    )
    .await;
    let (s, e) = req(
        &app,
        Method::PUT,
        "/environments/dev/policy",
        Some(policy()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{e}");
    // Preset wins over the toggles sent with it.
    assert_eq!(e["preset"], "contributor");
    assert_eq!(e["capabilities"]["push"], true);
    assert_eq!(e["capabilities"]["approve"], false);
    assert_eq!(e["repos"], json!(["dkomeza/ferryman", "CycleIQ/*"]));
    assert_eq!(e["git_rules"]["branches"], json!(["claude/*", "bot/**"]));
    assert_eq!(e["extra_rules"][0]["method"], "DELETE");
    assert_eq!(e["route_reads"], true);

    // The rules engine sees the same policy.
    let id = e["id"].as_i64().unwrap();
    let p = ferryman::environments::load_policy(&st.db, id)
        .await
        .unwrap()
        .unwrap();
    assert!(p.repo_allowed("cycleiq", "anything"));
    assert!(!p.repo_allowed("other", "ferryman"));

    let mut custom = policy();
    custom["preset"] = json!("custom");
    custom["capabilities"] = json!({"read": true, "approve": true});
    let (_, e) = req(&app, Method::PUT, "/environments/dev/policy", Some(custom)).await;
    assert_eq!(e["capabilities"]["approve"], true);
    assert_eq!(e["capabilities"]["push"], false);

    for (field, value) in [
        ("repos", json!(["no-slash"])),
        ("repos", json!(["a/b/c"])),
        ("git_rules", json!({"branches": ["refs/heads/main"]})),
        (
            "extra_rules",
            json!([{"effect": "allow", "kind": "graphql", "method": "POST", "pattern": "x"}]),
        ),
        (
            "extra_rules",
            json!([{"effect": "allow", "kind": "rest", "method": "TRACE", "pattern": "/x"}]),
        ),
        ("max_body", json!(10)),
        ("max_push", json!(1u64 << 40)),
        ("identity_id", json!(5)),
    ] {
        let mut p = policy();
        p[field] = value.clone();
        let (s, b) = req(&app, Method::PUT, "/environments/dev/policy", Some(p)).await;
        assert_eq!(
            s,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field} = {value}: {b}"
        );
    }
    // Rejected updates changed nothing.
    let (_, e) = req(&app, Method::GET, "/environments/dev", None).await;
    assert_eq!(e["repos"], json!(["dkomeza/ferryman", "CycleIQ/*"]));
}

#[tokio::test]
async fn request_log_filters_and_pages() {
    let (app, st) = setup().await;
    req(
        &app,
        Method::POST,
        "/environments",
        Some(json!({"name": "dev"})),
    )
    .await;
    for (i, (kind, decision, path, rule)) in [
        ("rest", "allow", "/repos/o/r/issues", None),
        (
            "rest",
            "deny",
            "/repos/o/r/pulls/1/merge",
            Some("never.merge"),
        ),
        ("git", "allow", "/o/r.git/git-receive-pack", None),
        (
            "graphql",
            "deny",
            "/api/graphql",
            Some("graphql.unknown_mutation"),
        ),
        ("rest", "allow", "/repos/o/r_100%/issues", None),
    ]
    .into_iter()
    .enumerate()
    {
        sqlx::query(
            "INSERT INTO request_log (ts, environment_id, key_prefix, kind, method, path, repo, status, decision, rule, latency_ms)
             VALUES (?, 1, 'abcd1234', ?, 'POST', ?, 'o/r', 200, ?, ?, 5)",
        )
        .bind(1_700_000_000_000i64 + i as i64)
        .bind(kind)
        .bind(path)
        .bind(decision)
        .bind(rule)
        .execute(&st.db)
        .await
        .unwrap();
    }
    let get = |q: &str| {
        let q = q.to_string();
        let app = &app;
        async move { req(app, Method::GET, &format!("/log{q}"), None).await.1 }
    };
    let all = get("").await;
    assert_eq!(all.as_array().unwrap().len(), 5);
    assert_eq!(all[0]["path"], "/repos/o/r_100%/issues", "newest first");
    assert_eq!(all[0]["environment"], "dev");
    assert_eq!(get("?decision=deny").await.as_array().unwrap().len(), 2);
    assert_eq!(get("?kind=git").await[0]["kind"], "git");
    assert_eq!(get("?q=merge").await[0]["rule"], "never.merge");
    // LIKE wildcards in the search are literal.
    assert_eq!(get("?q=_100%25").await.as_array().unwrap().len(), 1);
    assert_eq!(get("?environment=other").await, json!([]));
    let page1 = get("?limit=2").await;
    let before = page1[1]["id"].as_i64().unwrap();
    let page2 = get(&format!("?limit=2&before={before}")).await;
    assert_eq!(page2[0]["id"].as_i64().unwrap(), before - 1);
}

#[tokio::test]
async fn overview_stats() {
    let (app, st) = setup().await;
    req(
        &app,
        Method::POST,
        "/environments",
        Some(json!({"name": "dev"})),
    )
    .await;
    req(
        &app,
        Method::POST,
        "/environments",
        Some(json!({"name": "rev"})),
    )
    .await;
    let now = ferryman::db::now_ms();
    // dev: 10 allowed with latency 10..=100, 2 denied; rev: 1 error and 1 push.
    for i in 1..=10 {
        sqlx::query("INSERT INTO request_log (ts, environment_id, kind, method, path, status, decision, latency_ms) VALUES (?, 1, 'rest', 'GET', '/x', 200, 'allow', ?)")
            .bind(now - i).bind(i * 10).execute(&st.db).await.unwrap();
    }
    for rule in ["never.merge", "never.merge"] {
        sqlx::query("INSERT INTO request_log (ts, environment_id, kind, method, path, status, decision, rule, latency_ms) VALUES (?, 1, 'rest', 'PUT', '/m', 403, 'deny', ?, 1)")
            .bind(now).bind(rule).execute(&st.db).await.unwrap();
    }
    sqlx::query("INSERT INTO request_log (ts, environment_id, kind, method, path, status, decision, latency_ms) VALUES (?, 2, 'rest', 'GET', '/e', 502, 'error', 1)")
        .bind(now).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO request_log (ts, environment_id, kind, method, path, status, decision, latency_ms, pushed_refs) VALUES (?, 2, 'git', 'POST', '/o/r.git/git-receive-pack', 200, 'allow', 500, '[\"refs/heads/claude/x\"]')")
        .bind(now).execute(&st.db).await.unwrap();
    // An old rollup, only visible past the raw-log window.
    sqlx::query("INSERT INTO daily_stats (day, environment_id, kind, requests, denied) VALUES ('2026-06-01', 1, 'rest', 40, 4)")
        .execute(&st.db).await.unwrap();

    let (s, b) = req(&app, Method::GET, "/stats?days=7", None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["from_rollups"], false);
    let total: i64 = b["daily"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["requests"].as_i64().unwrap())
        .sum();
    assert_eq!(total, 14);
    assert_eq!(
        b["by_environment"][0],
        json!({"environment": "dev", "requests": 12, "denied": 2})
    );
    assert_eq!(
        b["top_denied"],
        json!([{"rule": "never.merge", "count": 2}])
    );
    // 11 allowed latencies: 10..=100 and 500. Nearest rank p50 = 6th = 60, p95 = 11th = 500.
    assert_eq!(
        (b["latency_p50"].as_i64(), b["latency_p95"].as_i64()),
        (Some(60), Some(500))
    );

    let (_, b) = req(&app, Method::GET, "/stats?days=7&environment=rev", None).await;
    let day = &b["daily"][0];
    assert_eq!(
        (
            day["requests"].as_i64(),
            day["errors"].as_i64(),
            day["pushes"].as_i64()
        ),
        (Some(2), Some(1), Some(1))
    );

    // A day before the 7-day range (whole UTC days ending today) counts nowhere.
    let today = now.div_euclid(86_400_000) * 86_400_000;
    sqlx::query("INSERT INTO request_log (ts, environment_id, kind, method, path, status, decision, latency_ms) VALUES (?, 1, 'rest', 'GET', '/old', 200, 'allow', 1)")
        .bind(today - 7 * 86_400_000 + 1).execute(&st.db).await.unwrap();
    let (_, b) = req(&app, Method::GET, "/stats?days=7&environment=dev", None).await;
    assert_eq!(b["by_environment"][0]["requests"], 12);

    // Past retention: old rollups plus recent raw rows, even before the rollup job has run.
    let (_, b) = req(&app, Method::GET, "/stats?days=3650", None).await;
    assert_eq!(b["from_rollups"], true);
    assert_eq!(b["daily"][0]["day"], "2026-06-01");
    let total: i64 = b["daily"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["requests"].as_i64().unwrap())
        .sum();
    assert_eq!(total, 40 + 15);
    assert_eq!(
        req(&app, Method::GET, "/stats?environment=nope", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn settings_name_the_hosts() {
    let (app, _) = setup().await;
    let (s, b) = req(&app, Method::GET, "/settings", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        b,
        json!({"agent_host": "gh.example.com", "dashboard_host": "ferryman.example.com"})
    );
}

#[tokio::test]
async fn rate_limits_per_installation() {
    let (app, st) = setup().await;
    let (s, b) = req(&app, Method::GET, "/rate-limits", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b, json!([]));

    sqlx::query("INSERT INTO identities (id, app_id, slug, name) VALUES (1, 9, 'bot', 'author')")
        .execute(&st.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO installations (identity_id, installation_id, account_login, account_type) VALUES (1, 11, 'dkomeza', 'User'), (1, 12, 'CycleIQ', 'Organization')")
        .execute(&st.db)
        .await
        .unwrap();
    let mut h = axum::http::HeaderMap::new();
    for (k, v) in [
        ("x-ratelimit-limit", "5000"),
        ("x-ratelimit-remaining", "4000"),
        ("x-ratelimit-used", "1000"),
        ("x-ratelimit-reset", "4102444800"),
        ("x-ratelimit-resource", "graphql"),
    ] {
        h.insert(k, v.parse().unwrap());
    }
    st.rate_limits.observe(11, &h);

    let (s, b) = req(&app, Method::GET, "/rate-limits", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b[0]["account_login"], "CycleIQ");
    assert_eq!(b[0]["resources"], json!([]));
    assert_eq!(b[1]["account_login"], "dkomeza");
    assert_eq!(b[1]["identity"], "author");
    let r = &b[1]["resources"][0];
    assert_eq!(
        (&r["resource"], &r["limit"], &r["remaining"], &r["reset"]),
        (
            &json!("graphql"),
            &json!(5000),
            &json!(4000),
            &json!(4102444800i64)
        )
    );

    let (s, _) = req_full(&app, Method::GET, "/rate-limits", None, false, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}
