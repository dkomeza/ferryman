//! Request log rows and daily rollups for agent-host traffic.

use std::{sync::Arc, time::Duration};

use axum::{body::Body, http::Request};
use ferryman::{
    audit,
    config::FileConfig,
    crypto::MasterKey,
    db, environments, keys,
    server::{AppState, app},
};
use tower::ServiceExt;

#[derive(Debug, sqlx::FromRow, PartialEq)]
struct Row {
    environment_id: Option<i64>,
    key_prefix: Option<String>,
    kind: String,
    method: String,
    path: String,
    repo: Option<String>,
    status: i64,
    decision: String,
    rule: Option<String>,
}

async fn rows(pool: &sqlx::SqlitePool, n: i64) -> Vec<Row> {
    // Rows are written off the request path; wait for them.
    for _ in 0..50 {
        let c: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM request_log")
            .fetch_one(pool)
            .await
            .unwrap();
        if c >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    sqlx::query_as(
        "SELECT environment_id, key_prefix, kind, method, path, repo, status, decision, rule
         FROM request_log ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn every_agent_request_is_logged_and_rolled_up() {
    let cfg = FileConfig {
        agent_host: "gh.example.com".into(),
        dashboard_host: "ferryman.example.com".into(),
        master_key: Some(MasterKey::generate_base64()),
        ..Default::default()
    }
    .validate()
    .unwrap();
    let st = AppState::new(Arc::new(cfg), db::connect_memory().await.unwrap());
    let app = app(st.clone());
    let env = environments::create(&st.db, "dev").await.unwrap();
    let k = keys::create(&st.db, env, "", None).await.unwrap();

    let call = |path: &str, auth: Option<String>| {
        let mut b = Request::get(path).header("host", "gh.example.com");
        if let Some(a) = auth {
            b = b.header("authorization", a);
        }
        app.clone().oneshot(b.body(Body::empty()).unwrap())
    };
    let auth = Some(format!("Bearer {}", k.plaintext));
    call("/api/v3/repos/o/r/issues", None).await.unwrap();
    call("/api/v3/repos/o/r/issues", auth.clone())
        .await
        .unwrap();
    call("/o/r.git/info/refs", auth.clone()).await.unwrap();
    call("/healthz", None).await.unwrap(); // not logged

    let got = rows(&st.db, 3).await;
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!(
        got[0],
        Row {
            environment_id: None,
            key_prefix: None,
            kind: "rest".into(),
            method: "GET".into(),
            path: "/api/v3/repos/o/r/issues".into(),
            repo: Some("o/r".into()),
            status: 401,
            decision: "deny".into(),
            rule: Some("auth.key".into()),
        }
    );
    assert_eq!(got[1].environment_id, Some(env));
    assert_eq!(got[1].key_prefix.as_deref(), Some(k.prefix.as_str()));
    assert_eq!(got[1].decision, "deny");
    assert_eq!(got[1].rule.as_deref(), Some("repo.not_allowed"));
    assert_eq!(got[2].kind, "git");
    assert_eq!(got[2].repo.as_deref(), Some("o/r"));

    audit::rollup(&st.db, 90).await.unwrap();
    audit::rollup(&st.db, 90).await.unwrap(); // idempotent
    let stats: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT kind, requests, denied FROM daily_stats WHERE environment_id = ? ORDER BY kind",
    )
    .bind(env)
    .fetch_all(&st.db)
    .await
    .unwrap();
    // The unauthenticated request has no environment, so it isn't in the per-env rollup.
    assert_eq!(stats, vec![("git".into(), 1, 0), ("rest".into(), 1, 1)]);
}

async fn insert_row(pool: &sqlx::SqlitePool, env: i64, ts: i64) {
    sqlx::query(
        "INSERT INTO request_log (ts, environment_id, kind, method, path, status, decision, latency_ms)
         VALUES (?, ?, 'rest', 'GET', '/api/v3/x', 200, 'allow', 1)",
    )
    .bind(ts)
    .bind(env)
    .execute(pool)
    .await
    .unwrap();
}

async fn requests_on(pool: &sqlx::SqlitePool, day_ms: i64) -> Option<i64> {
    sqlx::query_scalar("SELECT requests FROM daily_stats WHERE day = date(? / 1000, 'unixepoch')")
        .bind(day_ms)
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn rollup_backfills_after_downtime_and_never_shrinks_pruned_days() {
    const DAY: i64 = 86_400_000;
    let pool = db::connect_memory().await.unwrap();
    let env = environments::create(&pool, "dev").await.unwrap();
    let today = db::now_ms().div_euclid(DAY) * DAY;

    // Five days ago: never rolled up (Ferryman was down). Still within 90-day retention.
    for _ in 0..3 {
        insert_row(&pool, env, today - 5 * DAY + 1000).await;
    }
    audit::rollup(&pool, 90).await.unwrap();
    assert_eq!(
        requests_on(&pool, today - 5 * DAY).await,
        Some(3),
        "backfilled"
    );

    // With 5-day retention, that day is now the partly pruned one: prune some of its rows
    // and check the earlier total survives.
    sqlx::query("DELETE FROM request_log WHERE rowid = (SELECT MIN(rowid) FROM request_log)")
        .execute(&pool)
        .await
        .unwrap();
    audit::rollup(&pool, 5).await.unwrap();
    assert_eq!(
        requests_on(&pool, today - 5 * DAY).await,
        Some(3),
        "not shrunk"
    );
}
