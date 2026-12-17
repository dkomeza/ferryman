//! `GET /ui-api/log`: the searchable request log (DESIGN.md §9 "Log"). Metadata only.

use axum::{
    Json, Router,
    extract::{Query, State},
    routing::get,
};
use serde::{Deserialize, Serialize};
use sqlx::{QueryBuilder, Sqlite};

use crate::{server::AppState, ui_api::ApiError};

pub fn routes() -> Router<AppState> {
    Router::new().route("/log", get(log))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    environment: Option<String>,
    /// `allow`, `deny` or `error`.
    decision: Option<String>,
    /// `rest`, `graphql` or `git`.
    kind: Option<String>,
    /// Substring of path, repo, rule or GraphQL operation.
    q: Option<String>,
    /// Only rows with a smaller id (keyset pagination, newest first).
    before: Option<i64>,
    limit: Option<u32>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Row {
    id: i64,
    /// Unix millis.
    ts: i64,
    environment: Option<String>,
    key_prefix: Option<String>,
    kind: String,
    method: String,
    path: String,
    operation: Option<String>,
    repo: Option<String>,
    status: i64,
    decision: String,
    rule: Option<String>,
    latency_ms: i64,
    #[sqlx(json(nullable))]
    pushed_refs: Option<serde_json::Value>,
}

fn non_empty(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

async fn log(
    State(st): State<AppState>,
    Query(f): Query<Filter>,
) -> Result<Json<Vec<Row>>, ApiError> {
    let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
        "SELECT l.id, l.ts, e.name AS environment, l.key_prefix, l.kind, l.method, l.path,
                l.operation, l.repo, l.status, l.decision, l.rule, l.latency_ms, l.pushed_refs
         FROM request_log l LEFT JOIN environments e ON e.id = l.environment_id WHERE 1 = 1",
    );
    if let Some(env) = non_empty(&f.environment) {
        qb.push(" AND e.name = ").push_bind(env.to_string());
    }
    if let Some(d) = non_empty(&f.decision) {
        qb.push(" AND l.decision = ").push_bind(d.to_string());
    }
    if let Some(k) = non_empty(&f.kind) {
        qb.push(" AND l.kind = ").push_bind(k.to_string());
    }
    if let Some(q) = non_empty(&f.q) {
        // Escape LIKE wildcards so the search is a plain substring match.
        let pat = format!(
            "%{}%",
            q.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        qb.push(" AND (");
        for (i, col) in ["l.path", "l.repo", "l.rule", "l.operation"]
            .iter()
            .enumerate()
        {
            if i > 0 {
                qb.push(" OR ");
            }
            qb.push(*col)
                .push(" LIKE ")
                .push_bind(pat.clone())
                .push(" ESCAPE '\\'");
        }
        qb.push(")");
    }
    if let Some(b) = f.before {
        qb.push(" AND l.id < ").push_bind(b);
    }
    let limit = f.limit.unwrap_or(100).clamp(1, 500);
    qb.push(" ORDER BY l.id DESC LIMIT ")
        .push_bind(i64::from(limit));
    let rows = qb
        .build_query_as()
        .fetch_all(&st.db)
        .await
        .map_err(anyhow::Error::from)?;
    Ok(Json(rows))
}
