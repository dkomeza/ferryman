//! `GET /ui-api/stats`: numbers for the overview page (DESIGN.md §9 "Overview").
//!
//! Ranges are whole UTC days ending today, matching the chart's bars. Days whose raw rows
//! are all still retained come from `request_log` (exact, includes today); older days of a
//! longer range come from the `daily_stats` rollups, which are kept forever. The split does
//! not depend on when the rollup job last ran.

use axum::{
    Json, Router,
    extract::{Query, State},
    routing::get,
};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::{db::now_ms, server::AppState, ui_api::ApiError};

const DAY_MS: i64 = 86_400_000;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/stats", get(stats))
        .route("/rate-limits", get(rate_limits))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Range {
    /// Days back from now, 1 to 3650. Default 30.
    days: Option<u32>,
    environment: Option<String>,
}

#[derive(Serialize, sqlx::FromRow, Default)]
pub struct Day {
    /// `YYYY-MM-DD` (UTC).
    day: String,
    requests: i64,
    denied: i64,
    errors: i64,
    pushes: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct EnvCount {
    environment: String,
    requests: i64,
    denied: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct RuleCount {
    rule: String,
    count: i64,
}

#[derive(Serialize)]
pub struct Stats {
    days: u32,
    /// Whether `daily` came from the rollups (`top_denied` and latency are then limited
    /// to the raw-log window).
    from_rollups: bool,
    daily: Vec<Day>,
    by_environment: Vec<EnvCount>,
    top_denied: Vec<RuleCount>,
    latency_p50: Option<i64>,
    latency_p95: Option<i64>,
}

async fn stats(
    State(st): State<AppState>,
    Query(r): Query<Range>,
) -> Result<Json<Stats>, ApiError> {
    let days = r.days.unwrap_or(30).clamp(1, 3650);
    let env = r
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty());
    let env_id: Option<i64> = match env {
        Some(name) => Some(
            crate::environments::id_by_name(&st.db, name)
                .await?
                .ok_or(ApiError::NotFound("no such environment"))?,
        ),
        None => None,
    };
    let now = now_ms();
    let range_start = (now.div_euclid(DAY_MS) - i64::from(days) + 1) * DAY_MS;
    // First UTC day with none of its rows pruned (same boundary as the rollup job).
    let retention_cutoff = now - i64::from(st.cfg.log_retention_days) * DAY_MS;
    let first_full_day = (retention_cutoff.div_euclid(DAY_MS) + 1) * DAY_MS;
    let since_ms = range_start.max(first_full_day);
    let from_rollups = range_start < since_ms;
    let mut daily = if from_rollups {
        daily_from_rollups(&st.db, range_start, since_ms, env_id)
            .await
            .map_err(anyhow::Error::from)?
    } else {
        Vec::new()
    };
    daily.extend(
        daily_from_log(&st.db, since_ms, env_id)
            .await
            .map_err(anyhow::Error::from)?,
    );
    Ok(Json(Stats {
        days,
        from_rollups,
        daily,
        by_environment: by_environment(&st.db, since_ms, env_id)
            .await
            .map_err(anyhow::Error::from)?,
        top_denied: top_denied(&st.db, since_ms, env_id)
            .await
            .map_err(anyhow::Error::from)?,
        latency_p50: percentile(&st.db, since_ms, env_id, 0.50)
            .await
            .map_err(anyhow::Error::from)?,
        latency_p95: percentile(&st.db, since_ms, env_id, 0.95)
            .await
            .map_err(anyhow::Error::from)?,
    }))
}

// `?2 IS NULL OR environment_id = ?2` keeps one query per shape for both filters.

async fn daily_from_log(
    db: &SqlitePool,
    since_ms: i64,
    env: Option<i64>,
) -> sqlx::Result<Vec<Day>> {
    sqlx::query_as(
        "SELECT strftime('%Y-%m-%d', ts / 1000, 'unixepoch') AS day,
                COUNT(*) AS requests,
                SUM(decision = 'deny') AS denied,
                SUM(decision = 'error') AS errors,
                SUM(pushed_refs IS NOT NULL AND decision = 'allow') AS pushes
         FROM request_log WHERE ts >= ?1 AND (?2 IS NULL OR environment_id = ?2)
         GROUP BY day ORDER BY day",
    )
    .bind(since_ms)
    .bind(env)
    .fetch_all(db)
    .await
}

async fn daily_from_rollups(
    db: &SqlitePool,
    from_ms: i64,
    until_ms: i64,
    env: Option<i64>,
) -> sqlx::Result<Vec<Day>> {
    sqlx::query_as(
        "SELECT day, SUM(requests) AS requests, SUM(denied) AS denied, SUM(errors) AS errors,
                SUM(pushes) AS pushes
         FROM daily_stats
         WHERE day >= date(?1 / 1000, 'unixepoch') AND day < date(?3 / 1000, 'unixepoch')
           AND (?2 IS NULL OR environment_id = ?2)
         GROUP BY day ORDER BY day",
    )
    .bind(from_ms)
    .bind(env)
    .bind(until_ms)
    .fetch_all(db)
    .await
}

async fn by_environment(
    db: &SqlitePool,
    since_ms: i64,
    env: Option<i64>,
) -> sqlx::Result<Vec<EnvCount>> {
    sqlx::query_as(
        "SELECT e.name AS environment, COUNT(*) AS requests, SUM(l.decision = 'deny') AS denied
         FROM request_log l JOIN environments e ON e.id = l.environment_id
         WHERE l.ts >= ?1 AND (?2 IS NULL OR l.environment_id = ?2)
         GROUP BY e.id ORDER BY requests DESC LIMIT 10",
    )
    .bind(since_ms)
    .bind(env)
    .fetch_all(db)
    .await
}

async fn top_denied(
    db: &SqlitePool,
    since_ms: i64,
    env: Option<i64>,
) -> sqlx::Result<Vec<RuleCount>> {
    sqlx::query_as(
        "SELECT rule, COUNT(*) AS count FROM request_log
         WHERE ts >= ?1 AND (?2 IS NULL OR environment_id = ?2) AND decision = 'deny' AND rule IS NOT NULL
         GROUP BY rule ORDER BY count DESC, rule LIMIT 10",
    )
    .bind(since_ms)
    .bind(env)
    .fetch_all(db)
    .await
}

/// Nearest-rank percentile of latency over allowed requests.
async fn percentile(
    db: &SqlitePool,
    since_ms: i64,
    env: Option<i64>,
    p: f64,
) -> sqlx::Result<Option<i64>> {
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM request_log
         WHERE ts >= ?1 AND (?2 IS NULL OR environment_id = ?2) AND decision = 'allow'",
    )
    .bind(since_ms)
    .bind(env)
    .fetch_one(db)
    .await?;
    if n == 0 {
        return Ok(None);
    }
    // Nearest rank: ceil(p * n), as a 0-based offset.
    let offset = ((p * n as f64).ceil() as i64 - 1).clamp(0, n - 1);
    sqlx::query_scalar(
        "SELECT latency_ms FROM request_log
         WHERE ts >= ?1 AND (?2 IS NULL OR environment_id = ?2) AND decision = 'allow'
         ORDER BY latency_ms LIMIT 1 OFFSET ?3",
    )
    .bind(since_ms)
    .bind(env)
    .bind(offset)
    .fetch_optional(db)
    .await
}

#[derive(sqlx::FromRow)]
struct InstallationRow {
    installation_id: i64,
    account_login: String,
    identity: String,
    suspended: bool,
}

#[derive(Serialize)]
pub struct InstallationLimits {
    identity: String,
    installation_id: i64,
    account_login: String,
    suspended: bool,
    /// One entry per GitHub resource seen since Ferryman started (`core`, `graphql`, ...).
    /// Empty until a proxied request has run as this installation.
    resources: Vec<crate::ratelimit::Snapshot>,
}

/// `GET /ui-api/rate-limits`: the latest GitHub rate limit of every known installation.
async fn rate_limits(
    State(st): State<AppState>,
) -> Result<Json<Vec<InstallationLimits>>, ApiError> {
    let rows: Vec<InstallationRow> = sqlx::query_as(
        "SELECT n.installation_id, n.account_login, i.name AS identity, n.suspended
         FROM installations n JOIN identities i ON i.id = n.identity_id
         ORDER BY i.name, n.account_login",
    )
    .fetch_all(&st.db)
    .await
    .map_err(anyhow::Error::from)?;
    let now_s = now_ms() / 1000;
    Ok(Json(
        rows.into_iter()
            .map(|r| InstallationLimits {
                resources: st.rate_limits.for_installation(r.installation_id, now_s),
                identity: r.identity,
                installation_id: r.installation_id,
                account_login: r.account_login,
                suspended: r.suspended,
            })
            .collect(),
    ))
}
