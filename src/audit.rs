//! Request log and daily stats (DESIGN.md §9 "Log", §10).
//!
//! Every request on the agent host gets one row in `request_log` and one structured log line:
//! metadata only, never bodies or tokens. Handlers add details (the rule that denied it, GraphQL
//! operation names, pushed refs) by attaching a [`LogMeta`] to their response; `Deny` does this
//! by itself. An hourly job rolls rows up into `daily_stats`, which is kept forever.

use std::{net::SocketAddr, time::Instant};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::Response,
    middleware::Next,
    response::Response as AxumResponse,
};
use sqlx::SqlitePool;

use crate::{db, keys::Caller, net, server::AppState};

/// Details a handler wants in the log line for its response.
#[derive(Debug, Clone, Default)]
pub struct LogMeta {
    pub rule: Option<String>,
    /// GraphQL operation or mutation names, comma separated.
    pub operation: Option<String>,
    /// `owner/repo`, when the path alone doesn't say.
    pub repo: Option<String>,
    /// Refs updated by a push, e.g. `refs/heads/claude/x`.
    pub pushed_refs: Option<Vec<String>>,
}

/// Merge details into a response's [`LogMeta`].
pub fn annotate<B>(res: &mut Response<B>, f: impl FnOnce(&mut LogMeta)) {
    let ext = res.extensions_mut();
    if ext.get::<LogMeta>().is_none() {
        ext.insert(LogMeta::default());
    }
    f(ext.get_mut::<LogMeta>().expect("inserted above"));
}

/// Middleware for the agent host's authenticated routes. Sits outside key auth, which puts the
/// [`Caller`] on the response for us.
pub async fn log_requests(State(st): State<AppState>, req: Request, next: Next) -> AxumResponse {
    let start = Instant::now();
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| net::client_ip(c.0, req.headers(), &st.cfg.trusted_proxies).to_string());

    let res = next.run(req).await;

    let meta = res
        .extensions()
        .get::<LogMeta>()
        .cloned()
        .unwrap_or_default();
    let caller = res.extensions().get::<Caller>();
    let status = res.status().as_u16();
    let entry = Entry {
        ts: db::now_ms(),
        environment_id: caller.map(|c| c.environment_id),
        environment: caller.map(|c| c.environment.clone()),
        key_prefix: caller.map(|c| c.key_prefix.clone()),
        kind: kind_of(&path),
        repo: meta.repo.clone().or_else(|| repo_of(&path)),
        decision: decision(status, meta.rule.is_some()),
        method,
        path,
        status,
        latency_ms: start.elapsed().as_millis() as i64,
        client_ip: ip,
        meta,
    };
    entry.trace();
    let pool = st.db.clone();
    tokio::spawn(async move {
        if let Err(e) = entry.insert(&pool).await {
            tracing::warn!(error = %e, "writing request log failed");
        }
    });
    res
}

struct Entry {
    ts: i64,
    environment_id: Option<i64>,
    environment: Option<String>,
    key_prefix: Option<String>,
    kind: &'static str,
    method: String,
    path: String,
    repo: Option<String>,
    status: u16,
    decision: &'static str,
    latency_ms: i64,
    client_ip: Option<String>,
    meta: LogMeta,
}

impl Entry {
    fn trace(&self) {
        tracing::info!(
            target: "ferryman::access",
            environment = self.environment.as_deref().unwrap_or("-"),
            key = self.key_prefix.as_deref().unwrap_or("-"),
            kind = self.kind,
            method = %self.method,
            path = %self.path,
            repo = self.repo.as_deref().unwrap_or("-"),
            operation = self.meta.operation.as_deref().unwrap_or("-"),
            status = self.status,
            decision = self.decision,
            rule = self.meta.rule.as_deref().unwrap_or("-"),
            latency_ms = self.latency_ms,
            client_ip = self.client_ip.as_deref().unwrap_or("-"),
            "request"
        );
    }

    async fn insert(&self, pool: &SqlitePool) -> sqlx::Result<()> {
        let refs = self
            .meta
            .pushed_refs
            .as_ref()
            .map(|r| serde_json::to_string(r).unwrap_or_default());
        sqlx::query(
            "INSERT INTO request_log (ts, environment_id, key_prefix, kind, method, path, operation,
                 repo, status, decision, rule, latency_ms, pushed_refs, client_ip)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(self.ts)
        .bind(self.environment_id)
        .bind(&self.key_prefix)
        .bind(self.kind)
        .bind(&self.method)
        .bind(&self.path)
        .bind(&self.meta.operation)
        .bind(&self.repo)
        .bind(self.status)
        .bind(self.decision)
        .bind(&self.meta.rule)
        .bind(self.latency_ms)
        .bind(refs)
        .bind(&self.client_ip)
        .execute(pool)
        .await?;
        Ok(())
    }
}

fn decision(status: u16, has_rule: bool) -> &'static str {
    match (status, has_rule) {
        (500.., _) => "error",
        (_, true) => "deny",
        _ => "allow",
    }
}

fn kind_of(path: &str) -> &'static str {
    if path == "/api/graphql" {
        "graphql"
    } else if path == "/api/v3" || path.starts_with("/api/v3/") {
        "rest"
    } else {
        "git"
    }
}

/// `owner/repo` from `/api/v3/repos/{o}/{r}/…` or `/{o}/{r}.git/…`.
fn repo_of(path: &str) -> Option<String> {
    let mut parts = match path.strip_prefix("/api/v3/repos/") {
        Some(rest) => rest.split('/'),
        None => {
            let mut p = path.strip_prefix('/')?.split('/');
            let owner = p.next()?;
            let repo = p.next()?.strip_suffix(".git")?;
            return Some(format!("{owner}/{repo}"));
        }
    };
    let (owner, repo) = (parts.next()?, parts.next()?);
    (!owner.is_empty() && !repo.is_empty()).then(|| format!("{owner}/{repo}"))
}

/// Recompute `daily_stats` for every UTC day whose raw rows are all still retained, i.e. each
/// day after the one the retention cutoff falls in. Idempotent, so it runs every hour. Covering
/// the whole retained window (not just yesterday) backfills days missed while Ferryman was down;
/// skipping the partly pruned day keeps its totals from shrinking. Config requires at least two
/// days of retention, so every day gets at least one complete recompute before pruning starts.
pub async fn rollup(pool: &SqlitePool, retention_days: u32) -> sqlx::Result<u64> {
    const DAY_MS: i64 = 86_400_000;
    let cutoff = db::now_ms() - i64::from(retention_days) * DAY_MS;
    let since = (cutoff.div_euclid(DAY_MS) + 1) * DAY_MS;
    let r = sqlx::query(
        "INSERT INTO daily_stats (day, environment_id, kind, requests, denied, errors, pushes, latency_ms_sum)
         SELECT date(ts / 1000, 'unixepoch') AS d, environment_id, kind, COUNT(*),
                SUM(decision = 'deny'), SUM(decision = 'error'),
                SUM(pushed_refs IS NOT NULL AND decision = 'allow'), SUM(latency_ms)
         FROM request_log
         WHERE ts >= ? AND environment_id IS NOT NULL
         GROUP BY d, environment_id, kind
         ON CONFLICT (day, environment_id, kind) DO UPDATE SET
             requests = excluded.requests, denied = excluded.denied, errors = excluded.errors,
             pushes = excluded.pushes, latency_ms_sum = excluded.latency_ms_sum",
    )
    .bind(since)
    .execute(pool)
    .await?;
    Ok(r.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_paths() {
        assert_eq!(kind_of("/api/v3/user"), "rest");
        assert_eq!(kind_of("/api/graphql"), "graphql");
        assert_eq!(kind_of("/o/r.git/git-receive-pack"), "git");
        assert_eq!(repo_of("/api/v3/repos/o/r/pulls/1").as_deref(), Some("o/r"));
        assert_eq!(repo_of("/o/r.git/info/refs").as_deref(), Some("o/r"));
        assert_eq!(repo_of("/api/v3/user"), None);
        assert_eq!(decision(403, true), "deny");
        assert_eq!(decision(404, false), "allow");
        assert_eq!(decision(502, true), "error");
    }
}
