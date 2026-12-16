//! SQLite pool, migrations, backups and retention (DESIGN.md §7, §10).

use std::{path::Path, str::FromStr, time::Duration};

use anyhow::{Context, Result};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

pub async fn connect(path: &Path) -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str("sqlite:")?
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await
        .with_context(|| format!("opening database {}", path.display()))?;
    MIGRATOR.run(&pool).await.context("running migrations")?;
    Ok(pool)
}

/// In-memory database for tests.
pub async fn connect_memory() -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
    // One connection: every in-memory connection is its own database.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await?;
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// Consistent online backup via `VACUUM INTO`. Fails if `dest` exists.
pub async fn backup(pool: &SqlitePool, dest: &Path) -> Result<()> {
    anyhow::ensure!(!dest.exists(), "{} already exists", dest.display());
    let dest = dest.to_str().context("backup path must be UTF-8")?;
    sqlx::query("VACUUM INTO ?")
        .bind(dest)
        .execute(pool)
        .await?;
    Ok(())
}

/// Delete raw request log rows older than `days`. Daily rollups are kept forever.
pub async fn prune_request_log(pool: &SqlitePool, days: u32) -> Result<u64> {
    let cutoff_ms = now_ms() - i64::from(days) * 86_400_000;
    let res = sqlx::query("DELETE FROM request_log WHERE ts < ?")
        .bind(cutoff_ms)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub fn now_s() -> i64 {
    now_ms() / 1000
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migrations_apply_and_backup_works() {
        let dir = tempfile::tempdir().unwrap();
        let pool = connect(&dir.path().join("f.db")).await.unwrap();
        let tables: Vec<(String,)> =
            sqlx::query_as("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
                .fetch_all(&pool)
                .await
                .unwrap();
        let names: Vec<_> = tables.into_iter().map(|t| t.0).collect();
        for t in [
            "daily_stats",
            "env_repos",
            "env_rules",
            "environments",
            "identities",
            "installations",
            "keys",
            "node_cache",
            "request_log",
            "sessions",
            "users",
        ] {
            assert!(names.iter().any(|n| n == t), "missing table {t}");
        }

        let dest = dir.path().join("backup.db");
        backup(&pool, &dest).await.unwrap();
        assert!(dest.exists());
        assert!(backup(&pool, &dest).await.is_err(), "refuses to overwrite");
    }

    #[tokio::test]
    async fn prune_keeps_recent_rows() {
        let pool = connect_memory().await.unwrap();
        for ts in [now_ms(), now_ms() - 91 * 86_400_000] {
            sqlx::query(
                "INSERT INTO request_log (ts, kind, method, path, status, decision, latency_ms)
                 VALUES (?, 'rest', 'GET', '/', 200, 'allow', 1)",
            )
            .bind(ts)
            .execute(&pool)
            .await
            .unwrap();
        }
        assert_eq!(prune_request_log(&pool, 90).await.unwrap(), 1);
    }
}
