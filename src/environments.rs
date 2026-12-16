//! Environment records, and loading an environment's [`Policy`] (DESIGN.md §5).

use anyhow::{Context, Result};
use sqlx::{Row, SqlitePool};

use crate::policy::{Capabilities, Effect, ExtraRule, Policy, Preset, RuleKind};

pub async fn create(pool: &SqlitePool, name: &str) -> Result<i64> {
    anyhow::ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "environment names use letters, digits, '-' and '_' (max 64)"
    );
    let r = sqlx::query("INSERT INTO environments (name) VALUES (?)")
        .bind(name)
        .execute(pool)
        .await?;
    Ok(r.last_insert_rowid())
}

pub async fn id_by_name(pool: &SqlitePool, name: &str) -> Result<Option<i64>> {
    Ok(
        sqlx::query_scalar("SELECT id FROM environments WHERE name = ?")
            .bind(name)
            .fetch_optional(pool)
            .await?,
    )
}

pub async fn set_frozen(pool: &SqlitePool, id: i64, frozen: bool) -> Result<()> {
    sqlx::query("UPDATE environments SET frozen = ?, updated_at = unixepoch() WHERE id = ?")
        .bind(frozen)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, sqlx::FromRow)]
pub struct Summary {
    pub id: i64,
    pub name: String,
    pub preset: String,
    pub frozen: bool,
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<Summary>> {
    Ok(
        sqlx::query_as("SELECT id, name, preset, frozen FROM environments ORDER BY name")
            .fetch_all(pool)
            .await?,
    )
}

/// Load the access policy of environment `id`, or `None` if it doesn't exist.
pub async fn load_policy(pool: &SqlitePool, id: i64) -> Result<Option<Policy>> {
    let Some(row) = sqlx::query(
        "SELECT name, preset, capabilities, max_body, frozen FROM environments WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    let preset: String = row.get("preset");
    let caps: String = row.get("capabilities");
    let max_body: i64 = row.get("max_body");

    let repos =
        sqlx::query_scalar("SELECT pattern FROM env_repos WHERE environment_id = ? ORDER BY id")
            .bind(id)
            .fetch_all(pool)
            .await?;
    let extra_rules = sqlx::query("SELECT effect, kind, method, pattern FROM env_rules WHERE environment_id = ? ORDER BY position")
        .bind(id)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|r| {
            Ok(ExtraRule {
                effect: from_str::<Effect>(r.get("effect"))?,
                kind: from_str::<RuleKind>(r.get("kind"))?,
                method: r.get("method"),
                pattern: r.get("pattern"),
            })
        })
        .collect::<Result<_>>()?;

    Ok(Some(Policy {
        environment: row.get("name"),
        repos,
        preset: from_str::<Preset>(&preset)?,
        capabilities: serde_json::from_str::<Capabilities>(&caps)
            .context("environments.capabilities is not valid JSON")?,
        extra_rules,
        max_body: u64::try_from(max_body).unwrap_or(0),
        frozen: row.get("frozen"),
    }))
}

/// Parse a bare string column as a serde enum (e.g. `read-only`).
fn from_str<T: serde::de::DeserializeOwned>(s: &str) -> Result<T> {
    serde_json::from_value(serde_json::Value::String(s.into()))
        .with_context(|| format!("unexpected value `{s}` in the database"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn names_are_validated_and_unique() {
        let pool = crate::db::connect_memory().await.unwrap();
        assert!(create(&pool, "bad name").await.is_err());
        let id = create(&pool, "ok-env_1").await.unwrap();
        assert!(create(&pool, "ok-env_1").await.is_err());
        assert_eq!(id_by_name(&pool, "ok-env_1").await.unwrap(), Some(id));
        set_frozen(&pool, id, true).await.unwrap();
        assert!(list(&pool).await.unwrap()[0].frozen);
    }

    #[tokio::test]
    async fn loads_policy() {
        use crate::policy::Capability;
        let pool = crate::db::connect_memory().await.unwrap();
        assert!(load_policy(&pool, 1).await.unwrap().is_none());
        let id = create(&pool, "dev").await.unwrap();
        sqlx::query("INSERT INTO env_repos (environment_id, pattern) VALUES (?, 'dkomeza/*')")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO env_rules (environment_id, position, effect, kind, method, pattern) VALUES (?, 0, 'deny', 'rest', 'POST', '/repos/*/*/issues')")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        let p = load_policy(&pool, id).await.unwrap().unwrap();
        assert_eq!(p.environment, "dev");
        assert_eq!(p.preset, Preset::ReadOnly);
        assert!(p.capabilities.has(Capability::Read) && !p.capabilities.has(Capability::Push));
        assert_eq!(p.repos, vec!["dkomeza/*".to_string()]);
        assert_eq!(p.extra_rules[0].effect, Effect::Deny);
        assert_eq!(p.extra_rules[0].method.as_deref(), Some("POST"));
        assert_eq!(p.max_body, 262144);
    }
}
