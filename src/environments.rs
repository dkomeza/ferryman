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

/// The environment's git push rules and push size limit.
pub async fn git_settings(
    pool: &SqlitePool,
    id: i64,
) -> Result<(crate::git::rules::GitRules, u64)> {
    let (rules, max_push): (String, i64) =
        sqlx::query_as("SELECT git_rules, max_push FROM environments WHERE id = ?")
            .bind(id)
            .fetch_one(pool)
            .await?;
    let rules = serde_json::from_str(&rules).context("environments.git_rules is not valid JSON")?;
    Ok((rules, u64::try_from(max_push).unwrap_or(0)))
}

/// Parse a bare string column as a serde enum (e.g. `read-only`).
fn from_str<T: serde::de::DeserializeOwned>(s: &str) -> Result<T> {
    serde_json::from_value(serde_json::Value::String(s.into()))
        .with_context(|| format!("unexpected value `{s}` in the database"))
}

/// Everything the dashboard shows about one environment.
#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct Detail {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub identity_id: Option<i64>,
    pub preset: String,
    #[sqlx(json)]
    pub capabilities: serde_json::Value,
    #[sqlx(json)]
    pub git_rules: serde_json::Value,
    pub max_body: i64,
    pub max_push: i64,
    pub route_reads: bool,
    pub frozen: bool,
    pub created_at: i64,
    pub updated_at: i64,
    #[sqlx(skip)]
    pub repos: Vec<String>,
    #[sqlx(skip)]
    pub extra_rules: Vec<crate::policy::ExtraRule>,
}

pub async fn get(pool: &SqlitePool, name: &str) -> Result<Option<Detail>> {
    let Some(mut d): Option<Detail> = sqlx::query_as(
        "SELECT id, name, description, identity_id, preset, capabilities, git_rules,
                max_body, max_push, route_reads, frozen, created_at, updated_at
         FROM environments WHERE name = ?",
    )
    .bind(name)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    d.repos =
        sqlx::query_scalar("SELECT pattern FROM env_repos WHERE environment_id = ? ORDER BY id")
            .bind(d.id)
            .fetch_all(pool)
            .await?;
    if let Some(p) = load_policy(pool, d.id).await? {
        d.extra_rules = p.extra_rules;
    }
    Ok(Some(d))
}

pub async fn set_description(pool: &SqlitePool, id: i64, description: &str) -> Result<()> {
    anyhow::ensure!(
        description.len() <= 500,
        "description is limited to 500 bytes"
    );
    sqlx::query("UPDATE environments SET description = ?, updated_at = unixepoch() WHERE id = ?")
        .bind(description)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Delete an environment with its keys, repos and rules. Its request log rows stay.
pub async fn delete(pool: &SqlitePool, id: i64) -> Result<bool> {
    let r = sqlx::query("DELETE FROM environments WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() == 1)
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

    #[tokio::test]
    async fn detail_description_and_delete() {
        let pool = crate::db::connect_memory().await.unwrap();
        let id = create(&pool, "env").await.unwrap();
        set_description(&pool, id, "bldc agents").await.unwrap();
        assert!(set_description(&pool, id, &"x".repeat(501)).await.is_err());
        let d = get(&pool, "env").await.unwrap().unwrap();
        assert_eq!(d.description, "bldc agents");
        assert_eq!(d.capabilities["read"], true);
        assert_eq!(d.git_rules["branches"][0], "claude/*");
        crate::keys::create(&pool, id, "", None).await.unwrap();
        assert!(delete(&pool, id).await.unwrap());
        assert!(get(&pool, "env").await.unwrap().is_none());
    }
}
