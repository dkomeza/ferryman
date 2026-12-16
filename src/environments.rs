//! Environment records. The policy model itself lands with the policy engine (DESIGN.md §5);
//! this module only covers what the CLI and key auth need today.

use anyhow::Result;
use sqlx::SqlitePool;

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
}
