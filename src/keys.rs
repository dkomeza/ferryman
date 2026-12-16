//! Environment keys: `fm_<prefix>_<secret>` (DESIGN.md §4).
//!
//! `prefix` is 8 hex chars, unique, stored in clear for lookup and display.
//! `secret` is 256 random bits as hex; only `SHA-256(full key)` is stored.

use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use subtle::ConstantTimeEq;

use crate::db::now_s;

pub struct NewKey {
    pub id: i64,
    pub prefix: String,
    /// The full key. Shown once, never stored.
    pub plaintext: String,
}

fn hash(key: &str) -> Vec<u8> {
    Sha256::digest(key.as_bytes()).to_vec()
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::fill(&mut buf[..]);
    hex::encode(buf)
}

/// Split `fm_<prefix>_<secret>` into its prefix. Returns `None` for anything malformed.
pub fn parse_prefix(key: &str) -> Option<&str> {
    let rest = key.strip_prefix("fm_")?;
    let (prefix, secret) = rest.split_once('_')?;
    let ok = prefix.len() == 8
        && secret.len() == 64
        && prefix.bytes().all(|b| b.is_ascii_hexdigit())
        && secret.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then_some(prefix)
}

pub async fn create(
    pool: &SqlitePool,
    environment_id: i64,
    label: &str,
    expires_at: Option<i64>,
) -> Result<NewKey> {
    // Retry on the (astronomically unlikely) prefix collision.
    for _ in 0..5 {
        let prefix = random_hex(4);
        let plaintext = format!("fm_{prefix}_{}", random_hex(32));
        let res = sqlx::query(
            "INSERT INTO keys (environment_id, prefix, hash, label, expires_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(environment_id)
        .bind(&prefix)
        .bind(hash(&plaintext))
        .bind(label)
        .bind(expires_at)
        .execute(pool)
        .await;
        match res {
            Ok(r) => {
                return Ok(NewKey {
                    id: r.last_insert_rowid(),
                    prefix,
                    plaintext,
                });
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("could not allocate a unique key prefix")
}

pub async fn revoke(pool: &SqlitePool, key_id: i64) -> Result<bool> {
    let r = sqlx::query("UPDATE keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
        .bind(now_s())
        .bind(key_id)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// A key as the dashboard lists it. Never includes the hash.
#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct Listed {
    pub id: i64,
    pub prefix: String,
    pub label: String,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
}

pub async fn list(pool: &SqlitePool, environment_id: i64) -> Result<Vec<Listed>> {
    Ok(sqlx::query_as(
        "SELECT id, prefix, label, expires_at, revoked_at, last_used_at, created_at
         FROM keys WHERE environment_id = ? ORDER BY revoked_at IS NOT NULL, created_at DESC, id DESC",
    )
    .bind(environment_id)
    .fetch_all(pool)
    .await?)
}

/// Revoke a key only if it belongs to `environment_id`.
pub async fn revoke_in(pool: &SqlitePool, environment_id: i64, key_id: i64) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE keys SET revoked_at = ? WHERE id = ? AND environment_id = ? AND revoked_at IS NULL",
    )
    .bind(now_s())
    .bind(key_id)
    .bind(environment_id)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Who a valid key belongs to.
#[derive(Debug, Clone)]
pub struct Caller {
    pub key_id: i64,
    pub key_prefix: String,
    pub environment_id: i64,
    pub environment: String,
    pub frozen: bool,
}

#[derive(sqlx::FromRow)]
struct KeyRow {
    key_id: i64,
    hash: Vec<u8>,
    expires_at: Option<i64>,
    revoked_at: Option<i64>,
    env_id: i64,
    env_name: String,
    frozen: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Missing,
    Invalid,
}

/// Extract the key from an `Authorization` header value. Accepts `Bearer` and `token`
/// (what `gh` sends in GHES mode), case-insensitively.
pub fn from_authorization(value: &str) -> Option<&str> {
    let (scheme, rest) = value.trim().split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("token"))
        .then(|| rest.trim())
}

pub async fn authenticate(pool: &SqlitePool, key: &str) -> Result<Caller, AuthError> {
    let prefix = parse_prefix(key).ok_or(AuthError::Invalid)?;
    let row: Option<KeyRow> = sqlx::query_as(
        "SELECT k.id AS key_id, k.hash, k.expires_at, k.revoked_at,
                e.id AS env_id, e.name AS env_name, e.frozen
         FROM keys k JOIN environments e ON e.id = k.environment_id
         WHERE k.prefix = ?",
    )
    .bind(prefix)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "key lookup failed");
        AuthError::Invalid
    })?;
    // Hash even when the prefix is unknown so timing doesn't reveal valid prefixes.
    let presented = hash(key);
    let Some(KeyRow {
        key_id,
        hash: stored,
        expires_at,
        revoked_at,
        env_id,
        env_name,
        frozen,
    }) = row
    else {
        let _ = presented.ct_eq(&[0u8; 32]);
        return Err(AuthError::Invalid);
    };
    if !bool::from(presented.ct_eq(&stored)) {
        return Err(AuthError::Invalid);
    }
    let now = now_s();
    if revoked_at.is_some() || expires_at.is_some_and(|t| t <= now) {
        return Err(AuthError::Invalid);
    }
    // Best effort; don't fail the request over bookkeeping.
    let _ = sqlx::query("UPDATE keys SET last_used_at = ? WHERE id = ?")
        .bind(now)
        .bind(key_id)
        .execute(pool)
        .await;
    Ok(Caller {
        key_id,
        key_prefix: prefix.to_string(),
        environment_id: env_id,
        environment: env_name,
        frozen,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, environments};

    #[test]
    fn parse() {
        let k = format!("fm_deadbeef_{}", "a".repeat(64));
        assert_eq!(parse_prefix(&k), Some("deadbeef"));
        assert_eq!(parse_prefix("fm_deadbeef_short"), None);
        assert_eq!(
            parse_prefix(&format!("xx_deadbeef_{}", "a".repeat(64))),
            None
        );
        assert_eq!(
            parse_prefix(&format!("fm_dead_beef_{}", "a".repeat(64))),
            None
        );
        assert_eq!(from_authorization("Bearer abc"), Some("abc"));
        assert_eq!(from_authorization("token  abc "), Some("abc"));
        assert_eq!(from_authorization("Basic abc"), None);
    }

    #[tokio::test]
    async fn lifecycle() {
        let pool = db::connect_memory().await.unwrap();
        let env = environments::create(&pool, "bldc-dev").await.unwrap();
        let k = create(&pool, env, "laptop", None).await.unwrap();
        assert!(k.plaintext.starts_with(&format!("fm_{}_", k.prefix)));

        let c = authenticate(&pool, &k.plaintext).await.unwrap();
        assert_eq!(c.environment, "bldc-dev");
        assert!(!c.frozen);

        // Right prefix, wrong secret.
        let forged = format!("fm_{}_{}", k.prefix, "0".repeat(64));
        assert_eq!(
            authenticate(&pool, &forged).await.unwrap_err(),
            AuthError::Invalid
        );

        assert!(revoke(&pool, k.id).await.unwrap());
        assert_eq!(
            authenticate(&pool, &k.plaintext).await.unwrap_err(),
            AuthError::Invalid
        );

        let expired = create(&pool, env, "old", Some(now_s() - 1)).await.unwrap();
        assert_eq!(
            authenticate(&pool, &expired.plaintext).await.unwrap_err(),
            AuthError::Invalid
        );
    }

    #[test]
    fn stored_hash_is_not_the_key() {
        let k = "fm_deadbeef_".to_string() + &"a".repeat(64);
        assert_ne!(hash(&k), k.as_bytes());
        assert_eq!(hash(&k).len(), 32);
    }
}
