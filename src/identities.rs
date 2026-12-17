//! Identities: GitHub Apps registered in Ferryman (DESIGN.md §2, §7).
//! Private keys are stored encrypted and never returned to clients.

use anyhow::{Context, Result};
use serde::Serialize;
use sqlx::SqlitePool;

use crate::crypto::MasterKey;

pub struct NewIdentity<'a> {
    pub app_id: i64,
    pub slug: &'a str,
    pub name: &'a str,
    pub private_key_pem: &'a [u8],
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Identity {
    pub id: i64,
    pub app_id: i64,
    pub slug: String,
    pub name: String,
    pub private_key_set: bool,
}

fn key_aad(app_id: i64) -> Vec<u8> {
    format!("identities.private_key:{app_id}").into_bytes()
}

pub async fn create(pool: &SqlitePool, mk: &MasterKey, new: NewIdentity<'_>) -> Result<i64> {
    jsonwebtoken::EncodingKey::from_rsa_pem(new.private_key_pem)
        .context("private key is not a valid RSA PEM")?;
    let enc = mk.encrypt(new.private_key_pem, &key_aad(new.app_id));
    let r = sqlx::query(
        "INSERT INTO identities (app_id, slug, name, private_key_enc) VALUES (?, ?, ?, ?)",
    )
    .bind(new.app_id)
    .bind(new.slug)
    .bind(new.name)
    .bind(enc)
    .execute(pool)
    .await?;
    Ok(r.last_insert_rowid())
}

/// Store the App's OAuth client credentials (used for dashboard login). The secret is
/// encrypted like the private key.
pub async fn set_oauth(
    pool: &SqlitePool,
    mk: &MasterKey,
    id: i64,
    client_id: &str,
    client_secret: &str,
) -> Result<()> {
    let enc = mk.encrypt(
        client_secret.as_bytes(),
        format!("identities.client_secret:{id}").as_bytes(),
    );
    sqlx::query(
        "UPDATE identities SET client_id = ?, client_secret_enc = ?, updated_at = unixepoch()
         WHERE id = ?",
    )
    .bind(client_id)
    .bind(enc)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list(pool: &SqlitePool) -> Result<Vec<Identity>> {
    Ok(sqlx::query_as(
        "SELECT id, app_id, slug, name, private_key_enc IS NOT NULL AS private_key_set
         FROM identities ORDER BY id",
    )
    .fetch_all(pool)
    .await?)
}

pub async fn by_app_id(pool: &SqlitePool, app_id: i64) -> Result<Option<Identity>> {
    Ok(sqlx::query_as(
        "SELECT id, app_id, slug, name, private_key_enc IS NOT NULL AS private_key_set
         FROM identities WHERE app_id = ?",
    )
    .bind(app_id)
    .fetch_optional(pool)
    .await?)
}

/// App ID and decrypted private key PEM, for signing JWTs. Server-side use only.
pub async fn signing_key(pool: &SqlitePool, mk: &MasterKey, id: i64) -> Result<(i64, Vec<u8>)> {
    let (app_id, enc): (i64, Option<Vec<u8>>) =
        sqlx::query_as("SELECT app_id, private_key_enc FROM identities WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?
            .with_context(|| format!("no identity {id}"))?;
    let enc = enc.with_context(|| format!("identity {id} has no private key"))?;
    Ok((app_id, mk.decrypt(&enc, &key_aad(app_id))?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &[u8] = include_bytes!("../tests/fixtures/test-app-key.pem");

    #[tokio::test]
    async fn key_is_encrypted_at_rest_and_never_listed() {
        let pool = crate::db::connect_memory().await.unwrap();
        let mk = MasterKey::from_base64(&MasterKey::generate_base64()).unwrap();
        let id = create(
            &pool,
            &mk,
            NewIdentity {
                app_id: 42,
                slug: "ferryman-dev",
                name: "Ferryman dev",
                private_key_pem: PEM,
            },
        )
        .await
        .unwrap();

        let raw: Vec<u8> = sqlx::query_scalar("SELECT private_key_enc FROM identities")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!raw.windows(10).any(|w| w == b"BEGIN RSA "));

        let listed = serde_json::to_value(list(&pool).await.unwrap()).unwrap();
        assert_eq!(listed[0]["private_key_set"], true);
        assert!(!listed.to_string().contains("PRIVATE"));

        assert_eq!(
            signing_key(&pool, &mk, id).await.unwrap(),
            (42, PEM.to_vec())
        );
        assert!(by_app_id(&pool, 42).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn rejects_garbage_keys() {
        let pool = crate::db::connect_memory().await.unwrap();
        let mk = MasterKey::from_base64(&MasterKey::generate_base64()).unwrap();
        let bad = NewIdentity {
            app_id: 1,
            slug: "x",
            name: "x",
            private_key_pem: b"nope",
        };
        assert!(create(&pool, &mk, bad).await.is_err());
    }
}
