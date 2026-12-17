//! Installation lookup and the per-environment installation-token cache (DESIGN.md §4).
//!
//! Tokens are cached per (environment, installation, requested scope) and re-minted
//! five minutes before they expire. They are never logged or returned to clients.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use sqlx::SqlitePool;
use time::OffsetDateTime;

use crate::{
    crypto::MasterKey,
    github::{AppClient, TokenRequest},
    identities,
};

const REFRESH_MARGIN: time::Duration = time::Duration::minutes(5);
/// Don't hit `GET /app/installations` more than this often per identity on lookup misses.
const MIN_SYNC_INTERVAL: Duration = Duration::from_secs(60);

type CacheKey = (i64, i64, TokenRequest);

pub struct TokenBroker {
    pool: SqlitePool,
    mk: MasterKey,
    http: reqwest::Client,
    api_base: String,
    apps: Mutex<HashMap<i64, Arc<AppClient>>>,
    tokens: Mutex<HashMap<CacheKey, (String, OffsetDateTime)>>,
    last_sync: Mutex<HashMap<i64, Instant>>,
    /// Serialises minting so concurrent misses don't each mint a token.
    mint: tokio::sync::Mutex<()>,
    /// Serialises lookup-triggered syncs so concurrent misses share one refresh.
    sync: tokio::sync::Mutex<()>,
}

impl TokenBroker {
    pub fn new(pool: SqlitePool, mk: MasterKey, http: reqwest::Client, api_base: &str) -> Self {
        Self {
            pool,
            mk,
            http,
            api_base: api_base.to_string(),
            apps: Mutex::default(),
            tokens: Mutex::default(),
            last_sync: Mutex::default(),
            mint: tokio::sync::Mutex::new(()),
            sync: tokio::sync::Mutex::new(()),
        }
    }

    async fn app(&self, identity_id: i64) -> Result<Arc<AppClient>> {
        if let Some(a) = self.apps.lock().unwrap().get(&identity_id) {
            return Ok(a.clone());
        }
        let (app_id, pem) = identities::signing_key(&self.pool, &self.mk, identity_id).await?;
        let app = Arc::new(AppClient::new(
            self.http.clone(),
            &self.api_base,
            app_id,
            &pem,
        )?);
        self.apps.lock().unwrap().insert(identity_id, app.clone());
        Ok(app)
    }

    /// The App's own record from GitHub (`GET /app`).
    pub async fn app_info(&self, identity_id: i64) -> Result<crate::github::app::AppInfo> {
        self.app(identity_id).await?.info().await
    }

    /// Forget a cached App client, e.g. after its key was replaced.
    pub fn forget_identity(&self, identity_id: i64) {
        self.apps.lock().unwrap().remove(&identity_id);
    }

    /// Refresh the `installations` table for one identity from GitHub.
    pub async fn sync_installations(&self, identity_id: i64) -> Result<usize> {
        let list = self.app(identity_id).await?.installations().await?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM installations WHERE identity_id = ?")
            .bind(identity_id)
            .execute(&mut *tx)
            .await?;
        for i in &list {
            sqlx::query(
                "INSERT INTO installations
                   (identity_id, installation_id, account_login, account_type, repository_selection, suspended)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(identity_id)
            .bind(i.id)
            .bind(&i.account.login)
            .bind(&i.account.kind)
            .bind(&i.repository_selection)
            .bind(i.suspended_at.is_some())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        self.last_sync
            .lock()
            .unwrap()
            .insert(identity_id, Instant::now());
        Ok(list.len())
    }

    /// Installation ID of `identity` on account `owner` (case-insensitive). Re-syncs from
    /// GitHub on a miss, at most once a minute per identity.
    pub async fn installation_for(&self, identity_id: i64, owner: &str) -> Result<Option<i64>> {
        if let Some(id) = self.lookup(identity_id, owner).await? {
            return Ok(Some(id));
        }
        let _guard = self.sync.lock().await;
        // Another caller may have synced while we waited.
        if let Some(id) = self.lookup(identity_id, owner).await? {
            return Ok(Some(id));
        }
        {
            // Record the attempt before calling GitHub, so failures also respect the cooldown.
            let mut last = self.last_sync.lock().unwrap();
            if last
                .get(&identity_id)
                .is_some_and(|t| t.elapsed() < MIN_SYNC_INTERVAL)
            {
                return Ok(None);
            }
            last.insert(identity_id, Instant::now());
        }
        self.sync_installations(identity_id).await?;
        self.lookup(identity_id, owner).await
    }

    async fn lookup(&self, identity_id: i64, owner: &str) -> Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT installation_id FROM installations
             WHERE identity_id = ? AND account_login = ? AND suspended = 0",
        )
        .bind(identity_id)
        .bind(owner)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// A token for `environment_id` on `installation_id`, narrowed by `req`.
    pub async fn token(
        &self,
        environment_id: i64,
        identity_id: i64,
        installation_id: i64,
        req: &TokenRequest,
    ) -> Result<String> {
        let key = (environment_id, installation_id, req.clone());
        if let Some(t) = self.cached(&key) {
            return Ok(t);
        }
        let _guard = self.mint.lock().await;
        if let Some(t) = self.cached(&key) {
            return Ok(t);
        }
        let minted = self
            .app(identity_id)
            .await?
            .create_token(installation_id, req)
            .await
            .with_context(|| format!("minting token for installation {installation_id}"))?;
        tracing::info!(
            environment_id,
            installation_id,
            expires_at = %minted.expires_at,
            "minted installation token"
        );
        self.tokens
            .lock()
            .unwrap()
            .insert(key, (minted.token.clone(), minted.expires_at));
        Ok(minted.token)
    }

    fn cached(&self, key: &CacheKey) -> Option<String> {
        let mut tokens = self.tokens.lock().unwrap();
        match tokens.get(key) {
            Some((t, exp)) if *exp - REFRESH_MARGIN > OffsetDateTime::now_utc() => Some(t.clone()),
            Some(_) => {
                tokens.remove(key);
                None
            }
            None => None,
        }
    }

    /// Drop every cached token for an environment (policy changed, frozen, deleted).
    pub fn invalidate_environment(&self, environment_id: i64) {
        self.tokens
            .lock()
            .unwrap()
            .retain(|(env, _, _), _| *env != environment_id);
    }
}
