//! App JWTs, installation listing and installation-token minting.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// Narrowing for an installation token. `repositories` are bare repo names (no owner);
/// `None` means every repo the installation can see.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize)]
pub struct TokenRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repositories: Option<Vec<String>>,
    /// e.g. `{"contents": "read", "pull_requests": "write"}`.
    pub permissions: BTreeMap<String, String>,
}

pub struct InstallationToken {
    pub token: String,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for InstallationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallationToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Installation {
    pub id: i64,
    pub account: Account,
    #[serde(default)]
    pub repository_selection: String,
    #[serde(default)]
    pub suspended_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Account {
    pub login: String,
    #[serde(rename = "type")]
    pub kind: String,
}

/// `GET /app`: the App's own record. Only the owner is used, to link to its settings page.
#[derive(Debug, Clone, Deserialize)]
pub struct AppInfo {
    pub owner: Account,
}

#[derive(Serialize)]
struct Claims {
    iat: i64,
    exp: i64,
    iss: String,
}

pub struct AppClient {
    http: reqwest::Client,
    api_base: String,
    app_id: i64,
    key: EncodingKey,
}

impl AppClient {
    pub fn new(http: reqwest::Client, api_base: &str, app_id: i64, pem: &[u8]) -> Result<Self> {
        let key =
            EncodingKey::from_rsa_pem(pem).context("App private key is not a valid RSA PEM")?;
        Ok(Self {
            http,
            api_base: api_base.trim_end_matches('/').to_string(),
            app_id,
            key,
        })
    }

    /// RS256 App JWT. Backdated 60s for clock skew; 9 minutes total (GitHub's max is 10).
    pub fn jwt(&self) -> Result<String> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let claims = Claims {
            iat: now - 60,
            exp: now + 480,
            iss: self.app_id.to_string(),
        };
        Ok(jsonwebtoken::encode(
            &Header::new(Algorithm::RS256),
            &claims,
            &self.key,
        )?)
    }

    fn request(&self, method: reqwest::Method, path: &str) -> Result<reqwest::RequestBuilder> {
        Ok(self
            .http
            .request(method, format!("{}{path}", self.api_base))
            .bearer_auth(self.jwt()?)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            // Bounds the whole exchange, body included, so a stalled GitHub can't hold
            // the token broker's locks forever.
            .timeout(std::time::Duration::from_secs(30)))
    }

    pub async fn installations(&self) -> Result<Vec<Installation>> {
        let mut all = Vec::new();
        for page in 1.. {
            let res = self
                .request(
                    reqwest::Method::GET,
                    &format!("/app/installations?per_page=100&page={page}"),
                )?
                .send()
                .await?;
            let batch: Vec<Installation> = check(res).await?.json().await?;
            let done = batch.len() < 100;
            all.extend(batch);
            if done {
                break;
            }
        }
        Ok(all)
    }

    pub async fn info(&self) -> Result<AppInfo> {
        let res = self.request(reqwest::Method::GET, "/app")?.send().await?;
        Ok(check(res).await?.json().await?)
    }

    pub async fn create_token(
        &self,
        installation_id: i64,
        req: &TokenRequest,
    ) -> Result<InstallationToken> {
        #[derive(Deserialize)]
        struct Resp {
            token: String,
            expires_at: String,
        }
        let res = self
            .request(
                reqwest::Method::POST,
                &format!("/app/installations/{installation_id}/access_tokens"),
            )?
            .json(req)
            .send()
            .await?;
        let r: Resp = check(res).await?.json().await?;
        Ok(InstallationToken {
            token: r.token,
            expires_at: OffsetDateTime::parse(&r.expires_at, &Rfc3339)
                .context("token expires_at")?,
        })
    }
}

/// Turn a non-2xx GitHub response into an error carrying GitHub's message.
async fn check(res: reqwest::Response) -> Result<reqwest::Response> {
    let status = res.status();
    if status.is_success() {
        return Ok(res);
    }
    let url = res.url().path().to_string();
    let body: serde_json::Value = res.json().await.unwrap_or_default();
    let msg = body["message"].as_str().unwrap_or("no message");
    bail!("GitHub {status} on {url}: {msg}")
}
