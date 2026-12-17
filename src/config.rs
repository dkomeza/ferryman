//! Configuration: an optional TOML file, overridden by `FERRYMAN_*` env vars.
//! See DESIGN.md §10.

use std::{net::IpAddr, net::SocketAddr, path::PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::crypto::MasterKey;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    pub listen: SocketAddr,
    /// Hostname agents use (REST, GraphQL, git). Matched against the `Host` header.
    pub agent_host: String,
    /// Hostname of the dashboard.
    pub dashboard_host: String,
    pub db_path: PathBuf,
    /// Base64 of 32 bytes. Prefer the `FERRYMAN_MASTER_KEY` env var.
    pub master_key: Option<String>,
    /// Reverse proxy addresses whose `X-Forwarded-For` is trusted.
    pub trusted_proxies: Vec<IpAddr>,
    /// GitHub user IDs allowed to log in to the dashboard.
    pub admin_github_ids: Vec<u64>,
    /// Days to keep raw request log rows.
    pub log_retention_days: u32,
    /// Emit JSON logs instead of human-readable ones.
    pub json_logs: bool,
    /// Upstream REST API base. Only changed for tests.
    pub github_api_url: String,
    /// github.com base for OAuth (authorize, token exchange). Only changed for tests.
    pub github_web_url: String,
    /// OAuth client (an OAuth App or a GitHub App's client) for dashboard login.
    pub github_client_id: Option<String>,
    /// Prefer the `FERRYMAN_GITHUB_CLIENT_SECRET` env var.
    pub github_client_secret: Option<String>,
    /// Upstream git smart-HTTP base. Only changed for tests.
    pub github_url: String,
}

impl Default for FileConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8080".parse().unwrap(),
            agent_host: String::new(),
            dashboard_host: String::new(),
            db_path: PathBuf::from("ferryman.db"),
            master_key: None,
            trusted_proxies: Vec::new(),
            admin_github_ids: Vec::new(),
            log_retention_days: 90,
            json_logs: false,
            github_api_url: crate::github::DEFAULT_API_URL.to_string(),
            github_web_url: "https://github.com".to_string(),
            github_client_id: None,
            github_client_secret: None,
            github_url: crate::github::DEFAULT_GIT_URL.to_string(),
        }
    }
}

/// Validated runtime configuration.
#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub agent_host: String,
    pub dashboard_host: String,
    pub db_path: PathBuf,
    pub master_key: MasterKey,
    pub trusted_proxies: Vec<IpAddr>,
    pub admin_github_ids: Vec<u64>,
    pub log_retention_days: u32,
    pub json_logs: bool,
    pub github_api_url: String,
    pub github_web_url: String,
    /// `(client_id, client_secret)` when dashboard login is configured.
    pub github_oauth: Option<(String, String)>,
    pub github_url: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("agent_host", &self.agent_host)
            .field("dashboard_host", &self.dashboard_host)
            .field("db_path", &self.db_path)
            .field("master_key", &"<redacted>")
            .field("trusted_proxies", &self.trusted_proxies)
            .field("admin_github_ids", &self.admin_github_ids)
            .field("log_retention_days", &self.log_retention_days)
            .field("github_api_url", &self.github_api_url)
            .field("github_web_url", &self.github_web_url)
            .field(
                "github_oauth",
                &self.github_oauth.as_ref().map(|(id, _)| (id, "<redacted>")),
            )
            .field("github_url", &self.github_url)
            .finish()
    }
}

impl FileConfig {
    pub fn load(path: Option<&std::path::Path>) -> Result<Self> {
        let mut cfg = match path {
            Some(p) => {
                let text = std::fs::read_to_string(p)
                    .with_context(|| format!("reading config file {}", p.display()))?;
                toml::from_str(&text).with_context(|| format!("parsing {}", p.display()))?
            }
            None => FileConfig::default(),
        };
        cfg.apply_env(|k| std::env::var(k).ok())?;
        Ok(cfg)
    }

    /// Apply `FERRYMAN_*` overrides. `get` is injectable for tests.
    pub fn apply_env(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(v) = get("FERRYMAN_LISTEN") {
            self.listen = v.parse().context("FERRYMAN_LISTEN")?;
        }
        if let Some(v) = get("FERRYMAN_AGENT_HOST") {
            self.agent_host = v;
        }
        if let Some(v) = get("FERRYMAN_DASHBOARD_HOST") {
            self.dashboard_host = v;
        }
        if let Some(v) = get("FERRYMAN_DB_PATH") {
            self.db_path = v.into();
        }
        if let Some(v) = get("FERRYMAN_MASTER_KEY") {
            self.master_key = Some(v);
        }
        if let Some(v) = get("FERRYMAN_TRUSTED_PROXIES") {
            self.trusted_proxies = split_list(&v)
                .map(|s| {
                    s.parse()
                        .with_context(|| format!("FERRYMAN_TRUSTED_PROXIES: {s}"))
                })
                .collect::<Result<_>>()?;
        }
        if let Some(v) = get("FERRYMAN_ADMIN_GITHUB_IDS") {
            self.admin_github_ids = split_list(&v)
                .map(|s| {
                    s.parse()
                        .with_context(|| format!("FERRYMAN_ADMIN_GITHUB_IDS: {s}"))
                })
                .collect::<Result<_>>()?;
        }
        if let Some(v) = get("FERRYMAN_LOG_RETENTION_DAYS") {
            self.log_retention_days = v.parse().context("FERRYMAN_LOG_RETENTION_DAYS")?;
        }
        if let Some(v) = get("FERRYMAN_GITHUB_API_URL") {
            self.github_api_url = v;
        }
        if let Some(v) = get("FERRYMAN_GITHUB_WEB_URL") {
            self.github_web_url = v;
        }
        if let Some(v) = get("FERRYMAN_GITHUB_CLIENT_ID") {
            self.github_client_id = Some(v);
        }
        if let Some(v) = get("FERRYMAN_GITHUB_CLIENT_SECRET") {
            self.github_client_secret = Some(v);
        }
        if let Some(v) = get("FERRYMAN_GITHUB_URL") {
            self.github_url = v;
        }
        if let Some(v) = get("FERRYMAN_JSON_LOGS") {
            self.json_logs = matches!(v.as_str(), "1" | "true" | "yes");
        }
        Ok(())
    }

    pub fn validate(self) -> Result<Config> {
        let agent_host = normalize_host(&self.agent_host);
        let dashboard_host = normalize_host(&self.dashboard_host);
        if agent_host.is_empty() {
            bail!("agent_host is required (FERRYMAN_AGENT_HOST)");
        }
        if dashboard_host.is_empty() {
            bail!("dashboard_host is required (FERRYMAN_DASHBOARD_HOST)");
        }
        if self.log_retention_days < 2 {
            bail!(
                "log_retention_days must be at least 2 so daily stats are complete before pruning"
            );
        }
        if agent_host == dashboard_host {
            bail!("agent_host and dashboard_host must differ");
        }
        let master_key = MasterKey::from_base64(
            self.master_key
                .as_deref()
                .context("master key is required (FERRYMAN_MASTER_KEY); generate one with `ferryman gen-master-key`")?,
        )?;
        let github_oauth = match (self.github_client_id, self.github_client_secret) {
            (Some(id), Some(secret)) if !id.is_empty() && !secret.is_empty() => Some((id, secret)),
            (None, None) => None,
            _ => bail!("set both github_client_id and github_client_secret, or neither"),
        };
        Ok(Config {
            listen: self.listen,
            agent_host,
            dashboard_host,
            db_path: self.db_path,
            master_key,
            trusted_proxies: self.trusted_proxies,
            admin_github_ids: self.admin_github_ids,
            log_retention_days: self.log_retention_days,
            json_logs: self.json_logs,
            github_api_url: self.github_api_url.trim_end_matches('/').to_string(),
            github_url: self.github_url.trim_end_matches('/').to_string(),
            github_web_url: self.github_web_url.trim_end_matches('/').to_string(),
            github_oauth,
        })
    }
}

fn split_list(v: &str) -> impl Iterator<Item = &str> {
    v.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// Lowercase and strip a default port, so it can be compared with a `Host` header.
pub fn normalize_host(h: &str) -> String {
    let h = h.trim().to_ascii_lowercase();
    h.strip_suffix(":80")
        .or_else(|| h.strip_suffix(":443"))
        .unwrap_or(&h)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn env_overrides_file() {
        let mut cfg: FileConfig = toml::from_str(
            r#"
            agent_host = "gh.example.com"
            dashboard_host = "ferryman.example.com"
            admin_github_ids = [1]
            "#,
        )
        .unwrap();
        cfg.apply_env(env(&[
            ("FERRYMAN_ADMIN_GITHUB_IDS", "106035813, 2"),
            ("FERRYMAN_MASTER_KEY", &MasterKey::generate_base64()),
            ("FERRYMAN_TRUSTED_PROXIES", "10.0.0.1"),
        ]))
        .unwrap();
        let cfg = cfg.validate().unwrap();
        assert_eq!(cfg.admin_github_ids, vec![106035813, 2]);
        assert_eq!(
            cfg.trusted_proxies,
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(cfg.log_retention_days, 90);
    }

    #[test]
    fn rejects_unknown_keys_and_missing_values() {
        assert!(toml::from_str::<FileConfig>("nope = 1").is_err());
        let cfg = FileConfig {
            agent_host: "a".into(),
            dashboard_host: "a".into(),
            master_key: Some(MasterKey::generate_base64()),
            ..Default::default()
        };
        assert!(cfg.validate().is_err(), "same host twice");
        let cfg = FileConfig {
            agent_host: "a".into(),
            dashboard_host: "b".into(),
            ..Default::default()
        };
        assert!(cfg.validate().is_err(), "missing master key");
    }

    #[test]
    fn host_normalization() {
        assert_eq!(normalize_host("GH.Example.com:443"), "gh.example.com");
        assert_eq!(normalize_host("localhost:8080"), "localhost:8080");
    }
}
