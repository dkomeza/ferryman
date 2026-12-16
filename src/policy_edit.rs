//! Validating and saving an environment's policy from the dashboard (DESIGN.md §5, §9).

use anyhow::{Result, bail, ensure};
use serde::Deserialize;
use sqlx::SqlitePool;

use crate::{
    git::rules::GitRules,
    policy::{Capabilities, ExtraRule, Preset, RuleKind},
};

/// The whole editable policy. Replaces what is stored.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyUpdate {
    pub identity_id: Option<i64>,
    pub preset: Preset,
    /// Ignored unless `preset` is `custom`; presets expand into their own toggles.
    #[serde(default)]
    pub capabilities: Capabilities,
    pub repos: Vec<String>,
    pub git_rules: GitRules,
    #[serde(default)]
    pub extra_rules: Vec<ExtraRule>,
    pub max_body: u64,
    pub max_push: u64,
    pub route_reads: bool,
}

const MAX_ITEMS: usize = 100;
const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// `owner/repo` or `owner/*`.
fn repo_pattern_ok(p: &str) -> bool {
    p.split_once('/')
        .is_some_and(|(o, r)| name_ok(o) && (r == "*" || name_ok(r)))
}

impl PolicyUpdate {
    /// Check and normalize. Errors are shown to the user as-is.
    pub fn validate(mut self) -> Result<Self> {
        if let Some(caps) = self.preset.capabilities() {
            self.capabilities = caps;
        }
        self.repos = self.repos.iter().map(|r| r.trim().to_string()).collect();
        self.repos.retain(|r| !r.is_empty());
        self.repos.dedup();
        ensure!(
            self.repos.len() <= MAX_ITEMS,
            "at most {MAX_ITEMS} repo patterns"
        );
        if let Some(bad) = self.repos.iter().find(|r| !repo_pattern_ok(r)) {
            bail!("repo `{bad}` must look like owner/repo or owner/*");
        }

        let g = &mut self.git_rules;
        g.branches = g.branches.iter().map(|b| b.trim().to_string()).collect();
        g.branches.retain(|b| !b.is_empty());
        ensure!(
            g.branches.len() <= MAX_ITEMS,
            "at most {MAX_ITEMS} branch patterns"
        );
        if let Some(bad) = g.branches.iter().find(|b| {
            b.starts_with("refs/")
                || b.len() > 200
                || b.chars()
                    .any(|c| c.is_whitespace() || c == '~' || c == '^' || c == ':')
        }) {
            bail!("branch pattern `{bad}` is not valid (leave out refs/heads/)");
        }

        ensure!(
            self.extra_rules.len() <= MAX_ITEMS,
            "at most {MAX_ITEMS} extra rules"
        );
        for r in &mut self.extra_rules {
            r.pattern = r.pattern.trim().to_string();
            ensure!(
                !r.pattern.is_empty() && r.pattern.len() <= 200,
                "extra rule patterns must be 1 to 200 characters"
            );
            r.method = r
                .method
                .as_ref()
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| !m.is_empty());
            match (r.kind, &r.method) {
                (RuleKind::Graphql, Some(_)) => {
                    bail!("GraphQL rules match mutation names and take no method")
                }
                (RuleKind::Rest, Some(m)) if !METHODS.contains(&m.as_str()) => {
                    bail!("unknown HTTP method `{m}`")
                }
                _ => {}
            }
        }

        ensure!(
            (1024..=50 << 20).contains(&self.max_body),
            "max body must be between 1 KiB and 50 MiB"
        );
        ensure!(
            (1 << 20..=2 << 30).contains(&self.max_push),
            "max push must be between 1 MiB and 2 GiB"
        );
        Ok(self)
    }

    /// Replace environment `id`'s policy in one transaction.
    pub async fn save(&self, pool: &SqlitePool, id: i64) -> Result<()> {
        let mut tx = pool.begin().await?;
        if let Some(identity) = self.identity_id {
            let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM identities WHERE id = ?")
                .bind(identity)
                .fetch_optional(&mut *tx)
                .await?;
            ensure!(exists.is_some(), "identity {identity} does not exist");
        }
        let preset = serde_json::to_value(self.preset)?;
        sqlx::query(
            "UPDATE environments SET identity_id = ?, preset = ?, capabilities = ?, git_rules = ?,
                max_body = ?, max_push = ?, route_reads = ?, updated_at = unixepoch()
             WHERE id = ?",
        )
        .bind(self.identity_id)
        .bind(preset.as_str())
        .bind(serde_json::to_string(&self.capabilities)?)
        .bind(serde_json::to_string(&self.git_rules)?)
        .bind(i64::try_from(self.max_body)?)
        .bind(i64::try_from(self.max_push)?)
        .bind(self.route_reads)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM env_repos WHERE environment_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for r in &self.repos {
            sqlx::query("INSERT OR IGNORE INTO env_repos (environment_id, pattern) VALUES (?, ?)")
                .bind(id)
                .bind(r)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("DELETE FROM env_rules WHERE environment_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for (pos, r) in self.extra_rules.iter().enumerate() {
            let effect = serde_json::to_value(r.effect)?;
            let kind = serde_json::to_value(r.kind)?;
            sqlx::query(
                "INSERT INTO env_rules (environment_id, position, effect, kind, method, pattern)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(i64::try_from(pos)?)
            .bind(effect.as_str())
            .bind(kind.as_str())
            .bind(&r.method)
            .bind(&r.pattern)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
