//! The REST proxy: `/api/v3/*` → `api.github.com` (DESIGN.md §6 "REST").
//!
//! Authenticate (middleware) → load policy → `policy::check_rest` → pick installation →
//! narrowed token → deferred checks → forward.

use axum::{
    Extension,
    body::Body,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::Value;

use crate::{
    error::Deny,
    github::TokenRequest,
    keys::Caller,
    policy::{self, Deferred, Policy, RestRequest},
    proxy::{self, Upstream},
    server::AppState,
};

pub async fn handle(
    State(st): State<AppState>,
    Extension(caller): Extension<Caller>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match run(&st, &caller, method, &uri, &headers, body).await {
        Ok(r) => r,
        Err(d) => d.docs(&st.cfg.dashboard_host).into_response(),
    }
}

async fn run(
    st: &AppState,
    caller: &Caller,
    method: Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, Deny> {
    let internal = |what: &str, e: anyhow::Error| {
        tracing::error!(error = %e, environment = %caller.environment, "{what}");
        Deny::new("internal", format!("{what} failed"))
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .env(&caller.environment)
    };

    let policy = crate::environments::load_policy(&st.db, caller.environment_id)
        .await
        .map_err(|e| internal("loading policy", e))?
        .ok_or_else(|| Deny::new("auth.key", "environment no longer exists"))?;

    let path = uri.path().strip_prefix("/api/v3").unwrap_or("/");
    let path = if path.is_empty() { "/" } else { path };
    let body = proxy::read_body(body, policy.max_body as usize, &policy.environment).await?;
    let json: Option<Value> = if body.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(&body).map_err(|_| {
            policy
                .deny("body.invalid_json", "the request body is not valid JSON")
                .status(StatusCode::BAD_REQUEST)
        })?)
    };
    let allowed = policy::check_rest(
        &policy,
        &RestRequest {
            method: method.as_str(),
            path,
            body_len: body.len() as u64,
            body: json.as_ref(),
        },
    )?;

    // Installation: the repo's owner, else (non-repo paths like /user) the env's first owner.
    let owner = match &allowed.repo {
        Some(r) => r.owner.clone(),
        None => first_owner(&policy)
            .ok_or_else(|| policy.deny("repos.empty", "this environment has no repositories"))?,
    };
    // An extra allow rule can open a known endpoint whose capability toggle is off; the
    // token then needs that capability's permissions too. (Unknown endpoints opened by an
    // extra rule only get the environment's own permissions.)
    let permissions = match allowed.capability {
        Some(cap) => policy.capabilities.with(&[cap]).token_permissions(),
        None => policy.capabilities.token_permissions(),
    };
    let (installation, token) =
        installation_token(st, caller, &policy, &owner, permissions).await?;

    let up = Upstream {
        http: &st.http,
        api_base: &st.cfg.github_api_url,
        gateway_base: &format!("https://{}/api/v3", st.cfg.agent_host),
    };
    for d in &allowed.deferred {
        match d {
            Deferred::HeadNotDefaultBranch { head } => {
                let repo = allowed.repo.as_ref().expect("head checks are repo-scoped");
                let default = default_branch(&up, &repo.owner, &repo.repo, &token)
                    .await
                    .map_err(|e| internal("reading default branch", e))?;
                // `head` may be `owner:branch`; only a same-repo head can be the default branch.
                let branch = head
                    .strip_prefix(&format!("{}:", repo.owner))
                    .unwrap_or(head);
                policy::check_head(&policy, branch, &default)?;
            }
        }
    }

    // `GET /user` with an installation token is a 403 on GitHub. Answer with the bot's own
    // user object instead, so `gh auth status` and friends show who the agent acts as.
    if method == Method::GET && policy::endpoints::normalize(path).as_deref() == Some("/user") {
        let slug: String = sqlx::query_scalar(
            "SELECT i.slug FROM identities i JOIN environments e ON e.identity_id = i.id \
             WHERE e.id = ?",
        )
        .bind(caller.environment_id)
        .fetch_one(&st.db)
        .await
        .map_err(|e| internal("loading identity", e.into()))?;
        let bot = format!("/users/{slug}%5Bbot%5D");
        let res = proxy::forward(&up, method, &bot, headers, body, &token).await;
        st.rate_limits.observe(installation, res.headers());
        return Ok(res);
    }

    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .strip_prefix("/api/v3")
        .unwrap_or("/");
    let path_and_query = if path_and_query.is_empty() || path_and_query.starts_with('?') {
        format!("/{path_and_query}")
    } else {
        path_and_query.to_string()
    };
    let res = proxy::forward(&up, method, &path_and_query, headers, body, &token).await;
    st.rate_limits.observe(installation, res.headers());
    Ok(res)
}

/// The installation on `owner` and a token for it, narrowed to the environment's repos on
/// that owner and to `permissions`.
pub(crate) async fn installation_token(
    st: &AppState,
    caller: &Caller,
    policy: &Policy,
    owner: &str,
    permissions: std::collections::BTreeMap<String, String>,
) -> Result<(i64, String), Deny> {
    let internal = |what: &str, e: anyhow::Error| {
        tracing::error!(error = %e, environment = %caller.environment, "{what}");
        Deny::new("internal", format!("{what} failed"))
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .env(&caller.environment)
    };
    let identity_id: Option<i64> =
        sqlx::query_scalar("SELECT identity_id FROM environments WHERE id = ?")
            .bind(caller.environment_id)
            .fetch_one(&st.db)
            .await
            .map_err(|e| internal("loading identity", e.into()))?;
    let identity_id = identity_id.ok_or_else(|| {
        policy
            .deny(
                "identity.unset",
                "this environment has no GitHub App identity",
            )
            .status(StatusCode::SERVICE_UNAVAILABLE)
    })?;
    let installation = st
        .tokens
        .installation_for(identity_id, owner)
        .await
        .map_err(|e| internal("looking up installation", e))?
        .ok_or_else(|| {
            policy.deny(
                "installation.missing",
                format!("the GitHub App is not installed on {owner}"),
            )
        })?;
    let req = TokenRequest {
        repositories: repositories_for(policy, owner),
        permissions,
    };
    st.tokens
        .token(caller.environment_id, identity_id, installation, &req)
        .await
        .map(|t| (installation, t))
        .map_err(|e| internal("minting token", e))
}

fn first_owner(policy: &Policy) -> Option<String> {
    policy
        .repos
        .iter()
        .find_map(|p| p.split_once('/').map(|(o, _)| o.to_string()))
}

/// Repo names to narrow the token to for `owner`. `None` (all repos) if `owner/*` is allowed.
pub(crate) fn repositories_for(policy: &Policy, owner: &str) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for p in &policy.repos {
        let Some((o, r)) = p.split_once('/') else {
            continue;
        };
        if !o.eq_ignore_ascii_case(owner) {
            continue;
        }
        if r == "*" {
            return None;
        }
        names.push(r.to_string());
    }
    Some(names)
}

pub(crate) async fn default_branch(
    up: &Upstream<'_>,
    owner: &str,
    repo: &str,
    token: &str,
) -> anyhow::Result<String> {
    let v: Value = up
        .http
        .get(format!("{}/repos/{owner}/{repo}", up.api_base))
        .bearer_auth(token)
        .header("accept", "application/vnd.github+json")
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    v["default_branch"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("no default_branch in repo response"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Preset;

    #[test]
    fn token_narrowing_follows_repo_patterns() {
        let mut p = Policy::new("e", Preset::Contributor);
        p.repos = vec![
            "dkomeza/ferryman".into(),
            "dkomeza/bldc".into(),
            "CycleIQ/*".into(),
        ];
        assert_eq!(
            repositories_for(&p, "DKOMEZA"),
            Some(vec!["ferryman".into(), "bldc".into()])
        );
        assert_eq!(repositories_for(&p, "cycleiq"), None);
        assert_eq!(first_owner(&p).as_deref(), Some("dkomeza"));
    }
}
