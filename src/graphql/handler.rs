//! `POST /api/graphql` → `api.github.com/graphql` (DESIGN.md §6 GraphQL).
//!
//! Authenticate (middleware) → load policy → parse and [`check`](super::check) → route to
//! an installation → narrowed token → deferred checks → forward the re-printed document.

use anyhow::Context;
use axum::{
    Extension,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use super::{
    Deferred, Request,
    route::{self, Lookup, RouteError},
};
use crate::{
    error::Deny,
    github::TokenRequest,
    keys::Caller,
    policy::{Capabilities, Policy},
    proxy::{self, Upstream},
    rest::repositories_for,
    server::AppState,
};

pub async fn handle(
    State(st): State<AppState>,
    Extension(caller): Extension<Caller>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match run(&st, &caller, method, &headers, body).await {
        Ok(r) => r,
        Err(d) => d.docs(&st.cfg.dashboard_host).into_response(),
    }
}

async fn run(
    st: &AppState,
    caller: &Caller,
    method: Method,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, Deny> {
    let internal = |what: &str, e: anyhow::Error| {
        tracing::error!(error = %e, environment = %caller.environment, "{what}");
        Deny::new("internal", format!("{what} failed"))
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .env(&caller.environment)
    };
    if method != Method::POST {
        return Err(
            Deny::new("graphql.method", "GraphQL requests must be POSTs")
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .env(&caller.environment),
        );
    }
    let policy = crate::environments::load_policy(&st.db, caller.environment_id)
        .await
        .map_err(|e| internal("loading policy", e))?
        .ok_or_else(|| Deny::new("auth.key", "environment no longer exists"))?;

    let body = proxy::read_body(body, policy.max_body as usize, &policy.environment).await?;
    let req: Request = serde_json::from_slice(&body).map_err(|e| {
        policy
            .deny(
                "graphql.invalid",
                format!("the body is not a GraphQL request: {e}"),
            )
            .status(StatusCode::BAD_REQUEST)
    })?;
    let allowed = super::check(&policy, &req, body.len() as u64)?;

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

    let live = Live {
        st,
        policy: &policy,
        environment_id: caller.environment_id,
        identity_id,
        caps: allowed.token_capabilities,
    };
    let (installation, owner) = route::route(&policy, &allowed.parsed.arguments, &live)
        .await
        .map_err(|e| match e {
            RouteError::Deny(d) => d,
            RouteError::Internal(e) => internal("routing to an installation", e),
        })?;
    let token = live
        .token(installation, &owner)
        .await
        .map_err(|e| internal("minting token", e))?;

    for d in &allowed.deferred {
        match d {
            Deferred::HeadNotDefaultBranch {
                repository_id,
                head,
                head_owner,
            } => {
                let repo = repo_info(st, &token, repository_id)
                    .await
                    .map_err(|e| internal("reading default branch", e))?;
                // Fail closed: GitHub doesn't enforce this rule, so an unreadable
                // repository means the PR isn't opened.
                let Some((owner, default)) = repo else {
                    return Err(policy.deny(
                        "pull_request.head",
                        format!("couldn't read the default branch of repository {repository_id}"),
                    ));
                };
                if head_owner
                    .as_deref()
                    .is_some_and(|o| !o.eq_ignore_ascii_case(&owner))
                {
                    return Err(policy.deny(
                        "pull_request.head",
                        "a pull request from another owner's branch needs `headRepositoryId`",
                    ));
                }
                crate::policy::check_head(&policy, head, &default)?;
            }
        }
    }

    let out = super::forward_body(&req, &allowed.parsed);
    let up = Upstream {
        http: &st.http,
        api_base: &st.cfg.github_api_url,
        gateway_base: &format!("https://{}/api/v3", st.cfg.agent_host),
    };
    let bytes = Bytes::from(serde_json::to_vec(&out).expect("JSON values serialize"));
    let mut res = proxy::forward(&up, Method::POST, "/graphql", headers, bytes, &token).await;
    st.rate_limits.observe(installation, res.headers());
    let operation = if allowed.mutations.is_empty() {
        req.operation_name.clone().unwrap_or_else(|| "query".into())
    } else {
        allowed.mutations.join(",")
    };
    let repo = repo_named(&allowed.parsed.arguments);
    crate::audit::annotate(&mut res, |m| {
        m.operation = Some(operation);
        m.repo = repo;
    });
    Ok(res)
}

/// `owner/name` when the request names exactly one repository that way, for the log.
fn repo_named(arguments: &[serde_json::Map<String, Value>]) -> Option<String> {
    let mut named = arguments.iter().filter_map(|a| {
        Some(format!(
            "{}/{}",
            a.get("owner")?.as_str()?,
            a.get("name")?.as_str()?
        ))
    });
    let first = named.next()?;
    named
        .all(|r| r.eq_ignore_ascii_case(&first))
        .then_some(first)
}

/// [`Lookup`] backed by the database, the token broker and GitHub.
struct Live<'a> {
    st: &'a AppState,
    policy: &'a Policy,
    environment_id: i64,
    identity_id: i64,
    caps: Capabilities,
}

impl Live<'_> {
    async fn token(&self, installation: i64, owner: &str) -> anyhow::Result<String> {
        let req = TokenRequest {
            repositories: repositories_for(self.policy, owner),
            permissions: self.caps.token_permissions(),
        };
        self.st
            .tokens
            .token(self.environment_id, self.identity_id, installation, &req)
            .await
    }
}

impl Lookup for Live<'_> {
    async fn installation(&self, owner: &str) -> anyhow::Result<Option<i64>> {
        self.st
            .tokens
            .installation_for(self.identity_id, owner)
            .await
    }

    async fn cached(&self, node_id: &str) -> anyhow::Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT installation_id FROM node_cache WHERE identity_id = ? AND node_id = ?",
        )
        .bind(self.identity_id)
        .bind(node_id)
        .fetch_optional(&self.st.db)
        .await?)
    }

    async fn visible(&self, installation: i64, node_id: &str) -> anyhow::Result<bool> {
        let owner = route::owners(self.policy);
        let mut owner_here = None;
        for o in owner {
            if self.installation(&o).await? == Some(installation) {
                owner_here = Some(o);
                break;
            }
        }
        let owner = owner_here.context("installation has no owner in this environment")?;
        let token = self.token(installation, &owner).await?;
        let v = graphql(
            self.st,
            &token,
            "query($id: ID!) { node(id: $id) { id } }",
            json!({ "id": node_id }),
        )
        .await?;
        Ok(!v["data"]["node"].is_null())
    }

    async fn remember(&self, node_id: &str, installation: i64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT OR REPLACE INTO node_cache (identity_id, node_id, installation_id)
             VALUES (?, ?, ?)",
        )
        .bind(self.identity_id)
        .bind(node_id)
        .bind(installation)
        .execute(&self.st.db)
        .await?;
        Ok(())
    }
}

/// Owner login and default branch of the repository with node ID `id`, or `None` if the
/// token can't see it or GitHub answered with errors.
async fn repo_info(
    st: &AppState,
    token: &str,
    id: &str,
) -> anyhow::Result<Option<(String, String)>> {
    let v = graphql(
        st,
        token,
        "query($id: ID!) { node(id: $id) { ... on Repository { owner { login } defaultBranchRef { name } } } }",
        json!({ "id": id }),
    )
    .await?;
    let node = &v["data"]["node"];
    Ok(node["owner"]["login"]
        .as_str()
        .zip(node["defaultBranchRef"]["name"].as_str())
        .map(|(o, b)| (o.to_string(), b.to_string())))
}

/// One GraphQL call of Ferryman's own.
async fn graphql(
    st: &AppState,
    token: &str,
    query: &str,
    variables: Value,
) -> anyhow::Result<Value> {
    Ok(st
        .http
        .post(format!("{}/graphql", st.cfg.github_api_url))
        .bearer_auth(token)
        .timeout(std::time::Duration::from_secs(30))
        .json(&json!({ "query": query, "variables": variables }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}
