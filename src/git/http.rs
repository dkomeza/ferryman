//! Git smart-HTTP on the agent host (DESIGN.md §6 "Git"): `/{owner}/{repo}[.git]/...`
//! forwarded to `github.com` with an installation token.
//!
//! - `info/refs?service=git-receive-pack` and `git-receive-pack` need `push`; the push
//!   itself goes through [`super::push::receive_pack`] and the environment's git rules.
//! - `info/refs?service=git-upload-pack` and `git-upload-pack` need `read`.
//!
//! Denials before the push starts are answered in git's own protocol, so `git` prints
//! `remote error: Ferryman [rule]: ...` instead of a bare HTTP status.

use std::sync::Arc;

use axum::{
    Extension,
    body::Body,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use futures_util::TryStreamExt;
use serde_json::Value;

use super::{
    commands::{Commands, Oid},
    pack::{HashKind, PackCommits},
    pktline,
    push::{self, Push, Upstream},
};
use crate::{
    environments,
    error::Deny,
    keys::Caller,
    policy::{Capability, Policy},
    rest,
    server::AppState,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Service {
    ReceivePack,
    UploadPack,
}

impl Service {
    fn name(self) -> &'static str {
        match self {
            Service::ReceivePack => "git-receive-pack",
            Service::UploadPack => "git-upload-pack",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "git-receive-pack" => Some(Service::ReceivePack),
            "git-upload-pack" => Some(Service::UploadPack),
            _ => None,
        }
    }

    fn capability(self) -> Capability {
        match self {
            Service::ReceivePack => Capability::Push,
            Service::UploadPack => Capability::Read,
        }
    }
}

/// `/{owner}/{repo}/{*rest}` on the agent host.
pub async fn handle(
    State(st): State<AppState>,
    Extension(caller): Extension<Caller>,
    Path((owner, repo, rest)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let repo = repo.strip_suffix(".git").unwrap_or(&repo).to_string();
    if !valid_name(&owner) || !valid_name(&repo) {
        return not_found();
    }
    let (service, advertise) = match (&method, rest.as_str()) {
        (&Method::GET, "info/refs") => {
            let svc = query
                .as_deref()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("service=")))
                .and_then(Service::parse);
            match svc {
                Some(s) => (s, true),
                // Dumb HTTP isn't supported.
                None => return not_found(),
            }
        }
        (&Method::POST, s) => match Service::parse(s) {
            Some(s) => (s, false),
            None => return not_found(),
        },
        _ => return not_found(),
    };

    let full = format!("{owner}/{repo}");
    let git = Git {
        st: &st,
        caller: &caller,
        owner,
        repo,
        service,
    };
    let mut res = serve(&git, advertise, &headers, body).await;
    crate::audit::annotate(&mut res, |m| m.repo = Some(full));
    res
}

async fn serve(git: &Git<'_>, advertise: bool, headers: &HeaderMap, body: Body) -> Response {
    let (st, caller, service) = (git.st, git.caller, git.service);
    let policy = match git.authorize().await {
        Ok(p) => p,
        Err(d) => return git.refuse(d, advertise),
    };
    let token = match rest::installation_token(
        st,
        caller,
        &policy,
        &git.owner,
        git.permissions(&policy).await,
    )
    .await
    {
        Ok((_, t)) => t,
        Err(d) => return git.refuse(d, advertise),
    };
    let up = Arc::new(GitHub {
        http: st.http.clone(),
        api_base: st.cfg.github_api_url.clone(),
        repo_url: format!("{}/{}/{}.git", st.cfg.github_url, git.owner, git.repo),
        owner: git.owner.clone(),
        repo: git.repo.clone(),
        token,
    });

    if advertise {
        return up.advertise(service).await.unwrap_or_else(bad_gateway);
    }
    match service {
        Service::UploadPack => up
            .post(
                service,
                headers.get(header::CONTENT_ENCODING).cloned(),
                Body::from_stream(body.into_data_stream()),
            )
            .await
            .unwrap_or_else(bad_gateway),
        Service::ReceivePack => {
            let (rules, max_push) =
                match environments::git_settings(&st.db, caller.environment_id).await {
                    Ok(s) => s,
                    Err(e) => return git.refuse(git.internal(e), false),
                };
            let p = Push {
                rules: &rules,
                max_push,
            };
            let scanner = |c: &Commands| PackCommits::new(HashKind::of(c));
            push::receive_pack(p, up, scanner, headers, body).await
        }
    }
}

struct Git<'a> {
    st: &'a AppState,
    caller: &'a Caller,
    owner: String,
    repo: String,
    service: Service,
}

impl Git<'_> {
    async fn authorize(&self) -> Result<Policy, Deny> {
        let policy = environments::load_policy(&self.st.db, self.caller.environment_id)
            .await
            .map_err(|e| self.internal(e))?
            .ok_or_else(|| Deny::new("auth.key", "environment no longer exists"))?;
        if !policy.repo_allowed(&self.owner, &self.repo) {
            return Err(policy.deny(
                "repo.not_allowed",
                format!(
                    "{}/{} is not in this environment's repositories",
                    self.owner, self.repo
                ),
            ));
        }
        let cap = self.service.capability();
        if !policy.capabilities.has(cap) {
            return Err(policy.deny(
                cap.rule(),
                format!(
                    "this environment does not have the {} capability",
                    cap.name()
                ),
            ));
        }
        Ok(policy)
    }

    /// Token permissions: the environment's own, plus `workflows: write` when its git
    /// rules allow workflow edits (GitHub enforces that rule through the token).
    async fn permissions(&self, policy: &Policy) -> std::collections::BTreeMap<String, String> {
        let mut perms = policy.capabilities.token_permissions();
        if self.service == Service::ReceivePack
            && environments::git_settings(&self.st.db, self.caller.environment_id)
                .await
                .is_ok_and(|(r, _)| r.workflows)
        {
            perms.insert("workflows".into(), "write".into());
        }
        perms
    }

    fn internal(&self, e: anyhow::Error) -> Deny {
        tracing::error!(error = %e, environment = %self.caller.environment, "git request failed");
        Deny::new("internal", "internal error")
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .env(&self.caller.environment)
    }

    /// A denial in git's protocol on `info/refs` (git prints `remote error: ...`), JSON
    /// otherwise.
    fn refuse(&self, d: Deny, advertise: bool) -> Response {
        let d = d.docs(&self.st.cfg.dashboard_host);
        if !advertise {
            return d.into_response();
        }
        let rule = d.rule;
        let mut body = pktline::encode(format!("# service={}\n", self.service.name()).as_bytes());
        body.extend_from_slice(pktline::FLUSH);
        body.extend(pktline::encode(
            format!("ERR Ferryman [{}]: {}\n", d.rule, d.message).as_bytes(),
        ));
        let mut res = (
            [(
                header::CONTENT_TYPE,
                format!("application/x-{}-advertisement", self.service.name()),
            )],
            body,
        )
            .into_response();
        crate::audit::annotate(&mut res, |m| m.rule = Some(rule.to_string()));
        res
    }
}

/// One repository on GitHub, as one installation.
struct GitHub {
    http: reqwest::Client,
    api_base: String,
    /// `https://github.com/{owner}/{repo}.git`
    repo_url: String,
    owner: String,
    repo: String,
    token: String,
}

impl GitHub {
    fn basic(&self) -> String {
        let creds = format!("x-access-token:{}", self.token);
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(creds)
        )
    }

    async fn advertise(&self, service: Service) -> anyhow::Result<Response> {
        let res = self
            .http
            .get(format!(
                "{}/info/refs?service={}",
                self.repo_url,
                service.name()
            ))
            .header(header::AUTHORIZATION, self.basic())
            .send()
            .await?;
        Ok(relay(res))
    }

    /// `encoding` is the client's `Content-Encoding` (git gzips large fetch requests).
    async fn post(
        &self,
        service: Service,
        encoding: Option<header::HeaderValue>,
        body: Body,
    ) -> anyhow::Result<Response> {
        let mut req = self
            .http
            .post(format!("{}/{}", self.repo_url, service.name()))
            .header(header::AUTHORIZATION, self.basic())
            .header(
                header::CONTENT_TYPE,
                format!("application/x-{}-request", service.name()),
            )
            .header(
                header::ACCEPT,
                format!("application/x-{}-result", service.name()),
            );
        if let Some(enc) = encoding {
            req = req.header(header::CONTENT_ENCODING, enc.as_bytes());
        }
        let res = req
            .body(reqwest::Body::wrap_stream(body.into_data_stream()))
            .send()
            .await?;
        Ok(relay(res))
    }
}

impl Upstream for GitHub {
    async fn default_branch(&self) -> anyhow::Result<String> {
        let up = crate::proxy::Upstream {
            http: &self.http,
            api_base: &self.api_base,
            gateway_base: "",
        };
        rest::default_branch(&up, &self.owner, &self.repo, &self.token).await
    }

    async fn descends_from(&self, base: &Oid, head: &Oid) -> anyhow::Result<bool> {
        let res = self
            .http
            .get(format!(
                "{}/repos/{}/{}/compare/{base}...{head}?per_page=1",
                self.api_base, self.owner, self.repo
            ))
            .bearer_auth(&self.token)
            .header(header::ACCEPT, "application/vnd.github+json")
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await?;
        // Unknown commits: 404 (or 422 for an invalid range).
        if matches!(res.status().as_u16(), 404 | 422) {
            return Ok(false);
        }
        let v: Value = res.error_for_status()?.json().await?;
        Ok(matches!(v["status"].as_str(), Some("ahead" | "identical")))
    }

    async fn receive_pack(&self, body: Body) -> anyhow::Result<Response> {
        self.post(Service::ReceivePack, None, body).await
    }
}

/// Status, content type and body of a git response, streamed back unchanged.
fn relay(res: reqwest::Response) -> Response {
    let status = StatusCode::from_u16(res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out = Response::builder().status(status);
    for name in [header::CONTENT_TYPE, header::CACHE_CONTROL] {
        if let Some(v) = res.headers().get(name.as_str()) {
            out = out.header(name, v.as_bytes());
        }
    }
    out.body(Body::from_stream(
        res.bytes_stream().map_err(std::io::Error::other),
    ))
    .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

fn bad_gateway(e: anyhow::Error) -> Response {
    tracing::warn!(error = %e, "git upstream request failed");
    Deny::new("upstream.unreachable", "could not reach GitHub")
        .status(StatusCode::BAD_GATEWAY)
        .into_response()
}

/// GitHub owner and repository names: letters, digits, `-`, `_`, `.`; never `.`/`..`.
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Not Found\n").into_response()
}
