//! The access rules engine (DESIGN.md §5, §6). Pure: no I/O, no GitHub calls.
//!
//! [`check_rest`] decides a REST request against an environment's [`Policy`], in this order:
//! frozen → body size → path classification (never-allowed actions and unknown endpoints)
//! → extra deny rules → repo scope → capability (or an extra allow rule) → body rules.
//! Never-allowed actions, repo scope, size and body rules can't be overridden by extra rules.

pub mod endpoints;
pub mod glob;

use std::collections::BTreeMap;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use endpoints::RepoRef;
use endpoints::{BodyRule, Class, Unclassified};

use crate::error::Deny;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Read,
    Issues,
    Comments,
    PullRequests,
    Reviews,
    Approve,
    Push,
}

impl Capability {
    pub const ALL: [Capability; 7] = [
        Capability::Read,
        Capability::Issues,
        Capability::Comments,
        Capability::PullRequests,
        Capability::Reviews,
        Capability::Approve,
        Capability::Push,
    ];

    pub fn name(self) -> &'static str {
        &self.rule()["capability.".len()..]
    }

    /// The rule named in a deny when the environment lacks this capability.
    pub fn rule(self) -> &'static str {
        match self {
            Capability::Read => "capability.read",
            Capability::Issues => "capability.issues",
            Capability::Comments => "capability.comments",
            Capability::PullRequests => "capability.pull_requests",
            Capability::Reviews => "capability.reviews",
            Capability::Approve => "capability.approve",
            Capability::Push => "capability.push",
        }
    }
}

/// Capability toggles, stored as JSON in `environments.capabilities`. Missing keys are off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Capabilities {
    pub read: bool,
    pub issues: bool,
    pub comments: bool,
    pub pull_requests: bool,
    pub reviews: bool,
    pub approve: bool,
    pub push: bool,
}

impl Capabilities {
    fn slot(&mut self, c: Capability) -> &mut bool {
        match c {
            Capability::Read => &mut self.read,
            Capability::Issues => &mut self.issues,
            Capability::Comments => &mut self.comments,
            Capability::PullRequests => &mut self.pull_requests,
            Capability::Reviews => &mut self.reviews,
            Capability::Approve => &mut self.approve,
            Capability::Push => &mut self.push,
        }
    }

    pub fn has(mut self, c: Capability) -> bool {
        *self.slot(c)
    }

    /// Installation-token permissions for this capability set (DESIGN.md §5), for
    /// `POST /app/installations/{id}/access_tokens`. Never includes `administration`;
    /// `workflows` is decided by the git push rules, not here.
    pub fn token_permissions(self) -> BTreeMap<String, String> {
        let level = |write: bool| if write { "write" } else { "read" };
        [
            ("metadata", "read"),
            ("contents", level(self.push)),
            ("issues", level(self.issues || self.comments)),
            (
                "pull_requests",
                level(self.pull_requests || self.reviews || self.approve || self.comments),
            ),
            ("actions", "read"),
            ("checks", "read"),
            ("statuses", "read"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    pub fn with(mut self, cs: &[Capability]) -> Self {
        for &c in cs {
            *self.slot(c) = true;
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    ReadOnly,
    Contributor,
    Custom,
}

impl Preset {
    /// The toggles a preset expands into. `Custom` has none of its own.
    pub fn capabilities(self) -> Option<Capabilities> {
        use Capability::*;
        match self {
            Preset::ReadOnly => Some(Capabilities::default().with(&[Read])),
            Preset::Contributor => {
                Some(Capabilities::default().with(&[Read, Issues, Comments, PullRequests, Push]))
            }
            Preset::Custom => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    Rest,
    Graphql,
}

/// One row of `env_rules`: method + path glob (REST) or mutation name glob (GraphQL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraRule {
    pub effect: Effect,
    pub kind: RuleKind,
    /// REST only. `None` matches any method.
    pub method: Option<String>,
    pub pattern: String,
}

impl ExtraRule {
    /// GraphQL rules match the mutation name, case-insensitively.
    pub(crate) fn matches_graphql(&self, mutation: &str) -> bool {
        self.kind == RuleKind::Graphql
            && glob::matches(
                &self.pattern.to_ascii_lowercase(),
                &mutation.to_ascii_lowercase(),
            )
    }

    fn matches_rest(&self, method: &str, path: &str) -> bool {
        self.kind == RuleKind::Rest
            && self
                .method
                .as_deref()
                .is_none_or(|m| m.eq_ignore_ascii_case(method))
            && glob::matches(
                &self.pattern.to_ascii_lowercase(),
                &path.to_ascii_lowercase(),
            )
    }
}

pub const DEFAULT_MAX_BODY: u64 = 256 * 1024;

/// What an environment may do (DESIGN.md §5). Git push rules live with the push handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub environment: String,
    /// `owner/repo` or `owner/*` patterns, matched case-insensitively.
    pub repos: Vec<String>,
    pub preset: Preset,
    pub capabilities: Capabilities,
    /// In order. Deny wins over allow regardless of order.
    pub extra_rules: Vec<ExtraRule>,
    pub max_body: u64,
    pub frozen: bool,
}

impl Policy {
    pub fn new(environment: impl Into<String>, preset: Preset) -> Self {
        Self {
            environment: environment.into(),
            repos: Vec::new(),
            preset,
            capabilities: preset.capabilities().unwrap_or_default(),
            extra_rules: Vec::new(),
            max_body: DEFAULT_MAX_BODY,
            frozen: false,
        }
    }

    /// Switch to a preset, replacing the toggles. `Custom` keeps the current toggles.
    pub fn apply_preset(&mut self, preset: Preset) {
        if let Some(caps) = preset.capabilities() {
            self.capabilities = caps;
        }
        self.preset = preset;
    }

    /// Editing a toggle turns the preset into `custom`.
    pub fn set_capability(&mut self, c: Capability, on: bool) {
        *self.capabilities.slot(c) = on;
        self.preset = Preset::Custom;
    }

    pub fn repo_allowed(&self, owner: &str, repo: &str) -> bool {
        let full = format!("{owner}/{repo}").to_ascii_lowercase();
        self.repos
            .iter()
            .any(|p| glob::matches(&p.to_ascii_lowercase(), &full))
    }

    /// A deny attributed to this environment.
    pub fn deny(&self, rule: &'static str, message: impl Into<String>) -> Deny {
        Deny::new(rule, message).env(&self.environment)
    }
}

/// A REST request as the engine sees it.
#[derive(Debug, Clone, Copy)]
pub struct RestRequest<'a> {
    /// Upper case, e.g. `POST`.
    pub method: &'a str,
    /// GitHub API path without `/api/v3` and without the query string.
    pub path: &'a str,
    /// Declared or measured body length in bytes.
    pub body_len: u64,
    /// The parsed JSON body, when there is one.
    pub body: Option<&'a Value>,
}

/// A check the engine can't do without asking GitHub; the proxy runs it before forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deferred {
    /// Deny unless `head` differs from the repo's default branch (see [`check_head`]).
    HeadNotDefaultBranch { head: String },
}

/// An allowed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    /// `None` when only an extra allow rule let it through.
    pub capability: Option<Capability>,
    pub repo: Option<RepoRef>,
    pub deferred: Vec<Deferred>,
}

pub fn check_rest(policy: &Policy, req: &RestRequest) -> Result<Allowed, Deny> {
    if policy.frozen {
        return Err(policy.deny("environment_frozen", "this environment is frozen"));
    }
    if req.body_len > policy.max_body {
        return Err(policy
            .deny(
                "size.body",
                format!(
                    "request body is {} bytes, the limit is {}",
                    req.body_len, policy.max_body
                ),
            )
            .status(StatusCode::PAYLOAD_TOO_LARGE));
    }

    let endpoint = endpoints::classify(req.method, req.path);
    if let Ok(endpoints::Endpoint {
        class: Class::Never(n),
        ..
    }) = endpoint
    {
        return Err(policy.deny(n.rule, n.message));
    }
    if let Err(Unclassified::InvalidPath) = endpoint {
        return Err(policy.deny("path.invalid", "the request path is malformed"));
    }
    // Extra rules and the repo scope see the same normalized path as the endpoint table.
    // Canonical form: escapes normalized, no trailing slash. Extra rules match it
    // case-insensitively, like the endpoint table and the repo scope do.
    let path = endpoints::normalize(req.path).unwrap_or_default();
    let path = match path.strip_suffix('/') {
        Some(p) if !p.is_empty() => p,
        _ => path.as_str(),
    };

    let extra = |effect| {
        policy
            .extra_rules
            .iter()
            .any(|r| r.effect == effect && r.matches_rest(req.method, path))
    };
    if extra(Effect::Deny) {
        return Err(policy.deny(
            "extra.deny",
            format!(
                "{} {} is denied by this environment's rules",
                req.method, path
            ),
        ));
    }
    let extra_allow = extra(Effect::Allow);

    let Ok(endpoint) = endpoint else {
        // Unknown endpoint. An extra allow rule can open it, but only inside the repo scope.
        let repo = repo_of(path);
        return match (&repo, extra_allow) {
            (Some(r), true) if !policy.repo_allowed(&r.owner, &r.repo) => {
                Err(repo_denied(policy, r))
            }
            (_, true) => Ok(Allowed {
                capability: None,
                repo,
                deferred: vec![],
            }),
            (_, false) => Err(policy.deny(
                "endpoint.unknown",
                format!("{} {} is not an endpoint Ferryman allows", req.method, path),
            )),
        };
    };
    let Class::Cap(mut cap) = endpoint.class else {
        unreachable!("never-allowed endpoints returned above")
    };
    // An approving review needs `approve`, not `reviews`, so a reviewer environment can
    // have approve alone.
    if endpoint.body == BodyRule::ReviewEvent && is_approve(req.body) {
        cap = Capability::Approve;
    }

    if let Some(r) = &endpoint.repo
        && !policy.repo_allowed(&r.owner, &r.repo)
    {
        return Err(repo_denied(policy, r));
    }
    if !policy.capabilities.has(cap) && !extra_allow {
        return Err(policy.deny(
            cap.rule(),
            format!(
                "this environment doesn't have the `{}` capability",
                cap.name()
            ),
        ));
    }

    let deferred = check_body(policy, endpoint.body, req.body)?;
    Ok(Allowed {
        capability: Some(cap),
        repo: endpoint.repo,
        deferred,
    })
}

fn repo_of(path: &str) -> Option<RepoRef> {
    let mut parts = path.strip_prefix("/repos/")?.split('/');
    match (parts.next(), parts.next()) {
        (Some(owner), Some(repo)) if !owner.is_empty() && !repo.is_empty() => Some(RepoRef {
            owner: owner.into(),
            repo: repo.into(),
        }),
        _ => None,
    }
}

fn repo_denied(policy: &Policy, r: &RepoRef) -> Deny {
    policy.deny(
        "repo.not_allowed",
        format!(
            "{}/{} is not in this environment's repositories",
            r.owner, r.repo
        ),
    )
}

fn check_body(
    policy: &Policy,
    rule: BodyRule,
    body: Option<&Value>,
) -> Result<Vec<Deferred>, Deny> {
    let field = |name| body.and_then(|b| b.get(name));
    match rule {
        BodyRule::None => Ok(vec![]),
        BodyRule::PrCreate => {
            let Some(head) = field("head").and_then(Value::as_str) else {
                return Err(policy.deny(
                    "pull_request.head",
                    "opening a pull request needs a `head` branch",
                ));
            };
            // `head` may be `owner:branch` for cross-repo PRs.
            let branch = head.rsplit_once(':').map_or(head, |(_, b)| b);
            Ok(vec![Deferred::HeadNotDefaultBranch {
                head: branch.to_string(),
            }])
        }
        BodyRule::PrUpdate if field("base").is_some() => Err(policy.deny(
            "pull_request.base",
            "changing a pull request's base branch is not allowed",
        )),
        BodyRule::PrUpdate => Ok(vec![]),
        BodyRule::ReviewEvent if is_approve(body) && !policy.capabilities.approve => Err(policy
            .deny(
                Capability::Approve.rule(),
                "approving pull requests is not enabled for this environment",
            )),
        BodyRule::ReviewEvent => Ok(vec![]),
    }
}

fn is_approve(body: Option<&Value>) -> bool {
    body.and_then(|b| b.get("event"))
        .and_then(Value::as_str)
        .is_some_and(|e| e.eq_ignore_ascii_case("APPROVE"))
}

/// Run [`Deferred::HeadNotDefaultBranch`] once the proxy knows the default branch.
pub fn check_head(policy: &Policy, head: &str, default_branch: &str) -> Result<(), Deny> {
    if head == default_branch {
        return Err(policy.deny(
            "pull_request.head",
            format!("a pull request can't be opened from the default branch `{default_branch}`"),
        ));
    }
    Ok(())
}
