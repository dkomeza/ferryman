//! GraphQL request checks (DESIGN.md §6 GraphQL). Pure: no I/O, no GitHub calls.
//!
//! [`check`] decides a request against an environment's [`Policy`], in this order:
//! frozen → body size → parse (subscriptions and unparsable documents are refused) →
//! queries need `read` → each mutation root field: never-allowed → extra deny →
//! table capability (or an extra allow rule) → argument rules. Repo scope for queries is
//! left to the narrowed installation token, as the design says.

pub mod document;
pub mod handler;
pub mod mutations;
pub mod route;

use axum::http::StatusCode;
use serde_json::{Map, Value};

pub use document::{OpKind, Parsed, Request, RootField};
use mutations::ArgRule;

use crate::{
    error::Deny,
    policy::{Capabilities, Capability, Effect, Policy, endpoints::Class},
};

/// A check the engine can't do without asking GitHub; the handler runs it before forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deferred {
    /// Deny if `head` is the default branch of the repository with node ID `repository_id`.
    /// `head_owner` is set when `headRefName` was `owner:branch` without a
    /// `headRepositoryId`: the handler must then confirm `owner` owns `repository_id`
    /// (the base repo), because a fork's default branch can't be checked from here.
    HeadNotDefaultBranch {
        repository_id: String,
        head: String,
        head_owner: Option<String>,
    },
}

/// An allowed GraphQL request.
#[derive(Debug, Clone)]
pub struct Allowed {
    pub parsed: Parsed,
    /// Mutation names, for the request log.
    pub mutations: Vec<String>,
    pub deferred: Vec<Deferred>,
    /// What the installation token needs: the environment's toggles, plus any capability
    /// an extra allow rule opened.
    pub token_capabilities: Capabilities,
}

pub fn check(policy: &Policy, req: &Request, body_len: u64) -> Result<Allowed, Deny> {
    if policy.frozen {
        return Err(policy.deny("environment_frozen", "this environment is frozen"));
    }
    if body_len > policy.max_body {
        return Err(policy
            .deny(
                "size.body",
                format!(
                    "request body is {body_len} bytes, the limit is {}",
                    policy.max_body
                ),
            )
            .status(StatusCode::PAYLOAD_TOO_LARGE));
    }
    let parsed = document::parse(req).map_err(|e| match e {
        document::ParseError::Subscription => policy.deny("graphql.subscription", e.to_string()),
        _ => policy
            .deny("graphql.invalid", e.to_string())
            .status(StatusCode::BAD_REQUEST),
    })?;

    if parsed.operations.contains(&OpKind::Query) && !policy.capabilities.has(Capability::Read) {
        return Err(missing(policy, Capability::Read));
    }

    let mut mutations = Vec::new();
    let mut deferred = Vec::new();
    let mut token_capabilities = policy.capabilities;
    for field in &parsed.mutations {
        if field.name == "__typename" {
            continue;
        }
        if let Some(d) = check_mutation(policy, field)? {
            deferred.push(d);
        }
        if let Some((Class::Cap(c), _)) = mutations::classify(&field.name) {
            token_capabilities = token_capabilities.with(&[c]);
        }
        mutations.push(field.name.clone());
    }
    Ok(Allowed {
        parsed,
        mutations,
        deferred,
        token_capabilities,
    })
}

fn check_mutation(policy: &Policy, field: &RootField) -> Result<Option<Deferred>, Deny> {
    let name = field.name.as_str();
    let entry = mutations::classify(name);
    if let Some((Class::Never(n), _)) = entry {
        return Err(policy.deny(n.rule, format!("{name}: {}", n.message)));
    }
    let extra = |effect| {
        policy
            .extra_rules
            .iter()
            .any(|r| r.effect == effect && r.matches_graphql(name))
    };
    if extra(Effect::Deny) {
        return Err(policy.deny(
            "extra.deny",
            format!("mutation {name} is denied by this environment's rules"),
        ));
    }
    let extra_allow = extra(Effect::Allow);
    let Some((Class::Cap(mut cap), rule)) = entry else {
        return if extra_allow {
            Ok(None)
        } else {
            Err(policy.deny(
                "mutation.unknown",
                format!("mutation {name} is not one Ferryman allows"),
            ))
        };
    };

    let input = |key: &str| {
        field
            .arguments
            .get("input")
            .and_then(|i| i.get(key))
            .filter(|v| !v.is_null())
    };
    let approve = rule == ArgRule::ReviewEvent
        && input("event")
            .and_then(Value::as_str)
            .is_some_and(|e| e.eq_ignore_ascii_case("APPROVE"));
    if approve {
        // Approving needs `approve` itself; an extra allow rule can't stand in for it.
        if !policy.capabilities.has(Capability::Approve) {
            return Err(policy.deny(
                Capability::Approve.rule(),
                "approving pull requests is not enabled for this environment",
            ));
        }
        cap = Capability::Approve;
    }
    if !policy.capabilities.has(cap) && !extra_allow {
        return Err(missing(policy, cap));
    }

    match rule {
        ArgRule::PrUpdate if input("baseRefName").is_some() => Err(policy.deny(
            "pull_request.base",
            "changing a pull request's base branch is not allowed",
        )),
        ArgRule::PrCreate => {
            let head = input("headRefName").and_then(Value::as_str);
            let head_repo = input("headRepositoryId").and_then(Value::as_str);
            let repo = head_repo.or_else(|| input("repositoryId").and_then(Value::as_str));
            let (Some(head), Some(repo)) = (head, repo) else {
                return Err(policy.deny(
                    "pull_request.head",
                    "opening a pull request needs `repositoryId` and `headRefName`",
                ));
            };
            // `headRefName` may be `owner:branch` for cross-repo PRs.
            let (owner, branch) = match head.split_once(':') {
                Some((o, b)) => (Some(o), b),
                None => (None, head),
            };
            Ok(Some(Deferred::HeadNotDefaultBranch {
                repository_id: repo.to_string(),
                head: branch.to_string(),
                head_owner: owner.filter(|_| head_repo.is_none()).map(str::to_string),
            }))
        }
        _ => Ok(None),
    }
}

fn missing(policy: &Policy, cap: Capability) -> Deny {
    policy.deny(
        cap.rule(),
        format!(
            "this environment doesn't have the `{}` capability",
            cap.name()
        ),
    )
}

/// The request body to forward: the re-printed document plus the caller's variables and
/// operation name, and nothing else.
pub fn forward_body(req: &Request, parsed: &Parsed) -> Value {
    let mut body = Map::new();
    body.insert("query".into(), Value::String(parsed.normalized.clone()));
    if let Some(v) = &req.variables {
        body.insert("variables".into(), Value::Object(v.clone()));
    }
    if let Some(n) = &req.operation_name {
        body.insert("operationName".into(), Value::String(n.clone()));
    }
    Value::Object(body)
}

#[cfg(test)]
mod tests;
