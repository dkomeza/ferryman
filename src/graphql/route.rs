//! Picking the installation a GraphQL request runs as (DESIGN.md §6 GraphQL step 4).
//!
//! An environment whose repos all belong to one owner skips this: everything goes to that
//! owner's installation. Otherwise `owner` arguments name installations directly, and node
//! IDs (`id`, `*Id`, `ids`, `*Ids` arguments, also inside input objects) are looked up:
//! first in `node_cache`, then by asking an installation's token `node(id:)`. Everything a
//! request names must land on one installation; a request naming nothing goes to the
//! environment's first owner, like non-repo REST paths do.

use std::collections::BTreeSet;

use anyhow::Result;
use serde_json::{Map, Value};

use crate::{error::Deny, policy::Policy};

/// Most node IDs one request may name in a multi-installation environment. Each uncached
/// ID can cost a GitHub call.
pub const MAX_NODE_IDS: usize = 50;

/// What routing needs from the outside world.
#[allow(async_fn_in_trait)] // used with concrete types only
pub trait Lookup {
    /// The installation on `owner`, if the identity is installed there.
    async fn installation(&self, owner: &str) -> Result<Option<i64>>;
    /// The cached installation of a node ID.
    async fn cached(&self, node_id: &str) -> Result<Option<i64>>;
    /// Whether `node_id` is visible to the environment's token on `installation`.
    async fn visible(&self, installation: i64, node_id: &str) -> Result<bool>;
    async fn remember(&self, node_id: &str, installation: i64) -> Result<()>;
}

#[derive(Debug)]
pub enum RouteError {
    Deny(Deny),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for RouteError {
    fn from(e: anyhow::Error) -> Self {
        RouteError::Internal(e)
    }
}

impl From<Deny> for RouteError {
    fn from(d: Deny) -> Self {
        RouteError::Deny(d)
    }
}

/// Owners in the environment's repo patterns, lower-cased, in pattern order.
pub fn owners(policy: &Policy) -> Vec<String> {
    let mut seen = BTreeSet::new();
    policy
        .repos
        .iter()
        .filter_map(|p| p.split_once('/').map(|(o, _)| o.to_ascii_lowercase()))
        .filter(|o| seen.insert(o.clone()))
        .collect()
}

/// The installation for a request whose field arguments are `arguments`. Returns the
/// installation and its owner (for narrowing the token).
pub async fn route<L: Lookup>(
    policy: &Policy,
    arguments: &[Map<String, Value>],
    lookup: &L,
) -> Result<(i64, String), RouteError> {
    let owners = owners(policy);
    let Some(first) = owners.first() else {
        return Err(policy
            .deny("repos.empty", "this environment has no repositories")
            .into());
    };
    let install = |owner: String| async move {
        match lookup.installation(&owner).await? {
            Some(id) => Ok((id, owner)),
            None => Err(RouteError::Deny(policy.deny(
                "installation.missing",
                format!("the GitHub App is not installed on {owner}"),
            ))),
        }
    };
    if owners.len() == 1 {
        return install(first.clone()).await;
    }

    // Owners named directly.
    let mut chosen: Option<(i64, String)> = None;
    let mut named = BTreeSet::new();
    for args in arguments {
        if let Some(o) = args.get("owner").and_then(Value::as_str) {
            named.insert(o.to_ascii_lowercase());
        }
    }
    for o in named {
        if !owners.contains(&o) {
            return Err(policy
                .deny(
                    "repo.not_allowed",
                    format!("{o} is not an owner of this environment's repositories"),
                )
                .into());
        }
        let got = install(o).await?;
        agree(policy, &mut chosen, got)?;
    }

    // Node IDs.
    let mut ids = BTreeSet::new();
    for args in arguments {
        for (k, v) in args {
            collect_ids(k, v, &mut ids);
        }
    }
    if ids.len() > MAX_NODE_IDS {
        return Err(policy
            .deny(
                "graphql.too_many_ids",
                format!(
                    "this environment spans several installations, so a request may name at most {MAX_NODE_IDS} node IDs"
                ),
            )
            .into());
    }
    for id in &ids {
        let inst = match lookup.cached(id).await? {
            Some(i) => i,
            None => find(policy, &owners, chosen.as_ref(), id, lookup).await?,
        };
        let owner = match &chosen {
            Some((i, o)) if *i == inst => o.clone(),
            _ => owner_of(&owners, inst, lookup).await?.ok_or_else(|| {
                policy.deny(
                    "repo.not_allowed",
                    format!("node {id} is outside this environment's repositories"),
                )
            })?,
        };
        agree(policy, &mut chosen, (inst, owner))?;
    }

    match chosen {
        Some(c) => Ok(c),
        None => install(first.clone()).await,
    }
}

/// Ask installations whether they can see `id`. Once the request is pinned to one
/// installation, only that one is asked: anything else would be a cross-installation deny.
async fn find<L: Lookup>(
    policy: &Policy,
    owners: &[String],
    chosen: Option<&(i64, String)>,
    id: &str,
    lookup: &L,
) -> Result<i64, RouteError> {
    let candidates: Vec<i64> = match chosen {
        Some((i, _)) => vec![*i],
        None => {
            let mut v = Vec::new();
            for o in owners {
                if let Some(i) = lookup.installation(o).await?
                    && !v.contains(&i)
                {
                    v.push(i);
                }
            }
            v
        }
    };
    for inst in candidates {
        if lookup.visible(inst, id).await? {
            lookup.remember(id, inst).await?;
            return Ok(inst);
        }
    }
    let rule = if chosen.is_some() {
        "graphql.cross_installation"
    } else {
        "graphql.node_unknown"
    };
    Err(policy
        .deny(
            rule,
            format!("node {id} is not visible in the installation this request runs as"),
        )
        .into())
}

async fn owner_of<L: Lookup>(owners: &[String], inst: i64, lookup: &L) -> Result<Option<String>> {
    for o in owners {
        if lookup.installation(o).await? == Some(inst) {
            return Ok(Some(o.clone()));
        }
    }
    Ok(None)
}

fn agree(
    policy: &Policy,
    chosen: &mut Option<(i64, String)>,
    got: (i64, String),
) -> Result<(), RouteError> {
    match chosen {
        Some((i, _)) if *i != got.0 => Err(policy
            .deny(
                "graphql.cross_installation",
                "a request can't touch repositories of more than one installation",
            )
            .into()),
        Some(_) => Ok(()),
        None => {
            *chosen = Some(got);
            Ok(())
        }
    }
}

fn is_id_key(k: &str) -> bool {
    // `clientMutationId` is the caller's own correlation string, not a node ID.
    k != "clientMutationId" && (k == "id" || k == "ids" || k.ends_with("Id") || k.ends_with("Ids"))
}

/// Node IDs under ID-like keys, at any depth of input objects.
fn collect_ids(key: &str, v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if is_id_key(key) => {
            out.insert(s.clone());
        }
        Value::Array(a) => a.iter().for_each(|x| collect_ids(key, x, out)),
        Value::Object(o) => o.iter().for_each(|(k, x)| collect_ids(k, x, out)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::HashMap};

    use serde_json::json;

    use super::*;
    use crate::policy::Preset;

    /// dkomeza → 1, cycleiq → 2. Nodes `D_*` live in 1, `C_*` in 2.
    #[derive(Default)]
    struct Fake {
        cache: RefCell<HashMap<String, i64>>,
        asked: RefCell<Vec<(i64, String)>>,
    }

    impl Lookup for Fake {
        async fn installation(&self, owner: &str) -> Result<Option<i64>> {
            Ok(match owner {
                "dkomeza" => Some(1),
                "cycleiq" => Some(2),
                _ => None,
            })
        }
        async fn cached(&self, id: &str) -> Result<Option<i64>> {
            Ok(self.cache.borrow().get(id).copied())
        }
        async fn visible(&self, inst: i64, id: &str) -> Result<bool> {
            self.asked.borrow_mut().push((inst, id.to_string()));
            Ok(matches!((inst, &id[..2]), (1, "D_") | (2, "C_")))
        }
        async fn remember(&self, id: &str, inst: i64) -> Result<()> {
            self.cache.borrow_mut().insert(id.to_string(), inst);
            Ok(())
        }
    }

    fn policy(repos: &[&str]) -> Policy {
        let mut p = Policy::new("dev", Preset::Contributor);
        p.repos = repos.iter().map(|s| s.to_string()).collect();
        p
    }

    fn args(v: Value) -> Vec<Map<String, Value>> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_object().unwrap().clone())
            .collect()
    }

    async fn go(p: &Policy, a: Value, f: &Fake) -> Result<(i64, String), &'static str> {
        route(p, &args(a), f).await.map_err(|e| match e {
            RouteError::Deny(d) => d.rule,
            RouteError::Internal(e) => panic!("{e}"),
        })
    }

    const MULTI: &[&str] = &["dkomeza/ferryman", "CycleIQ/*"];

    #[tokio::test]
    async fn one_owner_skips_routing() {
        let f = Fake::default();
        let p = policy(&["dkomeza/a", "dkomeza/b"]);
        let r = go(&p, json!([{"subjectId": "C_9"}]), &f).await.unwrap();
        assert_eq!(r, (1, "dkomeza".into()));
        assert!(f.asked.borrow().is_empty());
        assert_eq!(
            go(&policy(&[]), json!([]), &f).await.unwrap_err(),
            "repos.empty"
        );
        assert_eq!(
            go(&policy(&["nobody/x"]), json!([]), &f).await.unwrap_err(),
            "installation.missing"
        );
    }

    #[tokio::test]
    async fn owner_arguments_pick_the_installation() {
        let f = Fake::default();
        let p = policy(MULTI);
        let r = go(&p, json!([{"owner": "CycleIQ", "name": "x"}]), &f)
            .await
            .unwrap();
        assert_eq!(r, (2, "cycleiq".into()));
        assert_eq!(
            go(&p, json!([{"owner": "someone", "name": "x"}]), &f)
                .await
                .unwrap_err(),
            "repo.not_allowed"
        );
        assert_eq!(
            go(&p, json!([{"owner": "dkomeza"}, {"owner": "cycleiq"}]), &f)
                .await
                .unwrap_err(),
            "graphql.cross_installation"
        );
        // Nothing named: the first owner.
        assert_eq!(go(&p, json!([{"first": 3}]), &f).await.unwrap().0, 1);
    }

    #[tokio::test]
    async fn node_ids_are_resolved_and_cached() {
        let f = Fake::default();
        let p = policy(MULTI);
        let a = json!([{"input": {"subjectId": "C_1", "body": "D_not_an_id", "clientMutationId": "req-1"}}]);
        assert_eq!(go(&p, a.clone(), &f).await.unwrap(), (2, "cycleiq".into()));
        assert_eq!(f.cache.borrow().get("C_1"), Some(&2));
        let n = f.asked.borrow().len();
        go(&p, a, &f).await.unwrap();
        assert_eq!(
            f.asked.borrow().len(),
            n,
            "second time comes from the cache"
        );

        let ids = json!([{"input": {"labelableId": "C_1", "labelIds": ["C_2", "C_3"]}}]);
        assert_eq!(go(&p, ids, &f).await.unwrap().0, 2);
    }

    #[tokio::test]
    async fn crossing_installations_is_denied() {
        let f = Fake::default();
        let p = policy(MULTI);
        let a = json!([{"input": {"pullRequestId": "D_1", "labelIds": ["C_2"]}}]);
        assert_eq!(
            go(&p, a, &f).await.unwrap_err(),
            "graphql.cross_installation"
        );
        let a = json!([{"owner": "dkomeza"}, {"id": "C_5"}]);
        assert_eq!(
            go(&p, a, &f).await.unwrap_err(),
            "graphql.cross_installation"
        );
        // Once pinned, only the pinned installation is asked.
        assert!(!f.asked.borrow().contains(&(2, "C_5".to_string())));
        f.cache.borrow_mut().insert("D_7".into(), 1);
        let a = json!([{"owner": "cycleiq"}, {"id": "D_7"}]);
        assert_eq!(
            go(&p, a, &f).await.unwrap_err(),
            "graphql.cross_installation"
        );
    }

    #[tokio::test]
    async fn unknown_and_foreign_nodes_are_denied() {
        let f = Fake::default();
        let p = policy(MULTI);
        assert_eq!(
            go(&p, json!([{"id": "X_1"}]), &f).await.unwrap_err(),
            "graphql.node_unknown"
        );
        f.cache.borrow_mut().insert("Z_1".into(), 99);
        assert_eq!(
            go(&p, json!([{"id": "Z_1"}]), &f).await.unwrap_err(),
            "repo.not_allowed"
        );
        let many: Vec<_> = (0..=MAX_NODE_IDS).map(|i| format!("D_{i}")).collect();
        assert_eq!(
            go(&p, json!([{"ids": many}]), &f).await.unwrap_err(),
            "graphql.too_many_ids"
        );
    }
}
