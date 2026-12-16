//! Per-environment git push rules (DESIGN.md §5 "Git push rules").
//!
//! [`check`] is the static part: it decides from the ref name and update kind alone.
//! Whether an update is a fast-forward depends on the pushed commits, so it is only
//! reported as a requirement ([`Verdict::NeedsFastForward`]) for the caller to prove.

use serde::{Deserialize, Serialize};

use super::commands::{RefUpdate, UpdateKind};

/// Stored as JSON in `environments.git_rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GitRules {
    /// Branch name globs (without `refs/heads/`). `*` stays within one path segment,
    /// `**` crosses segments.
    pub branches: Vec<String>,
    /// Allow non-fast-forward updates to branches and moving existing tags.
    pub force_push: bool,
    /// Allow deleting branches (and tags, when `tags` is on).
    pub delete: bool,
    /// Allow pushing tags.
    pub tags: bool,
    /// Allow editing `.github/workflows`. Enforced by GitHub through the token's missing
    /// `workflows` permission, not here; kept so the token minting can read it.
    pub workflows: bool,
}

impl Default for GitRules {
    fn default() -> Self {
        Self {
            branches: vec!["claude/*".into()],
            force_push: false,
            delete: false,
            tags: false,
            workflows: false,
        }
    }
}

/// Why one ref update was refused. `rule` is a stable id for logs and docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub ref_name: String,
    pub rule: &'static str,
    pub message: String,
}

impl Denial {
    fn new(u: &RefUpdate, rule: &'static str, message: String) -> Self {
        Self {
            ref_name: u.name.clone(),
            rule,
            message,
        }
    }

    /// The update needed a fast-forward proof and didn't get one.
    pub fn force_push(u: &RefUpdate) -> Self {
        Self::new(
            u,
            "git.force_push",
            format!(
                "{} is not a fast-forward and force-pushing is not allowed",
                short(&u.name)
            ),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Allowed only if `new` descends from `old`.
    NeedsFastForward,
    Deny(Denial),
}

/// Checks one update. `default_branch` is the repository's default branch name
/// (e.g. `main`), which can never be pushed to.
pub fn check(rules: &GitRules, default_branch: &str, u: &RefUpdate) -> Verdict {
    let kind = u.kind();
    if let Some(branch) = u.name.strip_prefix("refs/heads/") {
        if branch == default_branch {
            return deny(
                u,
                "git.default_branch",
                format!(
                    "pushing to the default branch ({branch}) is never allowed; push to a branch matching {} and open a pull request",
                    patterns(rules)
                ),
            );
        }
        if !rules.branches.iter().any(|p| glob(p, branch)) {
            return deny(
                u,
                "git.branch_pattern",
                format!(
                    "branch {branch} does not match the allowed patterns {}",
                    patterns(rules)
                ),
            );
        }
        return match kind {
            UpdateKind::Create => Verdict::Allow,
            UpdateKind::Delete if rules.delete => Verdict::Allow,
            UpdateKind::Delete => deny(
                u,
                "git.delete",
                format!("deleting branch {branch} is not allowed"),
            ),
            UpdateKind::Update if rules.force_push => Verdict::Allow,
            UpdateKind::Update => Verdict::NeedsFastForward,
        };
    }
    if let Some(tag) = u.name.strip_prefix("refs/tags/") {
        return match kind {
            _ if !rules.tags => deny(
                u,
                "git.tags",
                format!("pushing tags ({tag}) is not allowed"),
            ),
            UpdateKind::Create => Verdict::Allow,
            UpdateKind::Delete if rules.delete => Verdict::Allow,
            UpdateKind::Delete => deny(
                u,
                "git.delete",
                format!("deleting tag {tag} is not allowed"),
            ),
            UpdateKind::Update if rules.force_push => Verdict::Allow,
            UpdateKind::Update => deny(
                u,
                "git.force_push",
                format!("moving existing tag {tag} needs force-push, which is not allowed"),
            ),
        };
    }
    deny(
        u,
        "git.ref_namespace",
        format!(
            "only branches{} can be pushed, not {}",
            if rules.tags { " and tags" } else { "" },
            u.name
        ),
    )
}

fn deny(u: &RefUpdate, rule: &'static str, message: String) -> Verdict {
    Verdict::Deny(Denial::new(u, rule, message))
}

fn short(name: &str) -> &str {
    name.strip_prefix("refs/heads/")
        .or_else(|| name.strip_prefix("refs/tags/"))
        .unwrap_or(name)
}

fn patterns(rules: &GitRules) -> String {
    if rules.branches.is_empty() {
        return "(none)".into();
    }
    rules.branches.join(", ")
}

/// Glob match: `*` is any run of characters except `/`, `**` any run including `/`,
/// `?` one character except `/`. Everything else is literal.
pub fn glob(pattern: &str, name: &str) -> bool {
    fn go(p: &[u8], n: &[u8]) -> bool {
        match p {
            [] => n.is_empty(),
            [b'*', b'*', rest @ ..] => (0..=n.len()).any(|i| go(rest, &n[i..])),
            [b'*', rest @ ..] => {
                let seg = n.iter().position(|&b| b == b'/').unwrap_or(n.len());
                (0..=seg).any(|i| go(rest, &n[i..]))
            }
            [b'?', rest @ ..] => matches!(n, [c, tail @ ..] if *c != b'/' && go(rest, tail)),
            [c, rest @ ..] => matches!(n, [d, tail @ ..] if c == d && go(rest, tail)),
        }
    }
    go(pattern.as_bytes(), name.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::commands::Oid;

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";
    const Z: &str = "0000000000000000000000000000000000000000";

    fn up(old: &str, new: &str, name: &str) -> RefUpdate {
        RefUpdate {
            old: Oid::parse(old).unwrap(),
            new: Oid::parse(new).unwrap(),
            name: name.into(),
        }
    }

    fn rule(v: Verdict) -> &'static str {
        match v {
            Verdict::Deny(d) => d.rule,
            Verdict::Allow => "allow",
            Verdict::NeedsFastForward => "needs_ff",
        }
    }

    #[test]
    fn defaults_match_migration() {
        let stored = r#"{"branches":["claude/*"],"force_push":false,"delete":false,"tags":false,"workflows":false}"#;
        assert_eq!(
            serde_json::from_str::<GitRules>(stored).unwrap(),
            GitRules::default()
        );
        assert_eq!(
            serde_json::from_str::<GitRules>("{}").unwrap(),
            GitRules::default()
        );
    }

    #[test]
    fn default_rules() {
        let r = GitRules::default();
        let c = |old, new, name| rule(check(&r, "main", &up(old, new, name)));
        assert_eq!(c(Z, A, "refs/heads/claude/fix"), "allow");
        assert_eq!(c(A, B, "refs/heads/claude/fix"), "needs_ff");
        assert_eq!(c(A, Z, "refs/heads/claude/fix"), "git.delete");
        assert_eq!(c(A, B, "refs/heads/main"), "git.default_branch");
        assert_eq!(c(Z, A, "refs/heads/feature"), "git.branch_pattern");
        assert_eq!(c(Z, A, "refs/heads/claude/a/b"), "git.branch_pattern");
        assert_eq!(c(Z, A, "refs/tags/v1"), "git.tags");
        assert_eq!(c(Z, A, "refs/notes/commits"), "git.ref_namespace");
        assert_eq!(c(Z, A, "refs/pull/1/head"), "git.ref_namespace");
    }

    #[test]
    fn default_branch_wins_over_everything() {
        let r = GitRules {
            branches: vec!["**".into()],
            force_push: true,
            delete: true,
            tags: true,
            workflows: true,
        };
        for (old, new) in [(Z, A), (A, B), (A, Z)] {
            assert_eq!(
                rule(check(&r, "main", &up(old, new, "refs/heads/main"))),
                "git.default_branch"
            );
        }
        assert_eq!(
            rule(check(&r, "trunk", &up(A, B, "refs/heads/main"))),
            "allow"
        );
    }

    #[test]
    fn toggles() {
        let r = GitRules {
            branches: vec!["claude/**".into(), "fix-?".into()],
            force_push: true,
            delete: true,
            tags: true,
            workflows: false,
        };
        let c = |old, new, name| rule(check(&r, "main", &up(old, new, name)));
        assert_eq!(c(A, B, "refs/heads/claude/a/b"), "allow");
        assert_eq!(c(A, Z, "refs/heads/claude/x"), "allow");
        assert_eq!(c(Z, A, "refs/heads/fix-1"), "allow");
        assert_eq!(c(Z, A, "refs/heads/fix-12"), "git.branch_pattern");
        assert_eq!(c(Z, A, "refs/tags/v1"), "allow");
        assert_eq!(c(A, B, "refs/tags/v1"), "allow");
        assert_eq!(c(A, Z, "refs/tags/v1"), "allow");

        let r = GitRules {
            tags: true,
            ..GitRules::default()
        };
        let c = |old, new, name| rule(check(&r, "main", &up(old, new, name)));
        assert_eq!(c(Z, A, "refs/tags/v1"), "allow");
        assert_eq!(c(A, B, "refs/tags/v1"), "git.force_push");
        assert_eq!(c(A, Z, "refs/tags/v1"), "git.delete");
    }

    #[test]
    fn messages_name_the_rule_inputs() {
        let r = GitRules::default();
        let Verdict::Deny(d) = check(&r, "main", &up(A, B, "refs/heads/main")) else {
            panic!()
        };
        assert_eq!(d.ref_name, "refs/heads/main");
        assert!(d.message.contains("claude/*"), "{}", d.message);
        let d = Denial::force_push(&up(A, B, "refs/heads/claude/x"));
        assert_eq!(
            d.message,
            "claude/x is not a fast-forward and force-pushing is not allowed"
        );
    }

    #[test]
    fn globs() {
        assert!(glob("claude/*", "claude/x"));
        assert!(!glob("claude/*", "claude/x/y"));
        assert!(!glob("claude/*", "claudex"));
        assert!(glob("claude/*", "claude/"));
        assert!(glob("claude/**", "claude/x/y"));
        assert!(glob("**/wip", "a/b/wip"));
        assert!(glob("*-wip", "foo-wip"));
        assert!(!glob("*-wip", "a/foo-wip"));
        assert!(glob("exact", "exact"));
        assert!(!glob("exact", "exactly"));
        assert!(glob("v?", "v1"));
        assert!(!glob("v?", "v/"));
    }
}
