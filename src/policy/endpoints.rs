//! The REST endpoint table (DESIGN.md §5, §6 step 2): method + path → what it is.
//!
//! Anything not in the table is denied. Entries are checked in order and the first match
//! wins, so the "never allowed" entries come before the capability entries. Paths are the
//! GitHub API path without the `/api/v3` prefix and without the query string.

use super::Capability::{self, *};
use super::glob;

/// Owner and repo taken from a `/repos/{owner}/{repo}/...` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoRef {
    pub owner: String,
    pub repo: String,
}

/// An action that is never allowed, whatever the environment's policy says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Never {
    pub rule: &'static str,
    pub message: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Cap(Capability),
    Never(Never),
}

/// Checks on the JSON body that the path alone can't decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyRule {
    None,
    /// `POST /pulls`: the `head` must not be the default branch.
    PrCreate,
    /// `PATCH /pulls/{n}`: changing `base` is denied.
    PrUpdate,
    /// Review submission: `event: APPROVE` needs the `approve` capability.
    ReviewEvent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub repo: Option<RepoRef>,
    pub class: Class,
    pub body: BodyRule,
}

#[derive(Clone, Copy)]
enum M {
    Get,
    Post,
    Patch,
    Put,
    Delete,
    /// Any method.
    Any,
    /// Any method except GET/HEAD.
    Write,
}

impl M {
    fn matches(self, method: &str) -> bool {
        let read = method == "GET" || method == "HEAD";
        match self {
            M::Get => read,
            M::Post => method == "POST",
            M::Patch => method == "PATCH",
            M::Put => method == "PUT",
            M::Delete => method == "DELETE",
            M::Any => true,
            M::Write => !read,
        }
    }
}

type Entry = (M, &'static str, Class, BodyRule);

const fn never(rule: &'static str, message: &'static str) -> Class {
    Class::Never(Never { rule, message })
}

const MERGE: Class = never("never.merge", "merging is never allowed");
const SECRETS: Class = never(
    "never.secrets",
    "secrets and variables are never accessible",
);
const ACTIONS: Class = never(
    "never.actions",
    "changing GitHub Actions (runs, workflows, dispatch) is never allowed",
);
const HOOKS: Class = never("never.hooks", "webhooks are never accessible");
const ACCESS: Class = never(
    "never.access",
    "collaborators, teams, invitations and deploy keys are never changeable",
);
const SETTINGS: Class = never(
    "never.settings",
    "repository settings, rulesets and branch protection are never changeable",
);
const REPO: Class = never(
    "never.repo",
    "creating, deleting, forking or transferring repositories is never allowed",
);
const CONTENTS: Class = never(
    "never.contents",
    "code changes go through git push only, not the contents or git data API",
);

const N: BodyRule = BodyRule::None;

/// Paths under `/repos/{owner}/{repo}/`, matched against the rest of the path.
const REPO_TABLE: &[Entry] = &[
    // Never allowed.
    (M::Write, "pulls/*/merge", MERGE, N),
    (M::Write, "pulls/*/update-branch", MERGE, N),
    (M::Write, "merges", MERGE, N),
    (M::Write, "merge-upstream", MERGE, N),
    (M::Any, "actions/secrets/**", SECRETS, N),
    (M::Any, "actions/variables/**", SECRETS, N),
    (M::Any, "actions/organization-secrets/**", SECRETS, N),
    (M::Any, "actions/organization-variables/**", SECRETS, N),
    (M::Any, "environments/*/secrets/**", SECRETS, N),
    (M::Any, "environments/*/variables/**", SECRETS, N),
    (M::Any, "dependabot/secrets/**", SECRETS, N),
    (M::Any, "codespaces/secrets/**", SECRETS, N),
    (M::Write, "actions/**", ACTIONS, N),
    (M::Write, "dispatches", ACTIONS, N),
    (M::Any, "hooks/**", HOOKS, N),
    (M::Any, "keys/**", ACCESS, N),
    (M::Write, "collaborators/**", ACCESS, N),
    (M::Write, "teams/**", ACCESS, N),
    (M::Write, "invitations/**", ACCESS, N),
    (M::Delete, "", REPO, N),
    (M::Write, "transfer", REPO, N),
    (M::Write, "forks", REPO, N),
    (M::Write, "generate", REPO, N),
    (M::Write, "", SETTINGS, N),
    (M::Write, "branches/**", SETTINGS, N),
    (M::Write, "rulesets/**", SETTINGS, N),
    (M::Write, "environments/**", SETTINGS, N),
    (M::Write, "pages/**", SETTINGS, N),
    (M::Write, "topics", SETTINGS, N),
    (M::Write, "properties/**", SETTINGS, N),
    (M::Write, "autolinks/**", SETTINGS, N),
    (M::Write, "interaction-limits", SETTINGS, N),
    (M::Write, "vulnerability-alerts", SETTINGS, N),
    (M::Write, "automated-security-fixes", SETTINGS, N),
    (M::Write, "private-vulnerability-reporting", SETTINGS, N),
    (M::Write, "contents/**", CONTENTS, N),
    (M::Write, "git/**", CONTENTS, N),
    // Comments and reactions (before the broader issue entries).
    (M::Post, "issues/*/comments", Class::Cap(Comments), N),
    (M::Write, "issues/comments/*", Class::Cap(Comments), N),
    (M::Write, "issues/*/reactions/**", Class::Cap(Comments), N),
    (
        M::Write,
        "issues/comments/*/reactions/**",
        Class::Cap(Comments),
        N,
    ),
    (
        M::Write,
        "pulls/comments/*/reactions/**",
        Class::Cap(Comments),
        N,
    ),
    (
        M::Post,
        "pulls/*/comments/*/replies",
        Class::Cap(Comments),
        N,
    ),
    // Issues.
    (M::Post, "issues", Class::Cap(Issues), N),
    (M::Patch, "issues/*", Class::Cap(Issues), N),
    (M::Write, "issues/*/labels/**", Class::Cap(Issues), N),
    (M::Write, "issues/*/assignees", Class::Cap(Issues), N),
    (M::Write, "issues/*/sub_issue*/**", Class::Cap(Issues), N),
    (M::Write, "issues/*/dependencies/**", Class::Cap(Issues), N),
    (M::Write, "issues/*/lock", Class::Cap(Issues), N),
    (M::Write, "labels/**", Class::Cap(Issues), N),
    (M::Write, "milestones/**", Class::Cap(Issues), N),
    // Pull requests.
    (
        M::Post,
        "pulls",
        Class::Cap(PullRequests),
        BodyRule::PrCreate,
    ),
    (
        M::Patch,
        "pulls/*",
        Class::Cap(PullRequests),
        BodyRule::PrUpdate,
    ),
    (
        M::Write,
        "pulls/*/requested_reviewers",
        Class::Cap(PullRequests),
        N,
    ),
    // Reviews and inline review comments.
    (
        M::Post,
        "pulls/*/reviews",
        Class::Cap(Reviews),
        BodyRule::ReviewEvent,
    ),
    (
        M::Post,
        "pulls/*/reviews/*/events",
        Class::Cap(Reviews),
        BodyRule::ReviewEvent,
    ),
    (M::Put, "pulls/*/reviews/*", Class::Cap(Reviews), N),
    (M::Delete, "pulls/*/reviews/*", Class::Cap(Reviews), N),
    (M::Post, "pulls/*/comments", Class::Cap(Reviews), N),
    (M::Write, "pulls/comments/*", Class::Cap(Reviews), N),
    // Everything else readable in the repo.
    (M::Get, "**", Class::Cap(Read), N),
];

/// Paths outside `/repos/`, matched without the leading `/`.
const GLOBAL_TABLE: &[Entry] = &[
    (M::Write, "user/repos", REPO, N),
    (M::Write, "orgs/*/repos", REPO, N),
    (M::Write, "orgs/**", SETTINGS, N),
    // What `gh` needs outside a repo. `/user` is answered with the bot's identity.
    (M::Get, "", Class::Cap(Read), N),
    (M::Get, "meta", Class::Cap(Read), N),
    (M::Get, "rate_limit", Class::Cap(Read), N),
    (M::Get, "user", Class::Cap(Read), N),
    (M::Get, "zen", Class::Cap(Read), N),
    (M::Get, "octocat", Class::Cap(Read), N),
    (M::Get, "installation/repositories", Class::Cap(Read), N),
    // Search runs with the narrowed installation token, so it only sees allowed repos.
    (M::Get, "search/**", Class::Cap(Read), N),
];

/// Why a path couldn't be classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unclassified {
    /// Empty, `.` or `..` segments, or percent-encoding in a write.
    InvalidPath,
    /// Not in the table.
    Unknown,
}

/// Decode percent-escapes of unreserved characters (`A-Z a-z 0-9 - . _ ~`), which name the
/// same resource as their plain form, so `%68ooks` can't slip past `hooks`. Other escapes
/// (such as `%2F` in a branch name) stay encoded. `None` for a malformed escape.
pub fn normalize(path: &str) -> Option<String> {
    let b = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = path.get(i + 1..i + 3)?;
            let c = u8::from_str_radix(hex, 16).ok()?;
            if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
                out.push(c as char);
            } else {
                out.push('%');
                out.push_str(&hex.to_ascii_uppercase());
            }
            i += 3;
        } else {
            let ch = path[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Some(out)
}

/// Classify a request. `method` must be upper case. The path is normalized first (see
/// [`normalize`]); endpoint names are matched case-insensitively.
pub fn classify(method: &str, path: &str) -> Result<Endpoint, Unclassified> {
    let path = normalize(path).ok_or(Unclassified::InvalidPath)?;
    let rest = path.strip_prefix('/').ok_or(Unclassified::InvalidPath)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let read = method == "GET" || method == "HEAD";
    let bad_segment = !rest.is_empty()
        && rest
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..");
    if bad_segment || (!read && rest.contains('%')) {
        return Err(Unclassified::InvalidPath);
    }

    let (table, repo, sub) = match rest.strip_prefix("repos/") {
        Some(r) => {
            let mut parts = r.splitn(3, '/');
            let (Some(owner), Some(name)) = (parts.next(), parts.next()) else {
                return Err(Unclassified::Unknown);
            };
            let repo = RepoRef {
                owner: owner.to_string(),
                repo: name.to_string(),
            };
            (REPO_TABLE, Some(repo), parts.next().unwrap_or(""))
        }
        None => (GLOBAL_TABLE, None, rest),
    };
    let sub = sub.to_ascii_lowercase();
    table
        .iter()
        .find(|(m, pattern, _, _)| m.matches(method) && glob::matches(pattern, &sub))
        .map(|&(_, _, class, body)| Endpoint { repo, class, body })
        .ok_or(Unclassified::Unknown)
}
