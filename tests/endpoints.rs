//! The REST endpoint table (DESIGN.md §12: every "never allowed" item has a test).

use ferryman::policy::Capability::{self, *};
use ferryman::policy::endpoints::{BodyRule, Class, Unclassified, classify};

fn never(method: &str, path: &str) -> Option<&'static str> {
    match classify(method, path) {
        Ok(e) => match e.class {
            Class::Never(n) => Some(n.rule),
            Class::Cap(_) => None,
        },
        Err(_) => None,
    }
}

fn cap(method: &str, path: &str) -> Capability {
    match classify(method, path) {
        Ok(e) => match e.class {
            Class::Cap(c) => c,
            Class::Never(n) => panic!("{method} {path} is never-allowed: {}", n.rule),
        },
        Err(u) => panic!("{method} {path} unclassified: {u:?}"),
    }
}

#[test]
fn never_allowed() {
    let r = "/repos/dkomeza/ferryman";
    let cases = [
        ("PUT", format!("{r}/pulls/1/merge"), "never.merge"),
        ("PUT", format!("{r}/pulls/1/update-branch"), "never.merge"),
        ("POST", format!("{r}/merges"), "never.merge"),
        ("POST", format!("{r}/merge-upstream"), "never.merge"),
        ("GET", format!("{r}/actions/secrets"), "never.secrets"),
        ("PUT", format!("{r}/actions/secrets/TOKEN"), "never.secrets"),
        (
            "GET",
            format!("{r}/actions/secrets/public-key"),
            "never.secrets",
        ),
        ("POST", format!("{r}/actions/variables"), "never.secrets"),
        (
            "GET",
            format!("{r}/actions/organization-secrets"),
            "never.secrets",
        ),
        (
            "PUT",
            format!("{r}/environments/prod/secrets/X"),
            "never.secrets",
        ),
        (
            "GET",
            format!("{r}/environments/prod/variables"),
            "never.secrets",
        ),
        ("PUT", format!("{r}/dependabot/secrets/X"), "never.secrets"),
        ("PUT", format!("{r}/codespaces/secrets/X"), "never.secrets"),
        (
            "POST",
            format!("{r}/actions/workflows/ci.yml/dispatches"),
            "never.actions",
        ),
        ("POST", format!("{r}/actions/runs/1/rerun"), "never.actions"),
        (
            "POST",
            format!("{r}/actions/runs/1/cancel"),
            "never.actions",
        ),
        ("DELETE", format!("{r}/actions/runs/1"), "never.actions"),
        ("PUT", format!("{r}/actions/permissions"), "never.actions"),
        ("POST", format!("{r}/dispatches"), "never.actions"),
        ("GET", format!("{r}/hooks"), "never.hooks"),
        ("POST", format!("{r}/hooks"), "never.hooks"),
        ("GET", format!("{r}/keys"), "never.access"),
        ("POST", format!("{r}/keys"), "never.access"),
        ("PUT", format!("{r}/collaborators/someone"), "never.access"),
        (
            "DELETE",
            format!("{r}/collaborators/someone"),
            "never.access",
        ),
        ("PUT", format!("{r}/teams"), "never.access"),
        ("PATCH", format!("{r}/invitations/1"), "never.access"),
        ("PATCH", r.to_string(), "never.settings"),
        ("PATCH", format!("{r}/"), "never.settings"),
        ("DELETE", r.to_string(), "never.repo"),
        ("POST", format!("{r}/transfer"), "never.repo"),
        ("POST", format!("{r}/forks"), "never.repo"),
        ("POST", format!("{r}/generate"), "never.repo"),
        ("POST", "/user/repos".into(), "never.repo"),
        ("POST", "/orgs/CycleIQ/repos".into(), "never.repo"),
        ("PATCH", "/orgs/CycleIQ".into(), "never.settings"),
        (
            "PUT",
            "/orgs/CycleIQ/actions/secrets/X".into(),
            "never.settings",
        ),
        (
            "PUT",
            format!("{r}/branches/main/protection"),
            "never.settings",
        ),
        (
            "DELETE",
            format!("{r}/branches/main/protection/enforce_admins"),
            "never.settings",
        ),
        (
            "POST",
            format!("{r}/branches/main/rename"),
            "never.settings",
        ),
        ("POST", format!("{r}/rulesets"), "never.settings"),
        ("PUT", format!("{r}/rulesets/1"), "never.settings"),
        ("PUT", format!("{r}/environments/prod"), "never.settings"),
        ("POST", format!("{r}/pages"), "never.settings"),
        ("PUT", format!("{r}/topics"), "never.settings"),
        ("PUT", format!("{r}/vulnerability-alerts"), "never.settings"),
        ("PUT", format!("{r}/contents/src/main.rs"), "never.contents"),
        (
            "DELETE",
            format!("{r}/contents/README.md"),
            "never.contents",
        ),
        ("POST", format!("{r}/git/refs"), "never.contents"),
        (
            "PATCH",
            format!("{r}/git/refs/heads/main"),
            "never.contents",
        ),
        (
            "DELETE",
            format!("{r}/git/refs/heads/main"),
            "never.contents",
        ),
        ("POST", format!("{r}/git/commits"), "never.contents"),
        ("POST", format!("{r}/git/trees"), "never.contents"),
        ("POST", format!("{r}/git/blobs"), "never.contents"),
    ];
    for (method, path, want) in cases {
        assert_eq!(never(method, &path), Some(want), "{method} {path}");
    }
}

#[test]
fn encoded_or_cased_names_dont_bypass_never_rules() {
    let r = "/repos/o/r";
    for (m, path, want) in [
        ("GET", format!("{r}/actions/%76ariables"), "never.secrets"),
        (
            "GET",
            format!("{r}/actions/%73%65%63%72%65%74%73"),
            "never.secrets",
        ),
        ("GET", format!("{r}/%68ooks"), "never.hooks"),
        ("GET", format!("{r}/%6beys"), "never.access"),
        ("GET", format!("{r}/HOOKS"), "never.hooks"),
        ("PUT", format!("{r}/pulls/1/MERGE"), "never.merge"),
        ("PUT", format!("{r}/pulls/1/%6Derge"), "never.merge"),
    ] {
        assert_eq!(never(m, &path), Some(want), "{m} {path}");
    }
    for path in [
        format!("{r}/%2E%2E/x"),
        format!("{r}/pulls/%2e"),
        format!("{r}/bad%zz"),
        format!("{r}/trunc%4"),
    ] {
        assert_eq!(
            classify("GET", &path),
            Err(Unclassified::InvalidPath),
            "{path}"
        );
    }
    assert_eq!(
        ferryman::policy::endpoints::normalize("/a/%6b%2f%c3%a9").as_deref(),
        Some("/a/k%2F%C3%A9")
    );
}

#[test]
fn unknown_endpoints() {
    for (m, path) in [
        ("POST", "/repos/dkomeza/ferryman/releases"),
        (
            "PUT",
            "/repos/dkomeza/ferryman/pulls/1/reviews/2/dismissals",
        ),
        ("DELETE", "/installation/token"),
        ("GET", "/notifications"),
        ("POST", "/repos/dkomeza"),
        ("POST", "/graphql"),
    ] {
        assert_eq!(classify(m, path), Err(Unclassified::Unknown), "{m} {path}");
    }
}

#[test]
fn malformed_paths() {
    for (m, path) in [
        ("PUT", "/repos/dkomeza/ferryman//pulls/1/merge"),
        ("PUT", "/repos/dkomeza/ferryman/pulls/1/../1/merge"),
        ("PUT", "/repos/dkomeza/ferryman/pulls/1/x%2Fmerge"),
        ("GET", "/repos/dkomeza/./ferryman"),
        ("GET", "repos/dkomeza/ferryman"),
    ] {
        assert_eq!(
            classify(m, path),
            Err(Unclassified::InvalidPath),
            "{m} {path}"
        );
    }
    // Percent-encoding is fine in reads (e.g. branch names with slashes).
    assert_eq!(cap("GET", "/repos/o/r/branches/claude%2Fx"), Read);
}

#[test]
fn reads() {
    for path in [
        "/repos/dkomeza/ferryman",
        "/repos/dkomeza/ferryman/pulls/1",
        "/repos/dkomeza/ferryman/pulls/1/merge",
        "/repos/dkomeza/ferryman/actions/runs",
        "/repos/dkomeza/ferryman/contents/README.md",
        "/",
        "/user",
        "/meta",
        "/rate_limit",
        "/search/issues",
        "/installation/repositories",
    ] {
        assert_eq!(cap("GET", path), Read, "{path}");
        assert_eq!(cap("HEAD", path), Read, "{path}");
    }
}

#[test]
fn writes_map_to_capabilities() {
    let r = "/repos/dkomeza/ferryman";
    let cases = [
        ("POST", format!("{r}/issues"), Issues),
        ("PATCH", format!("{r}/issues/3"), Issues),
        ("POST", format!("{r}/issues/3/labels"), Issues),
        ("DELETE", format!("{r}/issues/3/labels/bug"), Issues),
        ("POST", format!("{r}/issues/3/assignees"), Issues),
        ("POST", format!("{r}/issues/3/sub_issues"), Issues),
        ("DELETE", format!("{r}/issues/3/sub_issue"), Issues),
        ("PATCH", format!("{r}/issues/3/sub_issues/priority"), Issues),
        (
            "POST",
            format!("{r}/issues/3/dependencies/blocked_by"),
            Issues,
        ),
        ("POST", format!("{r}/labels"), Issues),
        ("POST", format!("{r}/issues/3/comments"), Comments),
        ("PATCH", format!("{r}/issues/comments/9"), Comments),
        ("POST", format!("{r}/issues/3/reactions"), Comments),
        (
            "DELETE",
            format!("{r}/issues/comments/9/reactions/1"),
            Comments,
        ),
        ("POST", format!("{r}/pulls/comments/9/reactions"), Comments),
        ("POST", format!("{r}/pulls/3/comments/9/replies"), Comments),
        ("POST", format!("{r}/pulls"), PullRequests),
        ("PATCH", format!("{r}/pulls/3"), PullRequests),
        (
            "POST",
            format!("{r}/pulls/3/requested_reviewers"),
            PullRequests,
        ),
        ("POST", format!("{r}/pulls/3/reviews"), Reviews),
        ("POST", format!("{r}/pulls/3/reviews/7/events"), Reviews),
        ("PUT", format!("{r}/pulls/3/reviews/7"), Reviews),
        ("DELETE", format!("{r}/pulls/3/reviews/7"), Reviews),
        ("POST", format!("{r}/pulls/3/comments"), Reviews),
        ("PATCH", format!("{r}/pulls/comments/9"), Reviews),
    ];
    for (m, path, want) in cases {
        assert_eq!(cap(m, &path), want, "{m} {path}");
    }
}

#[test]
fn repo_and_body_rules() {
    let e = classify("POST", "/repos/DKomeza/Ferryman/pulls").unwrap();
    let repo = e.repo.unwrap();
    assert_eq!(
        (repo.owner.as_str(), repo.repo.as_str()),
        ("DKomeza", "Ferryman")
    );
    assert_eq!(e.body, BodyRule::PrCreate);
    assert_eq!(
        classify("PATCH", "/repos/o/r/pulls/1").unwrap().body,
        BodyRule::PrUpdate
    );
    assert_eq!(
        classify("POST", "/repos/o/r/pulls/1/reviews").unwrap().body,
        BodyRule::ReviewEvent
    );
    assert_eq!(classify("GET", "/user").unwrap().repo, None);
}
