//! Policy decisions (DESIGN.md §12: every "never allowed" item has a test).

use ferryman::policy::{
    Allowed, Capability, Deferred, Effect, ExtraRule, Policy, Preset, RestRequest, RuleKind,
    check_head, check_rest, glob,
};
use serde_json::{Value, json};

fn contributor() -> Policy {
    let mut p = Policy::new("dev", Preset::Contributor);
    p.repos = vec!["dkomeza/*".into(), "CycleIQ/bldc".into()];
    p
}

fn req<'a>(method: &'a str, path: &'a str, body: Option<&'a Value>) -> RestRequest<'a> {
    RestRequest {
        method,
        path,
        body_len: body.map_or(0, |b| b.to_string().len() as u64),
        body,
    }
}

fn rule(p: &Policy, method: &str, path: &str, body: Option<&Value>) -> Option<&'static str> {
    check_rest(p, &req(method, path, body))
        .err()
        .map(|d| d.rule)
}

fn allowed(p: &Policy, method: &str, path: &str, body: Option<&Value>) -> Allowed {
    check_rest(p, &req(method, path, body))
        .unwrap_or_else(|d| panic!("{method} {path} denied: {}", d.rule))
}

#[test]
fn never_allowed_beats_every_capability_and_allow_rules() {
    let mut p = contributor();
    for c in Capability::ALL {
        p.set_capability(c, true);
    }
    p.extra_rules.push(ExtraRule {
        effect: Effect::Allow,
        kind: RuleKind::Rest,
        method: None,
        pattern: "/**".into(),
    });
    let r = "/repos/dkomeza/ferryman";
    for (m, path, want) in [
        ("PUT", format!("{r}/pulls/1/merge"), "never.merge"),
        ("GET", format!("{r}/actions/secrets"), "never.secrets"),
        (
            "POST",
            format!("{r}/actions/workflows/ci.yml/dispatches"),
            "never.actions",
        ),
        (
            "PUT",
            format!("{r}/branches/main/protection"),
            "never.settings",
        ),
        ("PUT", format!("{r}/contents/README.md"), "never.contents"),
        ("DELETE", r.to_string(), "never.repo"),
    ] {
        assert_eq!(rule(&p, m, &path, None), Some(want), "{m} {path}");
    }
}

#[test]
fn unknown_endpoints_are_denied() {
    let p = contributor();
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
        assert_eq!(
            rule(&p, m, path, None),
            Some("endpoint.unknown"),
            "{m} {path}"
        );
    }
}

#[test]
fn malformed_paths_are_denied() {
    let p = contributor();
    for (m, path) in [
        ("PUT", "/repos/dkomeza/ferryman//pulls/1/merge"),
        ("PUT", "/repos/dkomeza/ferryman/pulls/1/../1/merge"),
        ("PUT", "/repos/dkomeza/ferryman/pulls/1/x%2Fmerge"),
        ("GET", "/repos/dkomeza/./ferryman"),
        ("GET", "repos/dkomeza/ferryman"),
    ] {
        assert_eq!(rule(&p, m, path, None), Some("path.invalid"), "{m} {path}");
    }
    // Percent-encoding is fine in reads (e.g. branch names with slashes).
    allowed(
        &p,
        "GET",
        "/repos/dkomeza/ferryman/branches/claude%2Fx",
        None,
    );
}

#[test]
fn read_only_preset() {
    let mut p = contributor();
    p.apply_preset(Preset::ReadOnly);
    for path in [
        "/repos/dkomeza/ferryman",
        "/repos/dkomeza/ferryman/pulls/1",
        "/repos/dkomeza/ferryman/pulls/1/merge",
        "/repos/dkomeza/ferryman/actions/runs",
        "/repos/dkomeza/ferryman/contents/README.md",
        "/repos/cycleiq/BLDC/issues",
        "/",
        "/user",
        "/meta",
        "/rate_limit",
        "/search/issues",
    ] {
        let a = allowed(&p, "GET", path, None);
        assert_eq!(a.capability, Some(Capability::Read), "{path}");
    }
    let body = json!({"title": "t"});
    assert_eq!(
        rule(&p, "POST", "/repos/dkomeza/ferryman/issues", Some(&body)),
        Some("capability.issues")
    );
    assert_eq!(
        rule(
            &p,
            "POST",
            "/repos/dkomeza/ferryman/issues/1/comments",
            Some(&body)
        ),
        Some("capability.comments")
    );
    assert_eq!(
        rule(
            &p,
            "POST",
            "/repos/dkomeza/ferryman/pulls",
            Some(&json!({"head": "x"}))
        ),
        Some("capability.pull_requests")
    );
}

#[test]
fn contributor_preset() {
    let p = contributor();
    let r = "/repos/dkomeza/ferryman";
    let cases = [
        ("POST", format!("{r}/issues"), Capability::Issues),
        ("PATCH", format!("{r}/issues/3"), Capability::Issues),
        ("POST", format!("{r}/issues/3/labels"), Capability::Issues),
        (
            "DELETE",
            format!("{r}/issues/3/labels/bug"),
            Capability::Issues,
        ),
        (
            "POST",
            format!("{r}/issues/3/assignees"),
            Capability::Issues,
        ),
        (
            "POST",
            format!("{r}/issues/3/sub_issues"),
            Capability::Issues,
        ),
        (
            "DELETE",
            format!("{r}/issues/3/sub_issue"),
            Capability::Issues,
        ),
        (
            "POST",
            format!("{r}/issues/3/comments"),
            Capability::Comments,
        ),
        (
            "PATCH",
            format!("{r}/issues/comments/9"),
            Capability::Comments,
        ),
        (
            "POST",
            format!("{r}/issues/3/reactions"),
            Capability::Comments,
        ),
        (
            "POST",
            format!("{r}/pulls/comments/9/reactions"),
            Capability::Comments,
        ),
        (
            "POST",
            format!("{r}/pulls/3/comments/9/replies"),
            Capability::Comments,
        ),
        ("PATCH", format!("{r}/pulls/3"), Capability::PullRequests),
        (
            "POST",
            format!("{r}/pulls/3/requested_reviewers"),
            Capability::PullRequests,
        ),
    ];
    for (m, path, cap) in cases {
        assert_eq!(
            allowed(&p, m, &path, None).capability,
            Some(cap),
            "{m} {path}"
        );
    }
    // Reviews aren't in the contributor preset.
    let comment = json!({"event": "COMMENT", "body": "x"});
    assert_eq!(
        rule(&p, "POST", &format!("{r}/pulls/3/reviews"), Some(&comment)),
        Some("capability.reviews")
    );
    assert_eq!(
        rule(&p, "POST", &format!("{r}/pulls/3/comments"), None),
        Some("capability.reviews")
    );
}

#[test]
fn repo_scope() {
    let p = contributor();
    allowed(&p, "GET", "/repos/DKOMEZA/anything", None);
    allowed(&p, "GET", "/repos/cycleiq/bldc/pulls", None);
    for path in ["/repos/CycleIQ/other", "/repos/someone/ferryman/issues"] {
        assert_eq!(
            rule(&p, "GET", path, None),
            Some("repo.not_allowed"),
            "{path}"
        );
    }
}

#[test]
fn opening_a_pull_request_defers_the_default_branch_check() {
    let p = contributor();
    let path = "/repos/dkomeza/ferryman/pulls";
    let a = allowed(
        &p,
        "POST",
        path,
        Some(&json!({"head": "claude/x", "base": "main"})),
    );
    assert_eq!(
        a.deferred,
        vec![Deferred::HeadNotDefaultBranch {
            head: "claude/x".into()
        }]
    );
    let a = allowed(&p, "POST", path, Some(&json!({"head": "dkomeza:main"})));
    assert_eq!(
        a.deferred,
        vec![Deferred::HeadNotDefaultBranch {
            head: "main".into()
        }]
    );
    assert_eq!(
        rule(&p, "POST", path, Some(&json!({}))),
        Some("pull_request.head")
    );

    assert!(check_head(&p, "claude/x", "main").is_ok());
    assert_eq!(
        check_head(&p, "main", "main").unwrap_err().rule,
        "pull_request.head"
    );
}

#[test]
fn changing_a_pull_request_base_is_denied() {
    let p = contributor();
    let path = "/repos/dkomeza/ferryman/pulls/3";
    allowed(
        &p,
        "PATCH",
        path,
        Some(&json!({"title": "t", "state": "closed"})),
    );
    assert_eq!(
        rule(&p, "PATCH", path, Some(&json!({"base": "release"}))),
        Some("pull_request.base")
    );
}

#[test]
fn approve_is_opt_in_and_separate_from_reviews() {
    let r = "/repos/dkomeza/ferryman/pulls/3";
    let approve = json!({"event": "APPROVE"});
    let changes = json!({"event": "REQUEST_CHANGES", "body": "no"});

    let mut p = contributor();
    p.set_capability(Capability::Reviews, true);
    assert_eq!(p.preset, Preset::Custom);
    allowed(&p, "POST", &format!("{r}/reviews"), Some(&changes));
    allowed(&p, "POST", &format!("{r}/reviews"), None); // pending review
    assert_eq!(
        rule(&p, "POST", &format!("{r}/reviews"), Some(&approve)),
        Some("capability.approve")
    );
    assert_eq!(
        rule(
            &p,
            "POST",
            &format!("{r}/reviews/7/events"),
            Some(&json!({"event": "approve"}))
        ),
        Some("capability.approve")
    );

    // A reviewer environment can have approve without reviews.
    let mut reviewer = Policy::new("review", Preset::ReadOnly);
    reviewer.repos = vec!["dkomeza/*".into()];
    reviewer.set_capability(Capability::Approve, true);
    let a = allowed(&reviewer, "POST", &format!("{r}/reviews"), Some(&approve));
    assert_eq!(a.capability, Some(Capability::Approve));
    assert_eq!(
        rule(&reviewer, "POST", &format!("{r}/reviews"), Some(&changes)),
        Some("capability.reviews")
    );
}

#[test]
fn extra_rules() {
    let mut p = contributor();
    p.extra_rules = vec![
        ExtraRule {
            effect: Effect::Allow,
            kind: RuleKind::Rest,
            method: Some("POST".into()),
            pattern: "/repos/*/*/releases".into(),
        },
        ExtraRule {
            effect: Effect::Allow,
            kind: RuleKind::Rest,
            method: Some("post".into()),
            pattern: "/repos/*/*/issues".into(),
        },
        ExtraRule {
            effect: Effect::Deny,
            kind: RuleKind::Rest,
            method: None,
            pattern: "/repos/*/*/issues".into(),
        },
        ExtraRule {
            effect: Effect::Deny,
            kind: RuleKind::Graphql,
            method: None,
            pattern: "/repos/**".into(),
        },
    ];
    // Allow opens an unknown endpoint, inside the repo scope only.
    let a = allowed(&p, "POST", "/repos/dkomeza/ferryman/releases", None);
    assert_eq!(a.capability, None);
    assert_eq!(
        rule(&p, "POST", "/repos/other/x/releases", None),
        Some("repo.not_allowed")
    );
    // Deny wins over an allow listed before it.
    assert_eq!(
        rule(&p, "POST", "/repos/dkomeza/ferryman/issues", None),
        Some("extra.deny")
    );
    // Extra rules see the canonical path: escapes, case and trailing slash can't dodge a deny.
    for path in [
        "/repos/dkomeza/ferryman/%69ssues",
        "/repos/DKOMEZA/Ferryman/issues",
        "/repos/dkomeza/ferryman/ISSUES",
        "/repos/dkomeza/ferryman/issues/",
    ] {
        assert_eq!(rule(&p, "POST", path, None), Some("extra.deny"), "{path}");
    }
    // GraphQL rules don't touch REST.
    allowed(&p, "GET", "/repos/dkomeza/ferryman", None);

    // Allow grants a missing capability.
    let mut ro = contributor();
    ro.apply_preset(Preset::ReadOnly);
    ro.extra_rules = vec![ExtraRule {
        effect: Effect::Allow,
        kind: RuleKind::Rest,
        method: None,
        pattern: "/repos/*/*/issues/*/comments".into(),
    }];
    allowed(
        &ro,
        "POST",
        "/repos/dkomeza/ferryman/issues/1/comments",
        None,
    );
    assert_eq!(
        rule(&ro, "POST", "/repos/dkomeza/ferryman/issues", None),
        Some("capability.issues")
    );
}

#[test]
fn frozen_and_size_limits() {
    let mut p = contributor();
    p.max_body = 10;
    let big = json!({"title": "far more than ten bytes"});
    let d = check_rest(
        &p,
        &req("POST", "/repos/dkomeza/ferryman/issues", Some(&big)),
    )
    .unwrap_err();
    assert_eq!(d.rule, "size.body");
    assert_eq!(d.status.as_u16(), 413);

    p.frozen = true;
    assert_eq!(
        rule(&p, "GET", "/repos/dkomeza/ferryman", None),
        Some("environment_frozen")
    );
}

#[test]
fn presets_and_toggles() {
    let mut p = Policy::new("x", Preset::Contributor);
    assert!(p.capabilities.has(Capability::Push));
    assert!(!p.capabilities.has(Capability::Reviews));
    assert!(!p.capabilities.has(Capability::Approve));
    p.set_capability(Capability::Push, false);
    assert_eq!(p.preset, Preset::Custom);
    p.apply_preset(Preset::Custom);
    assert!(!p.capabilities.has(Capability::Push));
    p.apply_preset(Preset::ReadOnly);
    assert_eq!(p.capabilities, Preset::ReadOnly.capabilities().unwrap());
    assert!(Preset::Custom.capabilities().is_none());
}

#[test]
fn deny_body_names_the_rule_and_environment() {
    let p = contributor();
    let d = check_rest(
        &p,
        &req("PUT", "/repos/dkomeza/ferryman/pulls/1/merge", None),
    )
    .unwrap_err()
    .docs("ferryman.example.com");
    assert_eq!(d.status.as_u16(), 403);
    assert_eq!(
        d.body(),
        json!({
            "message": "Ferryman: merging is never allowed",
            "ferryman": {"rule": "never.merge", "environment": "dev"},
            "documentation_url": "https://ferryman.example.com/docs/rules#never.merge"
        })
    );
}

#[test]
fn glob_is_public_for_other_rule_sets() {
    assert!(glob::matches("claude/*", "claude/x"));
}

#[test]
fn token_permissions_follow_capabilities() {
    let ro = Preset::ReadOnly.capabilities().unwrap().token_permissions();
    assert!(ro.values().all(|v| v == "read"), "{ro:?}");
    assert!(!ro.contains_key("administration") && !ro.contains_key("workflows"));

    let c = Preset::Contributor
        .capabilities()
        .unwrap()
        .token_permissions();
    for k in ["contents", "issues", "pull_requests"] {
        assert_eq!(c[k], "write", "{k}");
    }
    assert_eq!(c["actions"], "read");

    let reviewer = ferryman::policy::Capabilities::default()
        .with(&[Capability::Read, Capability::Approve])
        .token_permissions();
    assert_eq!(reviewer["pull_requests"], "write");
    assert_eq!(reviewer["contents"], "read");
    assert_eq!(reviewer["issues"], "read");
}
