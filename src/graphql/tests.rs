use serde_json::json;

use super::*;
use crate::policy::{ExtraRule, Preset, RuleKind};

fn policy(preset: Preset) -> Policy {
    let mut p = Policy::new("dev", preset);
    p.repos = vec!["dkomeza/*".into()];
    p
}

fn req(query: &str) -> Request {
    Request {
        query: query.into(),
        variables: None,
        operation_name: None,
    }
}

fn with_vars(query: &str, vars: Value) -> Request {
    Request {
        variables: Some(vars.as_object().unwrap().clone()),
        ..req(query)
    }
}

fn run(p: &Policy, r: &Request) -> Result<Allowed, Deny> {
    check(p, r, 100)
}

fn rule(p: &Policy, r: &Request) -> &'static str {
    run(p, r).expect_err("expected a deny").rule
}

fn contributor() -> Policy {
    policy(Preset::Contributor)
}

#[test]
fn queries_need_read() {
    let q = req("{ viewer { login } }");
    assert!(run(&policy(Preset::ReadOnly), &q).is_ok());
    let p = Policy::new("dev", Preset::Custom);
    assert_eq!(rule(&p, &q), "capability.read");
}

#[test]
fn subscriptions_and_garbage_are_refused() {
    let p = contributor();
    assert_eq!(rule(&p, &req("subscription { x }")), "graphql.subscription");
    let d = run(&p, &req("mutation {")).unwrap_err();
    assert_eq!(
        (d.rule, d.status),
        ("graphql.invalid", StatusCode::BAD_REQUEST)
    );
    assert_eq!(
        rule(&p, &req("fragment F on Query { a }")),
        "graphql.invalid"
    );
}

#[test]
fn several_operations_need_an_operation_name() {
    let p = contributor();
    let doc = "query A { viewer { login } } query B { viewer { id } }";
    assert_eq!(rule(&p, &req(doc)), "graphql.invalid");
    let mut r = req(doc);
    r.operation_name = Some("C".into());
    assert_eq!(rule(&p, &r), "graphql.invalid");
    r.operation_name = Some("B".into());
    assert!(run(&p, &r).is_ok());
}

#[test]
fn merging_is_never_allowed_however_it_is_spelled() {
    let mut p = contributor();
    p.extra_rules.push(ExtraRule {
        effect: Effect::Allow,
        kind: RuleKind::Graphql,
        method: None,
        pattern: "*".into(),
    });
    for doc in [
        r#"mutation { mergePullRequest(input: {pullRequestId: "PR_1"}) { clientMutationId } }"#,
        r#"mutation { ok: mergePullRequest(input: {pullRequestId: "PR_1"}) { clientMutationId } }"#,
        r#"mutation { ... on Mutation { enablePullRequestAutoMerge(input: {}) { clientMutationId } } }"#,
        r#"mutation { ...F } fragment F on Mutation { ...G } fragment G on Mutation { enqueuePullRequest(input: {}) { clientMutationId } }"#,
        r#"mutation { mergePullRequest(input: {}) @skip(if: true) { clientMutationId } }"#,
    ] {
        assert_eq!(rule(&p, &req(doc)), "never.merge", "{doc}");
    }
    // Hidden behind a query that operationName picks: still checked.
    let mut r = req(
        r#"query Q { viewer { login } } mutation M { mergePullRequest(input: {}) { clientMutationId } }"#,
    );
    r.operation_name = Some("Q".into());
    assert_eq!(rule(&p, &r), "never.merge");
}

#[test]
fn code_changes_go_through_git() {
    let p = contributor();
    let doc = r#"mutation { createCommitOnBranch(input: {}) { clientMutationId } }"#;
    assert_eq!(rule(&p, &req(doc)), "never.contents");
}

#[test]
fn mutations_map_to_capabilities() {
    let issue = r#"mutation { createIssue(input: {repositoryId: "R_1", title: "t"}) { issue { number } } }"#;
    assert!(run(&contributor(), &req(issue)).is_ok());
    assert_eq!(
        rule(&policy(Preset::ReadOnly), &req(issue)),
        "capability.issues"
    );
    let a = run(&contributor(), &req(issue)).unwrap();
    assert_eq!(a.mutations, vec!["createIssue".to_string()]);

    let comment =
        r#"mutation { addComment(input: {subjectId: "I_1", body: "hi"}) { clientMutationId } }"#;
    assert!(run(&contributor(), &req(comment)).is_ok());
    assert_eq!(
        rule(&policy(Preset::ReadOnly), &req(comment)),
        "capability.comments"
    );
}

#[test]
fn unknown_mutations_are_denied_unless_allowed() {
    let doc = r#"mutation { pinIssue(input: {issueId: "I_1"}) { clientMutationId } }"#;
    let mut p = contributor();
    assert_eq!(rule(&p, &req(doc)), "mutation.unknown");
    p.extra_rules.push(ExtraRule {
        effect: Effect::Allow,
        kind: RuleKind::Graphql,
        method: None,
        pattern: "pinissue".into(),
    });
    assert!(run(&p, &req(doc)).is_ok());
    // A REST rule doesn't count.
    p.extra_rules[0].kind = RuleKind::Rest;
    assert_eq!(rule(&p, &req(doc)), "mutation.unknown");
}

#[test]
fn extra_deny_wins() {
    let mut p = contributor();
    p.extra_rules.push(ExtraRule {
        effect: Effect::Deny,
        kind: RuleKind::Graphql,
        method: None,
        pattern: "*Issue".into(),
    });
    let doc = r#"mutation { closeIssue(input: {issueId: "I_1"}) { clientMutationId } }"#;
    assert_eq!(rule(&p, &req(doc)), "extra.deny");
    let ok =
        r#"mutation { addComment(input: {subjectId: "I_1", body: "x"}) { clientMutationId } }"#;
    assert!(run(&p, &req(ok)).is_ok());
}

const REVIEW: &str = r#"mutation($input: AddPullRequestReviewInput!) {
    addPullRequestReview(input: $input) { pullRequestReview { id } } }"#;

#[test]
fn approving_needs_approve() {
    let mut p = contributor();
    p.set_capability(Capability::Reviews, true);
    let literal = r#"mutation { addPullRequestReview(input: {pullRequestId: "PR_1", event: APPROVE}) { clientMutationId } }"#;
    assert_eq!(rule(&p, &req(literal)), "capability.approve");
    let var = with_vars(
        REVIEW,
        json!({"input": {"pullRequestId": "PR_1", "event": "APPROVE"}}),
    );
    assert_eq!(rule(&p, &var), "capability.approve");
    let submit = with_vars(
        r#"mutation($e: PullRequestReviewEvent = APPROVE) { submitPullRequestReview(input: {pullRequestReviewId: "R", event: $e}) { clientMutationId } }"#,
        json!({}),
    );
    assert_eq!(rule(&p, &submit), "capability.approve", "default value");

    let comment = with_vars(
        REVIEW,
        json!({"input": {"pullRequestId": "PR_1", "event": "COMMENT"}}),
    );
    assert!(run(&p, &comment).is_ok());
    assert_eq!(rule(&contributor(), &comment), "capability.reviews");

    // A reviewer environment can have approve alone.
    let mut reviewer = policy(Preset::ReadOnly);
    reviewer.set_capability(Capability::Approve, true);
    assert!(run(&reviewer, &var).is_ok());
    assert_eq!(rule(&reviewer, &comment), "capability.reviews");

    // An extra allow rule doesn't stand in for approve.
    let mut p2 = contributor();
    p2.extra_rules.push(ExtraRule {
        effect: Effect::Allow,
        kind: RuleKind::Graphql,
        method: None,
        pattern: "addPullRequestReview".into(),
    });
    assert_eq!(rule(&p2, &var), "capability.approve");
}

#[test]
fn base_branch_changes_are_denied() {
    let p = contributor();
    let doc = r#"mutation { updatePullRequest(input: {pullRequestId: "PR_1", baseRefName: "main"}) { clientMutationId } }"#;
    assert_eq!(rule(&p, &req(doc)), "pull_request.base");
    let ok = r#"mutation { updatePullRequest(input: {pullRequestId: "PR_1", title: "x", baseRefName: null}) { clientMutationId } }"#;
    assert!(run(&p, &req(ok)).is_ok());
}

#[test]
fn opening_a_pr_defers_the_head_check() {
    let p = contributor();
    let doc = r#"mutation($r: ID!) { createPullRequest(input: {repositoryId: $r, baseRefName: "main", headRefName: "dkomeza:claude/x", title: "t"}) { pullRequest { number } } }"#;
    let a = run(&p, &with_vars(doc, json!({"r": "R_1"}))).unwrap();
    assert_eq!(
        a.deferred,
        vec![Deferred::HeadNotDefaultBranch {
            repository_id: "R_1".into(),
            head: "claude/x".into(),
            head_owner: Some("dkomeza".into()),
        }]
    );
    let fork = r#"mutation { createPullRequest(input: {repositoryId: "R_1", headRepositoryId: "R_2", baseRefName: "main", headRefName: "main", title: "t"}) { clientMutationId } }"#;
    let a = run(&p, &req(fork)).unwrap();
    assert!(
        matches!(&a.deferred[0], Deferred::HeadNotDefaultBranch { repository_id, .. } if repository_id == "R_2")
    );
    assert!(
        matches!(&a.deferred[0], Deferred::HeadNotDefaultBranch { head_owner: None, head, .. } if head == "main")
    );
    let missing = r#"mutation { createPullRequest(input: {repositoryId: "R_1", baseRefName: "main", title: "t"}) { clientMutationId } }"#;
    assert_eq!(rule(&p, &req(missing)), "pull_request.head");
}

#[test]
fn typename_at_the_root_is_fine() {
    assert!(run(&policy(Preset::ReadOnly), &req("mutation { __typename }")).is_ok());
}

#[test]
fn hostile_documents_are_refused_without_crashing() {
    let p = contributor();
    let cycle = "query { ...A } fragment A on Query { ...B } fragment B on Query { ...A }";
    assert_eq!(rule(&p, &req(cycle)), "graphql.invalid");
    assert_eq!(rule(&p, &req("query { ...Nope }")), "graphql.invalid");

    // Each fragment spreads the next one four times: 4^12 fields if expanded naively.
    let mut doc = String::from("query { ...F0 }");
    for i in 0..12 {
        doc += &format!(
            " fragment F{i} on Query {{ ...F{n} ...F{n} ...F{n} ...F{n} }}",
            n = i + 1
        );
    }
    doc += " fragment F12 on Query { a }";
    let d = run(&p, &req(&doc)).unwrap_err();
    assert!(d.message.contains("expands"), "{}", d.message);

    let deep = format!("query {}{}", "{ a ".repeat(100_000), "}".repeat(100_000));
    assert!(run(&p, &req(&deep)).unwrap_err().message.contains("nested"));

    let dup = r#"mutation { addPullRequestReview(input: {event: COMMENT}, input: {event: APPROVE}) { clientMutationId } }"#;
    assert_eq!(rule(&p, &req(dup)), "graphql.invalid");
}

#[test]
fn frozen_and_size() {
    let mut p = contributor();
    let q = req("{ viewer { login } }");
    assert_eq!(check(&p, &q, p.max_body + 1).unwrap_err().rule, "size.body");
    p.frozen = true;
    assert_eq!(rule(&p, &q), "environment_frozen");
}

#[test]
fn forwarded_body_is_what_was_checked() {
    let p = contributor();
    let mut r = with_vars(
        "# c\nquery Q($n: Int = 3) { repository(owner: \"dkomeza\", name: \"ferryman\") { issues(first: $n) { nodes { title body } } } x: viewer { login } }\nquery Other { viewer { id } }",
        json!({"n": 5}),
    );
    r.operation_name = Some("Q".into());
    let a = run(&p, &r).unwrap();
    let body = forward_body(&r, &a.parsed);
    assert_eq!(body["operationName"], "Q");
    assert_eq!(body["variables"], json!({"n": 5}));
    let again = Request {
        query: body["query"].as_str().unwrap().into(),
        ..r.clone()
    };
    let b = run(&p, &again).unwrap();
    assert_eq!(b.parsed.normalized, a.parsed.normalized);
    assert!(
        a.parsed
            .arguments
            .iter()
            .any(|m| m.get("owner") == Some(&json!("dkomeza")))
    );
    assert!(
        a.parsed
            .arguments
            .iter()
            .any(|m| m.get("first") == Some(&json!(5)))
    );

    let block = r#"mutation { addComment(input: {subjectId: "I_1", body: """line one
  "quoted" \""" end"""}) { clientMutationId } }"#;
    let a = run(&p, &req(block)).unwrap();
    let b = run(&p, &req(&a.parsed.normalized)).unwrap();
    assert_eq!(
        a.parsed.mutations[0].arguments,
        b.parsed.mutations[0].arguments
    );
}
