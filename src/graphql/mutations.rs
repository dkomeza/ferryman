//! The GraphQL mutation table (DESIGN.md §5, §6 GraphQL step 2): mutation name → what it is.
//!
//! Mutations not listed here are denied (an extra allow rule can open one). The REST
//! endpoint table and this one map onto the same capabilities.

use crate::policy::{
    Capability::{self, *},
    endpoints::{Class, Never},
};

/// Checks on a mutation's arguments that its name alone can't decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgRule {
    None,
    /// `createPullRequest`: the head branch must not be the default branch.
    PrCreate,
    /// `updatePullRequest`: changing `baseRefName` is denied.
    PrUpdate,
    /// Review submission: `event: APPROVE` needs the `approve` capability.
    ReviewEvent,
}

const MERGE: Class = never("never.merge", "merging is never allowed");
const CONTENTS: Class = never(
    "never.contents",
    "code changes go through git push, not the API",
);
const SETTINGS: Class = never(
    "never.settings",
    "repository and organization settings can't be changed through Ferryman",
);
const REPO: Class = never(
    "never.repo",
    "creating, deleting or transferring repositories is never allowed",
);
const ACCESS: Class = never(
    "never.access",
    "collaborators, teams and deploy keys can't be changed through Ferryman",
);

const fn never(rule: &'static str, message: &'static str) -> Class {
    Class::Never(Never { rule, message })
}

const fn cap(c: Capability) -> Class {
    Class::Cap(c)
}

use ArgRule as A;

const TABLE: &[(&str, Class, ArgRule)] = &[
    // Never allowed.
    ("mergePullRequest", MERGE, A::None),
    ("enablePullRequestAutoMerge", MERGE, A::None),
    ("disablePullRequestAutoMerge", MERGE, A::None),
    ("enqueuePullRequest", MERGE, A::None),
    ("dequeuePullRequest", MERGE, A::None),
    ("mergeBranch", MERGE, A::None),
    ("updatePullRequestBranch", CONTENTS, A::None),
    ("createCommitOnBranch", CONTENTS, A::None),
    ("createRef", CONTENTS, A::None),
    ("updateRef", CONTENTS, A::None),
    ("updateRefs", CONTENTS, A::None),
    ("deleteRef", CONTENTS, A::None),
    ("revertPullRequest", CONTENTS, A::None),
    ("updateRepository", SETTINGS, A::None),
    ("createBranchProtectionRule", SETTINGS, A::None),
    ("updateBranchProtectionRule", SETTINGS, A::None),
    ("deleteBranchProtectionRule", SETTINGS, A::None),
    ("createRepositoryRuleset", SETTINGS, A::None),
    ("updateRepositoryRuleset", SETTINGS, A::None),
    ("deleteRepositoryRuleset", SETTINGS, A::None),
    ("archiveRepository", SETTINGS, A::None),
    ("unarchiveRepository", SETTINGS, A::None),
    ("createRepository", REPO, A::None),
    ("cloneTemplateRepository", REPO, A::None),
    ("importProject", REPO, A::None),
    ("updateTeamsRepository", ACCESS, A::None),
    ("addEnterpriseOrganizationMember", ACCESS, A::None),
    (
        "createDeployment",
        never(
            "never.actions",
            "Actions and deployments can't be changed through Ferryman",
        ),
        A::None,
    ),
    // Comments and reactions.
    ("addComment", cap(Comments), A::None),
    ("updateIssueComment", cap(Comments), A::None),
    ("deleteIssueComment", cap(Comments), A::None),
    ("addReaction", cap(Comments), A::None),
    ("removeReaction", cap(Comments), A::None),
    ("addPullRequestReviewThreadReply", cap(Comments), A::None),
    ("resolveReviewThread", cap(Comments), A::None),
    ("unresolveReviewThread", cap(Comments), A::None),
    // Issues.
    ("createIssue", cap(Issues), A::None),
    ("updateIssue", cap(Issues), A::None),
    ("closeIssue", cap(Issues), A::None),
    ("reopenIssue", cap(Issues), A::None),
    ("addLabelsToLabelable", cap(Issues), A::None),
    ("removeLabelsFromLabelable", cap(Issues), A::None),
    ("clearLabelsFromLabelable", cap(Issues), A::None),
    ("addAssigneesToAssignable", cap(Issues), A::None),
    ("removeAssigneesFromAssignable", cap(Issues), A::None),
    ("replaceActorsForAssignable", cap(Issues), A::None),
    ("addSubIssue", cap(Issues), A::None),
    ("removeSubIssue", cap(Issues), A::None),
    ("reprioritizeSubIssue", cap(Issues), A::None),
    ("addBlockedBy", cap(Issues), A::None),
    ("removeBlockedBy", cap(Issues), A::None),
    ("lockLockable", cap(Issues), A::None),
    ("unlockLockable", cap(Issues), A::None),
    // Pull requests.
    ("createPullRequest", cap(PullRequests), A::PrCreate),
    ("updatePullRequest", cap(PullRequests), A::PrUpdate),
    ("closePullRequest", cap(PullRequests), A::None),
    ("reopenPullRequest", cap(PullRequests), A::None),
    ("markPullRequestReadyForReview", cap(PullRequests), A::None),
    ("convertPullRequestToDraft", cap(PullRequests), A::None),
    ("requestReviews", cap(PullRequests), A::None),
    ("requestReviewsByLogin", cap(PullRequests), A::None),
    // Reviews. An APPROVE event moves these to `approve`.
    ("addPullRequestReview", cap(Reviews), A::ReviewEvent),
    ("submitPullRequestReview", cap(Reviews), A::ReviewEvent),
    ("updatePullRequestReview", cap(Reviews), A::None),
    ("deletePullRequestReview", cap(Reviews), A::None),
    ("addPullRequestReviewComment", cap(Reviews), A::None),
    ("addPullRequestReviewThread", cap(Reviews), A::None),
    ("updatePullRequestReviewComment", cap(Reviews), A::None),
    ("deletePullRequestReviewComment", cap(Reviews), A::None),
];

/// Look a mutation up by its schema name (case-sensitive, as GraphQL is).
pub fn classify(name: &str) -> Option<(Class, ArgRule)> {
    TABLE
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|&(_, c, a)| (c, a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique() {
        let mut names: Vec<_> = TABLE.iter().map(|e| e.0).collect();
        names.sort();
        let n = names.len();
        names.dedup();
        assert_eq!(n, names.len());
    }

    #[test]
    fn merge_family_is_never() {
        for m in [
            "mergePullRequest",
            "enablePullRequestAutoMerge",
            "enqueuePullRequest",
        ] {
            assert!(matches!(classify(m), Some((Class::Never(n), _)) if n.rule == "never.merge"));
        }
        assert_eq!(classify("MergePullRequest"), None);
    }
}
