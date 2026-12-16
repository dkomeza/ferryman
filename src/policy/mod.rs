//! The access rules engine (DESIGN.md §5, §6). Pure: no I/O, no GitHub calls.
//!
//! This first part holds the capabilities and the REST endpoint table
//! ([`endpoints::classify`]); the per-environment policy and the decision function build
//! on it.

pub mod endpoints;
pub mod glob;

use serde::{Deserialize, Serialize};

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
