//! Git smart-HTTP push side (DESIGN.md §5 "Git push rules", §6 "Git").
//!
//! - [`http`]: the smart-HTTP endpoints on the agent host, forwarding to GitHub.
//! - [`pack`]: streaming packfile reader that records commit parents.
//! - [`pktline`]: pkt-line framing.
//! - [`commands`]: the ref-update commands at the start of a `git-receive-pack` request.
//! - [`rules`]: per-environment push rules.
//! - [`push`]: the `git-receive-pack` pipeline: rules, streaming, fast-forward proof.
//! - [`report`]: the git-protocol rejection `git push` prints.

pub mod commands;
pub mod http;
pub mod pack;
pub mod pktline;
pub mod push;
pub mod report;
pub mod rules;
