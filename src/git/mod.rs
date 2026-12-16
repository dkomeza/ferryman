//! Git smart-HTTP push side (DESIGN.md §5 "Git push rules", §6 "Git").
//!
//! - [`pktline`]: pkt-line framing.
//! - [`commands`]: the ref-update commands at the start of a `git-receive-pack` request.
//! - [`rules`]: per-environment push rules.
//! - [`report`]: the git-protocol rejection `git push` prints.

pub mod commands;
pub mod pktline;
pub mod report;
pub mod rules;
