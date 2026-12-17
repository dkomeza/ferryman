//! Ferryman: a GitHub & git gateway that lets AI agents act as a GitHub App bot.
//! See DESIGN.md for the full design.

pub mod audit;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod dashboard;
pub mod db;
pub mod environments;
pub mod error;
pub mod git;
pub mod github;
pub mod graphql;
pub mod identities;
pub mod keys;
pub mod manifest;
pub mod net;
pub mod policy;
pub mod policy_edit;
pub mod proxy;
pub mod ratelimit;
pub mod rest;
pub mod server;
pub mod tokens;
pub mod ui_api;
pub mod ui_identities;
pub mod ui_log;
pub mod ui_stats;
