//! GraphQL support (DESIGN.md §6 GraphQL).

pub mod document;

pub use document::{OpKind, Parsed, Request, RootField};
