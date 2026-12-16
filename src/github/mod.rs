//! Talking to GitHub as a GitHub App (DESIGN.md §4 "Ferryman → GitHub").

pub mod app;

pub use app::{AppClient, Installation, InstallationToken, TokenRequest};

pub const DEFAULT_API_URL: &str = "https://api.github.com";

/// Shared HTTP client for upstream calls.
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(concat!("ferryman/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("static client config")
}
