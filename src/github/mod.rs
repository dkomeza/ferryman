//! Talking to GitHub as a GitHub App (DESIGN.md §4 "Ferryman → GitHub").

pub mod app;

pub use app::{AppClient, Installation, InstallationToken, TokenRequest};

pub const DEFAULT_API_URL: &str = "https://api.github.com";
pub const DEFAULT_GIT_URL: &str = "https://github.com";

/// Shared HTTP client for upstream calls. Redirects are never followed: the proxy hands
/// them back to the agent (with `Location` rewritten), because following a 301/302 would
/// turn a POST into a GET and silently drop the write.
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("ferryman/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("static client config")
}
