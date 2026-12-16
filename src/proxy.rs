//! Forwarding a request to GitHub with an installation token (DESIGN.md §6 REST steps 4–5).
//!
//! The policy decision happens before this; this module only rebuilds the request with a
//! safe header set, swaps credentials, and streams the response back with GitHub URLs
//! rewritten to the gateway so pagination keeps going through Ferryman.

use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::error::Deny;

/// Request headers passed to GitHub. Everything else (cookies, the agent's own
/// `Authorization`, proxy headers, hop-by-hop headers) is dropped.
const PASS_REQUEST: &[&str] = &[
    "accept",
    "accept-encoding",
    "content-type",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "x-github-api-version",
];

/// Response headers never passed back.
const DROP_RESPONSE: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "set-cookie",
    "content-length", // recomputed by hyper for the streamed body
];

/// Response headers that may contain upstream URLs.
const REWRITE_RESPONSE: &[&str] = &["link", "location"];

pub struct Upstream<'a> {
    pub http: &'a reqwest::Client,
    /// e.g. `https://api.github.com` (no trailing slash).
    pub api_base: &'a str,
    /// Public prefix the agent used, e.g. `https://gh.example.com/api/v3`.
    pub gateway_base: &'a str,
}

/// Read a request body, refusing more than `max` bytes.
pub async fn read_body(body: Body, max: usize, environment: &str) -> Result<Bytes, Deny> {
    axum::body::to_bytes(body, max).await.map_err(|_| {
        Deny::new(
            "limits.max_body",
            format!("request body is larger than this environment's limit of {max} bytes"),
        )
        .status(StatusCode::PAYLOAD_TOO_LARGE)
        .env(environment)
    })
}

/// Forward `method path?query` to GitHub as the installation behind `token`.
/// `path` is the part after `/api/v3` and starts with `/`.
pub async fn forward(
    up: &Upstream<'_>,
    method: Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: Bytes,
    token: &str,
) -> Response {
    let url = format!("{}{}", up.api_base, path_and_query);
    let mut req = up.http.request(method, url).bearer_auth(token);
    for name in PASS_REQUEST {
        for v in headers.get_all(*name) {
            req = req.header(*name, v);
        }
    }
    if !body.is_empty() {
        req = req.body(body);
    }
    let res = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "upstream request failed");
            return Deny::new("upstream.unreachable", "could not reach GitHub")
                .status(StatusCode::BAD_GATEWAY)
                .into_response();
        }
    };

    let mut out = Response::builder().status(res.status().as_u16());
    for (name, value) in res.headers() {
        let lname = name.as_str();
        if DROP_RESPONSE.contains(&lname) {
            continue;
        }
        let value = if REWRITE_RESPONSE.contains(&lname) {
            match rewrite_urls(value, up.api_base, up.gateway_base) {
                Some(v) => v,
                None => continue,
            }
        } else {
            value.clone()
        };
        if let Ok(n) = HeaderName::from_bytes(name.as_ref()) {
            out = out.header(n, value);
        }
    }
    out.header(header::VIA, "1.1 ferryman")
        .body(Body::from_stream(res.bytes_stream()))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

/// Replace every occurrence of the upstream base with the gateway base.
fn rewrite_urls(v: &HeaderValue, from: &str, to: &str) -> Option<HeaderValue> {
    let s = v.to_str().ok()?;
    HeaderValue::from_str(&s.replace(from, to)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_pagination_links() {
        let v = HeaderValue::from_static(
            r#"<https://api.github.com/repositories/1/issues?page=2>; rel="next", <https://api.github.com/repositories/1/issues?page=5>; rel="last""#,
        );
        let out = rewrite_urls(
            &v,
            "https://api.github.com",
            "https://gh.example.com/api/v3",
        )
        .unwrap();
        assert_eq!(
            out.to_str().unwrap(),
            r#"<https://gh.example.com/api/v3/repositories/1/issues?page=2>; rel="next", <https://gh.example.com/api/v3/repositories/1/issues?page=5>; rel="last""#
        );
    }
}
