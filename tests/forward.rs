//! The forwarding layer against a fake GitHub that echoes what it received.

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::Request,
    http::{HeaderMap, Method, StatusCode},
    response::IntoResponse,
};
use ferryman::{
    github::http_client,
    proxy::{Upstream, forward, read_body},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};

async fn echo(req: Request) -> axum::response::Response {
    let (parts, body) = req.into_parts();
    if parts.uri.path() == "/repos/old/name/issues" {
        let host = parts.headers["host"].to_str().unwrap();
        return (
            StatusCode::MOVED_PERMANENTLY,
            [("location", format!("http://{host}/repositories/1/issues"))],
        )
            .into_response();
    }
    let headers: serde_json::Map<String, Value> = parts
        .headers
        .iter()
        .map(|(k, v)| (k.to_string(), json!(v.to_str().unwrap())))
        .collect();
    let body = body.collect().await.unwrap().to_bytes();
    // Absolute URLs use the upstream's own base, like api.github.com does.
    let base = format!("http://{}", parts.headers["host"].to_str().unwrap());
    (
        StatusCode::CREATED,
        [
            (
                "link",
                format!("<{base}/repos/o/r/issues?page=2>; rel=\"next\""),
            ),
            ("location", format!("{base}/repos/o/r/issues/7")),
            ("set-cookie", "tracking=1".to_string()),
            ("x-ratelimit-remaining", "4999".to_string()),
        ],
        Json(json!({
            "method": parts.method.as_str(),
            "uri": parts.uri.to_string(),
            "headers": headers,
            "body": String::from_utf8_lossy(&body),
        })),
    )
        .into_response()
}

async fn upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, Router::new().fallback(echo))
            .await
            .unwrap()
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn swaps_credentials_filters_headers_and_rewrites_links() {
    let base = upstream().await;
    let http = http_client();
    let up = Upstream {
        http: &http,
        api_base: &base,
        gateway_base: "https://gh.example.com/api/v3",
    };
    let mut h = HeaderMap::new();
    h.insert("authorization", "Bearer fm_agentkey".parse().unwrap());
    h.insert("cookie", "session=abc".parse().unwrap());
    h.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
    h.insert("accept", "application/vnd.github+json".parse().unwrap());
    h.insert("x-github-api-version", "2022-11-28".parse().unwrap());
    h.insert("content-type", "application/json".parse().unwrap());

    let res = forward(
        &up,
        Method::POST,
        "/repos/o/r/issues?x=1",
        &h,
        Bytes::from_static(br#"{"title":"t"}"#),
        "ghs_secret",
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    assert!(res.headers().get("set-cookie").is_none());
    assert_eq!(res.headers()["x-ratelimit-remaining"], "4999");
    assert_eq!(res.headers()["via"], "1.1 ferryman");

    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["method"], "POST");
    assert_eq!(body["uri"], "/repos/o/r/issues?x=1");
    assert_eq!(body["body"], r#"{"title":"t"}"#);
    let sent = &body["headers"];
    assert_eq!(sent["authorization"], "Bearer ghs_secret");
    assert_eq!(sent["accept"], "application/vnd.github+json");
    assert_eq!(sent["x-github-api-version"], "2022-11-28");
    assert!(sent.get("cookie").is_none());
    assert!(sent.get("x-forwarded-for").is_none());
    assert!(!sent.to_string().contains("fm_agentkey"));
}

#[tokio::test]
async fn link_and_location_point_back_at_the_gateway() {
    let base = upstream().await;
    let http = http_client();
    let up = Upstream {
        http: &http,
        api_base: &base,
        gateway_base: "https://gh.example.com/api/v3",
    };
    let res = forward(&up, Method::GET, "/x", &HeaderMap::new(), Bytes::new(), "t").await;
    assert_eq!(
        res.headers()["link"],
        "<https://gh.example.com/api/v3/repos/o/r/issues?page=2>; rel=\"next\""
    );
    assert_eq!(
        res.headers()["location"],
        "https://gh.example.com/api/v3/repos/o/r/issues/7"
    );
}

#[tokio::test]
async fn oversized_bodies_are_refused() {
    let big = Body::from(vec![b'x'; 2048]);
    let deny = read_body(big, 1024, "bldc-dev").await.unwrap_err();
    assert_eq!(deny.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(deny.body()["ferryman"]["rule"], "size.body");
    assert_eq!(
        read_body(Body::from("ok"), 1024, "e").await.unwrap(),
        Bytes::from("ok")
    );
}

#[tokio::test]
async fn unreachable_upstream_is_a_502() {
    let http = http_client();
    let up = Upstream {
        http: &http,
        api_base: "http://127.0.0.1:1",
        gateway_base: "https://gh.example.com/api/v3",
    };
    let res = forward(&up, Method::GET, "/x", &HeaderMap::new(), Bytes::new(), "t").await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn redirects_are_returned_not_followed() {
    let base = upstream().await;
    let http = http_client();
    let up = Upstream {
        http: &http,
        api_base: &base,
        gateway_base: "https://gh.example.com/api/v3",
    };
    let res = forward(
        &up,
        Method::POST,
        "/repos/old/name/issues",
        &HeaderMap::new(),
        Bytes::from_static(b"{}"),
        "t",
    )
    .await;
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        res.headers()["location"],
        "https://gh.example.com/api/v3/repositories/1/issues"
    );
}
