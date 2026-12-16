//! The embedded dashboard is served on the dashboard host only, with SPA fallback.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
    response::Response,
};
use ferryman::{
    config::FileConfig,
    crypto::MasterKey,
    db,
    server::{AppState, app},
};
use http_body_util::BodyExt;
use tower::ServiceExt;

const DASH: &str = "ferryman.example.com";

async fn setup() -> axum::Router {
    let cfg = FileConfig {
        agent_host: "gh.example.com".into(),
        dashboard_host: DASH.into(),
        master_key: Some(MasterKey::generate_base64()),
        ..Default::default()
    }
    .validate()
    .unwrap();
    app(AppState {
        cfg: Arc::new(cfg),
        db: db::connect_memory().await.unwrap(),
    })
}

async fn get(app: &axum::Router, host: &str, path: &str, etag: Option<&str>) -> Response {
    let mut b = Request::get(path).header("host", host);
    if let Some(t) = etag {
        b = b.header(header::IF_NONE_MATCH, t);
    }
    app.clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn text(res: Response) -> String {
    String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

#[tokio::test]
async fn index_is_served_with_security_headers() {
    let app = setup().await;
    let res = get(&app, DASH, "/", None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers();
    assert!(
        h[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["content-security-policy"], "frame-ancestors 'none'");
    assert_eq!(h[header::CACHE_CONTROL], "no-cache");
    assert!(text(res).await.to_lowercase().contains("<!doctype html>"));
}

#[tokio::test]
async fn client_routes_fall_back_to_index() {
    let app = setup().await;
    let index = text(get(&app, DASH, "/", None).await).await;
    for path in ["/environments", "/environments/bldc-dev/keys"] {
        let res = get(&app, DASH, path, None).await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        assert_eq!(text(res).await, index, "{path}");
    }
}

#[tokio::test]
async fn missing_files_and_api_paths_are_404() {
    let app = setup().await;
    for path in ["/_app/immutable/nope.js", "/missing.png"] {
        assert_eq!(
            get(&app, DASH, path, None).await.status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let res = get(&app, DASH, "/ui-api/nope", None).await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(
        res.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .contains("json")
    );
}

#[tokio::test]
async fn etag_revalidation() {
    let app = setup().await;
    let res = get(&app, DASH, "/", None).await;
    let etag = res.headers()[header::ETAG].to_str().unwrap().to_string();
    let res = get(&app, DASH, "/", Some(&etag)).await;
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn agent_host_does_not_serve_the_dashboard() {
    let app = setup().await;
    let res = get(&app, "gh.example.com", "/", None).await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}
