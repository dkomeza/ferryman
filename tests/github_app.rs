//! Token minting and installation routing against a fake GitHub.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::HeaderMap,
    routing::{get, post},
};
use ferryman::{
    crypto::MasterKey,
    db,
    github::{self, TokenRequest},
    identities::{self, NewIdentity},
    tokens::TokenBroker,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};

const PEM: &[u8] = include_bytes!("fixtures/test-app-key.pem");
const PUB: &[u8] = include_bytes!("fixtures/test-app-key.pub.pem");

#[derive(Default, Clone)]
struct Fake {
    token_requests: Arc<Mutex<Vec<(i64, Value)>>>,
    installation_calls: Arc<Mutex<usize>>,
}

fn check_jwt(h: &HeaderMap) {
    let auth = h["authorization"].to_str().unwrap();
    let jwt = auth.strip_prefix("Bearer ").expect("bearer JWT");
    let mut v = Validation::new(Algorithm::RS256);
    v.required_spec_claims = ["exp", "iat", "iss"].map(String::from).into();
    let data = jsonwebtoken::decode::<Value>(jwt, &DecodingKey::from_rsa_pem(PUB).unwrap(), &v)
        .expect("valid RS256 JWT");
    assert_eq!(data.claims["iss"], "4242");
    let span = data.claims["exp"].as_i64().unwrap() - data.claims["iat"].as_i64().unwrap();
    assert!(span <= 600, "GitHub rejects JWTs over 10 minutes");
}

async fn fake_github() -> (String, Fake) {
    let fake = Fake::default();
    let app = Router::new()
        .route(
            "/app/installations",
            get(|State(f): State<Fake>, h: HeaderMap| async move {
                check_jwt(&h);
                *f.installation_calls.lock().unwrap() += 1;
                Json(json!([
                    {"id": 1, "account": {"login": "dkomeza", "type": "User"}, "repository_selection": "selected"},
                    {"id": 2, "account": {"login": "CycleIQ", "type": "Organization"}, "repository_selection": "all"},
                    {"id": 3, "account": {"login": "gone", "type": "User"}, "suspended_at": "2026-01-01T00:00:00Z"},
                ]))
            }),
        )
        .route(
            "/app/installations/{id}/access_tokens",
            post(
                |State(f): State<Fake>, Path(id): Path<i64>, h: HeaderMap, Json(body): Json<Value>| async move {
                    check_jwt(&h);
                    let n = {
                        let mut r = f.token_requests.lock().unwrap();
                        r.push((id, body));
                        r.len()
                    };
                    Json(json!({"token": format!("ghs_{id}_{n}"), "expires_at": "2099-01-01T00:00:00Z"}))
                },
            ),
        )
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), fake)
}

async fn broker() -> (TokenBroker, i64, Fake) {
    let (url, fake) = fake_github().await;
    let pool = db::connect_memory().await.unwrap();
    let mk = MasterKey::from_base64(&MasterKey::generate_base64()).unwrap();
    let id = identities::create(
        &pool,
        &mk,
        NewIdentity {
            app_id: 4242,
            slug: "ferryman-dev",
            name: "Ferryman dev",
            private_key_pem: PEM,
        },
    )
    .await
    .unwrap();
    (
        TokenBroker::new(pool, mk, github::http_client(), &url),
        id,
        fake,
    )
}

#[tokio::test]
async fn routes_owners_to_installations() {
    let (b, id, fake) = broker().await;
    assert_eq!(b.installation_for(id, "DKOMEZA").await.unwrap(), Some(1));
    assert_eq!(b.installation_for(id, "cycleiq").await.unwrap(), Some(2));
    assert_eq!(
        b.installation_for(id, "gone").await.unwrap(),
        None,
        "suspended"
    );
    // Misses within a minute of a sync don't hit GitHub again.
    assert_eq!(b.installation_for(id, "nobody").await.unwrap(), None);
    assert_eq!(*fake.installation_calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn mints_narrowed_tokens_and_caches_them() {
    let (b, id, fake) = broker().await;
    let req = TokenRequest {
        repositories: Some(vec!["ferryman".into()]),
        permissions: [("contents".to_string(), "write".to_string())].into(),
    };
    let t1 = b.token(7, id, 1, &req).await.unwrap();
    let t2 = b.token(7, id, 1, &req).await.unwrap();
    assert_eq!(t1, t2, "cached");
    assert_eq!(
        fake.token_requests.lock().unwrap()[0],
        (
            1,
            json!({"repositories": ["ferryman"], "permissions": {"contents": "write"}})
        )
    );

    // Another environment, or a different scope, gets its own token.
    assert_ne!(b.token(8, id, 1, &req).await.unwrap(), t1);
    let wider = TokenRequest {
        repositories: None,
        ..req.clone()
    };
    assert_ne!(b.token(7, id, 1, &wider).await.unwrap(), t1);
    assert_eq!(
        fake.token_requests.lock().unwrap()[2].1,
        json!({"permissions": {"contents": "write"}})
    );

    b.invalidate_environment(7);
    assert_ne!(b.token(7, id, 1, &req).await.unwrap(), t1);
    assert_eq!(fake.token_requests.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn concurrent_misses_share_one_sync() {
    let (b, id, fake) = broker().await;
    let b = Arc::new(b);
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let b = b.clone();
            tokio::spawn(async move { b.installation_for(id, "nobody").await.unwrap() })
        })
        .collect();
    for t in tasks {
        assert_eq!(t.await.unwrap(), None);
    }
    assert_eq!(*fake.installation_calls.lock().unwrap(), 1);
}
