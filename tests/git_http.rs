//! Real `git push` and `git fetch` through Ferryman's agent host, with a fake GitHub
//! (REST API plus smart HTTP backed by a local bare repository).

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Path as UrlPath, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ferryman::{
    config::FileConfig,
    crypto::MasterKey,
    db, environments, identities, keys,
    server::{AppState, app},
};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// decision, rule, repo, pushed_refs
type LogRow = (String, Option<String>, Option<String>, Option<String>);

const PEM: &[u8] = include_bytes!("fixtures/test-app-key.pem");

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[derive(Clone)]
struct Fake {
    repo: PathBuf,
    /// Authorization headers seen on git requests.
    git_auth: Arc<Mutex<Vec<String>>>,
    token_reqs: Arc<Mutex<Vec<Value>>>,
    gzip_seen: Arc<Mutex<Vec<String>>>,
}

async fn info_refs(
    State(f): State<Fake>,
    UrlPath((_o, _r)): UrlPath<(String, String)>,
    Query(q): Query<std::collections::HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    record(&f, &headers);
    let svc = q["service"].clone();
    let refs = Command::new("git")
        .args([&svc["git-".len()..], "--stateless-rpc", "--advertise-refs"])
        .arg(&f.repo)
        .output()
        .unwrap()
        .stdout;
    let mut body = ferryman::git::pktline::encode(format!("# service={svc}\n").as_bytes());
    body.extend_from_slice(ferryman::git::pktline::FLUSH);
    body.extend(refs);
    (
        [(
            header::CONTENT_TYPE,
            format!("application/x-{svc}-advertisement"),
        )],
        body,
    )
        .into_response()
}

async fn rpc(
    State(f): State<Fake>,
    UrlPath((_o, _r, svc)): UrlPath<(String, String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    record(&f, &headers);
    let mut child = tokio::process::Command::new("git")
        .args([&svc["git-".len()..], "--stateless-rpc"])
        .arg(&f.repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let reader = tokio::spawn(async move {
        let mut out = Vec::new();
        stdout.read_to_end(&mut out).await.map(|_| out)
    });
    let gzip = headers.get("content-encoding").is_some_and(|v| v == "gzip");
    if gzip {
        f.gzip_seen.lock().unwrap().push(svc.clone());
    }
    let mut stream = body.into_data_stream();
    let mut raw = Vec::new();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(c) if gzip => raw.extend_from_slice(&c),
            Ok(c) => stdin.write_all(&c).await.unwrap(),
            Err(_) => {
                child.kill().await.unwrap();
                return StatusCode::BAD_REQUEST.into_response();
            }
        }
    }
    if gzip {
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&raw[..]), &mut plain)
            .expect("gzip body");
        stdin.write_all(&plain).await.unwrap();
    }
    drop(stdin);
    let out = reader.await.unwrap().unwrap();
    child.wait().await.unwrap();
    (
        [(header::CONTENT_TYPE, format!("application/x-{svc}-result"))],
        out,
    )
        .into_response()
}

fn record(f: &Fake, headers: &HeaderMap) {
    let auth = headers
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    f.git_auth.lock().unwrap().push(auth);
}

async fn compare(
    State(f): State<Fake>,
    UrlPath((_o, _r, range)): UrlPath<(String, String, String)>,
) -> Response {
    let (base, head) = range.split_once("...").unwrap();
    let st = Command::new("git")
        .current_dir(&f.repo)
        .args(["merge-base", "--is-ancestor", base, head])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    match st.code() {
        Some(0) => Json(json!({"status": "ahead"})).into_response(),
        Some(1) => Json(json!({"status": "diverged"})).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

struct Env {
    _dir: TempDir,
    remote: PathBuf,
    work: PathBuf,
    url: String,
    key: String,
    db: sqlx::SqlitePool,
    env_id: i64,
    fake: Fake,
}

async fn setup() -> Env {
    let dir = TempDir::new().unwrap();
    let remote = dir.path().join("remote.git");
    let work = dir.path().join("work");
    git(
        dir.path(),
        &["init", "-q", "--bare", "-b", "main", "remote.git"],
    );
    git(dir.path(), &["init", "-q", "-b", "main", "work"]);
    git(&work, &["commit", "-q", "--allow-empty", "-m", "c1"]);
    git(
        &work,
        &[
            "push",
            "-q",
            remote.to_str().unwrap(),
            "main",
            "main:claude/a",
        ],
    );

    let fake = Fake {
        repo: remote.clone(),
        git_auth: Arc::default(),
        token_reqs: Arc::default(),
        gzip_seen: Arc::default(),
    };
    let tr = fake.token_reqs.clone();
    let gh = Router::new()
        .route(
            "/app/installations",
            get(|| async {
                Json(json!([{"id": 11, "account": {"login": "dkomeza", "type": "User"}}]))
            }),
        )
        .route(
            "/app/installations/{id}/access_tokens",
            post(move |Json(b): Json<Value>| async move {
                tr.lock().unwrap().push(b);
                Json(json!({"token": "ghs_inst11", "expires_at": "2099-01-01T00:00:00Z"}))
            }),
        )
        .route(
            "/repos/dkomeza/ferryman",
            get(|| async { Json(json!({"default_branch": "main"})) }),
        )
        .route("/repos/{o}/{r}/compare/{range}", get(compare))
        .route("/{o}/{r}/info/refs", get(info_refs))
        .route("/{o}/{r}/{svc}", post(rpc))
        .with_state(fake.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gh_url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, gh).await.unwrap() });

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_host = l.local_addr().unwrap().to_string();
    let cfg = FileConfig {
        agent_host: agent_host.clone(),
        dashboard_host: "ferryman.example.com".into(),
        master_key: Some(MasterKey::generate_base64()),
        github_api_url: gh_url.clone(),
        github_url: gh_url,
        ..Default::default()
    }
    .validate()
    .unwrap();
    let st = AppState::new(Arc::new(cfg), db::connect_memory().await.unwrap());
    let ident = identities::create(
        &st.db,
        &st.cfg.master_key,
        identities::NewIdentity {
            app_id: 1,
            slug: "ferryman-dev",
            name: "dev",
            private_key_pem: PEM,
        },
    )
    .await
    .unwrap();
    let env_id = environments::create(&st.db, "dev").await.unwrap();
    sqlx::query(
        r#"UPDATE environments SET identity_id = ?, preset = 'contributor',
           capabilities = '{"read":true,"push":true}' WHERE id = ?"#,
    )
    .bind(ident)
    .bind(env_id)
    .execute(&st.db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO env_repos (environment_id, pattern) VALUES (?, 'dkomeza/ferryman')")
        .bind(env_id)
        .execute(&st.db)
        .await
        .unwrap();
    let key = keys::create(&st.db, env_id, "", None)
        .await
        .unwrap()
        .plaintext;
    let db = st.db.clone();
    let router = app(st);
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });

    Env {
        _dir: dir,
        remote,
        work,
        url: format!("http://{agent_host}/dkomeza/ferryman.git"),
        key,
        db,
        env_id,
        fake,
    }
}

impl Env {
    async fn git(&self, args: &[&str]) -> (bool, String) {
        let header = format!("http.extraHeader=Authorization: Bearer {}", self.key);
        let (work, url) = (self.work.clone(), self.url.clone());
        let args: Vec<String> = args.iter().map(|a| a.replace("URL", &url)).collect();
        tokio::task::spawn_blocking(move || {
            let out = Command::new("git")
                .current_dir(work)
                .args(["-c", &header, "-c", "push.negotiate=false"])
                .args(&args)
                .output()
                .unwrap();
            (
                out.status.success(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
            )
        })
        .await
        .unwrap()
    }

    fn remote_ref(&self, name: &str) -> Option<String> {
        let out = Command::new("git")
            .current_dir(&self.remote)
            .args(["rev-parse", "-q", "--verify", name])
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap().trim().to_string())
    }

    fn commit(&self, msg: &str) -> String {
        std::fs::write(self.work.join("f.txt"), msg).unwrap();
        git(&self.work, &["add", "f.txt"]);
        git(&self.work, &["commit", "-q", "-m", msg]);
        git(&self.work, &["rev-parse", "HEAD"])
    }
}

#[tokio::test]
async fn push_goes_to_github_as_the_installation() {
    let e = setup().await;
    let c2 = e.commit("c2");
    let (ok, out) = e.git(&["push", "URL", "HEAD:refs/heads/claude/new"]).await;
    assert!(ok, "{out}");
    assert_eq!(e.remote_ref("claude/new").as_deref(), Some(c2.as_str()));

    // Fast-forward of an existing branch with new commits.
    let c3 = e.commit("c3");
    let (ok, out) = e.git(&["push", "URL", "HEAD:refs/heads/claude/a"]).await;
    assert!(ok, "{out}");
    assert_eq!(e.remote_ref("claude/a").as_deref(), Some(c3.as_str()));

    // GitHub only ever saw the installation token, never the agent's key.
    let auth = e.fake.git_auth.lock().unwrap().clone();
    assert!(!auth.is_empty());
    let expected = format!(
        "Basic {}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "x-access-token:ghs_inst11"
        )
    );
    assert!(auth.iter().all(|a| *a == expected), "{auth:?}");
    let req = e.fake.token_reqs.lock().unwrap()[0].clone();
    assert_eq!(req["repositories"], json!(["ferryman"]));
    assert_eq!(req["permissions"]["contents"], "write");
    assert!(req["permissions"].get("workflows").is_none());
}

#[tokio::test]
async fn rules_are_enforced_end_to_end() {
    let e = setup().await;
    let main = e.remote_ref("main");
    e.commit("c2");
    let (ok, out) = e.git(&["push", "URL", "HEAD:main"]).await;
    assert!(!ok);
    assert!(out.contains("git.default_branch"), "{out}");
    assert_eq!(e.remote_ref("main"), main);

    let (ok, out) = e.git(&["push", "URL", "HEAD:refs/heads/claude/a"]).await;
    assert!(ok, "{out}");
    git(&e.work, &["commit", "-q", "--amend", "-m", "rewritten"]);
    let before = e.remote_ref("claude/a");
    let (ok, out) = e
        .git(&["push", "--force", "URL", "HEAD:refs/heads/claude/a"])
        .await;
    assert!(!ok);
    assert!(out.contains("git.force_push"), "{out}");
    assert_eq!(e.remote_ref("claude/a"), before);

    // Both refusals are in the request log as denials, with the rule and pushed refs.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let rows: Vec<LogRow> = sqlx::query_as(
        "SELECT decision, rule, repo, pushed_refs FROM request_log
         WHERE path LIKE '%git-receive-pack' ORDER BY id",
    )
    .fetch_all(&e.db)
    .await
    .unwrap();
    let denied: Vec<_> = rows.iter().filter(|r| r.0 == "deny").collect();
    assert_eq!(denied.len(), 2, "{rows:?}");
    assert_eq!(denied[0].1.as_deref(), Some("git.default_branch"));
    assert_eq!(denied[0].2.as_deref(), Some("dkomeza/ferryman"));
    assert_eq!(denied[0].3.as_deref(), Some(r#"["refs/heads/main"]"#));
    assert_eq!(denied[1].1.as_deref(), Some("git.force_push"));
}

#[tokio::test]
async fn capability_and_repo_scope_are_reported_by_git() {
    let e = setup().await;
    sqlx::query(r#"UPDATE environments SET capabilities = '{"read":true}' WHERE id = ?"#)
        .bind(e.env_id)
        .execute(&e.db)
        .await
        .unwrap();
    let (ok, out) = e.git(&["push", "URL", "HEAD:refs/heads/claude/x"]).await;
    assert!(!ok);
    assert!(out.contains("Ferryman [capability.push]"), "{out}");

    // Reads still work with `read`.
    let (ok, out) = e.git(&["fetch", "URL", "main"]).await;
    assert!(ok, "{out}");

    let other = e.url.replace("ferryman", "other");
    let (ok, out) = e.git(&["fetch", &other, "main"]).await;
    assert!(!ok);
    assert!(out.contains("Ferryman [repo.not_allowed]"), "{out}");
}

#[tokio::test]
async fn workflow_edits_widen_the_token_only_when_allowed() {
    let e = setup().await;
    sqlx::query(
        r#"UPDATE environments SET git_rules = '{"branches":["claude/*"],"workflows":true}' WHERE id = ?"#,
    )
    .bind(e.env_id)
    .execute(&e.db)
    .await
    .unwrap();
    e.commit("c2");
    let (ok, out) = e.git(&["push", "URL", "HEAD:refs/heads/claude/wf"]).await;
    assert!(ok, "{out}");
    let req = e.fake.token_reqs.lock().unwrap()[0].clone();
    assert_eq!(req["permissions"]["workflows"], "write");
}

#[tokio::test]
async fn missing_key_gets_401() {
    let e = setup().await;
    let (ok, out) = tokio::task::spawn_blocking({
        let (work, url) = (e.work.clone(), e.url.clone());
        move || {
            let out = Command::new("git")
                .current_dir(work)
                .env("GIT_TERMINAL_PROMPT", "0")
                .args(["push", &url, "HEAD:refs/heads/claude/x"])
                .output()
                .unwrap();
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).to_string(),
            )
        }
    })
    .await
    .unwrap();
    assert!(!ok);
    // The 401 makes git ask for credentials, which it can't here.
    assert!(out.contains("could not read Username"), "{out}");
}

#[tokio::test]
async fn gzipped_fetch_requests_keep_their_encoding() {
    let e = setup().await;
    // Enough distinct wants that git gzips the upload-pack request (over 1 KiB).
    let remote = e.remote.to_str().unwrap().to_string();
    for i in 0..60 {
        git(
            &e.work,
            &["commit", "-q", "--allow-empty", "-m", &format!("b{i}")],
        );
        git(
            &e.work,
            &["push", "-q", &remote, &format!("HEAD:refs/heads/b{i}")],
        );
    }
    git(&e.work, &["reset", "-q", "--hard", "main@{1}"]);
    git(&e.work, &["reflog", "expire", "--expire=now", "--all"]);
    git(&e.work, &["gc", "-q", "--prune=now"]);
    let (ok, out) = e
        .git(&["fetch", "URL", "+refs/heads/*:refs/remotes/o/*"])
        .await;
    assert!(ok, "{out}");
    assert!(
        e.fake
            .gzip_seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "git-upload-pack"),
        "git did not gzip the request; the test needs more refs"
    );
}
