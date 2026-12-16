//! Drives a real `git push` through the receive-pack pipeline, with a local bare
//! repository standing in for GitHub (`git receive-pack --stateless-rpc`).

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
};

use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ferryman::git::{
    commands::{Commands, Oid},
    pack::{HashKind, PackCommits},
    pktline,
    push::{self, NoScan, Push, Upstream},
    rules::GitRules,
};
use futures_util::StreamExt;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

/// A bare repo behind `git receive-pack`, like GitHub.
struct LocalUpstream {
    repo: PathBuf,
}

impl Upstream for LocalUpstream {
    async fn default_branch(&self) -> anyhow::Result<String> {
        Ok("main".into())
    }

    async fn descends_from(&self, base: &Oid, head: &Oid) -> anyhow::Result<bool> {
        // GitHub's compare call takes a while; give receive-pack time to act on
        // anything it was sent too early.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let st = Command::new("git")
            .current_dir(&self.repo)
            .args(["merge-base", "--is-ancestor", base.as_str(), head.as_str()])
            .stderr(Stdio::null())
            .status()?;
        Ok(st.success())
    }

    async fn receive_pack(&self, body: Body) -> anyhow::Result<Response> {
        let mut child = tokio::process::Command::new("git")
            .args(["receive-pack", "--stateless-rpc"])
            .arg(&self.repo)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            stdout.read_to_end(&mut out).await.map(|_| out)
        });
        let mut stream = body.into_data_stream();
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(c) => stdin.write_all(&c).await?,
                Err(e) => {
                    // Aborted: kill git before it sees EOF, like a dropped HTTP request.
                    child.kill().await?;
                    anyhow::bail!("aborted: {e}");
                }
            }
        }
        drop(stdin);
        let out = reader.await??;
        child.wait().await?;
        Ok((
            [(
                header::CONTENT_TYPE,
                "application/x-git-receive-pack-result",
            )],
            out,
        )
            .into_response())
    }
}

#[derive(Clone)]
struct St {
    up: Arc<LocalUpstream>,
    scan: bool,
    max_push: u64,
}

async fn advertise(State(st): State<St>) -> Response {
    let refs = Command::new("git")
        .args(["receive-pack", "--stateless-rpc", "--advertise-refs"])
        .arg(&st.up.repo)
        .output()
        .unwrap()
        .stdout;
    let mut body = pktline::encode(b"# service=git-receive-pack\n");
    body.extend_from_slice(pktline::FLUSH);
    body.extend(refs);
    (
        [(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-advertisement",
        )],
        body,
    )
        .into_response()
}

async fn receive(State(st): State<St>, headers: HeaderMap, body: Body) -> Response {
    let rules = GitRules::default();
    let p = Push {
        rules: &rules,
        max_push: st.max_push,
    };
    if st.scan {
        push::receive_pack(
            p,
            st.up.clone(),
            |c: &Commands| PackCommits::new(HashKind::of(c)),
            &headers,
            body,
        )
        .await
    } else {
        push::receive_pack(p, st.up.clone(), |_| NoScan, &headers, body).await
    }
}

struct Env {
    _dir: TempDir,
    remote: PathBuf,
    work: PathBuf,
    url: String,
}

impl Env {
    async fn new(scan: bool, max_push: u64) -> Self {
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

        let st = St {
            up: Arc::new(LocalUpstream {
                repo: remote.clone(),
            }),
            scan,
            max_push,
        };
        let app = Router::new()
            .route("/r.git/info/refs", get(advertise))
            .route("/r.git/git-receive-pack", post(receive))
            .with_state(st);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/r.git", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        Self {
            _dir: dir,
            remote,
            work,
            url,
        }
    }

    /// Runs `git push` through Ferryman; returns success and stderr.
    async fn push(&self, refspecs: &[&str]) -> (bool, String) {
        let (work, url) = (self.work.clone(), self.url.clone());
        let refspecs: Vec<String> = refspecs.iter().map(|s| s.to_string()).collect();
        tokio::task::spawn_blocking(move || {
            let out = Command::new("git")
                .current_dir(work)
                .args(["-c", "push.negotiate=false", "push", "--porcelain", &url])
                .args(refspecs)
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            (out.status.success(), text)
        })
        .await
        .unwrap()
    }

    fn remote_ref(&self, name: &str) -> String {
        git(&self.remote, &["rev-parse", "--verify", "-q", name])
    }

    fn commit(&self, msg: &str) -> String {
        std::fs::write(self.work.join("f.txt"), msg.repeat(100)).unwrap();
        git(&self.work, &["add", "f.txt"]);
        git(&self.work, &["commit", "-q", "-m", msg]);
        git(&self.work, &["rev-parse", "HEAD"])
    }
}

#[tokio::test]
async fn creates_allowed_branch() {
    let env = Env::new(false, 1 << 20).await;
    let c2 = env.commit("c2");
    let (ok, out) = env.push(&["HEAD:refs/heads/claude/new"]).await;
    assert!(ok, "{out}");
    assert_eq!(env.remote_ref("claude/new"), c2);
}

#[tokio::test]
async fn default_branch_is_refused_and_untouched() {
    let env = Env::new(false, 1 << 20).await;
    let before = env.remote_ref("main");
    env.commit("c2");
    let (ok, out) = env
        .push(&["HEAD:main", "HEAD:refs/heads/claude/other"])
        .await;
    assert!(!ok);
    assert!(out.contains("rule git.default_branch"), "{out}");
    assert!(
        out.contains("push refused because refs/heads/main was denied"),
        "{out}"
    );
    assert_eq!(env.remote_ref("main"), before);
    assert!(
        Command::new("git")
            .current_dir(&env.remote)
            .args(["rev-parse", "-q", "--verify", "claude/other"])
            .output()
            .unwrap()
            .stdout
            .is_empty()
    );
}

#[tokio::test]
async fn fast_forward_onto_existing_commit_is_allowed() {
    let env = Env::new(false, 1 << 20).await;
    let c2 = env.commit("c2");
    assert!(env.push(&["HEAD:refs/heads/claude/b"]).await.0);
    // c2 is on the remote now; moving claude/a from c1 to c2 is a fast-forward.
    let (ok, out) = env.push(&["HEAD:refs/heads/claude/a"]).await;
    assert!(ok, "{out}");
    assert_eq!(env.remote_ref("claude/a"), c2);
}

#[tokio::test]
async fn force_push_is_refused_and_untouched() {
    let env = Env::new(false, 1 << 20).await;
    let c1 = env.remote_ref("main");
    let c2 = env.commit("c2");
    assert!(env.push(&["HEAD:refs/heads/claude/b"]).await.0);

    // Back to an older, existing commit.
    let (ok, out) = env.push(&[&format!("+{c1}:refs/heads/claude/b")]).await;
    assert!(!ok);
    assert!(out.contains("git.force_push"), "{out}");
    assert_eq!(env.remote_ref("claude/b"), c2);

    // Rewritten history with new objects: the pack is aborted before its checksum.
    git(
        &env.work,
        &["commit", "-q", "--amend", "-m", "c2 rewritten"],
    );
    let (ok, out) = env.push(&["+HEAD:refs/heads/claude/b"]).await;
    assert!(!ok);
    assert!(out.contains("claude/b is not a fast-forward"), "{out}");
    assert_eq!(env.remote_ref("claude/b"), c2);
}

#[tokio::test]
async fn new_commits_need_a_scanner_to_prove_fast_forward() {
    let env = Env::new(false, 1 << 20).await;
    env.commit("c2");
    let (ok, out) = env.push(&["HEAD:refs/heads/claude/a"]).await;
    assert!(!ok, "{out}");

    let env = Env::new(true, 1 << 20).await;
    let c3 = env.commit("c3");
    let (ok, out) = env.push(&["HEAD:refs/heads/claude/a"]).await;
    assert!(ok, "{out}");
    assert_eq!(env.remote_ref("claude/a"), c3);
}

#[tokio::test]
async fn delete_is_refused() {
    let env = Env::new(false, 1 << 20).await;
    let (ok, out) = env.push(&[":refs/heads/claude/a"]).await;
    assert!(!ok);
    assert!(out.contains("git.delete"), "{out}");
}

#[tokio::test]
async fn oversized_push_is_refused_and_untouched() {
    let env = Env::new(false, 64).await;
    env.commit("big");
    let (ok, out) = env.push(&["HEAD:refs/heads/claude/big"]).await;
    assert!(!ok);
    assert!(out.contains("git.max_push"), "{out}");
    assert!(
        Command::new("git")
            .current_dir(&env.remote)
            .args(["rev-parse", "-q", "--verify", "claude/big"])
            .output()
            .unwrap()
            .stdout
            .is_empty()
    );
}

#[tokio::test]
async fn pack_scanner_proves_new_commits() {
    let env = Env::new(true, 1 << 20).await;
    env.commit("c2");
    let c3 = env.commit("c3");
    let (ok, out) = env.push(&["HEAD:refs/heads/claude/a"]).await;
    assert!(ok, "{out}");
    assert_eq!(env.remote_ref("claude/a"), c3);

    // A rewrite is still caught when every new commit is visible.
    git(&env.work, &["reset", "-q", "--hard", "HEAD~2"]);
    env.commit("c2 rewritten");
    let (ok, out) = env.push(&["+HEAD:refs/heads/claude/a"]).await;
    assert!(!ok);
    assert!(out.contains("git.force_push"), "{out}");
    assert_eq!(env.remote_ref("claude/a"), c3);
}

#[tokio::test]
async fn checksum_is_held_even_with_trailing_bytes() {
    // Force-update to an existing commit with an empty pack plus padding: the pack is
    // complete before the body ends, so Ferryman must hold the checksum itself.
    let env = Env::new(false, 1 << 20).await;
    let c1 = env.remote_ref("main");
    let c2 = env.commit("c2");
    assert!(env.push(&["HEAD:refs/heads/claude/b"]).await.0);

    let empty = Command::new("git")
        .current_dir(&env.work)
        .args(["pack-objects", "--stdout"])
        .stdin(Stdio::null())
        .output()
        .unwrap()
        .stdout;
    assert_eq!(&empty[..4], b"PACK");
    let mut body =
        pktline::encode(format!("{c2} {c1} refs/heads/claude/b\0report-status").as_bytes());
    body.extend_from_slice(pktline::FLUSH);
    body.extend(empty);
    body.extend([0u8; 64]);

    let up = Arc::new(LocalUpstream {
        repo: env.remote.clone(),
    });
    let rules = GitRules::default();
    for scan in [false, true] {
        let p = Push {
            rules: &rules,
            max_push: 1 << 20,
        };
        let body = Body::from(body.clone());
        let resp = if scan {
            let make = |c: &Commands| PackCommits::new(HashKind::of(c));
            push::receive_pack(p, up.clone(), make, &HeaderMap::new(), body).await
        } else {
            push::receive_pack(p, up.clone(), |_| NoScan, &HeaderMap::new(), body).await
        };
        let out = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out).contains("git.force_push"),
            "scan={scan}"
        );
        assert_eq!(env.remote_ref("claude/b"), c2, "scan={scan}");
    }
}
