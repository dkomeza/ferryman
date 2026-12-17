//! The `git-receive-pack` request pipeline (DESIGN.md §5 "Git push rules"):
//!
//! 1. Buffer the ref-update commands at the start of the body and check them against
//!    the environment's [`GitRules`]. Any denial refuses the whole push.
//! 2. Stream the rest (the pack) to GitHub through [`Upstream`] without buffering it,
//!    counting bytes against `max_push`.
//! 3. When an update must be a fast-forward, feed the pack to a [`PackScanner`] on the
//!    way through and forward only the bytes it has read as objects, so the pack's
//!    checksum (and anything after it) stays here. Once the body has ended, prove each
//!    such update (walk parents from `new` to `old`, asking GitHub about commits that
//!    are already there). Proven: send the checksum. Not proven: abort the upstream
//!    request, which makes GitHub discard the truncated pack, and refuse the push.

use std::{collections::HashSet, future::Future, sync::Arc};

use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use tokio::sync::mpsc;

use super::{
    commands::{self, Commands, Oid, RefUpdate},
    report,
    rules::{self, Denial, GitRules, Verdict},
};

/// Largest command list Ferryman buffers before the pack starts.
pub const MAX_COMMANDS_LEN: usize = 1 << 20;
/// Bounds on the fast-forward walk, so a crafted pack can't keep Ferryman busy.
const MAX_WALK: usize = 200_000;
const MAX_BOUNDARY: usize = 32;

/// GitHub, already scoped to one repository and authenticated as the environment's
/// installation. Implemented by the token-minting/REST layer; faked in tests.
pub trait Upstream: Send + Sync + 'static {
    /// The repository's default branch name, e.g. `main`.
    fn default_branch(&self) -> impl Future<Output = anyhow::Result<String>> + Send;
    /// Whether `head` descends from (or equals) `base`, per
    /// `GET /repos/{o}/{r}/compare/{base}...{head}` (`ahead` or `identical`).
    /// Unknown commits answer `Ok(false)`.
    fn descends_from(
        &self,
        base: &Oid,
        head: &Oid,
    ) -> impl Future<Output = anyhow::Result<bool>> + Send;
    /// POSTs `body` to the repository's `git-receive-pack` and returns GitHub's answer.
    /// If `body` ends with an error, the request must be aborted, not completed.
    fn receive_pack(&self, body: Body) -> impl Future<Output = anyhow::Result<Response>> + Send;
}

/// Reads commit objects out of a pack as it streams through.
pub trait PackScanner: Send {
    /// Feeds the next bytes of the pack. An error means the pack can't be read, so
    /// nothing in it can prove a fast-forward.
    fn feed(&mut self, data: &[u8]) -> Result<(), String>;
    /// Parents of `commit` if the pack contained it.
    fn parents(&self, commit: &Oid) -> Option<&[Oid]>;
    /// How many pack bytes are known to come before the pack's checksum, so they can
    /// be forwarded before the proof. GitHub may apply the push as soon as it has the
    /// checksum, whether or not the HTTP body has ended.
    fn forwardable(&self) -> u64;
}

/// A scanner that never sees commits: fast-forwards can only be proven for commits
/// that are already on GitHub, and the whole pack is held until the proof (bounded by
/// `max_push`).
pub struct NoScan;

impl PackScanner for NoScan {
    fn feed(&mut self, _: &[u8]) -> Result<(), String> {
        Ok(())
    }
    fn parents(&self, _: &Oid) -> Option<&[Oid]> {
        None
    }
    fn forwardable(&self) -> u64 {
        0
    }
}

pub struct Push<'a> {
    pub rules: &'a GitRules,
    pub max_push: u64,
}

/// Handles one `POST .../git-receive-pack`.
/// `scanner` builds the [`PackScanner`] once the commands (and so the client's
/// `object-format`) are known.
pub async fn receive_pack<U: Upstream, S: PackScanner>(
    push: Push<'_>,
    upstream: Arc<U>,
    scanner: impl FnOnce(&Commands) -> S,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    if headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v != "identity")
    {
        return plain(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Ferryman: compressed push requests are not supported\n",
        );
    }
    let mut stream = body.into_data_stream();
    let mut buf = Vec::new();
    let (cmds, header_len) = loop {
        match commands::parse(&buf) {
            Ok(Some((_, len))) if len > MAX_COMMANDS_LEN => {
                return plain(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Ferryman: ref update list is too large\n",
                );
            }
            Ok(Some(parsed)) => break parsed,
            Ok(None) if buf.len() > MAX_COMMANDS_LEN => {
                return plain(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Ferryman: ref update list is too large\n",
                );
            }
            Ok(None) => match stream.next().await {
                Some(Ok(chunk)) => buf.extend_from_slice(&chunk),
                Some(Err(_)) | None => {
                    return plain(
                        StatusCode::BAD_REQUEST,
                        "Ferryman: truncated push request\n",
                    );
                }
            },
            Err(e) => return plain(StatusCode::BAD_REQUEST, &format!("Ferryman: {e}\n")),
        }
    };

    let default_branch = match upstream.default_branch().await {
        Ok(b) => b,
        Err(e) => return bad_gateway(e),
    };
    let mut denials = Vec::new();
    let mut need_ff = Vec::new();
    for u in &cmds.updates {
        match rules::check(push.rules, &default_branch, u) {
            Verdict::Allow => {}
            Verdict::NeedsFastForward => need_ff.push(u.clone()),
            Verdict::Deny(d) => denials.push(d),
        }
    }
    if !denials.is_empty() {
        return rejection(&cmds, &denials);
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up = upstream.clone();
    let task = tokio::spawn(async move { up.receive_pack(body_from(rx)).await });

    let mut scanner = scanner(&cmds);
    let check = !need_ff.is_empty();
    let mut pack_sent = 0u64;
    let mut pending = buf.split_off(header_len);
    let mut size = pending.len() as u64;
    let mut scan_error = None;
    let mut ended_early = tx.send(Ok(Bytes::from(buf))).await.is_err();
    let mut chunk = std::mem::take(&mut pending);
    loop {
        if size > push.max_push {
            abort(tx, &task).await;
            let d = whole_push_denial(
                &cmds,
                "git.max_push",
                format!(
                    "push is larger than this environment's limit of {} bytes",
                    push.max_push
                ),
            );
            return rejection(&cmds, &d);
        }
        if check && scan_error.is_none() {
            scan_error = scanner.feed(&chunk).err();
        }
        pending.extend_from_slice(&chunk);
        let allowed = match (check, &scan_error) {
            (false, _) => u64::MAX,
            (true, Some(_)) => pack_sent,
            (true, None) => scanner.forwardable(),
        };
        let n = (allowed.saturating_sub(pack_sent)).min(pending.len() as u64) as usize;
        if !ended_early && n > 0 {
            let rest = pending.split_off(n);
            pack_sent += n as u64;
            ended_early = tx
                .send(Ok(Bytes::from(std::mem::replace(&mut pending, rest))))
                .await
                .is_err();
        }
        match stream.next().await {
            Some(Ok(c)) => {
                size += c.len() as u64;
                chunk = c.to_vec();
            }
            Some(Err(_)) => {
                abort(tx, &task).await;
                return plain(
                    StatusCode::BAD_REQUEST,
                    "Ferryman: push request was cut off\n",
                );
            }
            None => break,
        }
    }

    if !ended_early {
        for u in &need_ff {
            let proven = match &scan_error {
                Some(_) => Ok(false),
                None => fast_forward(upstream.as_ref(), &scanner, u).await,
            };
            match proven {
                Ok(true) => {}
                Ok(false) => {
                    abort(tx, &task).await;
                    return rejection(&cmds, &[Denial::force_push(u)]);
                }
                Err(e) => {
                    abort(tx, &task).await;
                    return bad_gateway(e);
                }
            }
        }
        let _ = tx.send(Ok(Bytes::from(pending))).await;
    }
    drop(tx);
    match task.await {
        Ok(Ok(resp)) => log_refs(&cmds, resp),
        Ok(Err(e)) => bad_gateway(e),
        Err(e) => bad_gateway(anyhow::anyhow!(e)),
    }
}

/// Whether `u.new` descends from `u.old`, using commits from the pack and GitHub's view
/// of the commits the pack builds on.
async fn fast_forward<U: Upstream, S: PackScanner>(
    upstream: &U,
    scanner: &S,
    u: &RefUpdate,
) -> anyhow::Result<bool> {
    let mut seen = HashSet::from([u.new.clone()]);
    let mut queue = vec![u.new.clone()];
    let mut boundary = Vec::new();
    while let Some(c) = queue.pop() {
        if c == u.old {
            return Ok(true);
        }
        if seen.len() > MAX_WALK {
            return Ok(false);
        }
        match scanner.parents(&c) {
            Some(parents) => {
                for p in parents {
                    if seen.insert(p.clone()) {
                        queue.push(p.clone());
                    }
                }
            }
            None => boundary.push(c),
        }
    }
    for b in boundary.iter().take(MAX_BOUNDARY) {
        if upstream.descends_from(&u.old, b).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Ends the upstream body with an error so the request is aborted, never completed.
async fn abort<T>(tx: Sender, task: &tokio::task::JoinHandle<T>) {
    let _ = tx
        .send(Err(std::io::Error::other("refused by Ferryman")))
        .await;
    drop(tx);
    task.abort();
}

type Sender = mpsc::Sender<Result<Bytes, std::io::Error>>;

fn body_from(rx: mpsc::Receiver<Result<Bytes, std::io::Error>>) -> Body {
    Body::from_stream(futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
}

/// One denial naming the first ref; [`report::rejection`] marks the others as refused too.
fn whole_push_denial(cmds: &Commands, rule: &'static str, message: String) -> Vec<Denial> {
    vec![Denial {
        ref_name: cmds.updates[0].name.clone(),
        rule,
        message,
    }]
}

fn rejection(cmds: &Commands, denials: &[Denial]) -> Response {
    let mut res = (
        [(header::CONTENT_TYPE, report::CONTENT_TYPE)],
        report::rejection(cmds, denials),
    )
        .into_response();
    let rule = denials.first().map(|d| d.rule.to_string());
    crate::audit::annotate(&mut res, |m| m.rule = rule);
    log_refs(cmds, res)
}

/// Records the refs a push tried to update in the request log.
fn log_refs(cmds: &Commands, mut res: Response) -> Response {
    let refs = cmds.updates.iter().map(|u| u.name.clone()).collect();
    crate::audit::annotate(&mut res, |m| m.pushed_refs = Some(refs));
    res
}

fn plain(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_string()).into_response()
}

fn bad_gateway(e: anyhow::Error) -> Response {
    tracing::warn!(error = %e, "git push upstream failed");
    plain(StatusCode::BAD_GATEWAY, "Ferryman: GitHub request failed\n")
}
