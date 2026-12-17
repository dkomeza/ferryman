# Ferryman design

Ferryman is a small self-hosted gateway that lets AI agents (mainly Claude Code cloud sessions) act on GitHub as a **GitHub App bot** instead of as a person, with per-environment access rules. It proxies the GitHub REST API, the GraphQL API and git smart-HTTP, and ships as one Rust binary with an embedded web dashboard.

Status: design, agreed with Dawid on 2026-12-16 over three rounds of questions. Nothing is implemented yet.

## 1. Why

In a Claude Code cloud session, every request to `github.com` / `api.github.com` goes through the platform proxy, which injects the account owner's token. So every PR, issue, comment and push an agent makes is attributed to the human, who then can't approve the agent's PRs (GitHub forbids self-approval). A token held inside the session doesn't help because the proxy replaces it.

Ferryman runs on a different host. The session reaches it with a per-environment key that the platform injects as a **network secret**, so the agent never sees it. Ferryman checks the request against that environment's rules and replays it to GitHub with a short-lived **installation token** of a GitHub App, so GitHub records `<app>[bot]` as the actor.

## 2. Glossary

- **Identity**: a GitHub App registered in Ferryman (app ID + private key). The bot name GitHub shows. Several are supported, e.g. `ferryman-dev[bot]` for implementers and `ferryman-review[bot]` for a reviewer.
- **Installation**: an identity installed on one account or org. Tokens are always per installation.
- **Environment**: one caller, normally one Claude Code cloud environment. Has one identity, a set of repos (possibly across several installations), a policy, and one or more keys.
- **Key**: a bearer secret that authenticates a request as an environment.
- **Policy**: what an environment may do (§5).

## 3. Architecture

```
Claude Code session ──(platform proxy adds Authorization: Bearer <env key>)──▶
  Pangolin (agent host, Pangolin auth OFF) ──▶ Ferryman ──(installation token)──▶ api.github.com / github.com
You (browser) ──▶ Pangolin (dashboard host, Pangolin SSO ON) ──▶ Ferryman dashboard (GitHub login)
```

- One binary, two hostnames, routed by `Host` header:
  - **Agent host** (e.g. `gh.example.com`): `/api/v3/*` (REST, GHES-style so `gh` works with `GH_HOST`), `/api/graphql`, `/<owner>/<repo>.git/*` (git smart-HTTP). Nothing else.
  - **Dashboard host** (e.g. `ferryman.example.com`): SPA, `/ui-api/*` JSON API, GitHub OAuth callback, App-manifest callback.
- Always behind a reverse proxy (Pangolin on Dawid's VPS). Ferryman serves plain HTTP; TLS is the proxy's job. It trusts `X-Forwarded-For` only from a configured proxy address.
- Stack: Rust, tokio, axum, hyper/reqwest (rustls), sqlx + SQLite (WAL), `graphql-parser` (or `apollo-parser`) for GraphQL, `rust-embed` for the frontend. Frontend: SvelteKit with `adapter-static`, Tailwind, a small chart library (e.g. LayerChart or uPlot).

## 4. Authentication

### Agents → Ferryman
- `Authorization: Bearer fm_<env-prefix>_<random>`. Keys are 256-bit random, stored as SHA-256 hashes, shown once on creation, compared in constant time. The prefix is used for lookup and shown in the dashboard and logs.
- Several keys per environment (rotate without downtime), each with optional expiry and a label.
- Missing/unknown/expired key → `401`. Frozen environment → `403` with rule `environment_frozen`.
- `gh` in GHES mode sends `Authorization: token <GH_ENTERPRISE_TOKEN>`; the platform's network secret replaces it. Ferryman accepts both `Bearer` and `token` schemes.
- **To verify before relying on it:** that a Claude Code network secret is injected as the `Authorization` header for a custom host. Fallback if not: key in an `X-Ferryman-Key` header or the URL path.

### Ferryman → GitHub
- App JWT (RS256, 9-minute lifetime) signed with the identity's private key → `POST /app/installations/{id}/access_tokens` with `repositories` and `permissions` narrowed to the environment's policy. GitHub then enforces repo scope and permission scope itself, including for GraphQL; Ferryman's own rules are the second layer.
- Tokens cached per (environment, installation) and refreshed 5 minutes before expiry. Never logged, never returned to clients.
- Installation lookup: owner → installation ID, refreshed from `GET /app/installations` on start, on a timer and on a miss.

### Dashboard login
- GitHub OAuth (user authorization of the identity's App, or a separate OAuth app before any identity exists). Allowed GitHub user IDs live in config; initially only Dawid. The model allows more users later (a `users` table with a role), but v1 has a single admin role.
- Session cookie: `HttpOnly`, `Secure`, `SameSite=Strict`, server-side session row in SQLite. CSRF token on mutating `/ui-api` calls.
- Pangolin SSO in front of the dashboard host is a second, independent layer.

## 5. Policy model

Each environment has:

| Field | Meaning |
|---|---|
| `identity` | Which GitHub App it acts as. |
| `repos` | List of `owner/repo` and/or `owner/*` patterns. Can span several installations of the identity. |
| `preset` | `read-only`, `contributor` or `custom`. |
| `capabilities` | The preset expanded into toggles (below); editing a toggle turns the preset into `custom`. |
| `git` | Push rules (below). |
| `extra_rules` | Ordered allow/deny rules on method + path glob (REST) or mutation name (GraphQL). Deny wins. |
| `max_body` | Max request body for REST/GraphQL (default 256 KiB). |
| `max_push` | Max push pack size (default 200 MiB). |
| `frozen` | Blocks everything immediately, keeps config and history. |

Capability toggles (REST endpoints and GraphQL mutations are mapped onto these in one table in code):

- `read` — GETs and GraphQL queries on allowed repos.
- `issues` — open/edit issues, labels, assignees, sub-issues, dependencies.
- `comments` — issue/PR comments, replies to review comments, reactions.
- `pull_requests` — open/edit PRs (title, body, state, draft, reviewers). Changing `base` is denied; opening a PR whose `head` is the default branch is denied.
- `reviews` — submit `COMMENT` / `REQUEST_CHANGES` reviews and inline review comments.
- `approve` — submit `APPROVE` reviews. Off by default; meant for a reviewer environment on a different identity (GitHub never lets an author approve their own PR, so the reviewer must be a different bot than the author).
- `push` — git push, subject to the git rules.

Presets: `read-only` = read. `contributor` = read, issues, comments, pull_requests, push.

**Never allowed, not configurable:** merging (REST merge endpoint, `mergePullRequest`, `enablePullRequestAutoMerge`, merge queue), repo/org settings, rulesets and branch protection, collaborators/teams, Actions (runs, secrets, variables, workflow dispatch), webhooks, deploy keys, `contents`/`git/refs` writes via REST (code changes go through git push only, where branch rules apply), repo create/delete/transfer, GraphQL subscriptions.

Token permissions requested per environment follow the capabilities: e.g. `contents: read` unless `push`, `pull_requests: write` only if `pull_requests`/`reviews`/`approve`, never `workflows` unless the git rule allows workflow edits, never `administration`.

### Git push rules
- `branches`: glob list, default `claude/*`.
- Always denied: pushing to the repo's default branch.
- Toggles, all off by default: force-push (non-fast-forward), branch delete, tags, workflow file changes (enforced by GitHub via the missing `workflows` token permission).
- Ferryman reads the pkt-line ref-update commands at the start of `git-receive-pack`, checks each ref, then streams the rest of the request to GitHub without buffering. Zero `new` SHA = delete. Force-push detection: GitHub's `report-status` is not enough, and the compare API can't see `new` before the push lands (its commits are still in the pack), so Ferryman reads the commit objects as the pack streams through and holds back the pack's final checksum. When the pack ends it walks parents from `new`: reaching `old` proves a fast-forward; for each parent that isn't in the pack (already on GitHub) it asks `GET /repos/{o}/{r}/compare/{old}...{parent}` (status `ahead` or `identical`). Proven → send the checksum and let GitHub apply the push; not proven → drop the upstream request (a truncated pack updates nothing) and answer with the git error below.
- On a deny, Ferryman answers with a valid git error (`ng <ref> <reason>` / `ERR`) so `git push` prints the rule.

## 6. Request handling

### REST (`/api/v3/<path>` → `https://api.github.com/<path>`)
1. Authenticate key → environment.
2. Match method + path against the endpoint table → capability (unknown endpoints are denied). Extract owner/repo.
3. Check repo against `repos`, capability against policy, `extra_rules`, body-level rules (PR `head`/`base`, review `event`), size.
4. Pick installation by owner, get the narrowed token, forward with `Authorization: Bearer <token>`. Strip hop-by-hop and auth headers; pass `Accept`, `X-GitHub-Api-Version`, content type.
5. Stream the response back unchanged, rewriting `Link` headers and absolute `api.github.com` URLs in pagination headers to the gateway host so `gh --paginate` keeps going through Ferryman.

Non-repo endpoints needed by `gh` (`/user`, `/meta`, `/rate_limit`, `/` root) get small allow entries; `/user` returns the bot's identity.

### GraphQL (`/api/graphql`)
1. Parse. Reject subscriptions, unparsable documents and documents with several operations without `operationName`.
2. Each mutation root field must be in the mutation→capability table (`createPullRequest`, `updatePullRequest`, `addComment`, `addLabelsToLabelable`, `addPullRequestReview` with `event` checked, …). Unknown mutations are denied.
3. Queries pass through; repo scope is enforced by the narrowed token.
4. **Installation routing** (only when the environment spans more than one installation): take `owner`/`name` arguments when present; otherwise collect node IDs from the variables and arguments and resolve each one by asking each installation's token `node(id:)` (cached per ID). All IDs must resolve to the same installation, else `403`. Single-installation environments skip this entirely.

### Git (`/<owner>/<repo>.git/...`)
- `info/refs?service=git-receive-pack` + `git-receive-pack`: pushes, with the rules above.
- `info/refs?service=git-upload-pack` + `git-upload-pack`: clones/fetches, allowed with `read`. Only used when an environment's setup routes reads through Ferryman too (§8).
- Upstream auth is `Authorization: Basic x-access-token:<token>`. Bodies are streamed both ways.

### Errors
Denials return `403` JSON in GitHub's error shape plus Ferryman fields, so agents can self-correct:
```json
{"message": "Ferryman: merging is never allowed", "ferryman": {"rule": "never.merge", "environment": "bldc-dev"}, "documentation_url": "https://<dashboard>/docs/rules#never.merge"}
```

## 7. Storage

SQLite (WAL) at a configurable path. Tables: `identities` (app ID, slug, encrypted private key, client ID/secret for OAuth), `installations`, `environments`, `env_repos`, `env_rules`, `keys`, `users`, `sessions`, `request_log`, `daily_stats`, `node_cache`.

- Private keys and OAuth client secrets are encrypted with XChaCha20-Poly1305 under a master key from `FERRYMAN_MASTER_KEY` (32 bytes, base64). A copied DB file is useless without it. The UI only ever sees `private_key_set: true`.
- Losing the master key means re-uploading App keys (or regenerating them on GitHub); documented in the README.

## 8. Agent setup

The dashboard shows a per-environment setup page with:
- The network-secret value to paste into the Claude Code environment (host = agent host, header `Authorization: Bearer <key>`), plus the allowed-host entry.
- A setup-script snippet:
  ```sh
  git config --global url."https://gh.example.com/".pushInsteadOf "https://github.com/"
  # only if "route reads too" is on:
  # git config --global url."https://gh.example.com/".insteadOf "https://github.com/"
  echo 'export GH_HOST=gh.example.com GH_ENTERPRISE_TOKEN=unused' >> ~/.bashrc
  ```
- Default: pushes and `gh` go through Ferryman; clones and fetches stay on the platform's own path (faster, no VPS bandwidth, agents can still fetch if the VPS is down, and reads don't use the App's rate limit). "Route reads too" gives a complete audit log and repo-scoped reads at the cost of those.

## 9. Dashboard

- **Overview**: requests over time per environment, allowed vs denied, top denied endpoints/mutations, pushes per branch, p50/p95 latency, GitHub rate limit remaining per installation.
- **Identities**: create via the App manifest flow (one click on GitHub; Ferryman receives app ID, private key and OAuth credentials through the callback), or manual `.pem` upload. Install link, installation list. Profile picture: GitHub has no API for an App's logo, so the dashboard offers a default (`web/static/bot-avatar.png`) or crops the admin's own photo to a square, saves it and opens the App's settings page for the upload.
- **Environments**: create/edit policy with presets and toggles, repo picker from installations, keys (create, label, expire, revoke), freeze, setup snippet.
- **Log**: searchable request log (time, environment, key prefix, method, path or mutation names, repo, status, rule, latency, pushed refs). No bodies, no tokens.
- Retention: raw log 90 days; `daily_stats` rollups kept forever for long-range charts.

## 10. Logging and ops

- One structured log line per request to stdout (same fields as the request log).
- `/healthz` on both hosts (no auth, no details).
- Config via env vars / one TOML file: hosts, listen address, DB path, master key, trusted proxy, admin GitHub user IDs, retention.
- Graceful shutdown, SQLite backups via `VACUUM INTO` from a dashboard button or a cron-friendly CLI subcommand (`ferryman backup <path>`).

## 11. Deployment

- GitHub Actions on tag: static `x86_64-unknown-linux-musl` (and `aarch64`) binaries attached to the release, and a `scratch`-based image on GHCR (~15 MB).
- Docker Compose example next to Pangolin. Pangolin resources: dashboard host with SSO on; agent host with Pangolin auth off (or a path-based bypass covering everything).
- CI on every PR: `cargo fmt --check`, `clippy -D warnings`, tests, frontend build + `svelte-check`.

## 12. Testing

- Unit: endpoint table and policy decisions (every "never allowed" item has a test), key auth, size limits, pkt-line parsing, GraphQL classification, installation routing.
- Integration: a fake GitHub (axum) behind Ferryman, driving real `git push` and `gh` binaries against it.
- Manual verify after deploy: read via `gh`, a PR opened via `gh pr create` shows `<app>[bot]` as author, a merge attempt returns `403`, a push to `main` is rejected with the rule name, a request without the key returns `401`.

## 13. Open items to verify (facts, not decisions)

- Network secrets set the `Authorization` header for a custom host (fallback in §4).
- Whether an `APPROVE` review by a GitHub App bot counts toward a ruleset's required approvals (GitHub's docs say approvals must come from accounts with write access; Apps with `pull_requests: write` on the repo probably qualify). Test on a scratch repo before relying on it for the bldc 2-approval rule.
- `gh` behaviour in GHES mode against Ferryman: exact non-repo endpoints it calls on startup (`/api/v3/` root, `/meta`), which go in the allow table.

## 14. Out of scope for v1

Multiple admin users and roles, notifications on denials, rate limiting per environment, webhooks, GitHub Enterprise Server upstreams, GraphQL query cost limits.
