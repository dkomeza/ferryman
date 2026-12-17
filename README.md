# Ferryman

Self-hosted GitHub & git gateway that lets AI agents act on GitHub as a GitHub App bot, with per-environment access rules. See [DESIGN.md](DESIGN.md).

## Status

v0.1.0 implemented every slice in DESIGN.md: the REST proxy with its rules engine, git push and fetch with push rules, GraphQL, GitHub App identities, and the dashboard. See the [releases](https://github.com/dkomeza/ferryman/releases) for binaries and the Docker image.

## Running

```sh
export FERRYMAN_MASTER_KEY=$(ferryman gen-master-key)   # keep this safe; losing it means re-uploading App keys
export FERRYMAN_AGENT_HOST=gh.example.com
export FERRYMAN_DASHBOARD_HOST=ferryman.example.com
ferryman serve            # or: ferryman -c ferryman.toml serve
```

See [ferryman.example.toml](ferryman.example.toml) for every setting. Ferryman speaks plain HTTP and expects a reverse proxy (e.g. Pangolin) in front for TLS. `/healthz` answers on both hosts.

Environments and keys can also be managed from the CLI:

```sh
ferryman env create bldc-dev
ferryman key create bldc-dev --label claude-cloud --expires-in-days 90   # prints the key once
ferryman env freeze bldc-dev
ferryman key revoke 3
ferryman backup /backups/ferryman-$(date +%F).db
```

Keys look like `fm_<8 hex prefix>_<64 hex>`. Agents send them as `Authorization: Bearer <key>` or `Authorization: token <key>` (what `gh` sends with `GH_ENTERPRISE_TOKEN`). Only a SHA-256 hash is stored.

## Dashboard login

The dashboard host signs you in with GitHub. Create an OAuth App (GitHub → Settings → Developer settings → OAuth Apps) with the callback URL `https://<dashboard_host>/auth/callback`, then set:

```sh
export FERRYMAN_GITHUB_CLIENT_ID=Ov23li...
export FERRYMAN_GITHUB_CLIENT_SECRET=...           # keep it out of the config file
export FERRYMAN_ADMIN_GITHUB_IDS=106035813         # numeric GitHub user IDs allowed in
```

Only IDs in `admin_github_ids` get a session (7 days, `HttpOnly`/`Secure`/`SameSite=Strict` cookie). Removing an ID from the list cuts off its sessions on the next request. Keep Pangolin SSO on the dashboard host as a second layer.

## Releases and Docker

Pushing a `v*` tag runs `.github/workflows/release.yml`. It builds the dashboard, then static
`x86_64` and `aarch64` musl binaries with the dashboard embedded (cross-compiled with
`cargo zigbuild`). Those are attached to a GitHub release with `SHA256SUMS`, and a
multi-arch `scratch` image (~16 MB) is pushed to `ghcr.io/dkomeza/ferryman`.

The image runs as an unprivileged user, keeps its database in the `/data` volume and
listens on port 8080. See [docker-compose.example.yml](docker-compose.example.yml) for a
setup next to Pangolin:

```sh
docker run --rm ghcr.io/dkomeza/ferryman gen-master-key       # once; store it as a secret
docker compose up -d
docker compose exec ferryman /ferryman env create bldc-dev    # CLI works inside the container
```

## Updating

Every release is a new binary or image. Your data lives in one SQLite file (`ferryman.db`, `/data/ferryman.db` in Docker), and the App private keys in it are encrypted with `FERRYMAN_MASTER_KEY`, so keep the same master key, config and database path across updates.

1. Read the release notes on the [releases](https://github.com/dkomeza/ferryman/releases) page.
2. Back up the database. `backup` uses `VACUUM INTO`, so it is safe while Ferryman is running:

   ```sh
   ferryman backup /backups/ferryman-$(date +%F).db
   # Docker: write into the volume, then copy it out
   docker compose exec ferryman /ferryman backup /data/backup-$(date +%F).db
   ```

3. Swap in the new version and restart.

   Docker (the image is tagged `latest`, `0.1` and `0.1.1` style versions; pin a version in production):

   ```sh
   docker compose pull
   docker compose up -d
   ```

   Binary: download the new `ferryman-<arch>-unknown-linux-musl` and `SHA256SUMS` from the release, check it with `sha256sum -c --ignore-missing SHA256SUMS`, replace the old file, and restart the service (for example `systemctl restart ferryman`).

4. Check it: `ferryman --version`, and `/healthz` on both hosts.

Database migrations run on their own when `ferryman serve` starts, before it accepts requests. They only move forward: once a newer version has migrated the database, an older binary will refuse to start on it. To roll back, stop Ferryman, put the backup from step 2 back in place of `ferryman.db` and start the older version. Requests and changes made since the backup are lost.

## Developing

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt
```

Logging is controlled with `FERRYMAN_LOG` (an `EnvFilter`, default `info`).

### Dashboard

The dashboard is a SvelteKit single-page app in [`web/`](web) (static adapter, Tailwind, Svelte 5). `web/build` is compiled into the binary with `rust-embed`, so build the frontend before a release build:

```sh
npm --prefix web ci
npm --prefix web run build      # writes web/build
cargo build --release           # embeds it
```

Without `web/build`, `cargo build` still works and the dashboard host shows a placeholder page. While working on the UI, run `ferryman serve` on `127.0.0.1:8080` and `npm --prefix web run dev`; Vite proxies `/ui-api` and `/auth` to it (override with `FERRYMAN_URL`) with `Host` set to `FERRYMAN_DASHBOARD_HOST` (default `localhost`, so start Ferryman with that dashboard host or export the same variable for both). To sign in through Vite, export `FERRYMAN_DASHBOARD_HOST=localhost:5173` for both and use `http://localhost:5173/auth/callback` as the OAuth App's callback URL, so GitHub sends you back to Vite. Run `npm --prefix web run check` before pushing.
