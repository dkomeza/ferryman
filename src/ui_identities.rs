//! Registering an existing GitHub App from the dashboard and refreshing installations
//! (DESIGN.md §9 "Identities"). Creating a new App goes through the manifest flow
//! (`manifest.rs`).

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    identities::{self, NewIdentity},
    server::AppState,
    ui_api::ApiError,
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/identities", post(upload))
        .route("/identities/{id}/sync", post(sync))
        .route("/identities/{id}/github-settings", get(github_settings))
}

fn invalid(e: impl std::fmt::Display) -> ApiError {
    ApiError::Invalid(e.to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    app_id: i64,
    slug: String,
    name: String,
    private_key_pem: String,
}

/// Register an existing App. The key is checked by listing the App's installations;
/// a key GitHub rejects is not kept.
async fn upload(
    State(st): State<AppState>,
    Json(req): Json<Upload>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let slug = req.slug.trim();
    if slug.is_empty() || !slug.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(invalid("slug is the App's URL name, e.g. ferryman-dev"));
    }
    if req.app_id <= 0 {
        return Err(invalid("app ID must be positive"));
    }
    let name = if req.name.trim().is_empty() {
        slug
    } else {
        req.name.trim()
    };
    let new = NewIdentity {
        app_id: req.app_id,
        slug,
        name,
        private_key_pem: req.private_key_pem.trim().as_bytes(),
    };
    let id = match identities::create(&st.db, &st.cfg.master_key, new).await {
        Ok(id) => id,
        Err(e) if e.downcast_ref::<sqlx::Error>().is_some() => {
            return Err(ApiError::Conflict(format!(
                "app {} is already registered",
                req.app_id
            )));
        }
        Err(e) => return Err(invalid(e)),
    };
    match st.tokens.sync_installations(id).await {
        Ok(n) => Ok((
            StatusCode::CREATED,
            Json(json!({ "id": id, "installations": n })),
        )),
        Err(e) => {
            st.tokens.forget_identity(id);
            sqlx::query("DELETE FROM identities WHERE id = ?")
                .bind(id)
                .execute(&st.db)
                .await
                .map_err(anyhow::Error::from)?;
            Err(invalid(format!("GitHub rejected the App ID or key: {e}")))
        }
    }
}

/// Refresh an identity's installations from GitHub.
async fn sync(State(st): State<AppState>, Path(id): Path<i64>) -> Result<Json<Value>, ApiError> {
    let n = st
        .tokens
        .sync_installations(id)
        .await
        .map_err(|e| invalid(format!("sync failed: {e}")))?;
    Ok(Json(json!({ "installations": n })))
}

/// Where the App's settings live on GitHub, for changing its profile picture. GitHub has no
/// API for an App's logo, so the dashboard prepares the image and sends the admin there.
async fn github_settings(
    State(st): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let slug: Option<String> = sqlx::query_scalar("SELECT slug FROM identities WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await
        .map_err(anyhow::Error::from)?;
    let slug = slug.ok_or(ApiError::NotFound("no identity with that id"))?;
    let info = st
        .tokens
        .app_info(id)
        .await
        .map_err(|e| invalid(format!("couldn't look up the App on GitHub: {e}")))?;
    Ok(Json(json!({
        "url": settings_url(&st.cfg.github_web_url, &slug, &info.owner.login, &info.owner.kind),
    })))
}

fn settings_url(web: &str, slug: &str, owner: &str, owner_type: &str) -> String {
    if owner_type == "Organization" {
        format!("{web}/organizations/{owner}/settings/apps/{slug}")
    } else {
        format!("{web}/settings/apps/{slug}")
    }
}

#[cfg(test)]
mod tests {
    use super::settings_url;

    #[test]
    fn settings_url_by_owner_type() {
        assert_eq!(
            settings_url("https://github.com", "ferryman-dev", "dkomeza", "User"),
            "https://github.com/settings/apps/ferryman-dev"
        );
        assert_eq!(
            settings_url("https://ghe.example", "fm", "CycleIQ", "Organization"),
            "https://ghe.example/organizations/CycleIQ/settings/apps/fm"
        );
    }
}
