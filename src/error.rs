//! Responses in GitHub's error shape plus Ferryman fields (DESIGN.md §6 "Errors").

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

/// A request Ferryman refused. `rule` is a stable identifier such as `never.merge`.
#[derive(Debug, Clone)]
pub struct Deny {
    pub status: StatusCode,
    pub rule: &'static str,
    pub message: String,
    pub environment: Option<String>,
    pub docs_base: Option<String>,
}

impl Deny {
    pub fn new(rule: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            rule,
            message: message.into(),
            environment: None,
            docs_base: None,
        }
    }

    pub fn status(mut self, s: StatusCode) -> Self {
        self.status = s;
        self
    }

    pub fn env(mut self, name: impl Into<String>) -> Self {
        self.environment = Some(name.into());
        self
    }

    pub fn docs(mut self, dashboard_host: &str) -> Self {
        self.docs_base = Some(format!("https://{dashboard_host}/docs/rules"));
        self
    }

    pub fn body(&self) -> serde_json::Value {
        let mut ferryman = json!({ "rule": self.rule });
        if let Some(e) = &self.environment {
            ferryman["environment"] = json!(e);
        }
        let mut v = json!({
            "message": format!("Ferryman: {}", self.message),
            "ferryman": ferryman,
        });
        if let Some(base) = &self.docs_base {
            v["documentation_url"] = json!(format!("{base}#{}", self.rule));
        }
        v
    }
}

impl IntoResponse for Deny {
    fn into_response(self) -> Response {
        let mut res = (self.status, Json(self.body())).into_response();
        crate::audit::annotate(&mut res, |m| m.rule = Some(self.rule.to_string()));
        res
    }
}

/// `401` as GitHub sends it, so `gh` reports a credentials problem.
pub fn unauthorized(message: &'static str) -> Response {
    let mut res = (
        StatusCode::UNAUTHORIZED,
        [("www-authenticate", "Bearer realm=\"ferryman\"")],
        Json(json!({
            "message": message,
            "ferryman": { "rule": "auth.key" },
        })),
    )
        .into_response();
    crate::audit::annotate(&mut res, |m| m.rule = Some("auth.key".into()));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_matches_design() {
        let d = Deny::new("never.merge", "merging is never allowed")
            .env("bldc-dev")
            .docs("ferryman.example.com");
        assert_eq!(
            d.body(),
            json!({
                "message": "Ferryman: merging is never allowed",
                "ferryman": {"rule": "never.merge", "environment": "bldc-dev"},
                "documentation_url": "https://ferryman.example.com/docs/rules#never.merge"
            })
        );
    }
}
