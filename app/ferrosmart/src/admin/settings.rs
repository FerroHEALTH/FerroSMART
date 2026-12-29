// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The settings the deployment runs on, for the operator console's
//! Settings page (`docs/architecture.md` §13.27).
//!
//! `GET /admin/settings` answers each setting an operator reads to know how
//! the deployment behaves, with where its value came from: the file, the
//! environment, a `--set` argument or the default. It answers no secret:
//! no database URL, no key or key file, no client secret, and an audit feed
//! URL without its userinfo and query. No specification governs the route:
//! our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the admin API reads and writes JSON documents whose members take any JSON type"
)]

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use ferrohealth_config::provenance::Provenance;
use serde_json::{Value, json};
use url::Url;

use super::no_store;
use crate::config::settings::Settings;
use crate::server::AppState;

/// The deployment's settings.
pub const SETTINGS_ROUTE: &str = "/admin/settings";

/// `GET /admin/settings`: each setting with its value and where it came
/// from.
pub(super) async fn settings(State(state): State<Arc<AppState>>) -> Response {
    no_store(Json(document(state.settings(), state.provenance())).into_response())
}

/// Returns the answer of `GET /admin/settings` for `settings`, each key's
/// source read from `provenance`.
fn document(settings: &Settings, provenance: &Provenance) -> Value {
    let feed = settings
        .audit
        .feed
        .as_ref()
        .map(|feed| without_credentials(feed.endpoint()));
    let rows = [
        ("ferrosmart.name", json!(settings.name)),
        ("ferrosmart.issuer", json!(settings.issuer)),
        (
            "ferrosmart.assurance_minimum",
            json!(settings.assurance_minimum),
        ),
        (
            "ferrosmart.require_pushed_authorization_requests",
            json!(settings.require_pushed_authorization_requests),
        ),
        (
            "ferrosmart.access_token_lifetime",
            json!(settings.access_token_lifetime.as_secs()),
        ),
        (
            "ferrosmart.online_idle",
            json!(settings.online_idle.as_secs()),
        ),
        (
            "ferrosmart.refresh_idle",
            json!(settings.refresh_idle.as_secs()),
        ),
        (
            "ferrosmart.role_access_lifetime",
            json!(settings.role_access_lifetime.as_secs()),
        ),
        (
            "ferrosmart.picker.recent_retention",
            json!(settings.recent_retention.as_secs()),
        ),
        (
            "ferrosmart.registration.open",
            json!(settings.registration.is_some()),
        ),
        (
            "ferrosmart.registration.scope",
            json!(settings.registration.as_deref().unwrap_or_default()),
        ),
        (
            "ferrosmart.branding.consent_text",
            json!(settings.branding.consent_text),
        ),
        (
            "ferrosmart.branding.smart_style_url",
            json!(settings.branding.smart_style_url),
        ),
        (
            "ferrosmart.interaction.url",
            json!(settings.interaction.url.as_str()),
        ),
        (
            "ferrosmart.interaction.client_id",
            json!(settings.interaction.client_id),
        ),
        ("ferrosmart.audit.feed.url", json!(feed)),
    ];
    let settings: Vec<Value> = rows
        .into_iter()
        .map(|(key, value)| {
            json!({
                "key": key,
                "value": value,
                "source": provenance.source(key).to_string(),
            })
        })
        .collect();
    json!({ "settings": settings })
}

/// Returns `url` as its origin and path, without the userinfo, the query
/// and the fragment that may carry a credential (RFC 3986 §3.2.1, §3.4).
fn without_credentials(url: &Url) -> String {
    format!("{}{}", url.origin().ascii_serialization(), url.path())
}

#[cfg(test)]
mod tests {
    use super::without_credentials;

    #[test]
    fn a_feed_url_is_shown_without_its_userinfo_and_query() {
        let url = url::Url::parse("https://feeder:s3cret@audit.example.org/fhir/AuditEvent?key=k1")
            .expect("a URL");
        assert_eq!(
            "https://audit.example.org/fhir/AuditEvent",
            without_credentials(&url)
        );
    }
}
