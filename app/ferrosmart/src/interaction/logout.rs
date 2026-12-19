// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The logout confirmation through the interaction API
//! (`docs/architecture.md` §13.34).
//!
//! After the checks of OpenID Connect RP-Initiated Logout 1.0 §2 and §3,
//! where FerroSMART would ask the person to confirm, the UI gets a `logout`
//! challenge. Its accept ends the person's `online_access` grants and goes
//! on to the upstream logout; its reject keeps them. Either returns through
//! a one-use verifier and the logout cookie. No specification governs the
//! API: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::{InteractionError, Who, decide};
use crate::server::AppState;
use crate::store::interaction::{Choice, Decision, Kind};
use crate::store::logout::PendingLogout;

/// A request on a logout's challenge.
pub struct OnLogout {
    /// The state.
    pub(super) state: Arc<AppState>,
    /// The address the request came from.
    pub(super) from: IpAddr,
    /// The challenge the path names.
    pub(super) challenge: String,
    /// The logout it stands for.
    pub(super) logout: PendingLogout,
    /// The UI's client.
    pub(super) ui: String,
}

impl std::fmt::Debug for OnLogout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnLogout").finish_non_exhaustive()
    }
}

impl OnLogout {
    /// Returns who a record of this logout names.
    fn who(&self) -> Who<'_> {
        Who {
            ui: &self.ui,
            app: self.logout.client_id.as_deref(),
            subject: self.logout.subject.as_deref(),
        }
    }
}

/// Returns the `logout` challenge of `on`: the app that asked, when one,
/// whether the person is known by an ID Token hint, whether the browser
/// goes back to the app afterwards, and for a known person each app with
/// live access and whether the logout stops it.
///
/// # Errors
/// Returns [`InteractionError::Store`] when the store cannot be read.
pub(super) async fn document(on: &OnLogout) -> Result<Response, InteractionError> {
    let logout = &on.logout;
    let held = match &logout.subject {
        Some(subject) => on.state.store().logout_apps(subject).await?,
        None => Vec::new(),
    };
    let mut apps = Vec::with_capacity(held.len());
    for (client_id, stops) in held {
        // NOTE: RFC 7591 §2, the app is named by its registered `client_name`.
        let client_name = on
            .state
            .store()
            .client(&client_id)
            .await?
            .map_or_else(|| client_id.clone(), |client| client.name);
        apps.push(json!({ "client_id": client_id, "client_name": client_name, "stops": stops }));
    }
    let document = json!({
        "kind": Kind::Logout.as_str(),
        "client_id": logout.client_id,
        "deployment": on.state.settings().name,
        "person_known": logout.subject.is_some(),
        "returns_to_app": logout.redirect_uri.is_some(),
        "apps": apps,
        "expires_at": logout.expires_at,
    });
    Ok(crate::admin::no_store(Json(document).into_response()))
}

/// Answers the logout of `on` with `choice`: an accept ends the person's
/// online grants at the return, a reject keeps them.
///
/// # Errors
/// Returns the [`InteractionError`] of a challenge used meanwhile or a
/// decision that could not be recorded.
pub(super) async fn decided(on: OnLogout, choice: Choice) -> Result<Response, InteractionError> {
    let decision = Decision {
        choice,
        scope: String::new(),
        remember: false,
        interaction_client: on.ui.clone(),
        basis: None,
        upstream: None,
    };
    decide(&on.state, &on.challenge, on.who(), decision, on.from).await
}
