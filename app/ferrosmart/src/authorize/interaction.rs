// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The browser's side of an external UI (`docs/architecture.md` §13.34).
//!
//! The redirect hands a screen to the UI under a challenge, and the return
//! checks the decision's verifier and the request cookie before the flow
//! goes on.
//!
//! The UI never sees a code: the browser that began the request brings the
//! verifier back to FerroSMART, which checks the request cookie and issues
//! the code itself. No specification governs the hand-over: our own design,
//! the challenge, accept and reject pattern of a login and consent provider.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use std::sync::Arc;

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::HeaderMap;
use serde_json::{Value, json};

use crate::audit::Connected;
use crate::config::settings::Interaction;
use crate::form::Params;
use crate::pages::{self, Fault};
use crate::server::AppState;
use crate::store::interaction::{Choice, Kind, Target};
use crate::store::{Pending, Purpose};

use super::consent::{Basis, approve};
use super::{
    Back, COOKIE, Denial, constant_eq, cookie, found, random, see_other, set_cookie, sha256,
};

/// The return from the external UI under the issuer.
pub const RETURN_ROUTE: &str = "/interaction/return";

/// Hands the screen `kind` of `pending` to the UI `ui`: a fresh challenge,
/// kept as its SHA-256 in place of any earlier one, and the browser sent to
/// the UI's URL with it.
pub(crate) async fn hand_over(
    state: &AppState,
    pending: &Pending,
    ui: &Interaction,
    kind: Kind,
) -> Response {
    match challenge_url(state, pending, ui, (kind, None)).await {
        Ok(url) => see_other(url.as_str()),
        Err(error) => pages::server_error(state, error.as_ref()),
    }
}

/// Hands the confirmation of the logout `pending` to the UI `ui`: a fresh
/// challenge, kept as its SHA-256 in place of any earlier one, and the
/// browser sent to the UI's URL with it.
pub(crate) async fn hand_over_logout(
    state: &AppState,
    pending: &crate::store::logout::PendingLogout,
    ui: &Interaction,
) -> Response {
    let challenge = match random() {
        Ok(challenge) => challenge,
        Err(error) => return pages::server_error(state, &error),
    };
    if let Err(error) = state
        .store()
        .open_logout_challenge(&pending.id, &sha256(&challenge))
        .await
    {
        return pages::server_error(state, &error);
    }
    let mut url = ui.url.clone();
    url.query_pairs_mut().append_pair("challenge", &challenge);
    see_other(url.as_str())
}

/// Stores a fresh challenge of `kind` with `detail` for `pending` and
/// returns the UI's URL that carries it.
pub(super) async fn challenge_url(
    state: &AppState,
    pending: &Pending,
    ui: &Interaction,
    (kind, detail): (Kind, Option<&Value>),
) -> Result<url::Url, Box<dyn std::error::Error + Send + Sync>> {
    let challenge = random()?;
    state
        .store()
        .open_challenge(&pending.id, &sha256(&challenge), (kind, detail))
        .await?;
    let mut url = ui.url.clone();
    url.query_pairs_mut().append_pair("challenge", &challenge);
    Ok(url)
}

/// The layer that turns a fault page into an `error` challenge for the UI.
///
/// It does so when the browser's request cookie names a live authorization
/// request; every other response, and a fault with no such request or whose
/// challenge cannot be stored, goes out as it is.
pub async fn faults(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let id = cookie(request.headers(), COOKIE);
    let response = next.run(request).await;
    let (Some(ui), Some(id), Some(faulted)) = (
        &state.settings().interaction,
        id,
        response.extensions().get::<pages::Faulted>(),
    ) else {
        return response;
    };
    let Ok(Some(pending)) = state.store().pending(&id).await else {
        return response;
    };
    let detail = json!({
        "error": faulted.error,
        "roles": faulted.roles,
        "redirect_to": faulted.redirect_to,
    });
    match challenge_url(&state, &pending, ui, (Kind::Error, Some(&detail))).await {
        Ok(url) => see_other(url.as_str()),
        Err(error) => {
            tracing::warn!(error = %ferrohealth_server::run::chain(error.as_ref()), "no error challenge could be stored");
            response
        }
    }
}

/// `GET {issuer}/interaction/return?verifier=<v>`: the browser back from
/// the UI with the verifier of its decision.
///
/// An unknown, expired or used verifier is the page that says the request
/// lapsed; a browser without the request's cookie is refused before the
/// verifier is used, so the browser that began the request can still
/// return with it.
pub async fn interaction_return(
    State(state): State<Arc<AppState>>,
    Connected(from): Connected,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let Some(hash) = presented(query.as_deref()).map(|verifier| sha256(&verifier)) else {
        return pages::fault(&state, Fault::BadRequest);
    };
    let returned = match found(&state, state.store().verified(&hash).await) {
        Ok(returned) => returned,
        Err(response) => return *response,
    };
    // NOTE: no specification governs the binding: our own design, the code goes
    // only to the browser that began the request, which its cookie names.
    let (target, named) = match &returned.target {
        Target::Authorization(id) => (id.as_str(), COOKIE),
        Target::Logout(id) => (id.as_str(), crate::logout::end_session::LOGOUT_COOKIE),
    };
    let ours =
        cookie(&headers, named).is_some_and(|id| constant_eq(id.as_bytes(), target.as_bytes()));
    if !ours {
        return pages::fault(&state, Fault::OtherBrowser);
    }
    match state.store().use_verifier(&hash).await {
        Ok(true) => {}
        Ok(false) => return pages::fault(&state, Fault::Lapsed),
        Err(error) => return pages::server_error(&state, &error),
    }
    if let Target::Logout(id) = &returned.target {
        let confirmed = returned.decision.choice == Choice::Accept;
        return crate::logout::end_session::concluded(&state, id, confirmed, from).await;
    }
    if returned.decision.choice == Choice::Login {
        return log_in(&state, target, returned.decision.upstream.as_deref()).await;
    }
    let pending = match found(&state, state.store().finish(target).await) {
        Ok(pending) => pending,
        Err(response) => return *response,
    };
    let back = Back::of(&state, &pending);
    let stepped_up = super::step_up::refusal(returned.detail.as_ref());
    let decision = returned.decision;
    let mut response = match decision.choice {
        Choice::Accept => {
            let code = decision.basis.as_deref().unwrap_or("page");
            let Some(basis) = Basis::of(code, decision.remember) else {
                return pages::fault(&state, Fault::Server);
            };
            // NOTE: docs/architecture.md §13.6 item 6, a code on another basis than the
            // person's decision grants every scope offered.
            let offered = pending.offered_scope.clone().unwrap_or_default();
            let kept: Vec<&str> = match basis {
                Basis::Person { .. } => decision.scope.split(' ').collect(),
                _ => offered.split(' ').collect(),
            };
            let kept: Vec<&str> = kept.into_iter().filter(|scope| !scope.is_empty()).collect();
            let through = Some(decision.interaction_client.as_str());
            approve(&state, &pending, &kept, basis, &back, from, through).await
        }
        Choice::Login => pages::fault(&state, Fault::Server),
        // NOTE: docs/architecture.md §13.28, a step-up the person turns down ends the
        // request with the refusal of the check that found the login too weak.
        Choice::Reject if pending.purpose == Purpose::Manage => {
            pages::fault(&state, Fault::Assurance)
        }
        Choice::Reject if let Some(refusal) = stepped_up => back.deny(refusal),
        Choice::Reject => {
            tracing::info!(
                target: "ferrosmart::audit",
                event = "authorization.declined",
                client_id = ?pending.client_id,
                "the person declined"
            );
            back.deny(Denial {
                error: "access_denied",
                description: "the person declined",
            })
        }
    };
    set_cookie(&state, &mut response, COOKIE, "", 0);
    response
}

/// Begins the login of the request `pending_id` at the provider `upstream`
/// the UI chose, while the request still waits for one and its client still
/// allows it.
async fn log_in(state: &AppState, pending_id: &str, upstream: Option<&str>) -> Response {
    let pending = match found(state, state.store().pending(pending_id).await) {
        Ok(pending) => pending,
        Err(response) => return *response,
    };
    if pending.upstream_provider.is_some() {
        return pages::fault(state, Fault::Lapsed);
    }
    let allowed = match super::choose::allowed(state, &pending).await {
        Ok(allowed) => allowed,
        Err(response) => return *response,
    };
    match allowed
        .into_iter()
        .find(|provider| Some(provider.name()) == upstream)
    {
        Some(provider) => super::choose::depart(state, &pending, provider).await,
        None => pages::fault(state, Fault::BadRequest),
    }
}

/// Returns the one non-empty `verifier` the raw query `query` names; none
/// when it names none, or names a parameter twice.
fn presented(query: Option<&str>) -> Option<String> {
    Params::parse(query.unwrap_or_default().as_bytes(), &[])
        .ok()?
        .get("verifier")
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}
