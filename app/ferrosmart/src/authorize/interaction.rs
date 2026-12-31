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

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse as _, Response};
use http::HeaderMap;
use serde_json::{Value, json};

use crate::audit::Connected;
use crate::authorize::fault::{Fault, Faulted};
use crate::config::settings::Interaction;
use crate::form::Params;
use crate::server::AppState;
use crate::store::authorization::Taken;
use crate::store::interaction::{Choice, Decision, Kind, Target, Verified};
use crate::store::{Pending, Purpose};

use super::consent::{Basis, approve};
use super::{
    Back, COOKIE, Denial, constant_eq, cookie, forget, found, random, see_other, set_cookie, sha256,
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
        Err(error) => crate::authorize::fault::server_error(error.as_ref()),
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
        Err(error) => return crate::authorize::fault::server_error(&error),
    };
    if let Err(error) = state
        .store()
        .open_logout_challenge(&pending.id, &sha256(&challenge))
        .await
    {
        return crate::authorize::fault::server_error(&error);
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

/// The layer that sends a fault page to the UI.
///
/// When the browser's request cookie names a live authorization request,
/// the fault becomes an `error` challenge; a fault with no such request, or
/// whose challenge cannot be stored, goes to the UI's error page with its
/// code alone. Every other response goes out as it is.
pub async fn faults(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let id = cookie(request.headers(), COOKIE);
    let response = next.run(request).await;
    let ui = &state.settings().interaction;
    let Some(faulted) = response.extensions().get::<Faulted>() else {
        return response;
    };
    let pending = match id {
        Some(id) => match state.store().pending(&id).await {
            Ok(pending) => pending,
            Err(error) => {
                tracing::warn!(error = %ferrohealth_server::run::chain(&error), "the request of a fault could not be read");
                None
            }
        },
        None => None,
    };
    let Some(pending) = pending else {
        return error_page(ui, faulted.error);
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
            error_page(ui, faulted.error)
        }
    }
}

/// Returns `response`, or the `303` to the UI's error page when `response`
/// is a fault.
///
/// The return answers a verifier, never a live request, so its faults take
/// no `error` challenge.
fn sent_to_ui(state: &AppState, response: Response) -> Response {
    match response.extensions().get::<Faulted>() {
        Some(faulted) => error_page(&state.settings().interaction, faulted.error),
        None => response,
    }
}

/// Returns the `303` to the error page of the UI `ui` with the fault's
/// `code` alone in the query, never a client name, a subject or a detail.
/// No specification governs the page: our own design.
fn error_page(ui: &Interaction, code: &str) -> Response {
    let mut url = ui.error_url.clone();
    url.query_pairs_mut().append_pair("code", code);
    see_other(url.as_str())
}

/// `GET {issuer}/interaction/return?verifier=<v>`: the browser back from
/// the UI with the verifier of its decision; a fault goes to the UI's error
/// page.
pub async fn interaction_return(
    State(state): State<Arc<AppState>>,
    Connected(from): Connected,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let response = come_back(&state, from, &headers, query.as_deref()).await;
    sent_to_ui(&state, response)
}

/// Answers the browser back from the UI with the verifier of its decision
/// in the raw `query`.
///
/// An unknown, expired or used verifier is the page that says the request
/// lapsed; a browser without the request's cookie is refused before the
/// verifier is used, so the browser that began the request can still
/// return with it.
async fn come_back(
    state: &AppState,
    from: IpAddr,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Response {
    let Some(hash) = presented(query).map(|verifier| sha256(&verifier)) else {
        return Fault::BadRequest.into_response();
    };
    let returned = match found(state.store().verified(&hash).await) {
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
        cookie(headers, named).is_some_and(|id| constant_eq(id.as_bytes(), target.as_bytes()));
    if !ours {
        return Fault::OtherBrowser.into_response();
    }
    match state.store().use_verifier(&hash).await {
        Ok(true) => {}
        Ok(false) => return Fault::Lapsed.into_response(),
        Err(error) => return crate::authorize::fault::server_error(&error),
    }
    if let Target::Logout(id) = &returned.target {
        let confirmed = returned.decision.choice == Choice::Accept;
        return crate::logout::end_session::concluded(state, id, confirmed, from).await;
    }
    if returned.decision.choice == Choice::Login {
        return log_in(state, target, returned.decision.upstream.as_deref()).await;
    }
    let decided = if returned.decision.choice == Choice::Accept {
        accepted(state, target, &returned.decision, from).await
    } else {
        declined(state, target, &returned).await
    };
    let mut response = match decided {
        Ok(response) => response,
        Err(response) => return *response,
    };
    set_cookie(state, &mut response, COOKIE, "", 0);
    response
}

/// Sends the browser back with the code of the request `target`, which the
/// person approved with `decision`.
///
/// # Errors
/// Returns the page to show when the request is over or the decision names
/// no basis.
async fn accepted(
    state: &AppState,
    target: &str,
    decision: &Decision,
    from: IpAddr,
) -> Result<Response, Box<Response>> {
    let taken = found(state.store().take(target).await)?;
    let code = decision.basis.as_deref().unwrap_or("page");
    let Some(basis) = Basis::of(code, decision.remember) else {
        let Taken { tx, pending } = taken;
        drop(tx);
        forget(state, &pending).await;
        return Err(Box::new(Fault::Server.into_response()));
    };
    // NOTE: docs/architecture.md §13.6 item 6, a code on another basis than the
    // person's decision grants every scope offered.
    let offered = taken.pending.offered_scope.clone().unwrap_or_default();
    let kept: Vec<&str> = match basis {
        Basis::Person { .. } => decision.scope.split(' ').collect(),
        _ => offered.split(' ').collect(),
    };
    let kept: Vec<&str> = kept.into_iter().filter(|scope| !scope.is_empty()).collect();
    let through = Some(decision.interaction_client.as_str());
    let back = Back::of(state, &taken.pending);
    Ok(approve(state, taken, &kept, basis, &back, from, through).await)
}

/// Ends the request `target`, which the person did not approve, and sends
/// the browser on.
///
/// # Errors
/// Returns the page to show when the request is over.
async fn declined(
    state: &AppState,
    target: &str,
    returned: &Verified,
) -> Result<Response, Box<Response>> {
    super::session::end_login(state, target).await;
    let pending = found(state.store().finish(target).await)?;
    let back = Back::of(state, &pending);
    let stepped_up = super::step_up::refusal(returned.detail.as_ref());
    Ok(match returned.decision.choice {
        Choice::Accept | Choice::Login => Fault::Server.into_response(),
        // NOTE: docs/architecture.md §13.28, a step-up the person turns down ends the
        // request with the refusal of the check that found the login too weak.
        Choice::Reject if pending.purpose == Purpose::Manage => Fault::Assurance.into_response(),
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
    })
}

/// Begins the login of the request `pending_id` at the provider `upstream`
/// the UI chose, while the request still waits for one and its client still
/// allows it.
async fn log_in(state: &AppState, pending_id: &str, upstream: Option<&str>) -> Response {
    let pending = match found(state.store().pending(pending_id).await) {
        Ok(pending) => pending,
        Err(response) => return *response,
    };
    if pending.upstream_provider.is_some() {
        return Fault::Lapsed.into_response();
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
        None => Fault::BadRequest.into_response(),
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

#[cfg(test)]
mod tests {
    use http::{StatusCode, header};

    use super::{Interaction, error_page};
    use crate::authorize::fault::Fault;

    /// Returns `fault`; the match names every marker, so a new one stops the
    /// build until it joins the list of the case.
    fn every(fault: Fault) -> Fault {
        match fault {
            Fault::UnknownClient
            | Fault::UnknownRedirect
            | Fault::Lapsed
            | Fault::OtherBrowser
            | Fault::BadRequest
            | Fault::NoOwnRecord
            | Fault::RecordRefused
            | Fault::Assurance
            | Fault::Refused
            | Fault::Server => fault,
        }
    }

    #[test]
    fn every_fault_goes_to_the_error_page_beside_the_ui_with_its_code_alone() {
        let url = url::Url::parse("https://console.example.org/smart/interaction").expect("a URL");
        let ui = Interaction {
            error_url: url.join("error").expect("the error page"),
            signed_out_url: url.join("signed-out").expect("the signed-out page"),
            stayed_url: url.join("stayed").expect("the stayed page"),
            url,
            client_id: String::from("ui"),
        };
        let faults = [
            Fault::UnknownClient,
            Fault::UnknownRedirect,
            Fault::Lapsed,
            Fault::OtherBrowser,
            Fault::BadRequest,
            Fault::NoOwnRecord,
            Fault::RecordRefused,
            Fault::Assurance,
            Fault::Refused,
            Fault::Server,
        ];
        let codes = faults.map(|fault| every(fault).code());
        for code in codes.into_iter().chain(["no_scope"]) {
            let response = error_page(&ui, code);
            assert_eq!(StatusCode::SEE_OTHER, response.status(), "{code}");
            let headers = response.headers();
            assert_eq!(
                Some(format!("https://console.example.org/smart/error?code={code}").as_str()),
                headers
                    .get(header::LOCATION)
                    .and_then(|value| value.to_str().ok()),
            );
            assert_eq!(
                Some("no-store"),
                headers
                    .get(header::CACHE_CONTROL)
                    .and_then(|value| value.to_str().ok())
            );
            assert_eq!(
                Some("no-referrer"),
                headers
                    .get(header::REFERRER_POLICY)
                    .and_then(|value| value.to_str().ok())
            );
        }
    }
}
