// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A login too weak for its request, offered a stronger provider before the
//! request is refused (`docs/architecture.md` §13.28, §13.34).
//!
//! Where the check of §13.28 would refuse a login and an external UI is
//! configured, the request goes back to the chooser: the UI gets a `login`
//! challenge whose `step_up` names the level the login reached and the
//! level needed, and the providers it offers are those whose levels reach
//! it, the one just used left out. With none to offer, the refusal goes to
//! the app as before. No specification governs the second chance: our own
//! design; RFC 9470 §5 and RFC 6749 §4.1.2.1 govern the answer the app gets
//! when the person does not step up.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use axum::response::{IntoResponse as _, Response};
use ferrohealth_smart::assurance::AssuranceLevel;
use serde_json::{Value, json};

use super::{Denial, random, see_other};
use crate::config::settings::Interaction;
use crate::server::AppState;
use crate::store::interaction::Kind;
use crate::store::{Asking, Pending};
use crate::upstream::LoginProvider;

/// The member of a `login` challenge's detail that marks a step-up.
pub const STEP_UP: &str = "step_up";

/// The level a request needs: the higher of the provider's minimum, the
/// deployment's floor included, and the level the request asks.
#[must_use]
pub fn needed(asking: &Asking, provider: &LoginProvider) -> Option<AssuranceLevel> {
    provider.upstream().assurance.minimum().max(asking.acr)
}

/// Returns whether a login at `provider` can reach `needed`.
#[must_use]
pub fn reaches(provider: &LoginProvider, needed: AssuranceLevel) -> bool {
    provider
        .upstream()
        .assurance
        .levels()
        .any(|level| level >= needed)
}

/// A login too weak for its request: the provider it used, the level it
/// reached and the refusal the request ends with when the person does not
/// step up.
#[derive(Debug, Clone, Copy)]
pub(super) struct Short<'a> {
    /// The provider the login was at.
    pub(super) provider: &'a LoginProvider,
    /// The level the login reached, none for a value the map does not name.
    pub(super) reached: Option<AssuranceLevel>,
    /// The refusal of the check.
    pub(super) denial: Denial,
}

/// Hands `pending` back to the UI `ui` with a step-up challenge when a
/// provider other than the one used can reach the level it needs; none when
/// no provider can, and the refusal then goes to the app.
pub(super) async fn offer(
    state: &AppState,
    pending: &Pending,
    ui: &Interaction,
    short: Short<'_>,
) -> Option<Response> {
    let needed = needed(&pending.asking, short.provider)?;
    let allowed = super::choose::allowed(state, pending).await.ok()?;
    let stronger = allowed
        .iter()
        .any(|provider| provider.name() != short.provider.name() && reaches(provider, needed));
    if !stronger {
        return None;
    }
    let detail = json!({
        STEP_UP: {
            "reached": short.reached.map(AssuranceLevel::as_str),
            "needed": needed.as_str(),
            "used": short.provider.name(),
            "error": short.denial.error,
        }
    });
    Some(hand_back(state, pending, ui, &detail).await)
}

/// Returns the request to the chooser under fresh upstream values and
/// sends the browser to the UI with the step-up challenge `detail`.
async fn hand_back(
    state: &AppState,
    pending: &Pending,
    ui: &Interaction,
    detail: &Value,
) -> Response {
    super::session::end_login(state, &pending.id).await;
    let fresh = (random(), random(), random());
    let (Ok(upstream_state), Ok(nonce), Ok(verifier)) = fresh else {
        return crate::authorize::fault::Fault::Server.into_response();
    };
    match state
        .store()
        .step_up(&pending.id, [&upstream_state, &nonce, &verifier])
        .await
    {
        Ok(true) => {}
        Ok(false) => return crate::authorize::fault::Fault::Lapsed.into_response(),
        Err(error) => return crate::authorize::fault::server_error(&error),
    }
    match super::interaction::challenge_url(state, pending, ui, (Kind::Login, Some(detail))).await {
        Ok(url) => see_other(url.as_str()),
        Err(error) => crate::authorize::fault::server_error(error.as_ref()),
    }
}

/// The refusal a step-up challenge's `detail` ends its request with when the
/// person rejects it: the code of the check that refused the login.
#[must_use]
pub(super) fn refusal(detail: Option<&Value>) -> Option<Denial> {
    let error = detail?.get(STEP_UP)?.get("error")?.as_str()?;
    // NOTE: RFC 9470 §5 and RFC 6749 §4.1.2.1, the two refusals the check of §13.28 names.
    match error {
        "unmet_authentication_requirements" => Some(Denial {
            error: "unmet_authentication_requirements",
            description: "the login does not reach the level of assurance asked for",
        }),
        "access_denied" => Some(Denial {
            error: "access_denied",
            description: "the login does not reach the level of assurance required",
        }),
        _ => None,
    }
}
