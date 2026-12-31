// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The login session of a request: recorded once the provider names the
//! person, and ended when the login leads to no access.

use axum::response::{IntoResponse as _, Response};
use ferrohealth_smart::oidc::{Callback, PendingSignIn};

use super::fault::Fault;
use super::random;
use crate::server::AppState;
use crate::store::{Pending, Purpose};
use crate::upstream::Identity;

/// Why [`signed_in`] names nobody.
pub(super) enum Unfinished {
    /// The provider's answer does not stand.
    Provider(ferrohealth_smart::oidc::OidcError),
    /// The request lapsed or the store failed, and the browser gets this.
    Answered(Box<Response>),
}

/// Returns who logged in at `party`: the ID Token the code exchange answers.
///
/// It is recorded as a login session at once, then completed by the
/// provider's UserInfo Response when its metadata names a UserInfo Endpoint
/// (OpenID Connect Core 1.0 §5.3), which holds the ID Token's `sub` and adds
/// the claims the ID Token leaves out.
pub(super) async fn signed_in(
    state: &AppState,
    pending: &Pending,
    party: &ferrohealth_smart::oidc::RelyingParty,
    (sign_in, answer): (&PendingSignIn, &Callback),
) -> Result<Identity, Unfinished> {
    let signed_in = party
        .exchange(sign_in, answer)
        .await
        .map_err(Unfinished::Provider)?;
    let mut identity = Identity::from_id_token(&signed_in.claims);
    identity.refresh_token = signed_in
        .refresh_token
        .as_ref()
        .map(|token| token.expose().to_owned());
    begin_session(state, pending, &identity)
        .await
        .map_err(Unfinished::Answered)?;
    if let Some(userinfo) = party
        .userinfo(&signed_in)
        .await
        .map_err(Unfinished::Provider)?
    {
        identity.complete(userinfo);
    }
    Ok(identity)
}

/// Records the upstream login `identity` describes as a session, with the
/// provider's `sid` when it names one, and `pending` as within it, before
/// anything else is asked about the person: the session an
/// `online_access` grant lives in (`docs/architecture.md` §13.6 item 7),
/// which the provider's back-channel logout ends. The self-service page of
/// [`Purpose::Manage`] gives no grant and records none.
///
/// # Errors
/// Returns the page of a request that lapsed or of a store that failed.
pub(super) async fn begin_session(
    state: &AppState,
    pending: &Pending,
    identity: &Identity,
) -> Result<(), Box<Response>> {
    if pending.purpose == Purpose::Manage {
        return Ok(());
    }
    let session =
        random().map_err(|error| Box::new(crate::authorize::fault::server_error(&error)))?;
    // NOTE: no specification governs this: our own design, the request names the session
    // first, so whoever finds the session finds the request.
    match state.store().within(&pending.id, &session).await {
        Ok(true) => {}
        Ok(false) => return Err(Box::new(Fault::Lapsed.into_response())),
        Err(error) => return Err(Box::new(crate::authorize::fault::server_error(&error))),
    }
    state
        .store()
        .begin_session(
            &session,
            &identity.issuer,
            &identity.subject,
            identity.session.as_deref(),
        )
        .await
        .map_err(|error| Box::new(crate::authorize::fault::server_error(&error)))
}

/// Ends the login session of `pending`, whose login leads to no access,
/// logging a failure.
pub(super) async fn end_login(state: &AppState, pending: &Pending) {
    if let Err(error) = state.store().end_login(&pending.id).await {
        tracing::warn!(error = %ferrohealth_server::run::chain(&error), "a refused login was not ended");
    }
}
