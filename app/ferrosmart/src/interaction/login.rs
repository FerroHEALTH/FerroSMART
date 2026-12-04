// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The upstream chooser through the interaction API (`docs/architecture.md`
//! §13.34).
//!
//! Where FerroSMART would draw `/login` for an authorization request, the
//! UI gets a `login` challenge with the providers the client may use, and
//! answers with the one the person chose. The browser then returns to
//! FerroSMART, which checks the request cookie before it begins that
//! provider's login. The UI shows buttons and never a credential field: the
//! person's credentials go only to the provider (RFC 9700 §2.4). The
//! request's `login_hint` is shown as the hint it is and never taken as who
//! the person is (OpenID Connect Core 1.0 §3.1.2.1). No specification
//! governs the chooser: our own design.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Held, InteractionError, OnChallenge, client_document, decide, refuse};
use crate::server::AppState;
use crate::store::interaction::{Choice, Decision, Kind};
use crate::upstream::LoginProvider;

/// The UI's choice of an upstream provider.
pub const LOGIN_ROUTE: &str = "/interaction/challenges/{challenge}/login";

/// Returns the providers the client of `held` may use, or every provider
/// for a management visit, as `/manage` offers them.
fn allowed<'s>(state: &'s AppState, held: &Held) -> Vec<&'s LoginProvider> {
    match &held.client {
        Some(client) => state.providers().allowed(&client.upstreams),
        // NOTE: no specification governs this: our own design, a management visit
        // has no client, so it offers every provider the built-in chooser does.
        None => state.providers().iter().collect(),
    }
}

/// Returns the protocol `provider` logs in by, as the challenge names it.
fn protocol(provider: &LoginProvider) -> &'static str {
    if provider.saml().is_some() {
        "saml"
    } else if provider.wallet().is_some() {
        "openid4vp"
    } else {
        "oidc"
    }
}

/// Returns the `login` challenge of `held`: the client's display metadata,
/// the providers it may use, and the request's `login_hint` and
/// `ui_locales`.
pub(super) fn document(state: &AppState, held: &Held) -> Response {
    let upstreams: Vec<Value> = allowed(state, held)
        .into_iter()
        .map(|provider| {
            json!({
                "name": provider.name(),
                "label": provider.upstream().label,
                "protocol": protocol(provider),
            })
        })
        .collect();
    let pending = &held.pending;
    let document = json!({
        "kind": Kind::Login.as_str(),
        "client": held
            .client
            .as_ref()
            .map(|client| client_document(client, &pending.redirect_uri)),
        "upstreams": upstreams,
        "login_hint": pending.asking.login_hint,
        "ui_locales": pending.asking.ui_locales,
        "expires_at": pending.expires_at,
    });
    crate::admin::no_store(Json(document).into_response())
}

/// The body of `POST .../login`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoginChoice {
    /// The name of the provider the person chose.
    upstream: String,
}

/// `POST {issuer}/interaction/challenges/{challenge}/login`.
///
/// # Errors
/// Returns the [`InteractionError`] of a challenge the caller does not hold
/// or that is no login, a body that is no choice, or a provider the client
/// may not use, which is recorded.
pub async fn login(
    on: OnChallenge,
    body: Result<Json<LoginChoice>, JsonRejection>,
) -> Result<Response, InteractionError> {
    let OnChallenge {
        state,
        from,
        challenge,
        held,
    } = on;
    if held.kind != Kind::Login {
        return Err(InteractionError::OtherKind);
    }
    let Json(chosen) = body.map_err(InteractionError::Unreadable)?;
    let Some(provider) = allowed(&state, &held)
        .into_iter()
        .find(|provider| provider.name() == chosen.upstream)
    else {
        refuse(
            &state,
            &held,
            from,
            "an upstream provider the client may not use",
        )
        .await?;
        return Err(InteractionError::UnknownUpstream);
    };
    let decision = Decision {
        choice: Choice::Login,
        scope: String::new(),
        remember: false,
        interaction_client: held.ui.clone(),
        basis: None,
        upstream: Some(provider.name().to_owned()),
    };
    decide(&state, &challenge, held.who(), decision, from).await
}
