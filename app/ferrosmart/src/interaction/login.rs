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

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::response::{IntoResponse, Response};
use ferrohealth_smart::assurance::AssuranceLevel;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Held, InteractionError, OnChallenge, client_document, decide, note, refuse};
use crate::audit;
use crate::authorize::step_up::{STEP_UP, reaches};
use crate::server::AppState;
use crate::store::interaction::{Choice, Decision, Kind};
use crate::upstream::LoginProvider;

/// The UI's choice of an upstream provider.
pub const LOGIN_ROUTE: &str = "/interaction/challenges/{challenge}/login";

/// A step-up: the request's login was too weak, and the person may log in
/// again at a provider that reaches the level needed (§13.28).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StepUp {
    /// The level the login reached, none for a value no map names.
    reached: Option<AssuranceLevel>,
    /// The level the request needs.
    needed: AssuranceLevel,
    /// The provider the weak login was at.
    used: String,
}

/// Returns the step-up the challenge of `held` stands for, none for a plain
/// chooser.
pub(super) fn step_up(held: &Held) -> Option<StepUp> {
    let step = held.detail.as_ref()?.get(STEP_UP)?;
    Some(StepUp {
        reached: step
            .get("reached")
            .and_then(Value::as_str)
            .and_then(crate::assurance::parse),
        needed: step
            .get("needed")
            .and_then(Value::as_str)
            .and_then(crate::assurance::parse)?,
        used: step.get("used")?.as_str()?.to_owned(),
    })
}

/// Returns the providers the client of `held` may use, or every provider
/// for a management visit, as `/manage` offers them; on a step-up, those
/// that reach the level needed, the one used left out.
fn allowed<'s>(state: &'s AppState, held: &Held) -> Vec<&'s LoginProvider> {
    let stepping = step_up(held);
    let offered = match &held.client {
        Some(client) => state.providers().allowed(&client.upstreams),
        // NOTE: no specification governs this: our own design, a management visit
        // has no client, so it offers every provider the built-in chooser does.
        None => state.providers().iter().collect(),
    };
    match stepping {
        Some(step) => offered
            .into_iter()
            .filter(|provider| provider.name() != step.used && reaches(provider, step.needed))
            .collect(),
        None => offered,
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
pub(super) async fn document(state: &AppState, held: &Held) -> Result<Response, InteractionError> {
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
    let presentation = pending
        .upstream_provider
        .as_deref()
        .map(|chosen| presentation(state, held, chosen));
    let presentation = match presentation {
        Some(found) => Some(found.await?),
        None => None,
    };
    let document = json!({
        "kind": Kind::Login.as_str(),
        "client": held
            .client
            .as_ref()
            .map(|client| client_document(client, &pending.redirect_uri)),
        "upstreams": upstreams,
        "login_hint": pending.asking.login_hint,
        "ui_locales": pending.asking.ui_locales,
        "presentation": presentation,
        "step_up": step_up(held).map(|step| json!({
            "reached": step.reached.map(AssuranceLevel::as_str),
            "needed": step.needed.as_str(),
        })),
        "expires_at": pending.expires_at,
    });
    Ok(crate::admin::no_store(Json(document).into_response()))
}

/// Returns the wallet links of `start` as the UI shows them.
fn wallet(start: &crate::authorize::choose::WalletStart) -> Value {
    json!({
        "link": start.link.as_str(),
        "page": start.page.as_ref().map(url::Url::as_str),
    })
}

/// Returns the state of the wallet presentation the request of `held`
/// waits for at the provider `chosen`: `presented` once the response URI
/// admitted one, `waiting` before, with the links that invoke the wallet
/// and the claims it is asked for.
async fn presentation(
    state: &AppState,
    held: &Held,
    chosen: &str,
) -> Result<Value, InteractionError> {
    let pending = &held.pending;
    let answered = state
        .store()
        .wallet_answered(&pending.upstream_nonce)
        .await?;
    let wallet = state
        .providers()
        .named(chosen)
        .and_then(LoginProvider::wallet);
    let link = wallet.and_then(|login| login.invocation(&pending.upstream_state).ok());
    let page = wallet.and_then(|login| login.upstream().page());
    let claims = wallet.map_or(&[][..], |login| login.upstream().claims());
    Ok(json!({
        "upstream": chosen,
        "state": if answered { "presented" } else { "waiting" },
        "link": link.as_ref().map(url::Url::as_str),
        "page": page.map(url::Url::as_str),
        "claims": claims,
    }))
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
    if held.pending.upstream_provider.is_some() {
        return Err(InteractionError::AlreadyChosen);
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
    // NOTE: HAIP 1.0 §5.1 and OpenID4VP 1.0 §14.2, the wallet is invoked on the same
    // device; its redirect back with the response code is checked against the
    // request cookie at /wallet/complete. No cross-device flow is offered.
    if provider.wallet().is_some() {
        let Some(start) =
            crate::authorize::choose::begin_wallet(&state, &held.pending, provider).await?
        else {
            return Err(InteractionError::AlreadyChosen);
        };
        let details = vec![("upstream", provider.name().to_owned())];
        let accepted = (audit::Event::InteractionAccepted, LOGIN_ROUTE);
        note(&state, held.who(), from, accepted, details).await?;
        let answer = json!({ "wallet": wallet(&start) });
        return Ok(crate::admin::no_store(Json(answer).into_response()));
    }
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
