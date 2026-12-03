// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The interaction API an external login and consent UI calls
//! (`docs/architecture.md` §13.34).
//!
//! The UI's back end reads a challenge, then accepts or rejects it, and gets
//! the `redirect_to` the browser follows back to FerroSMART. It calls as the
//! client `[ferrosmart.interaction] client_id` names, with an access token
//! FerroSMART issued for its own issuer holding [`INTERACTION_SCOPE`]. The
//! person's credentials never reach the UI (RFC 9700 §2.4) and the UI never
//! names the person: the person is the one FerroSMART's upstream login
//! verified, and every decision stays within what FerroSMART offered. No specification governs the API: our own design,
//! since RFC 6749 §4.1.1 leaves to the server how it asks the person.

use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::response::{IntoResponse, Response};
use ferrohealth_server::run::chain;
use ferrohealth_smart::resource::Access;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::openapi::Operation;
use crate::audit::{self, Connected, Happening, RecordFailure};
use crate::authorize::interaction::RETURN_ROUTE;
use crate::authorize::{random, sha256};
use crate::clients::{AuthMethod, Client, Registration};
use crate::config::settings::Interaction;
use crate::server::AppState;
use crate::store::interaction::{Choice, Decision, Kind};
use crate::store::{Pending, Purpose, StoreError};

/// The scope the UI's access token carries. FerroSMART grants it, like its
/// other `system/` scopes, only to a client whose ceiling lists it.
pub const INTERACTION_SCOPE: &str = "system/interaction";

/// One challenge.
pub const CHALLENGE_ROUTE: &str = "/interaction/challenges/{challenge}";
/// The UI's acceptance of a challenge.
pub const ACCEPT_ROUTE: &str = "/interaction/challenges/{challenge}/accept";
/// The UI's rejection of a challenge.
pub const REJECT_ROUTE: &str = "/interaction/challenges/{challenge}/reject";

/// How long the verifier of a decision lives. No specification governs the
/// value: our own design, an authorization code's minute (SMART App Launch
/// 2.2.0, Obtain authorization code, Response).
pub const VERIFIER_SECONDS: i64 = 60;

/// The largest decision the API reads, in bytes. No specification governs
/// the value: our own design.
const DECISION_LIMIT: usize = 16 * 1024;

/// The interaction the guard's audit line records.
const INTERACTION: &str = "interaction";

/// The realm the guard's challenges name.
const REALM: &str = "ferrosmart-interaction";

/// Returns the API's routes, each behind the guard.
pub fn router(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    crate::admin::openapi::routes(table())
        .layer(DefaultBodyLimit::max(DECISION_LIMIT))
        .route_layer(crate::admin::guard::scoped(
            Arc::clone(state),
            INTERACTION,
            INTERACTION_SCOPE,
            REALM,
        ))
}

/// Returns the operations behind the guard.
#[must_use]
pub fn table() -> Vec<Operation> {
    vec![
        Operation::get(CHALLENGE_ROUTE, challenge),
        Operation::post(ACCEPT_ROUTE, accept),
        Operation::post(REJECT_ROUTE, reject),
    ]
}

/// Returns the browser's return, which answers without a token.
#[must_use]
pub fn return_table() -> Vec<Operation> {
    vec![Operation::get(
        RETURN_ROUTE,
        crate::authorize::interaction::interaction_return,
    )]
}

/// Why an interaction request is refused, each answered with its status
/// and an error code.
#[derive(Debug, thiserror::Error)]
pub enum InteractionError {
    /// No such challenge: unknown, expired, used, or the deployment has no
    /// `[ferrosmart.interaction]`. One answer for each, so the UI learns
    /// nothing about a challenge it does not hold.
    #[error("no such challenge")]
    NotFound,
    /// The token is not the configured UI client's, or that client is not an
    /// administrator's `private_key_jwt` client.
    #[error("the token is not the interaction client's")]
    OtherClient,
    /// The body is no decision.
    #[error("the body is no decision")]
    Unreadable(#[source] JsonRejection),
    /// The decision keeps a scope FerroSMART did not offer.
    #[error("a scope is outside the offer")]
    OutsideOffer,
    /// The decision remembers a consent the client may not have remembered.
    #[error("the consent to an app that registered itself is never remembered")]
    RememberRefused,
    /// No verifier could be drawn.
    #[error("no verifier can be drawn")]
    Random(#[source] aws_lc_rs::error::Unspecified),
    /// The store failed.
    #[error("the store cannot be read or written")]
    Store(#[from] StoreError),
    /// The decision could not be committed with its record.
    #[error("the decision cannot be recorded")]
    Record(#[from] RecordFailure),
}

impl InteractionError {
    /// The status and the error code.
    const fn code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            // NOTE: RFC 6750 §3.1, a token that lacks the privilege is refused
            // with insufficient_scope.
            Self::OtherClient => (StatusCode::FORBIDDEN, "insufficient_scope"),
            Self::Unreadable(_) | Self::RememberRefused => {
                (StatusCode::BAD_REQUEST, "invalid_request")
            }
            // NOTE: RFC 6749 §4.1.2.1, invalid_scope names a scope outside what
            // may be granted.
            Self::OutsideOffer => (StatusCode::BAD_REQUEST, "invalid_scope"),
            Self::Random(_) | Self::Store(_) | Self::Record(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "server_error")
            }
        }
    }
}

impl IntoResponse for InteractionError {
    fn into_response(self) -> Response {
        let (status, error) = self.code();
        let body = if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %chain(&self), "an interaction request failed");
            json!({ "error": error })
        } else {
            json!({ "error": error, "error_description": self.to_string() })
        };
        crate::admin::no_store((status, Json(body)).into_response())
    }
}

/// A challenge the UI holds: the request it stands for, its client, and the
/// UI's own client.
struct Held {
    /// The pending request, its person logged in.
    pending: Pending,
    /// The request's client.
    client: Client,
    /// The UI's client.
    ui: String,
}

/// Returns the challenge `challenge` the caller `access` holds, or why the
/// request is refused.
async fn held(
    state: &AppState,
    access: &Access,
    challenge: &str,
) -> Result<Held, InteractionError> {
    let ui = interface(state, access).await?;
    let pending = state
        .store()
        .challenged(&sha256(challenge))
        .await?
        .filter(|pending| pending.subject.is_some() && pending.purpose == Purpose::Authorize)
        .ok_or(InteractionError::NotFound)?;
    let client = match &pending.client_id {
        Some(client_id) => state.store().client(client_id).await?,
        None => None,
    }
    .ok_or(InteractionError::NotFound)?;
    Ok(Held {
        pending,
        client,
        ui: ui.client_id.clone(),
    })
}

/// Returns the configured UI when `access` is its client's: an enabled
/// client an administrator registered with `private_key_jwt`.
async fn interface<'a>(
    state: &'a AppState,
    access: &Access,
) -> Result<&'a Interaction, InteractionError> {
    let ui = state
        .settings()
        .interaction
        .as_ref()
        .ok_or(InteractionError::NotFound)?;
    let caller = access.caller().and_then(|caller| caller.client_id());
    if caller != Some(ui.client_id.as_str()) {
        return Err(InteractionError::OtherClient);
    }
    // NOTE: our own design, the exact-reads rule: the UI's registration is read on
    // every request, so a disabled or re-registered client is refused at once.
    let registered = state.store().client(&ui.client_id).await?;
    let held_to_it = registered.is_some_and(|client| {
        matches!(client.registration, Registration::Administered { .. })
            && client.auth_method == AuthMethod::PrivateKeyJwt
    });
    if !held_to_it {
        tracing::warn!(
            client_id = %ui.client_id,
            "the interaction client is not an administrator's private_key_jwt client"
        );
        return Err(InteractionError::OtherClient);
    }
    Ok(ui)
}

/// `GET {issuer}/interaction/challenges/{challenge}`: what the UI shows.
async fn challenge(
    State(state): State<Arc<AppState>>,
    Path(challenge): Path<String>,
    access: Access,
) -> Result<Response, InteractionError> {
    let Held {
        pending, client, ..
    } = held(&state, &access, &challenge).await?;
    let subject = pending.subject.as_deref().unwrap_or_default();
    let remembered = state
        .store()
        .remembered(subject, &client.client_id, &pending.audience)
        .await?
        .is_some();
    let offered: Vec<&str> = offered(&pending);
    let (locale, words) = crate::pages::scope_words(&pending, &offered);
    let scopes: Vec<Value> = offered
        .iter()
        .zip(words)
        .map(|(scope, words)| {
            json!({
                "scope": scope,
                "fixed": crate::scopes::is_fixed(scope),
                "words": words.words,
                "operations": words.operations,
            })
        })
        .collect();
    let about = client.shown_about(&pending.redirect_uri);
    let consent_text = &state.settings().branding.consent_text;
    let document = json!({
        "kind": Kind::Consent.as_str(),
        "client": {
            "client_id": client.client_id,
            "client_name": client.name,
            "client_uri": about.home.as_ref().map(url::Url::as_str),
            "logo_uri": about.logo.as_ref().map(url::Url::as_str),
            "policy_uri": about.policy.as_ref().map(url::Url::as_str),
            "tos_uri": about.terms.as_ref().map(url::Url::as_str),
            "registered_by": if client.registered_itself() { "self" } else { "admin" },
        },
        "person": { "name": pending.display_name },
        "aud": pending.audience,
        "locale": locale,
        "scopes": scopes,
        "remembered": remembered,
        "remember_allowed": !client.registered_itself(),
        "prompt": pending.asking.prompt.values().split(' ').filter(|value| !value.is_empty()).collect::<Vec<_>>(),
        "consent_text": (!consent_text.is_empty()).then_some(consent_text),
        "expires_at": pending.expires_at,
    });
    Ok(crate::admin::no_store(Json(document).into_response()))
}

/// The body of `POST .../accept`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Acceptance {
    /// The resource scopes the person kept, space-separated (RFC 6749
    /// §3.3); the fixed scopes FerroSMART offered are granted either way.
    scope: String,
    /// Whether the person asked to remember the consent.
    remember: bool,
}

/// `POST {issuer}/interaction/challenges/{challenge}/accept`.
async fn accept(
    State(state): State<Arc<AppState>>,
    Connected(from): Connected,
    Path(challenge): Path<String>,
    access: Access,
    body: Result<Json<Acceptance>, JsonRejection>,
) -> Result<Response, InteractionError> {
    let held = held(&state, &access, &challenge).await?;
    let Json(acceptance) = body.map_err(InteractionError::Unreadable)?;
    let offer = offered(&held.pending);
    let kept: Vec<&str> = acceptance
        .scope
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .collect();
    if kept.iter().any(|scope| !offer.contains(scope)) {
        refuse(&state, &held, from, "a scope outside the offer").await?;
        return Err(InteractionError::OutsideOffer);
    }
    // NOTE: RFC 7591 §5, an app that registered itself asserts its own metadata,
    // so a consent to it is never remembered.
    if acceptance.remember && held.client.registered_itself() {
        refuse(
            &state,
            &held,
            from,
            "remember for an app that registered itself",
        )
        .await?;
        return Err(InteractionError::RememberRefused);
    }
    let decision = Decision {
        choice: Choice::Accept,
        scope: kept.join(" "),
        remember: acceptance.remember,
        interaction_client: held.ui.clone(),
    };
    decide(&state, &challenge, &held, decision, from).await
}

/// `POST {issuer}/interaction/challenges/{challenge}/reject`.
async fn reject(
    State(state): State<Arc<AppState>>,
    Connected(from): Connected,
    Path(challenge): Path<String>,
    access: Access,
) -> Result<Response, InteractionError> {
    let held = held(&state, &access, &challenge).await?;
    let decision = Decision {
        choice: Choice::Reject,
        scope: String::new(),
        remember: false,
        interaction_client: held.ui.clone(),
    };
    decide(&state, &challenge, &held, decision, from).await
}

/// Returns the scopes FerroSMART offered for `pending`.
fn offered(pending: &Pending) -> Vec<&str> {
    pending
        .offered_scope
        .as_deref()
        .unwrap_or_default()
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .collect()
}

/// Returns the record of `event` for the challenge `held`, sent from `from`
/// to `endpoint`, with `details` after the request's client.
fn happening<'a>(
    state: &'a AppState,
    held: &'a Held,
    event: audit::Event,
    from: IpAddr,
    endpoint: &'a url::Url,
    details: Vec<(&'static str, String)>,
) -> Happening<'a> {
    let mut all = vec![("client", held.client.client_id.clone())];
    all.extend(details);
    Happening {
        event,
        issuer: &state.settings().issuer,
        client_id: Some(&held.ui),
        subject: held.pending.subject.as_deref(),
        from,
        endpoint,
        details: all,
    }
}

/// Records that the UI's decision for `held` was refused for `reason`.
async fn refuse(
    state: &AppState,
    held: &Held,
    from: IpAddr,
    reason: &str,
) -> Result<(), InteractionError> {
    let endpoint = state.settings().endpoint_url(ACCEPT_ROUTE);
    let refused = happening(
        state,
        held,
        audit::Event::InteractionRefused,
        from,
        &endpoint,
        vec![("reason", reason.to_owned())],
    );
    let lane = state.audit();
    let row = lane.row(
        &audit::happened(&refused),
        audit::Event::InteractionRefused.code(),
        refused.subject,
        refused.client_id,
    )?;
    lane.record(state.store(), &row).await?;
    Ok(())
}

/// Uses up `challenge` with `decision` under a fresh verifier, commits it
/// with its record, and answers the `redirect_to` the browser follows.
async fn decide(
    state: &AppState,
    challenge: &str,
    held: &Held,
    decision: Decision,
    from: IpAddr,
) -> Result<Response, InteractionError> {
    let verifier = random().map_err(InteractionError::Random)?;
    let expires_at = crate::authorize::now().saturating_add(VERIFIER_SECONDS);
    let mut tx = state.store().begin().await?;
    if !tx
        .decide(
            &sha256(challenge),
            &decision,
            (&sha256(&verifier), expires_at),
        )
        .await?
    {
        return Err(InteractionError::NotFound);
    }
    let (event, route, details) = match decision.choice {
        Choice::Accept => (
            audit::Event::InteractionAccepted,
            ACCEPT_ROUTE,
            vec![
                ("scope", decision.scope.clone()),
                ("remember", decision.remember.to_string()),
            ],
        ),
        Choice::Reject => (audit::Event::InteractionRejected, REJECT_ROUTE, Vec::new()),
    };
    let endpoint = state.settings().endpoint_url(route);
    let record = happening(state, held, event, from, &endpoint, details);
    state.audit().commit_happening(tx, &record).await?;
    let mut redirect_to = state.settings().endpoint_url(RETURN_ROUTE);
    redirect_to
        .query_pairs_mut()
        .append_pair("verifier", &verifier);
    Ok(crate::admin::no_store(
        Json(json!({ "redirect_to": redirect_to.as_str() })).into_response(),
    ))
}
