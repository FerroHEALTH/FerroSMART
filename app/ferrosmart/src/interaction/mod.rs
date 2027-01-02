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

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, FromRequestParts as _, Path};
use axum::response::{IntoResponse, Response};
use ferrohealth_server::run::chain;
use ferrohealth_smart::resource::Access;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

pub mod context;
pub mod login;
pub mod logout;
pub mod manage;
pub mod words;

use crate::admin::openapi::Operation;
use crate::audit::{self, Connected, Happening, RecordFailure};
use crate::authorize::callback::{Asked, standing};
use crate::authorize::interaction::RETURN_ROUTE;
use crate::authorize::{random, sha256};
use crate::clients::{AuthMethod, Client, Registration};
use crate::config::settings::Interaction;
use crate::picker::choice::{self, ChoiceError, Chosen};
use crate::picker::reason::Reason;
use crate::server::AppState;
use crate::store::interaction::{Challenged, Choice, Decision, Kind};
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
            ferrohealth_smart::guard::Requirement::Scope(INTERACTION_SCOPE.to_owned()),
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
        Operation::get(context::PATIENTS_ROUTE, context::patients),
        Operation::get(context::ENCOUNTERS_ROUTE, context::encounters),
        Operation::post(login::LOGIN_ROUTE, login::login),
        Operation::post(manage::DISCONNECT_ROUTE, manage::disconnect),
        Operation::post(manage::FORGET_ROUTE, manage::forget),
        Operation::post(manage::DONE_ROUTE, manage::done),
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
    #[error(
        "a consent is never remembered for an app that registered itself or by a representative"
    )]
    RememberRefused,
    /// The operation does not take a challenge of this kind.
    #[error("the challenge is not of the kind this operation takes")]
    OtherKind,
    /// The wallet login the UI chose could not begin.
    #[error(transparent)]
    Wallet(#[from] crate::authorize::choose::WalletStartError),
    /// The login names a provider for a request that chose one already.
    #[error("a provider is chosen already")]
    AlreadyChosen,
    /// The management call names an app that holds nothing of the person's.
    #[error("the app holds no consent or access of the person")]
    NotTheirs,
    /// The login names an upstream provider the client may not use.
    #[error("the client may not use the upstream provider")]
    UnknownUpstream,
    /// The decision keeps scopes or remembers a consent where a basis
    /// already answers the consent.
    #[error("the request asks no consent decision")]
    ConsentNotAsked,
    /// A patient, encounter or purpose choice is refused or failed.
    #[error(transparent)]
    Choice(#[from] ChoiceError),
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
            Self::NotFound | Self::Choice(ChoiceError::Lapsed) => {
                (StatusCode::NOT_FOUND, "not_found")
            }
            // NOTE: RFC 6750 §3.1, a token that lacks the privilege is refused
            // with insufficient_scope.
            Self::OtherClient => (StatusCode::FORBIDDEN, "insufficient_scope"),
            Self::Unreadable(_)
            | Self::RememberRefused
            | Self::ConsentNotAsked
            | Self::OtherKind
            | Self::UnknownUpstream
            | Self::AlreadyChosen
            | Self::Choice(ChoiceError::Invalid(_)) => (StatusCode::BAD_REQUEST, "invalid_request"),
            // NOTE: RFC 6749 §4.1.2.1, access_denied: the server denies the choice.
            Self::Choice(ChoiceError::Denied(_)) | Self::NotTheirs => {
                (StatusCode::FORBIDDEN, "access_denied")
            }
            // NOTE: our own design: the person may choose it once they say why.
            Self::Choice(ChoiceError::ReasonRequired) => (StatusCode::FORBIDDEN, "reason_required"),
            // NOTE: RFC 6585 §4, the person asked too often in a given time.
            Self::Choice(ChoiceError::TooMany) => {
                (StatusCode::TOO_MANY_REQUESTS, "too_many_lookups")
            }
            // NOTE: RFC 9110 §15.6.3, the resource server's failure is a bad gateway,
            // never an empty answer.
            Self::Choice(ChoiceError::Picker(_)) => (StatusCode::BAD_GATEWAY, "server_error"),
            // NOTE: RFC 6749 §4.1.2.1, invalid_scope names a scope outside what
            // may be granted.
            Self::OutsideOffer => (StatusCode::BAD_REQUEST, "invalid_scope"),
            Self::Random(_)
            | Self::Store(_)
            | Self::Record(_)
            | Self::Wallet(_)
            | Self::Choice(ChoiceError::Store(_)) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "server_error")
            }
        }
    }
}

impl IntoResponse for InteractionError {
    fn into_response(self) -> Response {
        let (status, error) = self.code();
        let body = if status.is_server_error() {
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
    /// The pending request: its person logged in for a consent, not yet for
    /// a login.
    pending: Pending,
    /// The screen the challenge stands for.
    kind: Kind,
    /// What an `error` challenge shows.
    detail: Option<Value>,
    /// The request's client; none for a management visit's login.
    client: Option<Client>,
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
    let Challenged {
        pending,
        kind,
        detail,
    } = state
        .store()
        .challenged(&sha256(challenge))
        .await?
        .filter(|held| {
            let pending = &held.pending;
            match held.kind {
                Kind::Consent => pending.purpose == Purpose::Authorize && pending.subject.is_some(),
                Kind::Login => {
                    matches!(pending.purpose, Purpose::Authorize | Purpose::Manage)
                        && pending.subject.is_none()
                        && pending.upstream_provider.as_deref().is_none_or(|chosen| {
                            state
                                .providers()
                                .named(chosen)
                                .is_some_and(|provider| provider.wallet().is_some())
                        })
                }
                Kind::Error => true,
                Kind::Logout | Kind::Manage => false,
            }
        })
        .ok_or(InteractionError::NotFound)?;
    // NOTE: our own design, a management visit's login has no client; every
    // other challenge's request names one that is still registered.
    let client = match &pending.client_id {
        Some(client_id) => Some(
            state
                .store()
                .client(client_id)
                .await?
                .ok_or(InteractionError::NotFound)?,
        ),
        None if pending.purpose == Purpose::Manage => None,
        None => return Err(InteractionError::NotFound),
    };
    Ok(Held {
        pending,
        kind,
        detail,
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
    let ui = &state.settings().interaction;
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

/// A request on one challenge: the state, the address it came from, the
/// challenge the path names and what the caller holds by it.
pub struct OnChallenge {
    /// The state.
    state: Arc<AppState>,
    /// The address the request came from.
    from: IpAddr,
    /// The challenge the path names.
    challenge: String,
    /// The request the challenge stands for.
    held: Held,
}

impl std::fmt::Debug for OnChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnChallenge").finish_non_exhaustive()
    }
}

impl axum::extract::FromRequestParts<Arc<AppState>> for OnChallenge {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        match Answering::from_request_parts(parts, state).await? {
            Answering::Authorization(on) => Ok(*on),
            Answering::Logout(_) | Answering::Manage(_) => {
                Err(InteractionError::NotFound.into_response())
            }
        }
    }
}

/// Returns the challenge the path of `parts` names, the address the request
/// came from and the caller's access.
async fn asking(
    parts: &mut http::request::Parts,
    state: &Arc<AppState>,
) -> Result<(String, IpAddr, Access), Box<Response>> {
    let Path(params) =
        Path::<std::collections::BTreeMap<String, String>>::from_request_parts(parts, state)
            .await
            .map_err(|refused| Box::new(refused.into_response()))?;
    let Connected(from) = Connected::from_request_parts(parts, state)
        .await
        .map_err(|refused| Box::new(refused.into_response()))?;
    let access = Access::from_request_parts(parts, state)
        .await
        .map_err(|refused| Box::new(refused.into_response()))?;
    let challenge = params.get("challenge").cloned().unwrap_or_default();
    Ok((challenge, from, access))
}

/// A request on a challenge that may stand for an authorization request or
/// for a logout.
#[derive(Debug)]
pub enum Answering {
    /// A challenge of an authorization request.
    Authorization(Box<OnChallenge>),
    /// A challenge of a logout.
    Logout(Box<logout::OnLogout>),
    /// A challenge of the management page.
    Manage(Box<manage::OnManage>),
}

impl axum::extract::FromRequestParts<Arc<AppState>> for Answering {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let (challenge, from, access) = asking(parts, state).await.map_err(|refused| *refused)?;
        match held(state, &access, &challenge).await {
            Ok(held) => Ok(Self::Authorization(Box::new(OnChallenge {
                state: Arc::clone(state),
                from,
                challenge,
                held,
            }))),
            Err(InteractionError::NotFound) => {
                let ui = interface(state, &access)
                    .await
                    .map_err(IntoResponse::into_response)?;
                let managed = manage::held(state, from, &challenge, &ui.client_id)
                    .await
                    .map_err(IntoResponse::into_response)?;
                if let Some(on) = managed {
                    return Ok(Self::Manage(Box::new(on)));
                }
                let logout = state
                    .store()
                    .logout_challenged(&sha256(&challenge))
                    .await
                    .map_err(|error| InteractionError::Store(error).into_response())?
                    .ok_or_else(|| InteractionError::NotFound.into_response())?;
                Ok(Self::Logout(Box::new(logout::OnLogout {
                    state: Arc::clone(state),
                    from,
                    challenge,
                    logout,
                    ui: ui.client_id.clone(),
                })))
            }
            Err(error) => Err(error.into_response()),
        }
    }
}

/// `GET {issuer}/interaction/challenges/{challenge}`: what the UI shows.
async fn challenge(answering: Answering) -> Result<Response, InteractionError> {
    let on = match answering {
        Answering::Authorization(on) => *on,
        Answering::Logout(on) => return logout::document(&on).await,
        Answering::Manage(on) => return manage::document(&on).await,
    };
    let OnChallenge {
        state, from, held, ..
    } = on;
    match held.kind {
        Kind::Login => return login::document(&state, &held).await,
        Kind::Error => return Ok(error_document(&held)),
        Kind::Logout | Kind::Manage => return Err(InteractionError::NotFound),
        Kind::Consent => {}
    }
    let offer = offered(&held.pending);
    let client = consent_only(&held)?.clone();
    let basis = standing(&state, &asked(&held, &client, &offer)).await?;
    let shown = choice::shown(&state, &held.pending, from)
        .await
        .map_err(ChoiceError::Picker)?;
    let Held { pending, .. } = held;
    let subject = pending.subject.as_deref().unwrap_or_default();
    let represented = crate::picker::representative::is(&state, &pending);
    let remembered = state
        .store()
        .remembered(subject, &client.client_id, &pending.audience)
        .await?
        .filter(|_| !represented);
    let offered: Vec<&str> = offered(&pending);
    // NOTE: docs/architecture.md §13.6 item 6, a remembered consent the request
    // still asks about (RFC 8252 §8.6) starts from the scopes it kept.
    let remembered_scopes: Vec<&str> = remembered.as_deref().map_or_else(Vec::new, |kept| {
        offered
            .iter()
            .copied()
            .filter(|scope| kept.split(' ').any(|held| held == *scope))
            .collect()
    });
    let (locale, scopes) = words::worded(
        pending.asking.ui_locales.as_deref().unwrap_or_default(),
        &offered,
    );
    let consent_text = &state.settings().branding.consent_text;
    let mut document = json!({
        "kind": Kind::Consent.as_str(),
        "consent": basis.is_none(),
        "basis": basis.map(crate::authorize::consent::Basis::code),
        "client": client_document(&client, &pending.redirect_uri),
        "person": { "name": pending.display_name },
        "aud": pending.audience,
        "locale": locale,
        "scopes": scopes,
        "remembered": remembered.is_some(),
        "remembered_scopes": remembered_scopes,
        "remember_allowed": !represented && !client.registered_itself(),
        "fhir_user_unknown": crate::authorize::consent::fhir_user_unknown(&pending),
        "prompt": pending.asking.prompt.values().split(' ').filter(|value| !value.is_empty()).collect::<Vec<_>>(),
        "consent_text": (!consent_text.is_empty()).then_some(consent_text),
        "expires_at": pending.expires_at,
    });
    if let (Some(members), Value::Object(context)) = (document.as_object_mut(), shown) {
        members.extend(context);
    }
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
    /// The patient the person chose, when the request needs one.
    patient: Option<String>,
    /// The encounter the person chose, when the request asks for one.
    encounter: Option<String>,
    /// The purpose of use's code, at a base that lists purposes.
    purpose: Option<String>,
    /// Why the person opens the record, when the server asked for a reason.
    reason: Option<Reason>,
}

/// `POST {issuer}/interaction/challenges/{challenge}/accept`.
async fn accept(
    answering: Answering,
    body: Result<Json<Acceptance>, JsonRejection>,
) -> Result<Response, InteractionError> {
    let on = match answering {
        Answering::Authorization(on) => *on,
        Answering::Logout(on) => return logout::decided(*on, Choice::Accept).await,
        Answering::Manage(_) => return Err(InteractionError::OtherKind),
    };
    let OnChallenge {
        state,
        from,
        challenge,
        held,
    } = on;
    consent_only(&held)?;
    let Json(acceptance) = body.map_err(InteractionError::Unreadable)?;
    // NOTE: SMART App Launch 2.2.0, Scopes and Launch Context, Standalone apps, an
    // accept without an encounter takes launch/encounter out of the offer.
    let without_encounter =
        choice::needs(&state, &held.pending).encounter && acceptance.encounter.is_none();
    let offer: Vec<&str> = offered(&held.pending)
        .into_iter()
        .filter(|scope| !(without_encounter && *scope == "launch/encounter"))
        .collect();
    let client = consent_only(&held)?.clone();
    let basis = standing(&state, &asked(&held, &client, &offer)).await?;
    let kept: Vec<&str> = acceptance
        .scope
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .collect();
    if basis.is_some() && (!kept.is_empty() || acceptance.remember) {
        refuse(
            &state,
            &held,
            from,
            "a consent decision the request does not ask for",
        )
        .await?;
        return Err(InteractionError::ConsentNotAsked);
    }
    if kept.iter().any(|scope| !offer.contains(scope)) {
        refuse(&state, &held, from, "a scope outside the offer").await?;
        return Err(InteractionError::OutsideOffer);
    }
    // NOTE: RFC 7591 §5, an app that registered itself asserts its own metadata,
    // so a consent to it is never remembered. A representative's is for one record.
    let represented = crate::picker::representative::is(&state, &held.pending);
    if acceptance.remember && (represented || client.registered_itself()) {
        refuse(
            &state,
            &held,
            from,
            if represented {
                "remember for a representative"
            } else {
                "remember for an app that registered itself"
            },
        )
        .await?;
        return Err(InteractionError::RememberRefused);
    }
    let chosen = Chosen {
        patient: acceptance.patient.as_deref(),
        encounter: acceptance.encounter.as_deref(),
        purpose: acceptance.purpose.as_deref(),
        reason: acceptance.reason.as_ref(),
    };
    match choice::choose(&state, &held.pending, from, chosen).await {
        Ok(_) => {}
        Err(refused @ (ChoiceError::Invalid(reason) | ChoiceError::Denied(reason))) => {
            refuse(&state, &held, from, reason).await?;
            return Err(refused.into());
        }
        Err(error) => return Err(error.into()),
    }
    let decision = Decision {
        choice: Choice::Accept,
        scope: kept.join(" "),
        remember: acceptance.remember,
        interaction_client: held.ui.clone(),
        basis: Some(
            basis
                .map_or("page", crate::authorize::consent::Basis::code)
                .to_owned(),
        ),
        upstream: None,
    };
    decide(&state, &challenge, held.who(), decision, from).await
}

/// Returns the request of `held` as the consent rules read it, offering
/// `offer`.
fn asked<'a>(held: &'a Held, client: &'a Client, offer: &'a [&'a str]) -> Asked<'a> {
    Asked {
        pending: &held.pending,
        subject: held.pending.subject.as_deref().unwrap_or_default(),
        fhir_user: held.pending.fhir_user.as_deref(),
        roles: &held.pending.roles,
        client,
        offered: offer,
    }
}

/// `POST {issuer}/interaction/challenges/{challenge}/reject`.
async fn reject(answering: Answering) -> Result<Response, InteractionError> {
    let on = match answering {
        Answering::Authorization(on) => *on,
        Answering::Logout(on) => return logout::decided(*on, Choice::Reject).await,
        Answering::Manage(_) => return Err(InteractionError::OtherKind),
    };
    let OnChallenge {
        state,
        from,
        challenge,
        held,
    } = on;
    // NOTE: docs/architecture.md §13.28, a step-up the person turns down ends the
    // request with the refusal of the check; a plain chooser takes no reject.
    if !(held.kind == Kind::Login && login::step_up(&held).is_some()) {
        consent_only(&held)?;
    }
    let decision = Decision {
        choice: Choice::Reject,
        scope: String::new(),
        remember: false,
        interaction_client: held.ui.clone(),
        basis: None,
        upstream: None,
    };
    decide(&state, &challenge, held.who(), decision, from).await
}

/// Returns the RFC 7591 §2 display metadata of `client` the UI shows for a
/// request that redirects to `redirect_uri`, with who registered it.
fn client_document(client: &Client, redirect_uri: &str) -> Value {
    let about = client.shown_about(redirect_uri);
    json!({
        "client_id": client.client_id,
        "client_name": client.name,
        "client_uri": about.home.as_ref().map(url::Url::as_str),
        "logo_uri": about.logo.as_ref().map(url::Url::as_str),
        "policy_uri": about.policy.as_ref().map(url::Url::as_str),
        "tos_uri": about.terms.as_ref().map(url::Url::as_str),
        "registered_by": if client.registered_itself() { "self" } else { "admin" },
    })
}

/// Returns the `error` challenge of `held`: the fault's code, the client's
/// display metadata, and on the no-scope fault the roles that would grant
/// a scope with the way back to the app that carries `access_denied` (RFC
/// 6749 §4.1.2.1).
fn error_document(held: &Held) -> Response {
    let detail = held.detail.clone().unwrap_or_default();
    let document = json!({
        "kind": Kind::Error.as_str(),
        "error": detail.get("error").cloned().unwrap_or(Value::Null),
        "client": held
            .client
            .as_ref()
            .map(|client| client_document(client, &held.pending.redirect_uri)),
        "roles": detail.get("roles").cloned().unwrap_or_else(|| json!([])),
        "redirect_to": detail.get("redirect_to").cloned().unwrap_or(Value::Null),
        "expires_at": held.pending.expires_at,
    });
    crate::admin::no_store(Json(document).into_response())
}

/// Refuses a challenge that is not a consent's.
fn consent_only(held: &Held) -> Result<&Client, InteractionError> {
    match (&held.kind, &held.client) {
        (Kind::Consent, Some(client)) => Ok(client),
        _ => Err(InteractionError::OtherKind),
    }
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

/// Who a decision's record names: the UI's client, the app the request is
/// for, and the person, when known.
#[derive(Debug, Clone, Copy)]
struct Who<'a> {
    /// The UI's client.
    ui: &'a str,
    /// The app.
    app: Option<&'a str>,
    /// The person, by their pairwise subject.
    subject: Option<&'a str>,
}

impl Held {
    /// Returns who a record of this challenge names.
    fn who(&self) -> Who<'_> {
        Who {
            ui: &self.ui,
            app: self.client.as_ref().map(|client| client.client_id.as_str()),
            subject: self.pending.subject.as_deref(),
        }
    }
}

/// Returns the record of `event` naming `who`, sent from `from` to
/// `endpoint`, with `details` after the app.
fn happening<'a>(
    state: &'a AppState,
    who: Who<'a>,
    event: audit::Event,
    from: IpAddr,
    endpoint: &'a url::Url,
    details: Vec<(&'static str, String)>,
) -> Happening<'a> {
    let mut all: Vec<(&'static str, String)> = who
        .app
        .map(|app| ("client", app.to_owned()))
        .into_iter()
        .collect();
    all.extend(details);
    Happening {
        event,
        issuer: &state.settings().issuer,
        client_id: Some(who.ui),
        subject: who.subject,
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
    refuse_as(state, held.who(), from, reason).await
}

/// Records that the UI's call naming `who` was refused for `reason`.
async fn refuse_as(
    state: &AppState,
    who: Who<'_>,
    from: IpAddr,
    reason: &str,
) -> Result<(), InteractionError> {
    let detail = vec![("reason", reason.to_owned())];
    note(
        state,
        who,
        from,
        (audit::Event::InteractionRefused, ACCEPT_ROUTE),
        detail,
    )
    .await
}

/// Records `event` of the UI's call to `route` naming `who`, with
/// `details`, alone in its own commit.
async fn note(
    state: &AppState,
    who: Who<'_>,
    from: IpAddr,
    (event, route): (audit::Event, &str),
    details: Vec<(&'static str, String)>,
) -> Result<(), InteractionError> {
    let endpoint = state.settings().endpoint_url(route);
    let noted = happening(state, who, event, from, &endpoint, details);
    let lane = state.audit();
    let row = lane.row(
        &audit::happened(&noted),
        event.code(),
        noted.subject,
        noted.client_id,
    )?;
    lane.record(state.store(), &row).await?;
    Ok(())
}

/// Uses up `challenge` with `decision` under a fresh verifier, commits it
/// with its record, and answers the `redirect_to` the browser follows.
async fn decide(
    state: &AppState,
    challenge: &str,
    who: Who<'_>,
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
                ("basis", decision.basis.clone().unwrap_or_default()),
            ],
        ),
        Choice::Reject => (audit::Event::InteractionRejected, REJECT_ROUTE, Vec::new()),
        Choice::Login => (
            audit::Event::InteractionAccepted,
            login::LOGIN_ROUTE,
            vec![("upstream", decision.upstream.clone().unwrap_or_default())],
        ),
    };
    let endpoint = state.settings().endpoint_url(route);
    let record = happening(state, who, event, from, &endpoint, details);
    state.audit().commit_happening(tx, &record).await?;
    let mut redirect_to = state.settings().endpoint_url(RETURN_ROUTE);
    redirect_to
        .query_pairs_mut()
        .append_pair("verifier", &verifier);
    Ok(crate::admin::no_store(
        Json(json!({ "redirect_to": redirect_to.as_str() })).into_response(),
    ))
}
