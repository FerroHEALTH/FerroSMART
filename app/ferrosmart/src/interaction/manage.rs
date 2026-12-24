// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The management page through the interaction API (`docs/architecture.md`
//! §13.34).
//!
//! `{issuer}/manage` stays the `management_endpoint` (SMART App Launch
//! 2.2.0, Conformance, Metadata): it logs the person in upstream and hands
//! the UI a `manage` challenge bound to them. The challenge lives until its
//! request lapses or the UI ends it; the UI lists the apps the person
//! allowed and their recent patients, and disconnects or forgets them, each
//! call committed with the record the built-in page writes. Every call acts
//! on the logged-in person's own data alone. No specification governs the
//! API: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::words::worded;
use super::{InteractionError, Who, refuse_as};
use crate::authorize::sha256;
use crate::server::AppState;
use crate::store::interaction::{Challenged, Kind};
use crate::store::{Pending, Purpose};

/// Disconnecting one app from the person.
pub const DISCONNECT_ROUTE: &str = "/interaction/challenges/{challenge}/disconnect";
/// Forgetting the person's recent patients.
pub const FORGET_ROUTE: &str = "/interaction/challenges/{challenge}/forget";
/// Ending the management challenge.
pub const DONE_ROUTE: &str = "/interaction/challenges/{challenge}/done";

/// A request on a management challenge: the person it is bound to.
pub struct OnManage {
    /// The state.
    state: Arc<AppState>,
    /// The address the request came from.
    from: IpAddr,
    /// The management visit, its person logged in.
    pending: Pending,
    /// The person's pairwise subject.
    subject: String,
    /// The UI's client.
    ui: String,
}

impl std::fmt::Debug for OnManage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnManage").finish_non_exhaustive()
    }
}

/// Returns the management challenge `challenge`, held by the UI's client
/// `ui`, when it is one whose person logged in.
///
/// # Errors
/// Returns [`InteractionError::Store`] when the store cannot be read.
pub(super) async fn held(
    state: &Arc<AppState>,
    from: IpAddr,
    challenge: &str,
    ui: &str,
) -> Result<Option<OnManage>, InteractionError> {
    let held = state.store().challenged(&sha256(challenge)).await?;
    let Some(Challenged {
        pending,
        kind: Kind::Manage,
        ..
    }) = held
    else {
        return Ok(None);
    };
    let Some(subject) = pending
        .subject
        .clone()
        .filter(|_| pending.purpose == Purpose::Manage)
    else {
        return Ok(None);
    };
    Ok(Some(OnManage {
        state: Arc::clone(state),
        from,
        pending,
        subject,
        ui: ui.to_owned(),
    }))
}

impl axum::extract::FromRequestParts<Arc<AppState>> for OnManage {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        match super::Answering::from_request_parts(parts, state).await? {
            super::Answering::Manage(on) => Ok(*on),
            _ => Err(InteractionError::NotFound.into_response()),
        }
    }
}

/// Returns the `manage` challenge of `on`: the person's name, the apps they
/// allowed, remembered or holding live access with each scope in the words
/// of the request's language, and how many recent patients they keep.
///
/// # Errors
/// Returns [`InteractionError::Store`] when the store cannot be read.
pub(super) async fn document(on: &OnManage) -> Result<Response, InteractionError> {
    let (apps, recent) = crate::authorize::manage::listed(&on.state, &on.subject).await?;
    let ui_locales = on.pending.asking.ui_locales.as_deref().unwrap_or_default();
    let (locale, _) = worded(ui_locales, &[]);
    let apps: Vec<Value> = apps
        .iter()
        .map(|app| {
            let servers: Vec<Value> = app
                .servers
                .iter()
                .map(|(audience, held)| {
                    let held: Vec<&str> = held.iter().map(String::as_str).collect();
                    let (_, scopes) = worded(ui_locales, &held);
                    json!({ "aud": audience, "scopes": scopes })
                })
                .collect();
            json!({
                "client_id": app.client_id,
                "client_name": app.name,
                "servers": servers,
                "remembered": app.remembered,
                "access": app.access.map(crate::store::grant::Access::as_str),
                "organisation": app.organisation,
                "first_party": app.first_party,
            })
        })
        .collect();
    let document = json!({
        "kind": Kind::Manage.as_str(),
        "person": { "name": on.pending.display_name, "sub": on.subject },
        "locale": locale,
        "apps": apps,
        "recent_patients": recent,
        // NOTE: RFC 9068 §4, a resource server validates the token itself, so access
        // already handed out ends with its token.
        "access_token_lifetime": on.state.settings().access_token_lifetime.as_secs(),
        "expires_at": on.pending.expires_at,
    });
    Ok(crate::admin::no_store(Json(document).into_response()))
}

/// The body of `POST .../disconnect`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Disconnection {
    /// The app to disconnect from the person.
    client_id: String,
}

/// `POST {issuer}/interaction/challenges/{challenge}/disconnect`: forgets the
/// person's remembered consent to the app and revokes its grants and tokens
/// about them, as the built-in page's Disconnect does.
///
/// # Errors
/// Returns the [`InteractionError`] of a challenge the caller does not hold,
/// a body that is no disconnection, an app the person never allowed, which
/// is recorded, or a change that could not be recorded.
pub async fn disconnect(
    on: OnManage,
    body: Result<Json<Disconnection>, JsonRejection>,
) -> Result<Response, InteractionError> {
    let Json(asked) = body.map_err(InteractionError::Unreadable)?;
    let (apps, _) = crate::authorize::manage::listed(&on.state, &on.subject).await?;
    // NOTE: our own design, the challenge is bound to its person, so an app that
    // holds nothing of theirs is another person's to disconnect.
    if !apps.iter().any(|app| app.client_id == asked.client_id) {
        let who = Who {
            ui: &on.ui,
            app: Some(&asked.client_id),
            subject: Some(&on.subject),
        };
        refuse_as(&on.state, who, on.from, "an app the person never allowed").await?;
        return Err(InteractionError::NotTheirs);
    }
    crate::authorize::manage::disconnect(&on.state, &on.subject, &asked.client_id, on.from).await?;
    document(&on).await
}

/// `POST {issuer}/interaction/challenges/{challenge}/forget`: forgets the
/// person's recent patients, as the built-in page does.
///
/// # Errors
/// Returns the [`InteractionError`] of a challenge the caller does not hold
/// or a change that could not be recorded.
pub async fn forget(on: OnManage) -> Result<Response, InteractionError> {
    crate::authorize::manage::forget_recent(&on.state, &on.subject, on.from).await?;
    document(&on).await
}

/// `POST {issuer}/interaction/challenges/{challenge}/done`: ends the
/// management visit and its challenge.
///
/// # Errors
/// Returns the [`InteractionError`] of a challenge the caller does not hold
/// or a store that failed.
pub async fn done(on: OnManage) -> Result<Response, InteractionError> {
    on.state.store().finish(&on.pending.id).await?;
    Ok(crate::admin::no_store(
        StatusCode::NO_CONTENT.into_response(),
    ))
}
