// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The scopes, the roles and the consent words FerroSMART grants by, for
//! the operator console's Scopes, scope detail, consent wording and Roles
//! pages (`docs/architecture.md` §13.27).
//!
//! `GET /admin/scopes` answers each scope FerroSMART can grant in its plain
//! words, `GET /admin/roles` each configured role, and
//! `GET /admin/clients/{client_id}/consent` the scopes the consent page
//! offers a person with a role, drawn by the rule the authorization
//! endpoint uses. Each answers configuration and counts, never a person.
//! No specification governs the routes: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the admin API reads and writes JSON documents whose members take any JSON type"
)]

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::{AdminError, no_store};
use crate::authorize::consent::{FhirUser, offer};
use crate::interaction::words::{ui_locales, worded};
use crate::launch::context::Context;
use crate::server::AppState;

/// The scopes FerroSMART can grant.
pub const SCOPES_ROUTE: &str = "/admin/scopes";
/// The configured roles.
pub const ROLES_ROUTE: &str = "/admin/roles";
/// The scopes the consent page offers for one client.
pub const CONSENT_ROUTE: &str = "/admin/clients/{client_id}/consent";

/// Reads the parameters `known` of `query`, refusing any other.
fn params(query: Option<String>, known: &[&str]) -> Result<crate::form::Params, AdminError> {
    let params = crate::form::Params::parse(query.unwrap_or_default().as_bytes(), &[])?;
    if params.names().any(|name| !known.contains(&name)) {
        return Err(AdminError::Query(
            "the query names a parameter this route does not read",
        ));
    }
    Ok(params)
}

/// `GET /admin/scopes?locale=`: each scope FerroSMART can grant, in the
/// words of the language `locale` names, with the roles and clients that
/// admit it and how many grants that hold live access hold it.
pub(super) async fn scopes(
    State(state): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    let params = params(query, &["locale"])?;
    let store = state.store();
    let (clients, held) = tokio::try_join!(store.registered(), store.grants_by_scope())?;
    let settings = state.settings();
    let mut known: BTreeSet<&str> = crate::discovery::APP_LAUNCH_SCOPES.into_iter().collect();
    known.extend(settings.roles.values().flatten().map(String::as_str));
    known.extend(
        clients
            .iter()
            .flat_map(|registered| registered.client.scopes.iter().map(String::as_str)),
    );
    let listed: Vec<&str> = known.into_iter().collect();
    let (locale, words) = worded(params.get("locale").unwrap_or_default(), &listed);
    let scopes: Vec<Value> = listed
        .iter()
        .zip(words)
        .map(|(scope, mut entry)| {
            let roles: Vec<&String> = settings
                .roles
                .iter()
                .filter(|(_, listed)| crate::scopes::admits(listed, scope))
                .map(|(role, _)| role)
                .collect();
            let admitting: Vec<&str> = clients
                .iter()
                .filter(|registered| crate::scopes::admits(&registered.client.scopes, scope))
                .map(|registered| registered.client.client_id.as_str())
                .collect();
            let grants: i64 = held
                .iter()
                .filter(|(granted, _)| {
                    granted.as_str() == *scope || crate::scopes::covers(scope, granted)
                })
                .map(|(_, count)| count)
                .sum();
            if let Some(object) = entry.as_object_mut() {
                object.insert(String::from("roles"), json!(roles));
                object.insert(String::from("clients"), json!(admitting));
                object.insert(String::from("grants"), Value::from(grants));
            }
            entry
        })
        .collect();
    Ok(no_store(
        Json(json!({ "locales": ui_locales(), "locale": locale, "scopes": scopes }))
            .into_response(),
    ))
}

/// `GET /admin/roles`: each configured role with its scopes and how many
/// people's newest grant carries it, and each provider with the claims it
/// reads roles and `fhirUser` from.
pub(super) async fn roles(
    State(state): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    params(query, &[])?;
    let people = state.store().people_by_role().await?;
    let settings = state.settings();
    let roles: Vec<Value> = settings
        .roles
        .iter()
        .map(|(role, scopes)| {
            json!({
                "role": role,
                "scopes": scopes,
                "people": people.get(role).copied().unwrap_or(0),
            })
        })
        .collect();
    let upstreams: Vec<Value> = settings
        .upstreams
        .iter()
        .map(|upstream| {
            json!({
                "name": upstream.name,
                "label": upstream.label,
                "role_claims": upstream.role_claims,
                "fhir_user_claim": upstream.fhir_user_claim,
            })
        })
        .collect();
    Ok(no_store(
        Json(json!({ "roles": roles, "upstreams": upstreams })).into_response(),
    ))
}

/// `GET /admin/clients/{client_id}/consent?role=&locale=`: the scopes the
/// consent page offers a person who holds `role` when the client asks for
/// its whole ceiling in an EHR launch with a patient and an encounter, in
/// the words of the language `locale` names.
pub(super) async fn consent(
    State(state): State<Arc<AppState>>,
    Path(client_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    let params = params(query, &["role", "locale"])?;
    let settings = state.settings();
    let role = params
        .get("role")
        .filter(|role| settings.roles.contains_key(*role))
        .ok_or(AdminError::Query("`role` names no configured role"))?;
    let Some(registered) = state.store().registered_client(&client_id).await? else {
        return Err(AdminError::NotFound(client_id));
    };
    let client = registered.client;
    // NOTE: SMART App Launch 2.2.0, EHR Launch, the EHR puts the patient and the
    // encounter in context, so every launch scope the ceiling lists can be offered.
    let context = Context {
        patient: Some(String::from("preview")),
        encounter: Some(String::from("preview")),
        ..Context::default()
    };
    let offered = offer(
        &client.scopes.join(" "),
        &client,
        &[role.to_owned()],
        &settings.roles,
        FhirUser::Present,
        Some(&context),
        crate::picker::Reach::Nothing,
    );
    let offered: Vec<&str> = offered.iter().map(String::as_str).collect();
    let (locale, scopes) = worded(params.get("locale").unwrap_or_default(), &offered);
    Ok(no_store(
        Json(json!({
            "client_id": client.client_id,
            "role": role,
            "locale": locale,
            "scopes": scopes,
        }))
        .into_response(),
    ))
}
