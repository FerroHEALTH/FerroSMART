// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The searches the UI runs for a challenge's patient and encounter
//! choices (`docs/architecture.md` §13.34).
//!
//! Each runs at the resource server as the person, with the access record
//! the built-in picker writes, and answers the display fields alone, with
//! `more` when the server holds more than the answer shows (SMART
//! App Launch 2.2.0, Obtain authorization code, the patient selection
//! widget). No specification governs the endpoints: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use axum::Json;
use axum::extract::{Path, RawQuery};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::{InteractionError, OnChallenge};
use crate::form::Params;
use crate::picker::choice::{self, ChoiceError};

/// The patients of a challenge's search.
pub const PATIENTS_ROUTE: &str = "/interaction/challenges/{challenge}/patients";
/// The encounters of one patient of a challenge.
pub const ENCOUNTERS_ROUTE: &str =
    "/interaction/challenges/{challenge}/patients/{patient}/encounters";

/// `GET {issuer}/interaction/challenges/{challenge}/patients?name=&identifier=&purpose=`.
///
/// # Errors
/// Returns the [`InteractionError`] of a challenge the caller does not hold,
/// a search the request does not allow, or one that failed.
pub async fn patients(
    on: OnChallenge,
    RawQuery(query): RawQuery,
) -> Result<Response, InteractionError> {
    let OnChallenge {
        state, from, held, ..
    } = on;
    super::consent_only(&held)?;
    let params = Params::parse(query.unwrap_or_default().as_bytes(), &[])
        .map_err(|_repeated| ChoiceError::Invalid("a parameter is named twice"))?;
    let named = |name: &str| {
        params
            .get(name)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let asked = (named("name"), named("identifier"), named("purpose"));
    let found = choice::patients(&state, &held.pending, from, asked).await?;
    Ok(crate::admin::no_store(
        Json(json!({ "patients": found.shown, "more": found.more })).into_response(),
    ))
}

/// `GET {issuer}/interaction/challenges/{challenge}/patients/{patient}/encounters`.
///
/// # Errors
/// As [`patients`].
pub async fn encounters(
    on: OnChallenge,
    Path((_, patient)): Path<(String, String)>,
) -> Result<Response, InteractionError> {
    let OnChallenge {
        state, from, held, ..
    } = on;
    super::consent_only(&held)?;
    let found = choice::encounters(&state, &held.pending, from, &patient).await?;
    Ok(crate::admin::no_store(
        Json(json!({ "encounters": found.shown, "more": found.more })).into_response(),
    ))
}
