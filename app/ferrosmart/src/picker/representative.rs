// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A representative at an openEHR server that decides who may act for whom
//! (`docs/architecture.md` §13.6 item 16).
//!
//! Regulation (EU) 2025/327 Art 4(2) lets a person authorise others, and
//! legal representatives act under national law, so who may act for whom is a
//! fact of the record. FerroSMART keeps none of it: it asks the record server
//! as the person, for their own record as for another's, and again at every
//! refresh. No such record and one that is not for them get one answer, at
//! one time, and one person's lookups that open nothing are limited. SMART
//! App Launch 2.2.0 leaves this policy to the server: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the picker reads FHIR and openEHR resources as JSON from the record it picks from"
)]

use std::net::IpAddr;
use std::time::Duration;

use ehds_logging::record::{Action, DataSubject, EhrAt, PatientLookup, Request};
use http::StatusCode;
use serde_json::Value;
use tokio::time::Instant;

use super::choice::ChoiceError;
use super::openehr::{self, EHR_SCOPE, FoundEhr, OPERATION_SYSTEM};
use super::send::{Person, as_the};
use super::{Access, Ask, PickerError};
use crate::server::AppState;
use crate::store::Pending;

/// The step the answer to a lookup that opened nothing is held to.
const STEP: Duration = Duration::from_secs(1);

/// Returns the scopes the person with `fhir_user` and the mapped `roles` may
/// be granted at `audience` on the record server's word: none where the site
/// has not said that it decides, for a person with a role, and for a
/// `fhirUser` that is no `Person` or `RelatedPerson`.
pub(crate) fn scopes<'s>(
    state: &'s AppState,
    audience: &str,
    fhir_user: Option<&str>,
    roles: &[String],
) -> Option<&'s [String]> {
    // NOTE: SMART App Launch 2.2.0, Scopes and Launch Context, `fhirUser` names a
    // Patient, Practitioner, PractitionerRole, RelatedPerson or Person.
    let kind = fhir_user.and_then(|reference| reference.rsplit('/').nth(1));
    if !roles.is_empty() || !matches!(kind, Some("Person" | "RelatedPerson")) {
        return None;
    }
    let granted = state.settings().representative_scopes.get(audience)?;
    Some(granted)
}

/// Returns whether the person of `pending` opens records on the record
/// server's word.
pub(crate) fn is(state: &AppState, pending: &Pending) -> bool {
    let fhir_user = pending.fhir_user.as_deref();
    scopes(state, &pending.audience, fhir_user, &pending.roles).is_some()
}

/// Looks up the EHR of the number `subject_id` in `namespace` as the person of
/// `pending`: none when there is no such record or it is not for them, told
/// apart by neither the answer nor its time.
///
/// # Errors
/// Returns [`ChoiceError::TooMany`] when the person has no lookup left, and the
/// [`ChoiceError`] of a lookup that failed.
pub(super) async fn typed(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    namespace: &str,
    subject_id: &str,
) -> Result<Option<FoundEhr>, ChoiceError> {
    let began = Instant::now();
    let subject = pending.subject.as_deref().ok_or(ChoiceError::Lapsed)?;
    let store = state.store();
    let counted = store
        .begin_lookup(subject)
        .await?
        .ok_or(ChoiceError::TooMany)?;
    let found = known(state, pending, from, namespace, subject_id).await;
    if !matches!(found, Ok(None)) {
        store.forget_lookup(counted).await?;
        return Ok(found?);
    }
    tokio::time::sleep_until(began + held_until(began.elapsed())).await;
    Ok(None)
}

/// Looks up the EHR of `subject_id` as [`typed`] does, for a number the person
/// chose before, which counts for nothing.
///
/// # Errors
/// Returns the [`PickerError`] of a lookup that failed.
pub(super) async fn known(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    namespace: &str,
    subject_id: &str,
) -> Result<Option<FoundEhr>, PickerError> {
    match openehr::by_subject(state, pending, from, namespace, (subject_id, None)).await {
        Err(PickerError::Refused(StatusCode::FORBIDDEN)) => Ok(None),
        answer => answer,
    }
}

/// Returns when an answer that took `elapsed` is given: at the next whole
/// [`STEP`].
fn held_until(elapsed: Duration) -> Duration {
    let mut until = STEP;
    while until < elapsed {
        until = until.saturating_add(STEP);
    }
    until
}

/// Asks the openEHR server `audience` whether `person` may open the EHR
/// `ehr_id` now (openEHR ITS-REST 1.1.0, `ehr_get_by_id`).
///
/// # Errors
/// Returns the [`PickerError`] of a server that gave no such answer.
pub(crate) async fn opens(
    state: &AppState,
    person: &Person<'_>,
    from: IpAddr,
    audience: &str,
    ehr_id: &str,
) -> Result<bool, PickerError> {
    if !openehr::is_ehr_id(ehr_id) {
        return Ok(false);
    }
    let mut url = openehr::ehr_url(audience)?;
    if let Ok(mut path) = url.path_segments_mut() {
        path.push(ehr_id);
    }
    let asked = &url;
    let ask = Ask {
        url: asked,
        audience,
        scope: EHR_SCOPE,
        accept: "application/json",
        describe: Box::new(move |fetched| access(audience, ehr_id, asked, fetched)),
        purpose: None,
    };
    match as_the(state, person, from, &ask).await {
        Ok(ehr) if ehr.pointer("/ehr_id/value").and_then(Value::as_str) == Some(ehr_id) => Ok(true),
        Ok(_) => Err(PickerError::Unreadable),
        Err(PickerError::Refused(StatusCode::FORBIDDEN | StatusCode::NOT_FOUND)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Returns the access that asking for the EHR `ehr_id` at `audience` made,
/// answered with `fetched`.
fn access(
    audience: &str,
    ehr_id: &str,
    url: &url::Url,
    fetched: &Result<Value, PickerError>,
) -> Access {
    let delivered = match fetched {
        Ok(_) => Some(1),
        Err(PickerError::Refused(StatusCode::NOT_FOUND)) => Some(0),
        Err(_) => None,
    };
    Access {
        action: Action::Read,
        delivered,
        subject: DataSubject {
            patient: None,
            ehrs: vec![EhrAt {
                endpoint: audience.to_owned(),
                ehr_id: ehr_id.to_owned(),
                patient: PatientLookup::NotConfigured,
            }],
            population: None,
        },
        request: Request {
            id: None,
            operation: String::from("ehr_get_by_id"),
            operation_system: Some(String::from(OPERATION_SYSTEM)),
            resource: None,
            query: Some(ihe_atna::balp::request_text(url)),
            stored_query: None,
            client_address: None,
            correlation: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_that_opened_nothing_is_given_at_a_whole_second() {
        for (took, given) in [
            (0, 1000),
            (3, 1000),
            (1000, 1000),
            (1001, 2000),
            (9_400, 10_000),
        ] {
            assert_eq!(
                Duration::from_millis(given),
                held_until(Duration::from_millis(took)),
                "{took}"
            );
        }
    }
}
