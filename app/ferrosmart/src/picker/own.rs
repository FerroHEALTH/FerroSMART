// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The person's own record when it was merged into another
//! (`docs/architecture.md` §13.6 item 4).
//!
//! FHIR R4 says of a `Patient.link` of type `replaced-by` that the record
//! "must no longer be used", and that the one it points to "must be used in
//! lieu" of it. A person whose account still names the old record gets the
//! one in use, read for them as their own is, when it is theirs: it carries an
//! identifier of the old record in the same system. A name and a birth date
//! never decide that. When it is not theirs, cannot be read or the links end
//! nowhere, they keep the old record and the consent page says so, since a
//! refusal would lock them out of their data until somebody corrects the
//! account. No specification governs this: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the picker reads FHIR and openEHR resources as JSON from the record it picks from"
)]

use std::collections::BTreeSet;
use std::net::IpAddr;

use ehds_logging::record::Action;
use serde_json::Value;

use super::record::{MERGES, Merged, id_at, merged};
use super::send::{self, Person};
use super::{PickerError, fetch_patient, fhir_ask, own_patient, patient_url};
use crate::server::AppState;
use crate::store::Pending;

/// A `Patient` a launch may take as the person's own record.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Own {
    /// Its id.
    pub(super) id: String,
    /// The resource, as read.
    pub(super) patient: Value,
}

impl std::fmt::Debug for Own {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Own(..)")
    }
}

/// Returns the records of the person of `pending` at the FHIR server `base`,
/// the one to take first: the record in use that the `Patient` `id` their
/// account names was merged into, when it is theirs, and that `Patient`.
///
/// # Errors
/// Returns the [`PickerError`] of the account's own record when it cannot be
/// read, and of any read the server failed; one it refuses leaves the old
/// record alone.
pub(super) async fn records(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    base: &str,
    id: &str,
) -> Result<Vec<Own>, PickerError> {
    let person = Person::of(pending).ok_or(PickerError::Unreadable)?;
    let named = read(state, &person, from, base, id).await?;
    let mut seen = BTreeSet::from([id.to_owned()]);
    let mut next = merged(&named);
    let mut records = Vec::new();
    while let Some(Merged::Named(reference)) = &next {
        let Some(at) = id_at(reference, base).map(str::to_owned) else {
            break;
        };
        if seen.len() > MERGES || !seen.insert(at.clone()) {
            break;
        }
        let patient = match read(state, &person, from, base, &at).await {
            Err(PickerError::Refused(_)) => break,
            read => read?,
        };
        next = merged(&patient);
        if next.is_none() && same_person(&named, &patient) {
            records.push(Own { id: at, patient });
        }
    }
    records.push(Own {
        id: id.to_owned(),
        patient: named,
    });
    Ok(records)
}

/// Writes as an audit line, never a value, that the account of the person of
/// `pending` names a merged record, and whether the one in use was taken.
pub(super) fn told(pending: &Pending, followed: bool) {
    tracing::info!(
        target: "ferrosmart::audit",
        event = "own_record.merged",
        client_id = ?pending.client_id,
        outcome = if followed { "followed" } else { "kept" },
        "the person's account names a record that was merged into another"
    );
}

/// Returns whether the launch of `pending` holds the person's own record
/// although it was merged into another, read again now, or `None` when it could
/// not be read: what the person is told never stops their consent.
pub(super) async fn merged_in_context(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
) -> Option<bool> {
    let context = pending.launch_context.as_ref();
    let chosen = context.and_then(|context| context.patient.as_deref());
    let own = own_patient(state, &pending.audience, pending.fhir_user.as_deref());
    let Some(id) = own.filter(|own| chosen == Some(*own)) else {
        return Some(false);
    };
    let base = match state.settings().pairings.get(&pending.audience) {
        Some(pairing) => pairing.fhir_base.as_str(),
        None => &pending.audience,
    };
    match fetch_patient(state, pending, from, base, id).await {
        Ok(patient) => Some(merged(&patient).is_some()),
        Err(error) => {
            // Its causes may name the address read, and with it the patient.
            tracing::warn!(
                error = %error,
                "the person's own record could not be read again for the consent"
            );
            None
        }
    }
}

/// Returns `fhir_user`, which ends in the id of a `Patient`, naming the
/// `Patient` `id` in its place, relative or absolute as it was.
pub(super) fn renamed(fhir_user: &str, id: &str) -> String {
    let base = fhir_user
        .rsplit_once('/')
        .map_or("Patient", |(base, _)| base);
    format!("{base}/{id}")
}

/// Reads the `Patient` `id` at the FHIR server `base` for `person`, as
/// FerroSMART's own Backend Services client.
///
/// # Errors
/// Returns the [`PickerError`] of the read, and [`PickerError::Unreadable`] for
/// an answer that is not that `Patient`.
pub(super) async fn read(
    state: &AppState,
    person: &Person<'_>,
    from: IpAddr,
    base: &str,
    id: &str,
) -> Result<Value, PickerError> {
    let url = patient_url(base, Some(id)).map_err(PickerError::Url)?;
    // NOTE: SMART App Launch 2.2.0, Backend Services, no user authorization
    // exists yet for the person's own record, so FerroSMART reads it itself.
    let ask = fhir_ask(&url, base, Action::Read, crate::backend::SCOPE);
    let patient = send::as_backend(state, person, from, &ask).await?;
    if patient.get("id").and_then(Value::as_str) == Some(id) {
        Ok(patient)
    } else {
        Err(PickerError::Unreadable)
    }
}

/// Returns whether the `Patient`s `one` and `other` carry one identifier: the
/// same value in the same system.
fn same_person(one: &Value, other: &Value) -> bool {
    let identifiers = |patient: &Value| -> BTreeSet<(String, String)> {
        let listed = patient.get("identifier").and_then(Value::as_array);
        listed
            .into_iter()
            .flatten()
            .filter_map(|identifier| {
                let text = |name: &str| {
                    let text = identifier.get(name).and_then(Value::as_str)?;
                    (!text.is_empty()).then(|| text.to_owned())
                };
                Some((text("system")?, text("value")?))
            })
            .collect()
    };
    !identifiers(one).is_disjoint(&identifiers(other))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_person_is_the_same_by_an_identifier_in_its_system_alone() {
        let with = |system: &str, value: &str| {
            json!({
                "birthDate": "1970-01-01", "name": [{ "text": "Synthetic Patient" }],
                "identifier": [{ "system": system, "value": value }]
            })
        };
        let named = with("urn:example:mrn", "MRN-1");
        assert!(same_person(&named, &with("urn:example:mrn", "MRN-1")));
        for other in [
            with("urn:example:other", "MRN-1"),
            with("urn:example:mrn", "MRN-2"),
            json!({ "birthDate": "1970-01-01", "name": [{ "text": "Synthetic Patient" }] }),
        ] {
            assert!(!same_person(&named, &other), "{other}");
        }
        let systemless = json!({ "identifier": [{ "value": "MRN-1" }] });
        assert!(!same_person(&systemless, &systemless));
    }

    #[test]
    fn a_renamed_fhir_user_keeps_its_form() {
        assert_eq!("Patient/b", renamed("Patient/a", "b"));
        assert_eq!(
            "https://ehr.example.org/fhir/Patient/b",
            renamed("https://ehr.example.org/fhir/Patient/a", "b")
        );
    }
}
