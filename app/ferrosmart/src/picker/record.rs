// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What a patient's record is worth: in use, inactive, or merged into
//! another (`docs/architecture.md` §13.6 item 4).
//!
//! FHIR R4 `Patient.active` says whether the record is in active use and is a
//! modifier element, and a `Patient.link` of type `replaced-by` says that the
//! record "must no longer be used" and points to the one that "must be used in
//! lieu" of it. The picker
//! shows both, since a record left out reads as a patient who does not
//! exist. A merged record is followed, as the person, to the record in use at
//! the end of its merges. How it is shown, and how far it is followed, is our
//! own design.

#![expect(
    clippy::disallowed_types,
    reason = "the picker reads FHIR and openEHR resources as JSON from the record it picks from"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ehds_logging::record::Action;
use serde_json::Value;

use super::send::as_person;
use super::{Found, PickerError, fhir_ask, is_fhir_id};
use crate::server::AppState;
use crate::store::Pending;

/// How many merges after one another are followed.
pub(super) const MERGES: usize = 4;

/// What a merged record was merged into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Merged {
    /// The record its link names, as written; empty when it names none.
    Named(String),
    /// The record in use at the end of its merges.
    Into(Box<Found>),
    /// The person may not read that record, or the server holds none.
    Unknown,
}

/// Returns whether the `Patient` `resource` is in active use: a record that
/// says nothing is (FHIR R4 `Patient.active`, "generally assumed to be active
/// if no value is provided").
pub(super) fn active(resource: &Value) -> bool {
    resource.get("active").and_then(Value::as_bool) != Some(false)
}

/// Returns what the `Patient` `resource` was merged into, as its
/// `replaced-by` link writes it; none for a record that was not.
pub(super) fn merged(resource: &Value) -> Option<Merged> {
    let link = resource
        .get("link")
        .and_then(Value::as_array)?
        .iter()
        .find(|link| link.get("type").and_then(Value::as_str) == Some("replaced-by"))?;
    let named = link
        .pointer("/other/reference")
        .and_then(Value::as_str)
        .unwrap_or_default();
    Some(Merged::Named(named.to_owned()))
}

/// Returns the id the reference `named` gives a `Patient` of the FHIR server
/// `base`, relative or absolute, a version left out; none for any other.
pub(super) fn id_at<'n>(named: &'n str, base: &str) -> Option<&'n str> {
    let relative = match named.strip_prefix(base.trim_end_matches('/')) {
        Some(rest) => rest.strip_prefix('/')?,
        None => named,
    };
    let id = relative.strip_prefix("Patient/")?;
    let id = id.split_once("/_history/").map_or(id, |(id, _)| id);
    is_fhir_id(id).then_some(id)
}

/// Follows each merged record of `shown`, found at the FHIR server `base`, to
/// the record in use, read as the person of `pending`.
///
/// # Errors
/// Returns the [`PickerError`] of a search that failed; one the server
/// refuses leaves the records it asked for unknown.
pub(super) async fn follow(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    base: &str,
    shown: &mut [Found],
) -> Result<(), PickerError> {
    let mut known: BTreeMap<String, Found> = shown
        .iter()
        .map(|found| (found.id.clone(), found.clone()))
        .collect();
    let mut asked = BTreeSet::new();
    for _ in 0..MERGES {
        let wanted: BTreeSet<String> = known
            .values()
            .filter_map(|found| match &found.merged {
                Some(Merged::Named(named)) => id_at(named, base),
                _ => None,
            })
            .filter(|id| !known.contains_key(*id) && !asked.contains(*id))
            .map(str::to_owned)
            .collect();
        if wanted.is_empty() {
            break;
        }
        let read = by_ids(
            state,
            pending,
            from,
            base,
            wanted.iter().map(String::as_str),
        )
        .await;
        let read = match read {
            Err(PickerError::Refused(_)) => Vec::new(),
            read => read?,
        };
        known.extend(read.into_iter().map(|found| (found.id.clone(), found)));
        asked.extend(wanted);
    }
    for found in shown {
        if found.merged.is_some() {
            found.merged = Some(end_of(found, &known, base));
        }
    }
    Ok(())
}

/// Returns the record in use at the end of the merges of `found` among the
/// records `known` at `base`.
fn end_of(found: &Found, known: &BTreeMap<String, Found>, base: &str) -> Merged {
    let mut at = found;
    for _ in 0..=MERGES {
        let Some(Merged::Named(named)) = &at.merged else {
            return Merged::Into(Box::new(at.clone()));
        };
        let Some(next) = id_at(named, base).and_then(|id| known.get(id)) else {
            break;
        };
        at = next;
    }
    Merged::Unknown
}

/// Returns the patients `ids` at the FHIR server `base` the person of
/// `pending` may read.
///
/// # Errors
/// Returns the [`PickerError`] of a search that failed.
pub(super) async fn by_ids<'i>(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    base: &str,
    ids: impl Iterator<Item = &'i str>,
) -> Result<Vec<Found>, PickerError> {
    let ids: Vec<&str> = ids.collect();
    // NOTE: FHIR R4 search §3.1.1.4.1, `_id` matches a resource by its id, and
    // a comma-separated list matches any of them (§3.1.1.4.6).
    let mut url = super::patient_url(base, None).map_err(PickerError::Url)?;
    url.query_pairs_mut()
        .append_pair("_id", &ids.join(","))
        .append_pair("_count", &ids.len().to_string());
    let ask = fhir_ask(&url, base, Action::Query, super::PICKER_SCOPE);
    let answer = as_person(state, pending, from, &ask).await?;
    if answer.get("resourceType").and_then(Value::as_str) != Some("Bundle") {
        return Err(PickerError::Unreadable);
    }
    Ok(super::patients(&answer))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const BASE: &str = "https://ehr.example.org/fhir";

    fn found(id: &str, merged: Option<&str>) -> Found {
        Found {
            id: id.to_owned(),
            name: Some(String::from("Jordan Sample")),
            birth_date: None,
            gender: None,
            identifier: None,
            active: true,
            merged: merged.map(|named| Merged::Named(named.to_owned())),
        }
    }

    #[test]
    fn a_record_is_in_use_unless_it_says_otherwise() {
        assert!(active(&json!({ "resourceType": "Patient" })));
        assert!(!active(&json!({ "active": false })));
        assert_eq!(None, merged(&json!({})));
        let other =
            json!({ "link": [{ "type": "seealso", "other": { "reference": "Patient/b" } }] });
        assert_eq!(None, merged(&other), "a link that replaces nothing");
        let replaced =
            json!({ "link": [{ "type": "replaced-by", "other": { "reference": "Patient/b" } }] });
        assert_eq!(
            Some(Merged::Named(String::from("Patient/b"))),
            merged(&replaced)
        );
    }

    #[test]
    fn a_reference_names_a_patient_of_this_server_alone() {
        assert_eq!(Some("b"), id_at("Patient/b", BASE));
        assert_eq!(
            Some("b"),
            id_at("https://ehr.example.org/fhir/Patient/b/_history/2", BASE)
        );
        for elsewhere in [
            "https://other.example.org/fhir/Patient/b",
            "Person/b",
            "",
            "#b",
        ] {
            assert_eq!(None, id_at(elsewhere, BASE), "{elsewhere}");
        }
    }

    #[test]
    fn a_merge_is_followed_to_its_end_and_a_circle_to_none() {
        let records = [
            found("a", Some("Patient/b")),
            found("b", Some("Patient/c")),
            found("c", None),
            found("d", Some("Patient/e")),
            found("e", Some("Patient/d")),
            found("f", Some("Patient/gone")),
        ];
        let known: BTreeMap<String, Found> = records
            .iter()
            .map(|record| (record.id.clone(), record.clone()))
            .collect();
        let end = |id: &str| end_of(&known[id], &known, BASE);
        assert_eq!(Merged::Into(Box::new(found("c", None))), end("a"));
        assert_eq!(Merged::Unknown, end("d"));
        assert_eq!(Merged::Unknown, end("f"));
    }
}
