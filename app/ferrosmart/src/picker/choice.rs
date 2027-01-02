// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The patient, encounter and purpose choices of a standalone launch
//! through the interaction API (`docs/architecture.md` §13.34).
//!
//! "The EHR's 'authorize' endpoint will take care of acquiring the context
//! it needs ... the EHR may provide the end-user with a patient selection
//! widget" (SMART App Launch 2.2.0, Obtain authorization code), and a
//! standalone app's `launch/patient` and `launch/encounter` SHOULD be
//! answered (Scopes and Launch Context, Standalone apps). With an external
//! UI the widget is the UI's, and FerroSMART runs every search and read as
//! the person, writes each access record, and reads the choice again before
//! it enters the context, exactly as the built-in picker does. One `consent`
//! challenge lists what is still needed; at an openEHR base without a
//! pairing the UI names the patient by their subject id; a purpose of use is
//! chosen before the first lookup and kept; an accept without an encounter
//! takes `launch/encounter` out of the offer. No specification governs
//! these: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the picker reads FHIR and openEHR resources as JSON from the record it picks from"
)]

use std::net::IpAddr;

use serde_json::{Value, json};

use super::openehr::{self, FoundEhr};
use super::paired::{self, Unread};
use super::purpose::{self, Undecided};
use super::reason::Reason;
use super::record::{Merged, merged};
use super::{
    Found, Listed, PickerError, encounter, is_fhir_id, openehr_namespace, own_patient,
    representative, shortcuts, waits,
};
use crate::launch::context::Context;
use crate::server::AppState;
use crate::store::{Pending, StoreError};

/// What a request still needs before its code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Needs {
    /// A patient: a standalone launch offered `launch/patient` with none
    /// chosen yet.
    pub patient: bool,
    /// An encounter: offered `launch/encounter` at a FHIR server, with none
    /// in context.
    pub encounter: bool,
    /// A purpose of use: the patient's lookup is at a base that lists more
    /// than one, and the request kept none yet.
    pub purpose: bool,
}

impl Needs {
    /// Returns whether anything is needed.
    #[must_use]
    pub const fn any(self) -> bool {
        self.patient || self.encounter || self.purpose
    }

    /// Returns the names of what is needed, as the challenge lists them.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        [
            (self.patient, "patient"),
            (self.encounter, "encounter"),
            (self.purpose, "purpose"),
        ]
        .into_iter()
        .filter_map(|(needed, name)| needed.then_some(name))
        .collect()
    }
}

/// Returns what `pending` still needs.
#[must_use]
pub fn needs(state: &AppState, pending: &Pending) -> Needs {
    let patient = waits(state, pending);
    let encounter = encounter::wanted(state, pending)
        && pending
            .launch_context
            .as_ref()
            .is_none_or(|context| context.encounter.is_none());
    let purpose = patient
        && !representative::is(state, pending)
        && pending.purpose_of_use.is_none()
        && state
            .settings()
            .purposes
            .get(&pending.audience)
            .is_some_and(|purposes| purposes.codes.len() != 1);
    Needs {
        patient,
        encounter,
        purpose,
    }
}

/// Why a choice is refused or could not be made.
#[derive(Debug, thiserror::Error)]
pub enum ChoiceError {
    /// The choice is not one the request asks for, or is malformed.
    #[error("{0}")]
    Invalid(&'static str),
    /// The person may not choose it: a patient they cannot read, an
    /// encounter of another patient, or no EHR they may see.
    #[error("{0}")]
    Denied(&'static str),
    /// The server asks why the person opens the record.
    #[error("the server asks why the person opens the record")]
    ReasonRequired,
    /// The person looked up too many records that did not open.
    #[error("the person looked up too many records")]
    TooMany,
    /// The request lapsed while the choice was made.
    #[error("the request lapsed")]
    Lapsed,
    /// A search or read at the resource server failed.
    #[error("the resource server did not answer the look-up")]
    Picker(#[source] PickerError),
    /// The store failed.
    #[error("the store cannot be read or written")]
    Store(#[from] StoreError),
}

impl From<PickerError> for ChoiceError {
    fn from(error: PickerError) -> Self {
        match error {
            PickerError::ReasonRequired => Self::ReasonRequired,
            error => Self::Picker(error),
        }
    }
}

impl From<Undecided> for ChoiceError {
    fn from(undecided: Undecided) -> Self {
        match undecided {
            Undecided::Refused => Self::Invalid(
                "a purpose of use the server does not list, another than the one kept, or none where several are listed",
            ),
            Undecided::Store(error) => Self::Store(error),
        }
    }
}

/// Returns what the challenge of `pending` shows of its context.
///
/// That is what is needed, the patient and purpose already fixed, the
/// purposes the base lists, the recent and assigned patients when a
/// patient is needed, and whether the person's own record in context was
/// merged into another, null when it could not be read.
///
/// # Errors
/// Returns the [`PickerError`] of a shortcut search that failed.
pub async fn shown(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
) -> Result<Value, PickerError> {
    let needed = needs(state, pending);
    let purposes: Vec<Value> = state
        .settings()
        .purposes
        .get(&pending.audience)
        .map_or_default(|purposes| {
            purposes
                .codes
                .iter()
                .map(|purpose| json!({ "code": purpose.code, "display": purpose.display }))
                .collect()
        });
    let patients = if needed.patient {
        offered(state, pending, from).await?
    } else {
        Value::Null
    };
    // NOTE: our own design (`docs/architecture.md` 13.34): an openEHR base without a
    // pairing looks a patient up by their subject id alone, so its search takes no name.
    let search_by: &[&str] = if !needed.patient {
        &[]
    } else if by_subject_id(state, &pending.audience) {
        &["identifier"]
    } else {
        &["name", "identifier"]
    };
    let context = in_context(state, pending, from).await;
    Ok(json!({
        "needs": needed.names(),
        "patient": pending.launch_context.as_ref().and_then(|context| context.patient.as_deref()),
        "patient_details": context.details,
        "purpose": pending.purpose_of_use,
        "purposes": purposes,
        "patients": patients,
        "search_by": search_by,
        "own_record_merged": context.own_merged,
        "representative": representative::is(state, pending),
    }))
}

/// What the consent says of the patient already in the context of a launch.
struct InContext {
    /// Their display fields, without their identifier; null with no patient
    /// in context, and for one the person's read does not return.
    details: Value,
    /// Whether it is the person's own record and was merged into another,
    /// none when that record could not be read.
    own_merged: Option<bool>,
}

/// Reads the patient already in the context of `pending` once, as the person.
///
/// A patient who could not be read never stops the consent: the UI says that
/// they could not be named (our own design).
async fn in_context(state: &AppState, pending: &Pending, from: IpAddr) -> InContext {
    let context = pending.launch_context.as_ref();
    let chosen = context.and_then(|context| context.patient.as_deref());
    let own = own_patient(state, &pending.audience, pending.fhir_user.as_deref());
    let own = chosen.is_some() && own == chosen;
    let unread = InContext {
        details: Value::Null,
        own_merged: (!own).then_some(false),
    };
    let Some(id) = chosen.filter(|id| is_fhir_id(id)) else {
        return unread;
    };
    if by_subject_id(state, &pending.audience) {
        return unread;
    }
    let pairing = state.settings().pairings.get(&pending.audience);
    let base = pairing.map_or(pending.audience.as_str(), |pairing| &pairing.fhir_base);
    match super::fetch_patient(state, pending, from, base, id).await {
        Ok(resource) => InContext {
            details: super::found(&resource).map_or(Value::Null, |found| {
                patient(&Found {
                    identifier: None,
                    ..found
                })
            }),
            own_merged: Some(own && merged(&resource).is_some()),
        },
        Err(error) => {
            // Its causes may name the address read, and with it the patient.
            tracing::warn!(error = %error, "the patient in context could not be read for the consent");
            unread
        }
    }
}

/// Returns whether a patient at `audience` is looked up by their openEHR
/// subject id: an openEHR base with a subject namespace and no pairing.
fn by_subject_id(state: &AppState, audience: &str) -> bool {
    !state.settings().pairings.contains_key(audience)
        && openehr_namespace(state, audience).is_some()
}

/// Returns the recent and assigned patients the built-in picker would
/// offer before a search.
async fn offered(state: &AppState, pending: &Pending, from: IpAddr) -> Result<Value, PickerError> {
    let pairing = state.settings().pairings.get(&pending.audience);
    if let (None, Some(namespace)) = (pairing, openehr_namespace(state, &pending.audience)) {
        let recent = shortcuts::openehr(state, pending, from, namespace).await?;
        return Ok(json!({
            "recent": recent.iter().map(ehr).collect::<Vec<_>>(),
            "assigned": [],
            "assigned_more": false,
        }));
    }
    let base = pairing.map_or(pending.audience.as_str(), |pairing| &pairing.fhir_base);
    let offered = shortcuts::fhir(state, pending, from, base).await?;
    Ok(json!({
        "recent": offered.recent.iter().map(patient).collect::<Vec<_>>(),
        "assigned": offered.assigned.shown.iter().map(patient).collect::<Vec<_>>(),
        "assigned_more": offered.assigned.more,
    }))
}

/// Returns the display fields of a patient found at a FHIR server, with
/// whether the record is in use and, for a merged one, the record to use in
/// its place, null when the person may not read that one.
fn patient(found: &Found) -> Value {
    let into = match &found.merged {
        Some(Merged::Into(into)) => patient(into),
        Some(Merged::Named(_) | Merged::Unknown) | None => Value::Null,
    };
    json!({
        "id": found.id,
        "name": found.name,
        "birth_date": found.birth_date,
        "gender": found.gender,
        "identifier": found.identifier,
        "active": found.active,
        "merged": found.merged.is_some(),
        "merged_into": into,
    })
}

/// Returns the display fields of an EHR found by its subject id; the
/// subject id is the patient's `id` the UI chooses. An openEHR `EHR` says
/// nothing of a patient who is inactive or merged, so neither does this.
fn ehr(found: &FoundEhr) -> Value {
    json!({
        "id": found.subject_id,
        "name": null,
        "birth_date": null,
        "gender": null,
        "identifier": found.subject_id,
        "active": null,
        "merged": null,
        "merged_into": null,
        "time_created": found.time_created,
    })
}

/// What a patients search names.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sought<'a> {
    /// The patient's name.
    pub name: Option<&'a str>,
    /// The patient's identifier.
    pub identifier: Option<&'a str>,
    /// The purpose of use's code.
    pub purpose: Option<&'a str>,
    /// Why the person opens the record, once the server asked them.
    pub reason: Option<&'a Reason>,
}

/// Returns the patients a search of `pending` finds as the person, and
/// whether it has more.
///
/// It searches by `name` or `identifier` at a FHIR server, or by
/// `identifier` as the subject id at an openEHR server without a pairing,
/// which finds at most one. At a base that lists purposes, `purpose` is
/// decided and kept first, and the look-up at an openEHR server states `reason`.
///
/// # Errors
/// Returns [`ChoiceError::Invalid`] for a search the request does not ask
/// for or that names what the base cannot search by, and the
/// [`ChoiceError`] of a search that failed.
pub async fn patients(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    sought: Sought<'_>,
) -> Result<Listed<Value>, ChoiceError> {
    let Sought {
        name, identifier, ..
    } = sought;
    if !needs(state, pending).patient {
        return Err(ChoiceError::Invalid("the request needs no patient"));
    }
    let pairing = state.settings().pairings.get(&pending.audience);
    let namespace = openehr_namespace(state, &pending.audience).filter(|_| pairing.is_none());
    if namespace.is_some() {
        if name.is_some() {
            return Err(ChoiceError::Invalid(
                "an openEHR server looks a patient up by identifier alone",
            ));
        }
        if identifier.is_none_or(|id| id.len() > openehr::MAX_ID) {
            return Err(ChoiceError::Invalid(
                "the search names no identifier of at most 255 characters",
            ));
        }
    } else if name.is_none() && identifier.is_none() {
        return Err(ChoiceError::Invalid(
            "the search names no name or identifier",
        ));
    }
    // NOTE: our own design, a FHIR search asks no reason, so one sent to it is refused.
    if namespace.is_none() && sought.reason.is_some() {
        return Err(ChoiceError::Invalid("a reason the search does not ask for"));
    }
    let (kept, declared) = decided(state, pending, (sought.purpose, sought.reason)).await?;
    if let (Some(namespace), Some(subject_id)) = (namespace, identifier) {
        let found = ehr_of(state, &kept, from, namespace, (subject_id, declared)).await?;
        return Ok(Listed {
            shown: found.iter().map(ehr).collect(),
            more: false,
        });
    }
    let base = pairing.map_or(kept.audience.as_str(), |pairing| &pairing.fhir_base);
    let found = super::search(state, &kept, from, base, (name, identifier)).await?;
    Ok(Listed {
        shown: found.shown.iter().map(patient).collect(),
        more: found.more,
    })
}

/// Returns the purpose `sent` decided for `pending` with the `reason` stated,
/// refusing either one sent to a base that lists no purpose, and a reason of a
/// representative, whom no server asks for one.
async fn decided<'s>(
    state: &'s AppState,
    pending: &Pending,
    (sent, reason): (Option<&str>, Option<&'s Reason>),
) -> Result<(Pending, Option<purpose::Declared<'s>>), ChoiceError> {
    if sent.is_some() && !state.settings().purposes.contains_key(&pending.audience) {
        return Err(ChoiceError::Invalid(
            "a purpose of use the server does not list",
        ));
    }
    let represents = representative::is(state, pending);
    if reason.is_some()
        && (represents || !state.settings().purposes.contains_key(&pending.audience))
    {
        return Err(ChoiceError::Invalid("a reason the server does not ask for"));
    }
    // NOTE: our own design, a purpose of use is a professional's to declare.
    if represents {
        return Ok((pending.clone(), None));
    }
    Ok(purpose::decide(state, pending, sent, reason).await?)
}

/// Returns the EHR of the subject id `asked` names in `namespace`, looked up
/// as the person of `pending`; a representative's number as
/// [`representative::typed`] says.
///
/// # Errors
/// Returns [`ChoiceError::Denied`] when the server refuses the person this
/// patient, [`ChoiceError::ReasonRequired`] when it asks why they open the
/// record, and the [`ChoiceError`] of a look-up that failed.
async fn ehr_of(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    namespace: &str,
    asked: (&str, Option<purpose::Declared<'_>>),
) -> Result<Option<FoundEhr>, ChoiceError> {
    if representative::is(state, pending) {
        return representative::typed(state, pending, from, namespace, asked.0).await;
    }
    match openehr::by_subject(state, pending, from, namespace, asked).await {
        // NOTE: openEHR ITS-REST 1.1.0, Overview, `403` is a request the server
        // understands and refuses, which is an answer to the person and no failure.
        Err(PickerError::Refused(http::StatusCode::FORBIDDEN)) => Err(unreadable()),
        looked => Ok(looked?),
    }
}

/// Returns the latest encounters of `patient` the person of `pending` may
/// see, and whether there are more.
///
/// # Errors
/// Returns [`ChoiceError::Invalid`] when the request needs no encounter or
/// `patient` is not the patient it is for, and the [`ChoiceError`] of a
/// search that failed.
pub async fn encounters(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    patient_id: &str,
) -> Result<Listed<Value>, ChoiceError> {
    if !needs(state, pending).encounter || !is_fhir_id(patient_id) {
        return Err(ChoiceError::Invalid(
            "the request needs no encounter of this patient",
        ));
    }
    let fixed = pending
        .launch_context
        .as_ref()
        .and_then(|context| context.patient.as_deref());
    if fixed.is_some_and(|fixed| fixed != patient_id) {
        return Err(ChoiceError::Invalid("the request is for another patient"));
    }
    let found = encounter::search(state, pending, from, patient_id).await?;
    Ok(Listed {
        shown: found
            .shown
            .iter()
            .map(|found| {
                json!({
                    "id": found.id,
                    "kind": found.kind,
                    "start": found.start,
                    "status": found.status,
                })
            })
            .collect(),
        more: found.more,
    })
}

/// The choices an accept carries.
#[derive(Debug, Clone, Copy, Default)]
pub struct Chosen<'a> {
    /// The patient: a FHIR `Patient` id, or the subject id at an openEHR
    /// server without a pairing.
    pub patient: Option<&'a str>,
    /// The encounter, a FHIR `Encounter` id.
    pub encounter: Option<&'a str>,
    /// The purpose of use's code.
    pub purpose: Option<&'a str>,
    /// Why the person opens the record, once the server asked them.
    pub reason: Option<&'a Reason>,
}

/// Reads the choices `chosen` again as the person of `pending` and puts
/// them in its launch context.
///
/// It takes `launch/encounter` out of the offer when an encounter was asked
/// for and none chosen, and returns the request as it then stands.
///
/// # Errors
/// Returns [`ChoiceError::Invalid`] for a choice the request does not ask
/// for or one it needs and lacks, [`ChoiceError::Denied`] for one the
/// person may not make, and the [`ChoiceError`] of a read that failed.
pub async fn choose(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    chosen: Chosen<'_>,
) -> Result<Pending, ChoiceError> {
    let needed = needs(state, pending);
    if !needed.patient && chosen.patient.is_some() {
        return Err(ChoiceError::Invalid(
            "a patient the request does not ask for",
        ));
    }
    if !needed.encounter && chosen.encounter.is_some() {
        return Err(ChoiceError::Invalid(
            "an encounter the request does not ask for",
        ));
    }
    if !needed.patient && chosen.purpose.is_some() {
        return Err(ChoiceError::Invalid(
            "a purpose of use the request does not ask for",
        ));
    }
    if !needed.patient && chosen.reason.is_some() {
        return Err(ChoiceError::Invalid(
            "a reason the request does not ask for",
        ));
    }
    if !needed.any() {
        return Ok(pending.clone());
    }
    let (kept, context, remembered) = if needed.patient {
        let id = chosen
            .patient
            .filter(|id| !id.is_empty())
            .ok_or(ChoiceError::Invalid(
                "an accept without a patient the request needs",
            ))?;
        let (kept, context) =
            patient_context(state, pending, from, id, (chosen.purpose, chosen.reason)).await?;
        (kept, context, Some(id))
    } else {
        let context = pending.launch_context.clone().unwrap_or_default();
        (pending.clone(), context, None)
    };
    let context = with_encounter(state, &kept, from, context, chosen.encounter).await?;
    if let Some(id) = remembered {
        shortcuts::remember(state, &kept, id).await?;
    }
    let store = state.store();
    if needed.encounter && context.encounter.is_none() {
        let offered: Vec<&str> = kept
            .offered_scope
            .as_deref()
            .unwrap_or_default()
            .split(' ')
            .filter(|scope| !scope.is_empty() && *scope != "launch/encounter")
            .collect();
        store
            .set_launch_context_offering(&kept.id, &context, &offered.join(" "))
            .await?;
    } else {
        store.set_launch_context(&kept.id, &context).await?;
    }
    store.pending(&kept.id).await?.ok_or(ChoiceError::Lapsed)
}

/// Returns the launch context the patient `id` makes for `pending`, read
/// again as the person, with the request as its purpose left it.
async fn patient_context(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    id: &str,
    stated: (Option<&str>, Option<&Reason>),
) -> Result<(Pending, Context), ChoiceError> {
    let (kept, declared) = decided(state, pending, stated).await?;
    let no_ehr = ChoiceError::Denied("the patient has no EHR the person may see");
    if let Some(pairing) = state.settings().pairings.get(&kept.audience) {
        if !is_fhir_id(id) {
            return Err(ChoiceError::Invalid("the patient is no FHIR id"));
        }
        // NOTE: SMART on openEHR draft, Context Selection, `ehrId` names the EHR of the
        // chosen Patient, both read again as the person.
        let context = match paired::context_of(state, &kept, from, pairing, (id, declared)).await {
            Ok(Some(context)) => context,
            Ok(None) => return Err(no_ehr),
            Err(Unread::Patient(PickerError::Refused(_))) => return Err(unreadable()),
            Err(Unread::Patient(PickerError::Merged)) => return Err(merged_away()),
            Err(Unread::Patient(error) | Unread::Ehr(error)) => return Err(error.into()),
        };
        return Ok((kept, context));
    }
    if let Some(namespace) = openehr_namespace(state, &kept.audience) {
        if id.len() > openehr::MAX_ID {
            return Err(ChoiceError::Invalid("the subject id is too long"));
        }
        let found = ehr_of(state, &kept, from, namespace, (id, declared))
            .await?
            .ok_or(no_ehr)?;
        let context = Context {
            ehr_id: Some(found.ehr_id),
            ..Context::default()
        };
        return Ok((kept, context));
    }
    if !is_fhir_id(id) {
        return Err(ChoiceError::Invalid("the patient is no FHIR id"));
    }
    // NOTE: SMART App Launch 2.2.0, Scopes and Launch Context, `patient` is the id of
    // a patient the person may see, so the choice is read again as them.
    match super::fetch_patient(state, &kept, from, &kept.audience, id).await {
        Ok(_) => {}
        Err(PickerError::Refused(_)) => return Err(unreadable()),
        Err(PickerError::Merged) => return Err(merged_away()),
        Err(error) => return Err(error.into()),
    }
    let context = Context {
        patient: Some(id.to_owned()),
        ..Context::default()
    };
    Ok((kept, context))
}

/// The refusal of a patient the person cannot read.
const fn unreadable() -> ChoiceError {
    ChoiceError::Denied("the person cannot read the patient")
}

/// The refusal of a patient's record that must no longer be used.
const fn merged_away() -> ChoiceError {
    ChoiceError::Denied("the patient's record was merged into another")
}

/// Returns `context` with the encounter `id` when it names one, read again
/// as the person of `pending` and checked to be the context patient's.
async fn with_encounter(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    mut context: Context,
    id: Option<&str>,
) -> Result<Context, ChoiceError> {
    let Some(id) = id else {
        return Ok(context);
    };
    let patient = context
        .patient
        .as_deref()
        .ok_or(ChoiceError::Invalid("an encounter without a patient"))?;
    if !is_fhir_id(id) || !encounter::is_theirs(state, pending, from, (patient, id)).await? {
        return Err(ChoiceError::Denied(
            "an encounter of another patient, or one the person cannot read",
        ));
    }
    context.encounter = Some(id.to_owned());
    Ok(context)
}
