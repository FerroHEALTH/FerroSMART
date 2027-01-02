// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The patient picker of a standalone launch (`docs/architecture.md` §13.6
//! item 4).
//!
//! For a standalone launch that asks for `launch/patient`, "the EHR's
//! 'authorize' endpoint will take care of acquiring the context it needs
//! ... the EHR may provide the end-user with a patient selection widget"
//! (SMART App Launch 2.2.0, Obtain authorization code). FerroSMART draws
//! that widget itself, between the login and the consent: a FHIR R4 search
//! of `Patient` at the request's resource server, by name or identifier.
//!
//! The search runs with the signed-in person's own access: a grant of the
//! person to FerroSMART's own client for the one resource server and the one
//! scope `user/Patient.rs`, whose token lives [`TOKEN_SECONDS`] and is
//! revoked with the grant once the request is answered. The resource server
//! applies that person's rules, and one that carries the person onward
//! exchanges the token (RFC 8693 §2.1), so the picker offers only the
//! patients they may see. The person's own record is read by FerroSMART's
//! SMART Backend Services client on their behalf (`docs/architecture.md`
//! §13.33). Every token commits with its record, and every search and read
//! writes the access record of Regulation (EU) 2025/327 Annex II 3.2 through
//! `ehds-logging`. The search parameters, the grant and the page are our own
//! design.
//!
//! At a FHIR resource server the picker also offers the chosen patient's
//! encounters when the app asks for `launch/encounter` (Standalone apps,
//! `context-standalone-encounter`), in [`encounter`]. At an openEHR resource
//! server paired with the platform's FHIR server, the person picks the
//! patient there and the `paired` module looks their EHR up, so the context
//! carries both `patient` and `ehrId`.

#![expect(
    clippy::disallowed_types,
    reason = "the picker reads FHIR and openEHR resources as JSON from the record it picks from"
)]

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse as _, Response};
use ehds_logging::record::{Action, DataSubject, PatientIdentifier, Request};
use http::HeaderMap;
use secrecy::SecretString;
use serde_json::Value;
use url::Url;

use crate::audit::{self};
use crate::authorize::callback::{Asked, onward};
use crate::authorize::fault::Fault;
use crate::authorize::{Back, logged_in, see_other};
use crate::launch::context::Context;
use crate::server::AppState;
use crate::store::Pending;

pub mod choice;
pub mod encounter;
pub mod fhir_user;
pub mod openehr;
mod own;
pub(crate) mod paired;
pub mod patient_index;
pub mod purpose;
pub mod reason;
pub mod record;
pub(crate) mod representative;
pub(crate) mod send;
pub mod shortcuts;
pub mod unaddressed;

/// The route of the picker under the issuer.
pub const PICKER_ROUTE: &str = "/picker";

/// The one scope the picker's token carries (SMART App Launch 2.2.0, Scopes
/// for requesting clinical data).
pub const PICKER_SCOPE: &str = "user/Patient.rs";

/// How long the picker's token lives, in seconds: one search and its read.
/// No specification governs the value: our own design.
pub const TOKEN_SECONDS: u64 = 30;

/// The most patients, or encounters, one search shows.
pub const MAX_RESULTS: usize = 20;

/// The `_count` a search asks for: one more than it shows, so a search with
/// more is told from one that ends there (FHIR R4 search, Page Count).
const ASKED_COUNT: usize = MAX_RESULTS + 1;

/// How long one search or read may take.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Returns whether the picker can choose a patient at `audience`: a FHIR
/// resource server the configuration names, or an openEHR one with a
/// subject namespace to look an EHR up in.
#[must_use]
pub fn searchable(state: &AppState, audience: &str) -> bool {
    let settings = state.settings();
    if settings
        .openehr_resources
        .iter()
        .any(|base| base == audience)
    {
        return settings.subject_namespaces.contains_key(audience);
    }
    settings.resources.iter().any(|base| base == audience)
}

/// What the picker can put in context at a resource server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Nothing: the picker cannot search the server.
    Nothing,
    /// A patient: an openEHR server with a subject namespace.
    Patient,
    /// A patient and one of their encounters: a FHIR server.
    Encounter,
}

/// Returns what the picker can put in context at `audience`.
#[must_use]
pub fn reach(state: &AppState, audience: &str) -> Reach {
    if !searchable(state, audience) {
        Reach::Nothing
    } else if openehr_namespace(state, audience).is_some() {
        Reach::Patient
    } else {
        Reach::Encounter
    }
}

/// Returns the id of the patient the person is at `audience`.
///
/// Their `fhir_user` names a `Patient` at the FHIR server the picker
/// searches there: the request's own base, or the FHIR base paired with an
/// openEHR one.
///
/// SMART App Launch 2.2.0, Scopes and Launch Context, `fhirUser`: the URL
/// "MAY be absolute ... or it MAY be relative to the FHIR server base URL
/// associated with the current authorization request".
#[must_use]
pub fn own_patient<'u>(
    state: &AppState,
    audience: &str,
    fhir_user: Option<&'u str>,
) -> Option<&'u str> {
    let settings = state.settings();
    let base = match settings.pairings.get(audience) {
        Some(pairing) => pairing.fhir_base.as_str(),
        None if reach(state, audience) == Reach::Encounter => audience,
        None => return None,
    };
    let fhir_user = fhir_user?;
    let relative = match fhir_user.strip_prefix(base) {
        Some(rest) => rest.strip_prefix('/')?,
        None if fhir_user.contains("://") => return None,
        None => fhir_user,
    };
    relative
        .strip_prefix("Patient/")
        .filter(|id| is_fhir_id(id))
}

/// Puts the person's own record, the patient `id` their `fhirUser` names,
/// into the launch of `pending` with no picker, once it is read again as
/// them, and sends the browser on to the consent.
///
/// At a paired openEHR base their EHR is looked up as the picker does. A
/// record that cannot be read, or has no EHR the person may see, is a page
/// that says so, never the picker (`docs/architecture.md` §13.6 item 4;
/// owner, 2026-11-19, #673). A record that was merged into another is taken as
/// [`own`] says.
pub(crate) async fn own_record(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    id: &str,
) -> Response {
    let pairing = state.settings().pairings.get(&pending.audience);
    let base = pairing.map_or(pending.audience.as_str(), |pairing| &pairing.fhir_base);
    let records = match own::records(state, pending, from, base, id).await {
        Ok(records) => records,
        Err(error) => return patient_fault(state, pending, id, &error),
    };
    let was_merged = records
        .last()
        .is_some_and(|named| record::merged(&named.patient).is_some());
    let mut taken = None;
    for own in &records {
        let mut pending = pending.clone();
        pending.fhir_user = pending
            .fhir_user
            .map(|fhir_user| own::renamed(&fhir_user, &own.id));
        let context = match pairing {
            // NOTE: no specification governs a picker's purpose: our own design, and a
            // person's lookup of their own record declares none.
            Some(pairing) => {
                let patient = (&own.patient, own.id.as_str(), None);
                match paired::context_with(state, &pending, from, pairing, patient).await {
                    Ok(context) => context,
                    Err(unread) => return unread.page(state, &pending, &own.id),
                }
            }
            None => Some(Context {
                patient: Some(own.id.clone()),
                ..Context::default()
            }),
        };
        if let Some(context) = context {
            taken = Some((pending, own.id != id, context));
            break;
        }
    }
    let Some((pending, followed, context)) = taken else {
        return Fault::NoOwnRecord.into_response();
    };
    if was_merged {
        own::told(&pending, followed);
    }
    if followed {
        let fhir_user = pending.fhir_user.as_deref();
        if let Err(error) = state.store().set_fhir_user(&pending.id, fhir_user).await {
            return crate::authorize::fault::server_error(&error);
        }
    }
    let pending = &pending;
    if pairing.is_none() && encounter::wanted(state, pending) {
        // NOTE: SMART App Launch 2.2.0, Obtain authorization code, the external UI
        // chooses the encounter; the person's own record is the patient in context.
        if let Err(error) = state
            .store()
            .set_launch_context(&pending.id, &context)
            .await
        {
            return crate::authorize::fault::server_error(&error);
        }
        return crate::authorize::interaction::hand_over(
            state,
            pending,
            &state.settings().interaction,
            crate::store::interaction::Kind::Consent,
        )
        .await;
    }
    enter(state, pending, &context, from).await
}

/// Returns the openEHR base paired with the FHIR base `fhir_base`, with the
/// id of the EHR of its patient `id`: the patient read for `person` by
/// FerroSMART's Backend Services client, the EHR looked up as them; none
/// when no base is paired with it or the patient has no EHR they may see.
///
/// # Errors
/// Returns the [`PickerError`] of a read or lookup that failed.
pub(crate) async fn paired_ehr(
    state: &AppState,
    person: &send::Person<'_>,
    from: IpAddr,
    fhir_base: &str,
    id: &str,
) -> Result<Option<(String, String)>, PickerError> {
    let Some((base, pairing)) = state
        .settings()
        .pairings
        .iter()
        .find(|(_, pairing)| pairing.fhir_base == fhir_base)
    else {
        return Ok(None);
    };
    // NOTE: the Backend Services read reaches the token endpoint, whose exchange
    // reaches this lookup, so the future is boxed (Rust reference, async recursion).
    let ehr = Box::pin(paired::ehr_of(state, person, from, (base, pairing), id)).await?;
    Ok(ehr.map(|ehr| (base.clone(), ehr)))
}

/// Returns the openEHR base paired with the FHIR base `fhir_base`, when
/// one is.
pub(crate) fn paired_base<'s>(state: &'s AppState, fhir_base: &str) -> Option<&'s str> {
    state
        .settings()
        .pairings
        .iter()
        .find(|(_, pairing)| pairing.fhir_base == fhir_base)
        .map(|(base, _)| base.as_str())
}

/// Returns the subject namespace of `audience` when it is an openEHR
/// resource server the picker looks EHRs up at.
fn openehr_namespace<'a>(state: &'a AppState, audience: &str) -> Option<&'a str> {
    let settings = state.settings();
    settings
        .openehr_resources
        .iter()
        .any(|base| base == audience)
        .then(|| {
            settings
                .subject_namespaces
                .get(audience)
                .map(String::as_str)
        })
        .flatten()
}

/// A patient the search returned, as the page shows them: the id and the
/// display fields alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The resource id.
    pub id: String,
    /// The name, as written or joined from its parts, when the record holds
    /// one.
    pub name: Option<String>,
    /// The birth date.
    pub birth_date: Option<String>,
    /// The administrative gender.
    pub gender: Option<String>,
    /// The first identifier's value.
    pub identifier: Option<String>,
    /// Whether the record is in active use.
    pub active: bool,
    /// What the record was merged into, when it must no longer be used.
    pub merged: Option<record::Merged>,
}

/// The resources a search shows, and whether the server holds more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed<T> {
    /// The resources shown, at most [`MAX_RESULTS`].
    pub shown: Vec<T>,
    /// Whether the search has more than those.
    pub more: bool,
}

impl<T> Default for Listed<T> {
    fn default() -> Self {
        Self {
            shown: Vec::new(),
            more: false,
        }
    }
}

impl<T> Listed<T> {
    /// Returns the first [`MAX_RESULTS`] of `found`, read from the search
    /// Bundle `bundle`.
    fn of(bundle: &Value, mut found: Vec<T>) -> Self {
        // NOTE: FHIR R4 http.html, "Paging": a page that others follow links the `next` one. A
        // server that pages nothing links none, so the search asks for one more than it shows.
        let next = bundle
            .get("link")
            .and_then(Value::as_array)
            .is_some_and(|links| {
                links
                    .iter()
                    .any(|link| link.get("relation").and_then(Value::as_str) == Some("next"))
            });
        let more = next || found.len() > MAX_RESULTS;
        found.truncate(MAX_RESULTS);
        Self { shown: found, more }
    }
}

/// Why the picker could not answer.
#[derive(Debug, thiserror::Error)]
pub enum PickerError {
    /// The token could not be issued, revoked or recorded.
    #[error("the picker's token could not be issued or recorded")]
    Record(#[source] audit::RecordFailure),
    /// The token could not be issued.
    #[error("the picker's token could not be issued: {description}")]
    Issue {
        /// Why.
        description: &'static str,
    },
    /// FerroSMART's Backend Services token could not be obtained.
    #[error("FerroSMART's Backend Services token could not be obtained")]
    Backend(#[source] crate::backend::BackendError),
    /// The resource server could not be reached or answered badly.
    #[error("the resource server could not be searched")]
    Fetch(#[source] unaddressed::Unaddressed),
    /// The resource server refused the search or the read.
    #[error("the resource server answered {0}")]
    Refused(http::StatusCode),
    /// The openEHR server asks why the person opens the record.
    #[error("the resource server asks for a reason")]
    ReasonRequired,
    /// The answer was no Bundle, Patient or EHR.
    #[error("the resource server's answer is not the resource asked for")]
    Unreadable,
    /// The resource server's URL could not be built from its base.
    #[error("the resource server's URL could not be built")]
    Url(#[source] url::ParseError),
    /// The patient's record was merged into another one.
    #[error("the patient's record was merged into another")]
    Merged,
    /// The patient carries more than one current identifier of the system
    /// their EHR's subject is named by.
    #[error("the patient has more than one identifier of the subject system")]
    Ambiguous,
    /// No id could be drawn.
    #[error("no token id could be drawn")]
    Random(#[source] aws_lc_rs::error::Unspecified),
    /// The store could not read or keep the person's recent patients.
    #[error("the recent patients could not be read or kept")]
    Store(#[source] crate::store::StoreError),
    /// The openEHR base names no subject namespace to look an EHR up in.
    #[error("the openEHR base names no subject namespace")]
    NoNamespace,
}

/// `GET {issuer}/picker`: hands the browser that waits for its patient to
/// the UI's consent, which draws the patient selection widget.
pub async fn picker_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let pending = match picking(&state, &headers).await {
        Ok(pending) => pending,
        Err(response) => return *response,
    };
    // NOTE: SMART App Launch 2.2.0, Obtain authorization code, the patient selection
    // widget is the deployment's own UI (docs/architecture.md §13.34).
    crate::authorize::interaction::hand_over(
        &state,
        &pending,
        &state.settings().interaction,
        crate::store::interaction::Kind::Consent,
    )
    .await
}

/// Searches `Patient` at the FHIR base `base` by `name` and `identifier` as
/// the person of `pending`, and returns the patients found, at most
/// [`MAX_RESULTS`], and whether there are more.
///
/// # Errors
/// Returns the [`PickerError`] of a search that failed or answered no
/// Bundle.
pub(crate) async fn search(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    base: &str,
    (name, identifier): (Option<&str>, Option<&str>),
) -> Result<Listed<Found>, PickerError> {
    let mut url = patient_url(base, None).map_err(PickerError::Url)?;
    {
        let mut pairs = url.query_pairs_mut();
        if let Some(name) = name {
            pairs.append_pair("name", name);
        }
        if let Some(identifier) = identifier {
            pairs.append_pair("identifier", identifier);
        }
        pairs.append_pair("_count", &ASKED_COUNT.to_string());
    }
    let ask = fhir_ask(&url, base, Action::Query, PICKER_SCOPE);
    match send::as_person(state, pending, from, &ask).await? {
        bundle @ Value::Object(_) if bundle.get("resourceType") == Some(&Value::from("Bundle")) => {
            let mut listed = Listed::of(&bundle, patients(&bundle));
            record::follow(state, pending, from, base, &mut listed.shown).await?;
            Ok(listed)
        }
        _ => Err(PickerError::Unreadable),
    }
}

/// Returns the page of a patient `id` that could not be read for the person
/// of `pending`: their own record unreadable, a patient they may not see, or
/// a server failure.
fn patient_fault(state: &AppState, pending: &Pending, id: &str, error: &PickerError) -> Response {
    let own = own_patient(state, &pending.audience, pending.fhir_user.as_deref()) == Some(id);
    match error {
        PickerError::Refused(_) if own => Fault::NoOwnRecord.into_response(),
        PickerError::Refused(_) => Fault::BadRequest.into_response(),
        error => crate::authorize::fault::server_error(error),
    }
}

/// Reads the patient `id` at the FHIR base `base` for the signed-in person
/// of `pending`.
///
/// The person's own record is read by FerroSMART's Backend Services client
/// on their behalf; any other patient is read again as the person.
///
/// # Errors
/// Returns [`PickerError::Refused`] for a patient the server will not read
/// for the person, [`PickerError::Merged`] for another's record that was merged
/// into another one, and the [`PickerError`] of any other failure.
pub(crate) async fn fetch_patient(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    base: &str,
    id: &str,
) -> Result<Value, PickerError> {
    let person = send::Person::of(pending).ok_or(PickerError::Unreadable)?;
    if own_patient(state, &pending.audience, pending.fhir_user.as_deref()) == Some(id) {
        return own::read(state, &person, from, base, id).await;
    }
    // NOTE: SMART App Launch 2.2.0, Scopes and Launch Context, `patient` is the
    // id of a patient the person may see, so the choice is read again as them.
    let url = patient_url(base, Some(id)).map_err(PickerError::Url)?;
    let ask = fhir_ask(&url, base, Action::Read, PICKER_SCOPE);
    match send::as_the(state, &person, from, &ask).await? {
        // NOTE: FHIR R4 link-type, `replaced-by`: the record "must no longer be used", so it
        // is no choice of the person's, however the list they chose from was drawn.
        resource if record::merged(&resource).is_some() => Err(PickerError::Merged),
        resource if resource.get("id").and_then(Value::as_str) == Some(id) => Ok(resource),
        _ => Err(PickerError::Unreadable),
    }
}

/// Puts the chosen `context` into the launch of `pending` and sends the
/// browser on to the consent.
async fn enter(state: &AppState, pending: &Pending, context: &Context, from: IpAddr) -> Response {
    if let Err(error) = state.store().set_launch_context(&pending.id, context).await {
        return crate::authorize::fault::server_error(&error);
    }
    let offered = pending.offered_scope.clone().unwrap_or_default();
    go_on(state, pending, &offered, from).await
}

/// Sends the browser of `pending` on to the consent, offering `offered`.
async fn go_on(state: &AppState, pending: &Pending, offered: &str, from: IpAddr) -> Response {
    let (Some(subject), Some(client_id)) = (&pending.subject, &pending.client_id) else {
        return Fault::Lapsed.into_response();
    };
    let offered: Vec<&str> = offered
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .collect();
    let client = match state.store().client(client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return Fault::Lapsed.into_response(),
        Err(error) => return crate::authorize::fault::server_error(&error),
    };
    let back = Back::of(state, pending);
    let asked = Asked {
        pending,
        subject,
        fhir_user: pending.fhir_user.as_deref(),
        roles: &pending.roles,
        client: &client,
        offered: &offered,
    };
    onward(state, &asked, &back, from).await
}

/// Returns whether `pending` waits for the picker: a standalone launch
/// offered `launch/patient` whose patient is not chosen yet.
#[must_use]
pub fn waits(state: &AppState, pending: &Pending) -> bool {
    let offered = pending.offered_scope.as_deref().unwrap_or_default();
    pending.launch_context.is_none()
        && offered.split(' ').any(|scope| scope == "launch/patient")
        && searchable(state, &pending.audience)
}

/// Returns the browser's request when it waits for its patient, or the page
/// that says why it does not.
async fn picking(state: &AppState, headers: &HeaderMap) -> Result<Pending, Box<Response>> {
    let pending = logged_in(state, headers).await?;
    if !waits(state, &pending) {
        return Err(Box::new(see_other(
            &state.settings().endpoint(crate::authorize::CONSENT_ROUTE),
        )));
    }
    Ok(pending)
}

/// Returns `[base]/Patient`, or `[base]/Patient/[id]` when `id` names one.
fn patient_url(base: &str, id: Option<&str>) -> Result<Url, url::ParseError> {
    let base = base.trim_end_matches('/');
    match id {
        Some(id) => Url::parse(&format!("{base}/Patient/{id}")),
        None => Url::parse(&format!("{base}/Patient")),
    }
}

/// Whether `id` is a FHIR R4 `id`: 1 to 64 of `A-Z`, `a-z`, `0-9`, `-` and
/// `.` (FHIR R4 datatypes, id).
fn is_fhir_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

/// One request the picker sends as the signed-in person: where, with
/// which scope, what it accepts, and how its access is recorded.
struct Ask<'a> {
    /// The URL asked.
    url: &'a Url,
    /// The base of the resource server asked, the token's audience.
    audience: &'a str,
    /// The one scope the token carries.
    scope: &'static str,
    /// The media type asked for.
    accept: &'static str,
    /// The access the answer makes, for its record.
    describe: Describe<'a>,
    /// The purpose of use the request declares, at an openEHR server that
    /// lists purposes.
    purpose: Option<purpose::Declared<'a>>,
}

/// How an [`Ask`] describes the access its answer made.
type Describe<'a> = Box<dyn Fn(&Result<Value, PickerError>) -> Access + Send + Sync + 'a>;

/// What an access record says of one request beyond who asked: the action,
/// what it delivered, whose data and the request itself (Regulation (EU)
/// 2025/327 Annex II 3.2).
struct Access {
    /// The action.
    action: Action,
    /// The resources delivered, when the request was answered.
    delivered: Option<usize>,
    /// Whose data it was.
    subject: DataSubject,
    /// The request.
    request: Request,
}

/// Returns the FHIR search or read of `url` at the base `audience`.
fn fhir_ask<'a>(url: &'a Url, audience: &'a str, action: Action, scope: &'static str) -> Ask<'a> {
    Ask {
        url,
        audience,
        scope,
        accept: "application/fhir+json",
        describe: Box::new(move |fetched| {
            let delivered = match fetched {
                Ok(Value::Object(bundle)) if action == Action::Query => {
                    Some(patients(&Value::Object(bundle.clone())).len())
                }
                Ok(_) => Some(1),
                Err(_) => None,
            };
            let patient = (action == Action::Read)
                .then(|| {
                    url.path_segments()
                        .and_then(|mut segments| segments.next_back())
                })
                .flatten()
                .map(|id| PatientIdentifier {
                    namespace: Some(audience.to_owned()),
                    value: SecretString::from(id.to_owned()),
                });
            Access {
                action,
                delivered,
                subject: DataSubject {
                    patient,
                    ..DataSubject::default()
                },
                request: fhir_request(url, action, "Patient"),
            }
        }),
        purpose: None,
    }
}

/// Returns the access record's request of the FHIR read or type search
/// `url` of `resource` (FHIR R4, `RESTful` interactions).
fn fhir_request(url: &Url, action: Action, resource: &str) -> Request {
    Request {
        id: None,
        operation: String::from(if action == Action::Read {
            "read"
        } else {
            "search-type"
        }),
        operation_system: Some(String::from("http://hl7.org/fhir/restful-interaction")),
        resource: Some(resource.to_owned()),
        query: Some(ihe_atna::balp::request_text(url)),
        stored_query: None,
        client_address: None,
        correlation: None,
    }
}

/// Returns the resources of type `kind` in the entries of the search
/// Bundle `bundle`.
fn entries<'a>(bundle: &'a Value, kind: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
    bundle
        .get("entry")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("resource"))
        .filter(move |resource| resource.get("resourceType").and_then(Value::as_str) == Some(kind))
}

/// Returns the patients of the search Bundle `bundle` with their display
/// fields.
fn patients(bundle: &Value) -> Vec<Found> {
    entries(bundle, "Patient").filter_map(found).collect()
}

/// Returns the display fields of the `Patient` `resource`, or none when it
/// carries no FHIR id.
fn found(resource: &Value) -> Option<Found> {
    let id = resource.get("id").and_then(Value::as_str)?;
    is_fhir_id(id).then(|| Found {
        id: id.to_owned(),
        name: name_of(resource),
        birth_date: text(resource, "birthDate"),
        gender: text(resource, "gender"),
        identifier: resource
            .pointer("/identifier/0/value")
            .and_then(Value::as_str)
            .map(str::to_owned),
        active: record::active(resource),
        merged: record::merged(resource),
    })
}

/// Returns the member `name` of `resource` as text.
fn text(resource: &Value, name: &str) -> Option<String> {
    resource
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Returns the first name of `resource`: its `text`, or its given names and
/// family joined; none when the record holds no name.
fn name_of(resource: &Value) -> Option<String> {
    let name = resource.pointer("/name/0")?;
    let written = name.get("text").and_then(Value::as_str);
    if let Some(text) = written.filter(|text| !text.trim().is_empty()) {
        return Some(text.to_owned());
    }
    let given = name
        .get("given")
        .and_then(Value::as_array)
        .map_or_default(|given| {
            given
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        });
    let family = name
        .get("family")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let joined = format!("{given} {family}").trim().to_owned();
    (!joined.is_empty()).then_some(joined)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::name_of;

    #[test]
    fn a_patient_without_a_name_has_none_and_never_an_empty_one() {
        for unnamed in [
            json!({}),
            json!({ "name": [] }),
            json!({ "name": [{ "use": "official" }] }),
            json!({ "name": [{ "text": " " }] }),
        ] {
            assert_eq!(None, name_of(&unnamed), "{unnamed}");
        }
        assert_eq!(
            Some(String::from("Jordan Sample")),
            name_of(&json!({ "name": [{ "given": ["Jordan"], "family": "Sample" }] }))
        );
    }
}
