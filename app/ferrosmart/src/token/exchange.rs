// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The token exchange of a person's own token for a token at another base
//! (RFC 8693 §2; `docs/architecture.md` §13.29).
//!
//! The other base is the openEHR base paired with the token's FHIR base,
//! or, for a professional's token at an openEHR base, an onward resource
//! that base names.
//!
//! A product that serves a person at a FHIR base reads the CDR at the
//! paired openEHR base as them, so the CDR applies the person's own rules
//! and names them in its access record. A patient's own token becomes one
//! with their `patient` and `ehrId` and the `patient/` reads; a
//! professional's own token one with the `user/` reads and no patient. The
//! issued token has the subject token's `sub`, `fhirUser`, `acr` and
//! `auth_time`, and the exchanging client as `client_id`, with no `act`: the
//! product acts for the person, never as someone else (3.14).
//!
//! It reads and never writes, but for a client `[ferrosmart.token_exchange]`
//! lists: that one may ask for the write a person's consent needs, when the
//! person's own token may write a `Consent`, or, at an onward resource, for
//! the scopes its entry names. A token under such an entry names the client
//! in `act` and carries only the roles the entry names.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use std::net::IpAddr;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::clients::{Client, ClientKind, GrantType};
use crate::config::settings::same_url;
use crate::config::token_exchange::OnwardExchange;
use crate::form::Params;
use crate::server::AppState;
use crate::store::grant::GrantRecord;

use super::grants::{may_use, unauthorized_client};
use super::mint::{Authentication, Grant, mint};
use super::{Issued, Refusal, SubjectToken, server_error};

/// The `grant_type` of a token exchange (RFC 8693 §2.1).
pub const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// The token type of an access token (RFC 8693 §3), the one subject token
/// type taken and the one token type issued.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// The widest scopes an exchanged token carries: reading the person's
/// compositions and running a query on their EHR (SMART on openEHR,
/// master08 §Resource Scopes, the `patient` compartment).
pub const EXCHANGE_CEILING: [&str; 2] = ["patient/composition-*.r", "patient/aql-*.s"];

/// The widest scopes a professional's exchanged token carries: reading
/// compositions and running a query within their own permissions (SMART on
/// openEHR, master08 §Resource Scopes, the `user` compartment).
pub const PROFESSIONAL_CEILING: [&str; 2] = ["user/composition-*.r", "user/aql-*.s"];

/// The permissions a person's consent needs in the CDR.
///
/// SMART on openEHR has no scope for `EHR_ACCESS`, so the narrowest one that
/// carries the write is this, in the subject's own context (master08
/// §Resource Scopes; `docs/architecture.md` §13.29).
const CONSENT_WRITE: &str = "composition-*.cru";

/// The longest an exchanged token lives.
///
/// It stays below `access_token_lifetime` and never passes its subject
/// token. No specification governs the value: our own design, the most
/// SMART Backend Services allows a backend's token.
pub const EXCHANGE_LIFETIME: Duration = Duration::from_secs(300);

/// The token exchange grant (RFC 8693 §2.1) of the confidential client of
/// `headers` and `form`, from the address `from`, writing the person's token
/// it presents into `subject` once its record is found.
pub(super) async fn token_exchange(
    state: &AppState,
    headers: &http::HeaderMap,
    form: &Params,
    (from, presented): (IpAddr, &super::sender::Presented),
    subject: &mut Option<SubjectToken>,
) -> Result<Issued, Refusal> {
    let client = super::grants::identify(
        state,
        headers,
        form,
        super::assertion::Endpoint::Token,
        presented.leaf.as_deref(),
    )
    .await?;
    let confirmation = presented.bind(&client)?;
    // NOTE: RFC 8693 §2.1, the client authenticates as RFC 6749 §3.2.1 has it, so a
    // public client, which cannot, is refused.
    if client.kind() == ClientKind::Public {
        return Err(unauthorized_client());
    }
    may_use(&client, GrantType::TokenExchange)?;
    // NOTE: no specification governs this: our own design; a JWT subject token is a
    // trusted issuer's assertion, taken only while one is configured.
    if form.get("subject_token_type") == Some(super::asserted::JWT_TOKEN_TYPE)
        && !state.settings().assertion_issuers.is_empty()
    {
        return super::asserted::exchange(state, &client, &confirmation, form).await;
    }
    let outcome = own_token(state, &client, form, (from, &confirmation), subject).await;
    if let Err(refusal) = &outcome {
        tracing::info!(
            target: "ferrosmart::audit",
            event = "token.exchange",
            client_id = %client.client_id,
            sub = subject.as_ref().map(|token| token.subject.as_str()),
            subject_jti = subject.as_ref().map(|token| token.jti.as_str()),
            audience = named_resource(state, form),
            error = refusal.error,
            reason = refusal.description,
            "the exchange of a person's token was refused"
        );
    }
    outcome
}

/// Returns the configured resource server the request `form` names, for the
/// audit line, which never carries text of the client's own.
fn named_resource<'s>(state: &'s AppState, form: &Params) -> Option<&'s str> {
    let named = form.get("resource").or_else(|| form.get("audience"))?;
    state
        .settings()
        .resources
        .iter()
        .find(|base| *base == named)
        .map(String::as_str)
}

/// Exchanges the person's own access token of `form` for `client`, from the
/// address `from`, for a token bound to `confirmation`, writing the presented
/// one into `presented`.
async fn own_token(
    state: &AppState,
    client: &Client,
    form: &Params,
    (from, confirmation): (IpAddr, &super::sender::Confirmation),
    presented: &mut Option<SubjectToken>,
) -> Result<Issued, Refusal> {
    let subject_token = read_request(form)?;
    let (jti, record) = patient_token(state, subject_token, presented).await?;
    let not_a_person = Refusal::request("the subject token is not a person's own");
    let grant = record.grant.as_ref().ok_or(not_a_person.clone())?;
    let subject = Subject::of(&record.audience, grant).ok_or(not_a_person)?;
    let settings = state.settings();
    let at_openehr = settings.openehr_resources.contains(&record.audience);
    let entry = match &subject {
        Subject::Professional if at_openehr => {
            let base = professional_target(state, &record.audience, form)?;
            settings
                .onward_exchanges
                .get(&(client.client_id.clone(), base.to_owned()))
        }
        Subject::Professional | Subject::Patient(_) => None,
    };
    let roles = match entry {
        Some(entry) => acting_roles(entry, &record, &grant.roles)?,
        None => grant.roles.clone(),
    };
    let asked = Asked {
        requested: form.get("scope"),
        held: &record.scope,
        at_openehr,
        consent_writer: settings.consent_writers.contains(&client.client_id),
        onward: entry.map(|entry| entry.scopes.as_slice()),
    };
    let scope = exchanged_scope(&client.scopes, &asked, &subject)?;
    let person = crate::picker::send::Person {
        subject: &record.subject,
        fhir_user: grant.fhir_user.as_deref(),
        roles: &grant.roles,
        client_id: Some(&client.client_id),
        display_name: None,
        login: Authentication::of(grant),
    };
    let mut context = Map::new();
    let (base, fhir_user) = match &subject {
        Subject::Patient(patient) => {
            let (base, ehr_id) =
                crate::picker::paired_ehr(state, &person, from, &record.audience, &patient.id)
                    .await
                    .map_err(|error| server_error("the patient's EHR could not be looked up", &error))?
                    .ok_or(Refusal {
                        error: "invalid_target",
                        description: "no openEHR base paired with the subject token's holds the patient's EHR",
                    })?;
            context.insert(String::from("patient"), Value::String(patient.id.clone()));
            context.insert(String::from("ehrId"), Value::String(ehr_id));
            (base, Some(patient.fhir_user.as_str()))
        }
        Subject::Professional => (
            professional_target(state, &record.audience, form)?.to_owned(),
            grant.fhir_user.as_deref(),
        ),
    };
    target(client, &record.audience, &base, form)?;
    let now = jiff::Timestamp::now().as_second();
    let left = u64::try_from(record.expires_at.saturating_sub(now))
        .ok()
        .filter(|seconds| *seconds > 0)
        .ok_or(Refusal::request("the subject token has expired"))?;
    let issued = mint(
        state,
        client,
        Grant {
            subject: &record.subject,
            audience: &base,
            scope: &scope,
            fhir_user,
            roles: &roles,
            login: Some(Authentication::of(grant)),
            code_hash: None,
            token_type: "Bearer",
            // NOTE: RFC 8693 §2.2.1 leaves the lifetime to the server; the token never
            // outlives the one it was exchanged for.
            longest: Some(EXCHANGE_LIFETIME.min(Duration::from_secs(left))),
            identity: None,
            under: Some(&grant.id),
            context: &context,
            confirmation,
            // NOTE: RFC 8693 §1.1 and §4.1, a client the operator lets write acts for the
            // person, which the token says in `act`.
            actor: entry.map(|_| client.client_id.as_str()),
        },
    )?;
    tracing::info!(
        target: "ferrosmart::audit",
        event = "token.exchange",
        client_id = %client.client_id,
        subject_jti = %jti,
        issued_jti = %issued.jti,
        audience = %base,
        scope = %scope,
        roles = ?roles,
        "a person's token was exchanged for their openEHR base"
    );
    Ok(issued.exchanged())
}

/// Returns the roles of `held` a token under the onward `entry` carries for
/// the person of the subject token `record`.
///
/// A person whose login has ended is refused, whatever access their app
/// keeps, and so are one whose access does not say which login it rests on, as
/// 0.27.1 and older left it, and one who holds none of the entry's roles.
fn acting_roles(
    entry: &OnwardExchange,
    record: &crate::store::grant::AccessRecord,
    held: &[String],
) -> Result<Vec<String>, Refusal> {
    // NOTE: RFC 8693 §2.2.2, a subject token "unacceptable based on policy" is
    // invalid_request.
    if !record.signed_in {
        return Err(Refusal::request(
            "the person's login has ended or is not known",
        ));
    }
    let roles: Vec<String> = held
        .iter()
        .filter(|role| entry.roles.contains(role))
        .cloned()
        .collect();
    if roles.is_empty() {
        return Err(Refusal::request(
            "the person holds no role the exchange may carry",
        ));
    }
    Ok(roles)
}

/// Returns the subject token of the request `form`, refused unless it is an
/// access token exchanged with no actor for an access token (RFC 8693 §2.1).
fn read_request(form: &Params) -> Result<&str, Refusal> {
    let subject_token = form
        .get("subject_token")
        .ok_or(Refusal::request("the request carries no subject_token"))?;
    if form.get("subject_token_type") != Some(ACCESS_TOKEN_TYPE) {
        return Err(Refusal::request(
            "the subject_token_type is not an access token",
        ));
    }
    no_actor_for_an_access_token(form)?;
    Ok(subject_token)
}

/// Refuses a request `form` that carries an actor token or asks for a
/// token other than an access token (RFC 8693 §2.1).
pub(super) fn no_actor_for_an_access_token(form: &Params) -> Result<(), Refusal> {
    // NOTE: RFC 8693 §1.1, an actor makes the exchange a delegation, which a product
    // acting for the person never is, and a trusted issuer is named in `act` (3.14).
    if form.get("actor_token").is_some() || form.get("actor_token_type").is_some() {
        return Err(Refusal::request("an actor token is not taken"));
    }
    if form
        .get("requested_token_type")
        .is_some_and(|requested| requested != ACCESS_TOKEN_TYPE)
    {
        return Err(Refusal::request(
            "the requested_token_type is not an access token",
        ));
    }
    Ok(())
}

/// Returns the `jti` and the record of the live access token FerroSMART
/// issued whose value is `token`, writing it into `presented` when it is a
/// person's, live or not.
async fn patient_token(
    state: &AppState,
    token: &str,
    presented: &mut Option<SubjectToken>,
) -> Result<(String, crate::store::grant::AccessRecord), Refusal> {
    let refused = Refusal::request("the subject token is not an active access token");
    // NOTE: RFC 8693 §2.2.2, a subject token that is not valid is invalid_request.
    let claims = super::own_jwt(state.settings(), token, "at+jwt").ok_or(refused.clone())?;
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .ok_or(refused.clone())?
        .to_owned();
    let record = state
        .store()
        .access_token(&jti)
        .await
        .map_err(|error| server_error("the token record cannot be read", &error))?
        .ok_or(refused.clone())?;
    if record.grant.is_some() {
        *presented = Some(SubjectToken {
            jti: jti.clone(),
            client_id: record.client_id.clone(),
            audience: record.audience.clone(),
            subject: record.subject.clone(),
        });
    }
    if !record.active {
        return Err(refused);
    }
    // NOTE: RFC 8693 §4.1, a token with an actor is that actor's to use; exchanged
    // again it would lose the actor's name and regain the roles left out.
    if claims.get("act").is_some() {
        return Err(Refusal::request("the subject token is not a person's own"));
    }
    Ok((jti, record))
}

/// The person a patient's own token names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnPatient {
    /// The patient's id at the FHIR base.
    id: String,
    /// Their `fhirUser`, absolute.
    fhir_user: String,
}

/// Returns the patient of `grant` at the FHIR `base` when its token is the
/// person's own access: `fhirUser` naming `Patient/<x>` (relative to the
/// base or absolute under it), `patient` naming `<x>`, and `patient/`
/// scopes alone (`docs/architecture.md` §13.13).
fn own_patient(base: &str, grant: &GrantRecord) -> Option<OwnPatient> {
    let fhir_user = grant.fhir_user.as_deref()?;
    let base = base.trim_end_matches('/');
    let relative = fhir_user
        .strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(fhir_user);
    let id = relative.strip_prefix("Patient/")?;
    let patient = grant.context.get("patient").and_then(Value::as_str)?;
    let clinical = clinical(&grant.scope);
    let own = id == patient
        && !id.is_empty()
        && !clinical.is_empty()
        && clinical.iter().all(|scope| scope.starts_with("patient/"));
    own.then(|| OwnPatient {
        id: id.to_owned(),
        fhir_user: format!("{base}/Patient/{id}"),
    })
}

/// Whose own access a subject token is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Subject {
    /// A patient's own access (`docs/architecture.md` §13.13).
    Patient(OwnPatient),
    /// A professional's own access: `user/` scopes alone, under a grant
    /// whose `fhirUser` names no `Patient`.
    Professional,
}

impl Subject {
    /// Returns whose own access the token of `grant` at the FHIR `base` is.
    fn of(base: &str, grant: &GrantRecord) -> Option<Self> {
        if let Some(patient) = own_patient(base, grant) {
            return Some(Self::Patient(patient));
        }
        professional(grant).then_some(Self::Professional)
    }

    /// Returns the scope context the subject reads in and the widest scopes
    /// its exchanged token carries.
    const fn ceiling(&self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Patient(_) => ("patient/", &EXCHANGE_CEILING),
            Self::Professional => ("user/", &PROFESSIONAL_CEILING),
        }
    }
}

/// Returns whether `grant` is a professional's own access: clinical scopes
/// that are all `user/`, and a `fhirUser`, when it names one, that is no
/// `Patient`.
fn professional(grant: &GrantRecord) -> bool {
    let names_patient = grant
        .fhir_user
        .as_deref()
        .is_some_and(|fhir_user| fhir_user.rsplit('/').nth(1) == Some("Patient"));
    let clinical = clinical(&grant.scope);
    !names_patient
        && !clinical.is_empty()
        && clinical.iter().all(|scope| scope.starts_with("user/"))
}

/// Returns the clinical scopes of `scope`: those of the `patient/`, `user/`
/// and `system/` contexts (SMART App Launch 2.2.0, Scopes for requesting
/// clinical data).
fn clinical(scope: &str) -> Vec<&str> {
    scope
        .split(' ')
        .filter(|scope| {
            ["patient/", "user/", "system/"]
                .iter()
                .any(|context| scope.starts_with(context))
        })
        .collect()
}

/// Returns the openEHR base a professional's token for `audience` is
/// exchanged for: the base paired with the FHIR base `audience`, or the
/// onward resource of the openEHR base `audience` that the request `form`
/// names, or its one onward resource when the request names none.
fn professional_target<'s>(
    state: &'s AppState,
    audience: &str,
    form: &Params,
) -> Result<&'s str, Refusal> {
    if let Some(base) = crate::picker::paired_base(state, audience) {
        return Ok(base);
    }
    let refused = |description| Refusal {
        error: "invalid_target",
        description,
    };
    let onward = state
        .settings()
        .onward_resources
        .get(audience)
        .ok_or(refused(
            "no openEHR base is paired with or onward from the subject token's",
        ))?;
    // NOTE: RFC 8693 §2.2.2, a target the request names that the server will not issue
    // for is invalid_target; `target` holds every named one to the base chosen here.
    match form.get("resource").or_else(|| form.get("audience")) {
        Some(named) => onward
            .iter()
            .find(|base| *base == named)
            .map(String::as_str)
            .ok_or(refused(
                "the target is not an onward resource of the subject token's",
            )),
        None => match onward.as_slice() {
            [one] => Ok(one.as_str()),
            _ => Err(Refusal::request(
                "the request names no target among several onward resources",
            )),
        },
    }
}

/// What an exchange asks, and what holds it.
#[derive(Debug, Clone, Copy)]
struct Asked<'a> {
    /// The `scope` of the request, when it names one.
    requested: Option<&'a str>,
    /// The subject token's scopes.
    held: &'a str,
    /// Whether the subject token is one for an openEHR base.
    at_openehr: bool,
    /// Whether the operator lets the client ask for [`CONSENT_WRITE`].
    consent_writer: bool,
    /// The widest scopes the operator lets the client ask for at the onward
    /// resource, in place of the subject's ceiling.
    onward: Option<&'a [String]>,
}

/// Returns the scope the exchanged token carries: the requested scopes, or
/// those of the `subject`'s ceiling the client's ceiling `scopes` admits
/// when none is named, each within both ceilings, and only while the subject
/// token reads in the subject's context. A subject token at an openEHR base
/// holds the issued scope to its own openEHR scopes as well.
fn exchanged_scope(
    scopes: &[String],
    asked: &Asked<'_>,
    subject: &Subject,
) -> Result<String, Refusal> {
    let Asked {
        requested,
        held,
        at_openehr,
        consent_writer,
        onward,
    } = *asked;
    // NOTE: SMART on openEHR, master08 §Resource Scopes, a token at an openEHR base
    // holds what its scopes of the three families say, and its exchange no more.
    let held: Vec<&str> = held
        .split(' ')
        .filter(|scope| !at_openehr || crate::scopes::is_openehr(scope))
        .collect();
    let bound: Option<Vec<String>> =
        at_openehr.then(|| held.iter().map(|scope| (*scope).to_owned()).collect());
    let invalid = |description| Refusal {
        error: "invalid_scope",
        description,
    };
    let (context, ceiling) = subject.ceiling();
    // NOTE: RFC 8693 §2.1, the scope of the issued token is no wider than what the
    // subject token lets its holder do: a read in its own context.
    let reads = held
        .iter()
        .any(|scope| scope.starts_with(context) && crate::scopes::reads(scope));
    if !reads {
        return Err(invalid("the subject token reads nothing"));
    }
    let mut widest: Vec<String> = onward.map_or_else(
        || ceiling.iter().map(|scope| (*scope).to_owned()).collect(),
        <[String]>::to_vec,
    );
    // NOTE: no specification governs this: our own design over RFC 8693 §2.1 (13.29);
    // a token at an openEHR base shows no write on the FHIR `Consent`.
    if consent_writer && !at_openehr && writes_consent(context, &held) {
        widest.push(format!("{context}{CONSENT_WRITE}"));
    }
    let defaults: Vec<&str> = ceiling
        .iter()
        .copied()
        .filter(|scope| crate::scopes::admits(&widest, scope))
        .filter(|scope| crate::scopes::admits(scopes, scope))
        .filter(|scope| {
            bound
                .as_ref()
                .is_none_or(|bound| crate::scopes::admits(bound, scope))
        })
        .collect();
    let asked: Vec<&str> = match requested {
        Some(requested) => requested
            .split(' ')
            .filter(|scope| !scope.is_empty())
            .collect(),
        None => defaults,
    };
    let granted = within(asked, &widest, scopes)?;
    if let Some(bound) = bound
        && !granted
            .split(' ')
            .all(|scope| crate::scopes::admits(&bound, scope))
    {
        return Err(invalid(
            "a requested scope is wider than the subject token's",
        ));
    }
    Ok(granted)
}

/// Returns whether the scope `held` lets its holder create or update a FHIR
/// `Consent` in `context`. A scope that query parameters narrow is no write
/// on every `Consent`, so it does not count.
fn writes_consent(context: &str, held: &[&str]) -> bool {
    let held: Vec<String> = held
        .iter()
        .map(|scope| crate::scopes::v2_form(scope))
        .collect();
    ['c', 'u']
        .iter()
        .any(|letter| crate::scopes::admits(&held, &format!("{context}Consent.{letter}")))
}

/// Returns `asked`, each once, refused as `invalid_scope` unless every one
/// lies within both `ceiling` and the client's `scopes`, none carries a query
/// and one is named.
pub(super) fn within(
    asked: Vec<&str>,
    ceiling: &[String],
    scopes: &[String],
) -> Result<String, Refusal> {
    let invalid = |description| Refusal {
        error: "invalid_scope",
        description,
    };
    let mut granted: Vec<&str> = Vec::new();
    for scope in asked {
        // NOTE: SMART on openEHR, master08 §Resource Scopes, a scope has no query, so the
        // issued token and its log line never carry text of the client's own.
        if scope.contains('?') {
            return Err(invalid("a requested scope carries a query"));
        }
        if !(crate::scopes::admits(ceiling, scope) && crate::scopes::admits(scopes, scope)) {
            return Err(invalid(
                "a requested scope is wider than the exchange allows",
            ));
        }
        if !granted.contains(&scope) {
            granted.push(scope);
        }
    }
    if granted.is_empty() {
        return Err(invalid("the request names no scope"));
    }
    Ok(granted.join(" "))
}

/// Checks that `client` serves the subject token's base `from` and may name
/// the openEHR `base` the exchange issues for, and that the request names
/// no other target (RFC 8693 §2.1, `resource` and `audience`).
fn target(client: &Client, from: &str, base: &str, form: &Params) -> Result<(), Refusal> {
    let refused = |description| Refusal {
        error: "invalid_target",
        description,
    };
    for named in [form.get("resource"), form.get("audience")]
        .into_iter()
        .flatten()
    {
        if !same_url(named, base) {
            return Err(refused(
                "the target is not the openEHR base the exchange issues for",
            ));
        }
    }
    if !client.reaches(from) || !client.reaches(base) {
        return Err(refused("the client does not serve both bases"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const BASE: &str = "https://ehr.example.org/fhir";

    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn grant(fhir_user: &str, patient: &str, scope: &str) -> GrantRecord {
        GrantRecord {
            id: String::from("g-1"),
            client_id: String::from("portal"),
            subject: String::from("s-1"),
            fhir_user: Some(fhir_user.to_owned()),
            audience: String::from(BASE),
            scope: scope.to_owned(),
            context: json!({ "patient": patient }),
            access: None,
            roles: Vec::new(),
            auth_time: None,
            acr: None,
            dpop_jkt: None,
            upstream_login: None,
            upstream_provider: None,
            own_patient: false,
            asks_record: false,
            confirmed_at: 0,
        }
    }

    #[test]
    fn a_write_on_consent_is_a_create_or_an_update_of_any_consent_in_context() {
        for (held, writes) in [
            ("patient/Consent.c", true),
            ("patient/Consent.u", true),
            ("openid patient/Observation.rs patient/Consent.cruds", true),
            ("patient/Consent.write", true),
            ("patient/*.cud", true),
            ("patient/Consent.rs", false),
            ("patient/Consent.d", false),
            ("patient/Consent.cu?status=active", false),
            ("user/Consent.cu", false),
            ("patient/Observation.cruds", false),
            ("patient/composition-*.cru", false),
        ] {
            let scopes: Vec<&str> = held.split(' ').collect();
            assert_eq!(writes, writes_consent("patient/", &scopes), "{held}");
        }
    }

    // NOTE: SMART on openEHR, master08 §Resource Scopes, names three families; a scope
    // of another resource says nothing at an openEHR base.
    #[test]
    fn a_token_at_an_openehr_base_is_held_to_its_openehr_scopes() {
        let scopes = PROFESSIONAL_CEILING.map(String::from);
        for (held, requested, granted) in [
            (
                "openid user/composition-*.r user/aql-*.s",
                None,
                Some("user/composition-*.r user/aql-*.s"),
            ),
            (
                "user/*.cruds user/composition-*.r",
                None,
                Some("user/composition-*.r"),
            ),
            (
                "user/*.cruds user/composition-*.r",
                Some("user/aql-*.s"),
                None,
            ),
            ("user/*.cruds", None, None),
            ("user/*.cruds", Some("user/composition-*.r"), None),
            ("user/Observation.rs user/aql-*.s", None, None),
        ] {
            let asked = Asked {
                requested,
                held,
                at_openehr: true,
                consent_writer: false,
                onward: None,
            };
            assert_eq!(
                granted,
                exchanged_scope(&scopes, &asked, &Subject::Professional)
                    .ok()
                    .as_deref(),
                "{held}, {requested:?}"
            );
        }
    }

    // NOTE: no specification governs this: our own design over RFC 8693 §2.1
    // (13.29); a token at an openEHR base is none at the FHIR base.
    #[test]
    fn a_subject_token_at_an_openehr_base_never_becomes_a_write() {
        let held = "user/Consent.cu user/composition-*.cru";
        let scopes = [String::from("user/composition-*.cru")];
        let ask = |at_openehr| {
            let asked = Asked {
                requested: Some("user/composition-*.cru"),
                held,
                at_openehr,
                consent_writer: true,
                onward: None,
            };
            exchanged_scope(&scopes, &asked, &Subject::Professional)
        };
        assert_eq!(
            Some("invalid_scope"),
            ask(true).err().map(|refusal| refusal.error)
        );
        assert_eq!(
            Some("user/composition-*.cru"),
            ask(false).ok().as_deref(),
            "the same scopes at a FHIR base"
        );
    }

    #[test]
    fn a_patient_s_own_token_names_their_record_relative_or_absolute() {
        for fhir_user in ["Patient/p-1", "https://ehr.example.org/fhir/Patient/p-1"] {
            let own = own_patient(
                BASE,
                &grant(fhir_user, "p-1", "openid patient/Observation.rs"),
            );
            assert_eq!(
                Some(String::from("https://ehr.example.org/fhir/Patient/p-1")),
                own.map(|own| own.fhir_user),
                "{fhir_user}"
            );
        }
    }

    #[test]
    fn a_professional_another_patient_or_a_user_scope_is_not_the_person() {
        for (fhir_user, patient, scope) in [
            ("Practitioner/d-1", "p-1", "patient/Observation.rs"),
            ("Patient/p-2", "p-1", "patient/Observation.rs"),
            (
                "Patient/p-1",
                "p-1",
                "patient/Observation.rs user/Patient.rs",
            ),
            ("Patient/p-1", "p-1", "openid fhirUser"),
            (
                "https://other.example.org/fhir/Patient/p-1",
                "p-1",
                "patient/Observation.rs",
            ),
        ] {
            assert_eq!(
                None,
                own_patient(BASE, &grant(fhir_user, patient, scope)),
                "{fhir_user} {scope}"
            );
        }
    }
}
