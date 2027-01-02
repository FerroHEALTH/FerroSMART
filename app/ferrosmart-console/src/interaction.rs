// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The client of FerroSMART's interaction API (`docs/architecture.md`
//! 13.34): it reads a challenge and posts the person's choice, as the
//! console's own client holding `system/interaction`.
//!
//! Every decision stays in FerroSMART. The console never sees a code, a
//! token of the person or a credential: a choice answers a `redirect_to`
//! that sends the browser back to FerroSMART (RFC 9700 §2.4). The calls go
//! through `reqwest` directly, so no span the console exports carries a
//! challenge in its path. No specification governs the API: our own design.

use std::sync::Arc;
use std::time::Duration;

use ferrohealth_smart::client::cache::TokenSource;
use ferrohealth_smart::client::{CallError, ClientCredentials, TokenError};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::caller::on_behalf;
use crate::reason::{self, Reason};

/// The error code of an answer that asks why the person opens the record.
pub const REASON_REQUIRED: &str = "reason_required";

/// A challenge FerroSMART handed the browser: 256 random bits, kept by
/// FerroSMART as their SHA-256, standing for a pending interaction.
///
/// It is a bearer secret for as long as it lives, so its `Debug` names no
/// part of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Challenge(String);

impl Challenge {
    /// The challenge `text` holds, when it has the shape FerroSMART draws:
    /// 16 to 128 characters of the URL-safe base64 alphabet (RFC 4648 §5).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let shaped = (16..=128).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        // NOTE: our own design: a malformed challenge is the absent one, answered as
        // FerroSMART answers an unknown challenge, with the lapsed page.
        shaped.then(|| Self(text.to_owned()))
    }

    /// The challenge as the browser carries it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Challenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Challenge(..)")
    }
}

/// An app's RFC 7591 §2 display metadata, as a challenge answers it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ClientDisplay {
    /// The app's client id.
    pub client_id: String,
    /// The app's name.
    pub client_name: String,
    /// The app's home page.
    pub client_uri: Option<String>,
    /// The app's logo.
    pub logo_uri: Option<String>,
    /// The app's privacy policy.
    pub policy_uri: Option<String>,
    /// The app's terms of service.
    pub tos_uri: Option<String>,
    /// Who registered the app.
    pub registered_by: RegisteredBy,
}

/// Who registered an app.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RegisteredBy {
    /// An administrator of the deployment.
    Admin,
    /// The app itself (RFC 7591).
    #[serde(rename = "self")]
    App,
}

/// An upstream provider a `login` challenge offers.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Upstream {
    /// What a choice names.
    pub name: String,
    /// The words the chooser shows.
    pub label: String,
    /// How the provider logs the person in.
    pub protocol: Protocol,
}

/// The protocol of an upstream provider.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// OpenID Connect.
    Oidc,
    /// SAML 2.0.
    Saml,
    /// The EUDI Wallet over OpenID4VP.
    Openid4vp,
}

/// Where a wallet presentation stands (13.34, The EUDI Wallet).
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PresentationState {
    /// The wallet has not presented yet.
    Waiting,
    /// The response URI admitted the wallet's presentation.
    Presented,
}

/// The wallet presentation a `login` challenge waits for once the person
/// chose the EUDI Wallet.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Presentation {
    /// The wallet provider chosen.
    pub upstream: String,
    /// Where it stands.
    pub state: PresentationState,
    /// The link that invokes the wallet on this device (OpenID4VP 1.0
    /// §5.10).
    pub link: Option<String>,
    /// FerroSMART's page that offers the wallet through the Digital
    /// Credentials API (HAIP 1.0 §5.2), when the entry does.
    pub page: Option<String>,
    /// The claims the wallet is asked for.
    pub claims: Vec<String>,
}

/// The choice of a provider, before the person logs in (13.34, The chooser).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct LoginChallenge {
    /// The app that asked, or none for a management visit.
    pub client: Option<ClientDisplay>,
    /// The providers the app may use.
    pub upstreams: Vec<Upstream>,
    /// The request's `ui_locales` (OpenID Connect Core 1.0 §3.1.2.1).
    pub ui_locales: Option<String>,
    /// Set when the person's login fell short of the level of assurance
    /// the request needs (13.28), and only stronger providers are offered.
    #[serde(default)]
    pub step_up: Option<StepUpDocument>,
    /// The wallet presentation, once the person chose the EUDI Wallet.
    pub presentation: Option<Presentation>,
    /// When the request lapses, in seconds since the epoch.
    pub expires_at: i64,
}

/// An eIDAS level of assurance (Regulation (EU) No 910/2014 Article 8(2)).
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Low.
    Low,
    /// Substantial.
    Substantial,
    /// High.
    High,
}

/// The levels of a step-up.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub struct StepUpDocument {
    /// The level the login reached, none for a value no map names.
    pub reached: Option<Level>,
    /// The level the request needs.
    pub needed: Level,
}

/// The confirmation of a logout (13.34, Logout).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct LogoutChallenge {
    /// The app that asked, when one did.
    pub client_id: Option<String>,
    /// The deployment's name.
    pub deployment: String,
    /// Whether a hint names the person.
    pub person_known: bool,
    /// Whether the browser goes back to the app afterwards.
    pub returns_to_app: bool,
    /// Each app with live access to the person's data, empty when the
    /// person is unknown.
    pub apps: Vec<LogoutApp>,
}

/// An app a logout reaches.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct LogoutApp {
    /// The app.
    pub client_id: String,
    /// Its registered name.
    pub client_name: String,
    /// Whether the logout ends all of its access.
    pub stops: bool,
}

/// A fault of a live authorization request (13.34, The error pages).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ErrorChallenge {
    /// The fault.
    pub error: Fault,
    /// The app whose request failed.
    pub client: ClientDisplay,
    /// The roles that would grant a scope, on the no-scope fault.
    pub roles: Vec<String>,
    /// Where the browser goes to tell the app, when it may.
    pub redirect_to: Option<String>,
}

/// The faults an `error` challenge names.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, laravel::prelude::Enum)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    /// The app is not registered.
    UnknownClient,
    /// The redirect URI is not one the app registered.
    UnknownRedirect,
    /// The request lapsed or was finished.
    Lapsed,
    /// Another browser began the request.
    OtherBrowser,
    /// The request is malformed.
    BadRequest,
    /// The person has no record of their own here.
    NoOwnRecord,
    /// The record of the launch is not one the person may open.
    RecordRefused,
    /// The login's level of assurance is too low.
    Assurance,
    /// The provider refused the login.
    Refused,
    /// FerroSMART failed.
    ServerError,
    /// The person holds no role that grants a scope the app asks.
    NoScope,
}

/// A scope FerroSMART offered, in the plain words of the request's
/// language.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct OfferedScope {
    /// The scope (RFC 6749 §3.3).
    pub scope: String,
    /// Whether it is granted with every login, so the person cannot untick
    /// it (13.6 item 3).
    pub fixed: bool,
    /// What the scope reaches or asks for.
    pub words: String,
    /// The operations a resource scope permits, in words.
    pub operations: Vec<String>,
}

/// The person a consent names. Their name is a claim of their login, so
/// its `Debug` names no part of it.
#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct Person {
    /// Their name, as their login states it.
    pub name: Option<String>,
}

impl std::fmt::Debug for Person {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Person(..)")
    }
}

/// What a consent still needs chosen before its accept (SMART App Launch
/// 2.2.0, Scopes and Launch Context, Standalone apps).
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Need {
    /// A patient.
    Patient,
    /// An encounter of the patient.
    Encounter,
    /// A purpose of use.
    Purpose,
}

/// What a patients search may name.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SearchBy {
    /// The patient's name.
    Name,
    /// The patient's identifier, or their subject id at an openEHR server.
    Identifier,
}

/// A purpose of use a resource server lists.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PurposeOfUse {
    /// What an accept names.
    pub code: String,
    /// The words the picker shows.
    pub display: String,
}

/// A patient a search or a shortcut list found. Every member is clinical
/// data, so its `Debug` names none of them.
#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct Patient {
    /// What an accept names: the FHIR `Patient` id, or the subject id at an
    /// openEHR server without a pairing.
    pub id: String,
    /// The patient's name.
    pub name: Option<String>,
    /// The patient's birth date.
    pub birth_date: Option<String>,
    /// The patient's administrative gender.
    pub gender: Option<String>,
    /// The patient's identifier.
    pub identifier: Option<String>,
    /// When the EHR was created, at an openEHR server.
    #[serde(default)]
    pub time_created: Option<String>,
    /// Whether the record is in active use; none where the server does not say.
    pub active: Option<bool>,
    /// Whether the record was merged into another one; none where the server
    /// does not say.
    pub merged: Option<bool>,
    /// The record a merged one was merged into; none when the person may not
    /// see it.
    pub merged_into: Option<Box<Patient>>,
}

impl std::fmt::Debug for Patient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Patient(..)")
    }
}

/// The patients a person reaches without a search.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Shortcuts {
    /// The patients the person chose lately.
    pub recent: Vec<Patient>,
    /// The patients assigned to the person.
    pub assigned: Vec<Patient>,
    /// Whether more patients are assigned to the person.
    pub assigned_more: bool,
}

/// An encounter of a patient. Its members are clinical data, so its
/// `Debug` names none of them.
#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct Encounter {
    /// What an accept names.
    pub id: String,
    /// The kind of encounter, in words.
    pub kind: String,
    /// When it started.
    pub start: Option<String>,
    /// Its status.
    pub status: Option<String>,
}

impl std::fmt::Debug for Encounter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Encounter(..)")
    }
}

/// The patient a consent already holds, such as the person's own record.
/// Its `Debug` names no part of it.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct PatientId(pub String);

impl std::fmt::Debug for PatientId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PatientId(..)")
    }
}

/// A patients search: by name or identifier, under a purpose of use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Search<'a> {
    /// The name searched for.
    pub name: Option<&'a str>,
    /// The identifier searched for.
    pub identifier: Option<&'a str>,
    /// The purpose of use's code.
    pub purpose: Option<&'a str>,
    /// Why the person opens the record, once its server asked them.
    pub reason: Option<&'a Reason>,
}

/// The patients a search found.
#[derive(Debug, Deserialize)]
pub struct Patients {
    /// The patients shown.
    pub patients: Vec<Patient>,
    /// Whether the search has more.
    pub more: bool,
}

/// The latest encounters of a patient.
#[derive(Debug, Deserialize)]
pub struct Encounters {
    /// The encounters shown.
    pub encounters: Vec<Encounter>,
    /// Whether the patient has more.
    pub more: bool,
}

/// A consent (13.34, The decision).
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a member of the consent challenge document of its own"
)]
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ConsentChallenge {
    /// Whether the person decides the consent; false when a basis of 13.6
    /// item 6 already answers it.
    pub consent: bool,
    /// What answers it then, when the person does not.
    pub basis: Option<Basis>,
    /// The app that asked.
    pub client: ClientDisplay,
    /// The person.
    pub person: Person,
    /// The server the app's tokens are for.
    pub aud: String,
    /// The language the scopes are worded in.
    pub locale: String,
    /// The offered scopes.
    pub scopes: Vec<OfferedScope>,
    /// Whether the person's consent to the app is remembered.
    pub remembered: bool,
    /// The offered scopes the remembered consent holds, empty when none is
    /// remembered.
    pub remembered_scopes: Vec<String>,
    /// Whether the person may ask to remember it.
    pub remember_allowed: bool,
    /// Whether the app asked for `fhirUser` and no single record of the
    /// person is known, so the app is not told who they are (13.6 item 9).
    pub fhir_user_unknown: bool,
    /// Whether the person's own record in context was merged into another, so
    /// it may not be complete (13.6 item 4); none when it could not be read.
    pub own_record_merged: Option<bool>,
    /// Whether the record server decides which records the person opens, their
    /// own or that of somebody they act for (13.6 item 16).
    pub representative: bool,
    /// The deployment's own words on consent.
    pub consent_text: Option<String>,
    /// What the accept must still choose.
    pub needs: Vec<Need>,
    /// The patient already in context: the one an EHR launch names, or the
    /// person's own record.
    pub patient: Option<PatientId>,
    /// Who that patient is, when the person's read returned them.
    pub patient_details: Option<Patient>,
    /// The purpose of use the request kept.
    pub purpose: Option<String>,
    /// The purposes of use the resource server lists.
    pub purposes: Vec<PurposeOfUse>,
    /// The person's recent and assigned patients, when a patient is needed.
    pub patients: Option<Shortcuts>,
    /// What a patients search may name.
    pub search_by: Vec<SearchBy>,
}

/// What answers a consent the person is not asked (13.6 item 6).
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all(deserialize = "kebab-case", serialize = "camelCase"))]
pub enum Basis {
    /// A consent the person remembered.
    Remembered,
    /// The app's registration by an administrator.
    Administrative,
    /// The app is the organisation's own.
    FirstParty,
}

/// The person of a management visit. Their name and subject are claims of
/// their login, so its `Debug` names neither.
#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct ManagedPerson {
    /// Their name, as their login states it.
    pub name: Option<String>,
    /// Their own FerroSMART subject.
    pub sub: String,
}

impl std::fmt::Debug for ManagedPerson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManagedPerson(..)")
    }
}

/// The refresh access an app holds now (SMART App Launch 2.2.0, Scopes and
/// Launch Context, "Scopes for requesting a refresh token").
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// A refresh token that outlives the person's sign-in.
    Offline,
    /// A refresh token that works while the person is signed in.
    Online,
}

/// What an app may do at one resource server.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Server {
    /// The resource server's address.
    pub aud: String,
    /// The scopes given, in the visit's language.
    pub scopes: Vec<OfferedScope>,
}

/// An app a person allowed, as a management visit lists it.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ConnectedApp {
    /// The app's client id, which a disconnect names.
    pub client_id: String,
    /// The app's name.
    pub client_name: String,
    /// Whether the person remembered a consent for it.
    pub remembered: bool,
    /// What it may do, by resource server.
    pub servers: Vec<Server>,
    /// The refresh access it holds now, if any.
    pub access: Option<Access>,
    /// Whether it holds its access on its registration.
    pub organisation: bool,
    /// Whether it is the organisation's own app.
    pub first_party: bool,
}

/// The management visit (13.34, The management page).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ManageChallenge {
    /// The person.
    pub person: ManagedPerson,
    /// The language the scopes are worded in.
    pub locale: String,
    /// The apps the person allowed, remembered or holding live access.
    pub apps: Vec<ConnectedApp>,
    /// How many recent patients the person keeps.
    pub recent_patients: u32,
    /// How long an access token lasts, in seconds: a disconnected app may
    /// use the one it holds until then.
    pub access_token_lifetime: u32,
}

/// A change on a management visit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Management<'a> {
    /// Disconnect the app with this client id from the person.
    Disconnect(&'a str),
    /// Forget the person's recent patients.
    Forget,
    /// End the visit.
    Done,
}

#[derive(Debug, Serialize)]
struct Disconnection<'a> {
    client_id: &'a str,
}

/// A challenge, by its kind.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Document {
    /// The provider chooser.
    Login(LoginChallenge),
    /// A logout to confirm.
    Logout(LogoutChallenge),
    /// A fault.
    Error(ErrorChallenge),
    /// A consent, with the launch context it may need first.
    Consent(Box<ConsentChallenge>),
    /// The management visit.
    Manage(ManageChallenge),
}

/// FerroSMART's answer to a choice: where the browser goes, or, for the
/// EUDI Wallet, the links that begin its presentation, which the challenge
/// reports again (13.34, The EUDI Wallet).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Answer {
    Redirect {
        redirect_to: String,
    },
    Wallet {
        #[expect(
            dead_code,
            reason = "the challenge reports the links again, so only the member's presence is read"
        )]
        wallet: serde::de::IgnoredAny,
    },
}

/// Where a choice leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// The browser goes on to this URL.
    Away(Url),
    /// The wallet presentation began; the challenge waits for it.
    Wallet,
}

/// A person's choice on a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice<'a> {
    /// The provider named `upstream`, for a `login` challenge.
    Login {
        /// The provider's name, as the challenge listed it.
        upstream: &'a str,
    },
    /// Go on, for a `logout` challenge.
    Accept,
    /// The consent given, for a `consent` challenge.
    Allow(Allowance<'a>),
    /// Stay, for a `logout` challenge, or deny, for a `consent` one.
    Reject,
}

/// What a person allowed on a consent: the body of its `accept`. A member
/// left out is one the challenge did not ask.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Allowance<'a> {
    /// The resource scopes the person kept, space-separated (RFC 6749
    /// §3.3); the fixed scopes are granted either way. None when a basis
    /// already answers the consent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<&'a str>,
    /// Whether the person asked to remember the consent, none when a basis
    /// already answers it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember: Option<bool>,
    /// The patient chosen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patient: Option<&'a str>,
    /// The encounter chosen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encounter: Option<&'a str>,
    /// The purpose of use's code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<&'a str>,
    /// Why the person opens the record, once its server asked them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'a Reason>,
}

impl std::fmt::Debug for Allowance<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Allowance")
            .field("scope", &self.scope)
            .field("remember", &self.remember)
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

/// The body of a `login` choice.
#[derive(Debug, Serialize)]
struct LoginChoice<'a> {
    upstream: &'a str,
}

/// The body a choice posts.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Body<'a> {
    Login(LoginChoice<'a>),
    Allow(Allowance<'a>),
}

/// An OAuth error body (RFC 6749 §5.2), as FerroSMART refuses a choice.
#[derive(Debug, Deserialize)]
struct Refusal {
    error: String,
}

/// Why a call to the interaction API failed. It names no challenge, no
/// token and no body.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InteractionError {
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Build(#[source] reqwest::Error),
    /// The console's token could not be obtained.
    #[error("the console's token could not be obtained")]
    Token(#[source] Arc<TokenError>),
    /// FerroSMART refused the console's token and no new one could be
    /// obtained.
    #[error("the console's token was refused and could not be renewed")]
    Renewal(#[source] ferrohealth_smart::client::RenewalError),
    /// The call could not be sent under the token the console holds.
    #[error("the call could not be sent under the console's token")]
    Unsent,
    /// FerroSMART could not be reached, or did not answer in time.
    #[error("FerroSMART could not be reached")]
    Unreachable(#[source] reqwest::Error),
    /// The challenge is unknown, expired or used (one `404`, whichever).
    #[error("the challenge is unknown, expired or used")]
    Lapsed,
    /// FerroSMART refused the choice with an OAuth error code, the
    /// challenge left live.
    #[error("FerroSMART refused the choice: {status} {error}")]
    Refused {
        /// The status.
        status: StatusCode,
        /// The RFC 6749 §5.2 error code.
        error: String,
    },
    /// No header can carry the reason.
    #[error("the reason cannot be sent")]
    Reason(#[source] http::header::InvalidHeaderValue),
    /// Any other answer.
    #[error("FerroSMART answered {status}")]
    Status {
        /// The status.
        status: StatusCode,
    },
    /// An answer that is not the document the API defines.
    #[error("FerroSMART's answer could not be read")]
    Decode(#[source] reqwest::Error),
    /// A `redirect_to` that is not an absolute URL.
    #[error("FerroSMART's redirect is not a URL")]
    Redirect(#[source] url::ParseError),
}

impl<E: Into<Self>> From<CallError<E>> for InteractionError {
    fn from(error: CallError<E>) -> Self {
        match error {
            CallError::Token { source } => Self::Token(source),
            CallError::Renewal(renewal) => Self::Renewal(renewal),
            CallError::Call { source } => source.into(),
            _ => Self::Unsent,
        }
    }
}

impl From<reqwest::Error> for InteractionError {
    fn from(error: reqwest::Error) -> Self {
        Self::Unreachable(error)
    }
}

/// The client of FerroSMART's interaction API.
#[derive(Clone)]
pub struct Interaction {
    http: reqwest::Client,
    issuer: Url,
    tokens: Arc<TokenSource>,
}

impl std::fmt::Debug for Interaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interaction")
            .field("issuer", &self.issuer.as_str())
            .finish_non_exhaustive()
    }
}

impl Interaction {
    /// The client of the API at `issuer`, authenticating with
    /// `credentials`, each call bounded by `timeout`.
    ///
    /// # Errors
    /// Returns [`InteractionError::Build`] or [`InteractionError::Token`]
    /// when the clients cannot be built.
    pub fn new(
        issuer: Url,
        credentials: ClientCredentials,
        timeout: Duration,
    ) -> Result<Self, InteractionError> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(InteractionError::Build)?;
        let tokens = TokenSource::new(credentials)
            .map_err(|error| InteractionError::Token(Arc::new(error)))?;
        Ok(Self {
            http,
            issuer,
            tokens: Arc::new(tokens),
        })
    }

    /// `{issuer}/interaction/challenges/{challenge}` with `tail` after it.
    fn url(&self, challenge: &Challenge, tail: Option<&str>) -> Url {
        let mut url = self.issuer.clone();
        if let Ok(mut segments) = url.path_segments_mut() {
            segments
                .pop_if_empty()
                .extend(["interaction", "challenges", challenge.as_str()]);
            segments.extend(tail);
        }
        url
    }

    /// Reads `challenge`.
    ///
    /// # Errors
    /// Returns [`InteractionError::Lapsed`] for an unknown, expired or used
    /// challenge, and the other variants as the call failed.
    pub async fn challenge(&self, challenge: &Challenge) -> Result<Document, InteractionError> {
        self.read(self.url(challenge, None)).await
    }

    /// Searches the patients the person may see for `challenge`, as the
    /// person, at the resource server (13.34, The patient, encounter and
    /// purpose).
    ///
    /// # Errors
    /// As [`Interaction::challenge`], and [`InteractionError::Refused`]
    /// for a search the request does not allow.
    pub async fn patients(
        &self,
        challenge: &Challenge,
        search: Search<'_>,
    ) -> Result<Patients, InteractionError> {
        let mut url = self.url(challenge, Some("patients"));
        {
            let mut query = url.query_pairs_mut();
            for (name, value) in [
                ("name", search.name),
                ("identifier", search.identifier),
                ("purpose", search.purpose),
            ] {
                if let Some(value) = value {
                    query.append_pair(name, value);
                }
            }
        }
        let mut headers = http::HeaderMap::new();
        if let Some(reason) = search.reason {
            let value = reason.header_value().map_err(InteractionError::Reason)?;
            headers.insert(reason::HEADER, value);
        }
        self.read_with(url, headers).await
    }

    /// Searches the encounters of `patient` the person may see for
    /// `challenge`.
    ///
    /// # Errors
    /// As [`Interaction::patients`].
    pub async fn encounters(
        &self,
        challenge: &Challenge,
        patient: &str,
    ) -> Result<Encounters, InteractionError> {
        let mut url = self.url(challenge, Some("patients"));
        if let Ok(mut segments) = url.path_segments_mut() {
            segments.extend([patient, "encounters"]);
        }
        self.read(url).await
    }

    /// Reads the document at `url` under the console's token.
    async fn read<T: serde::de::DeserializeOwned>(&self, url: Url) -> Result<T, InteractionError> {
        self.read_with(url, http::HeaderMap::new()).await
    }

    /// Reads the document at `url`, as [`Interaction::read`] does, with
    /// `headers`.
    async fn read_with<T: serde::de::DeserializeOwned>(
        &self,
        url: Url,
        headers: http::HeaderMap,
    ) -> Result<T, InteractionError> {
        let response = self
            .tokens
            .call(|authorization| {
                on_behalf(self.http.get(url.clone()))
                    .headers(headers.clone())
                    .header(http::header::AUTHORIZATION, authorization)
                    .send()
            })
            .await?;
        answered(response)
            .await?
            .json::<T>()
            .await
            .map_err(InteractionError::Decode)
    }

    /// Posts `body`, if any, to `url` under the console's token, and
    /// answers the response FerroSMART gave or the refusal it names.
    async fn post<B: Serialize>(
        &self,
        url: Url,
        body: Option<&B>,
    ) -> Result<reqwest::Response, InteractionError> {
        let response = self
            .tokens
            .call(|authorization| {
                let request = on_behalf(self.http.post(url.clone()))
                    .header(http::header::AUTHORIZATION, authorization);
                match body {
                    Some(body) => request.json(body),
                    None => request,
                }
                .send()
            })
            .await?;
        answered(response).await
    }

    /// Makes the change `management` on the management visit `challenge`.
    ///
    /// # Errors
    /// As [`Interaction::challenge`], and [`InteractionError::Refused`]
    /// for a change FerroSMART refuses with the challenge left live.
    pub async fn manage(
        &self,
        challenge: &Challenge,
        management: Management<'_>,
    ) -> Result<(), InteractionError> {
        let (tail, body) = match management {
            Management::Disconnect(client_id) => ("disconnect", Some(Disconnection { client_id })),
            Management::Forget => ("forget", None),
            Management::Done => ("done", None),
        };
        self.post(self.url(challenge, Some(tail)), body.as_ref())
            .await
            .map(drop)
    }

    /// Posts `choice` on `challenge` and reads where FerroSMART answers it
    /// leads.
    ///
    /// # Errors
    /// As [`Interaction::challenge`], and [`InteractionError::Refused`]
    /// for a choice FerroSMART refuses with the challenge left live.
    pub async fn choose(
        &self,
        challenge: &Challenge,
        choice: Choice<'_>,
    ) -> Result<Next, InteractionError> {
        let (tail, body) = match choice {
            Choice::Login { upstream } => ("login", Some(Body::Login(LoginChoice { upstream }))),
            Choice::Accept => ("accept", None),
            Choice::Allow(allowance) => ("accept", Some(Body::Allow(allowance))),
            Choice::Reject => ("reject", None),
        };
        let answer = self
            .post(self.url(challenge, Some(tail)), body.as_ref())
            .await?
            .json::<Answer>()
            .await
            .map_err(InteractionError::Decode)?;
        match answer {
            Answer::Redirect { redirect_to } => Url::parse(&redirect_to)
                .map(Next::Away)
                .map_err(InteractionError::Redirect),
            Answer::Wallet { .. } => Ok(Next::Wallet),
        }
    }
}

/// `response` when it is a success, else the error its status names.
async fn answered(response: reqwest::Response) -> Result<reqwest::Response, InteractionError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    if status == StatusCode::NOT_FOUND {
        return Err(InteractionError::Lapsed);
    }
    if status.is_client_error() {
        // NOTE: RFC 6749 §5.2: a refusal names its error code. A 403 is about the
        // person's choice only under these two codes; any other is the console's own token.
        if let Ok(refusal) = response.json::<Refusal>().await
            && (status != StatusCode::FORBIDDEN
                || matches!(refusal.error.as_str(), "access_denied" | REASON_REQUIRED))
        {
            return Err(InteractionError::Refused {
                status,
                error: refusal.error,
            });
        }
    }
    Err(InteractionError::Status { status })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_challenge_of_the_drawn_shape_is_taken() {
        let text = "Aa0_-".repeat(9);
        assert_eq!(Challenge::parse(&text).map(|c| c.as_str().len()), Some(45));
    }

    #[test]
    fn a_challenge_outside_the_alphabet_or_length_is_refused() {
        assert_eq!(Challenge::parse("short"), None);
        assert_eq!(Challenge::parse(&"a".repeat(129)), None);
        assert_eq!(Challenge::parse(&format!("{}/..", "a".repeat(20))), None);
    }

    #[test]
    fn a_challenge_debug_names_no_part_of_it() {
        let challenge = Challenge::parse(&"secretpart".repeat(3)).expect("the shape is valid");
        assert_eq!(format!("{challenge:?}"), "Challenge(..)");
    }
}
