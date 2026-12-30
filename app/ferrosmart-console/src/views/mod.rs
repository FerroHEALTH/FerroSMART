// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The typed view models every page's props are built from.
//!
//! A page's props reach the browser, so each view model names exactly what
//! its page shows and nothing FerroSMART sent beside it: no token, no
//! subject and no error body. The challenge itself is a prop of the page
//! it belongs to, because the page posts it back; it never reaches a URL
//! path or a log line. No specification governs the shape: our own design.

pub mod apps;
pub mod audit;
pub mod launches;
pub mod manage;
pub mod operator;
pub mod overview;
pub mod people;
pub mod picker;
pub mod policy;
pub mod registration;
pub mod settings;
pub mod trust;

use serde::Serialize;
use url::Url;

use crate::http::middleware::content_security_policy::ImageSource;
use crate::interaction::{
    Basis, Challenge, ClientDisplay, ConsentChallenge, Fault, Level, LoginChallenge,
    LogoutChallenge, OfferedScope, Presentation, PresentationState, Protocol, RegisteredBy,
    StepUpDocument,
};

/// The app a page names, from its RFC 7591 §2 display metadata.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct App {
    /// The app's client id, which the supplier's details quote.
    pub client_id: String,
    /// The app's name.
    pub name: String,
    /// The app's home page.
    pub home: Option<String>,
    /// The app's logo, when the page's CSP admits its origin.
    pub logo: Option<String>,
    /// The app's privacy policy.
    pub policy: Option<String>,
    /// The app's terms of service.
    pub terms: Option<String>,
    /// Whether an administrator registered the app, else the app itself.
    pub registered_by_admin: bool,
}

impl App {
    /// The app `client` describes. Its logo is kept only when `images`
    /// admits its origin into the page's `img-src`.
    #[must_use]
    pub fn new(client: ClientDisplay, images: Option<&ImageSource>) -> Self {
        // NOTE: our own design: a logo the page cannot load is not named at all, so the
        // page draws the app's initial in its place.
        let logo = client.logo_uri.filter(|logo| {
            Url::parse(logo).is_ok_and(|url| images.is_some_and(|images| images.admit(&url)))
        });
        Self {
            client_id: client.client_id,
            name: client.client_name,
            home: client.client_uri,
            logo,
            policy: client.policy_uri,
            terms: client.tos_uri,
            registered_by_admin: client.registered_by == RegisteredBy::Admin,
        }
    }
}

/// One way to sign in that the chooser offers.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Way {
    /// What the choice posts.
    pub name: String,
    /// The words the deployment gave the provider.
    pub label: String,
    /// Whether it is the EUDI Wallet.
    pub wallet: bool,
}

/// The sign-in chooser's props.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignIn {
    /// The challenge the choice posts back.
    pub challenge: String,
    /// The app that asked, or none for a management visit.
    pub app: Option<App>,
    /// The providers, in FerroSMART's order.
    pub ways: Vec<Way>,
}

impl SignIn {
    /// The chooser of `document`, posting `challenge`, its logo admitted
    /// by `images`.
    #[must_use]
    pub fn new(challenge: String, document: LoginChallenge, images: Option<&ImageSource>) -> Self {
        Self {
            challenge,
            app: document.client.map(|client| App::new(client, images)),
            ways: document
                .upstreams
                .into_iter()
                .map(|upstream| Way {
                    wallet: upstream.protocol == Protocol::Openid4vp,
                    name: upstream.name,
                    label: upstream.label,
                })
                .collect(),
        }
    }
}

/// The EUDI Wallet sign-in's props, once the person chose the wallet (13.34,
/// The EUDI Wallet).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WalletSignIn {
    /// The app that asked, or none for a management visit.
    pub app: Option<App>,
    /// The words the deployment gave the wallet provider.
    pub label: String,
    /// Where the presentation stands.
    pub state: PresentationState,
    /// The link that invokes the wallet on this device.
    pub link: Option<String>,
    /// FerroSMART's page for the Digital Credentials API, when offered.
    pub page: Option<String>,
    /// The claims the wallet is asked for, by name.
    pub claims: Vec<String>,
    /// When the request lapses, in seconds since the epoch.
    pub expires_at: i64,
}

impl WalletSignIn {
    /// The wallet sign-in of `document`'s `presentation`, its logo
    /// admitted by `images`.
    #[must_use]
    pub fn new(
        document: LoginChallenge,
        presentation: Presentation,
        images: Option<&ImageSource>,
    ) -> Self {
        let label = document
            .upstreams
            .into_iter()
            .find(|upstream| upstream.name == presentation.upstream)
            .map_or(presentation.upstream, |upstream| upstream.label);
        Self {
            app: document.client.map(|client| App::new(client, images)),
            label,
            state: presentation.state,
            link: presentation.link,
            page: presentation.page,
            claims: presentation.claims,
            expires_at: document.expires_at,
        }
    }
}

/// The step-up page's props: the chooser of a login too weak for its
/// request, with the level reached and the level needed (13.28).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StepUp {
    /// The challenge the choice posts back.
    pub challenge: String,
    /// The app that asked, or none for a management visit.
    pub app: Option<App>,
    /// The level the login reached, none for a value no map names.
    pub reached: Option<Level>,
    /// The level the request needs.
    pub needed: Level,
    /// The providers that reach it.
    pub ways: Vec<Way>,
}

impl StepUp {
    /// The step-up of the chooser `sign_in` at the levels of `step`.
    #[must_use]
    pub fn new(sign_in: SignIn, step: StepUpDocument) -> Self {
        Self {
            challenge: sign_in.challenge,
            app: sign_in.app,
            reached: step.reached,
            needed: step.needed,
            ways: sign_in.ways,
        }
    }
}

/// The logout confirmation's props.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogoutConfirm {
    /// The challenge the decision posts back.
    pub challenge: String,
    /// The deployment the person logs out of.
    pub deployment: String,
    /// Whether an app asked for the logout.
    pub app_asked: bool,
    /// The name of the app that asked, when it is one the person uses.
    pub asked_by: Option<String>,
    /// Whether the browser goes back to the app afterwards.
    pub returns_to_app: bool,
    /// The apps the logout reaches, each with whether it stops.
    pub apps: Vec<LogoutAppShown>,
}

/// An app on the logout confirmation.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogoutAppShown {
    /// The app's name.
    pub name: String,
    /// Whether the logout ends all of its access.
    pub stops: bool,
}

impl LogoutConfirm {
    /// The confirmation of `document`, posting `challenge`.
    #[must_use]
    pub fn new(challenge: String, document: LogoutChallenge) -> Self {
        let asked_by = document.client_id.as_deref().and_then(|asked| {
            document
                .apps
                .iter()
                .find(|app| app.client_id == asked)
                .map(|app| app.client_name.clone())
        });
        Self {
            challenge,
            deployment: document.deployment,
            app_asked: document.client_id.is_some(),
            asked_by,
            returns_to_app: document.returns_to_app,
            apps: document
                .apps
                .into_iter()
                .map(|app| LogoutAppShown {
                    name: app.client_name,
                    stops: app.stops,
                })
                .collect(),
        }
    }
}

/// The props of a fault of a live request.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Refused {
    /// The fault, which picks the page's words.
    pub fault: Fault,
    /// The app whose request failed.
    pub app: App,
    /// The roles that would grant a scope, on the no-scope fault.
    pub roles: Vec<String>,
    /// Where the browser goes to tell the app, when it may.
    pub back: Option<String>,
}

/// A scope the consent page shows.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScopeShown {
    /// The scope, which an allow posts back.
    pub scope: String,
    /// What it reaches or asks for, in the request's language.
    pub words: String,
    /// The operations it permits, in words.
    pub operations: Vec<String>,
}

impl From<OfferedScope> for ScopeShown {
    fn from(offered: OfferedScope) -> Self {
        Self {
            scope: offered.scope,
            words: offered.words,
            operations: offered.operations,
        }
    }
}

/// The consent page's props.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a fact of the consent the page shows on its own"
)]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConsentPage {
    /// The challenge the decision posts back.
    pub challenge: String,
    /// The app that asks.
    pub app: App,
    /// The person's name, as their login states it.
    pub person: Option<String>,
    /// The server the app's tokens are for.
    pub audience: String,
    /// Whether the person decides the consent; false when an earlier
    /// decision already answers it.
    pub asks_consent: bool,
    /// What answers it then, when the person does not.
    pub basis: Option<Basis>,
    /// The resource scopes, each of which the person may untick.
    pub scopes: Vec<ScopeShown>,
    /// The scopes granted with every login, which the person cannot untick
    /// (13.6 item 3).
    pub fixed: Vec<ScopeShown>,
    /// How long the access lasts.
    pub lasting: Lasting,
    /// Whether the person may ask to remember the consent.
    pub remember_allowed: bool,
    /// Whether the app asked who the person is and no single record of them
    /// is known (13.6 item 9).
    pub fhir_user_unknown: bool,
    /// Whether the person's own record, which the app gets, was merged into
    /// another and may not be complete (13.6 item 4).
    pub own_record_merged: bool,
    /// Whether the person opens their own record or that of somebody they act
    /// for, as the record server decides (13.6 item 16).
    pub representative: bool,
    /// Whether the consent is remembered already.
    pub remembered: bool,
    /// The offered scopes the remembered consent holds, which the page
    /// starts from (13.6 item 6).
    pub remembered_scopes: Vec<String>,
    /// The deployment's own words on consent.
    pub consent_text: Option<String>,
    /// The patient, encounter and purpose to choose first, when any.
    pub picker: Option<picker::Picker>,
    /// The patient already in context, when there is one.
    pub in_context: Option<InContext>,
}

/// The patient a launch already carries.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InContext {
    /// Who they are, or none when the person's read did not return them.
    pub patient: Option<picker::PatientShown>,
}

impl ConsentPage {
    /// The consent page of `document`, posting `challenge`, its logo
    /// admitted by `images`.
    ///
    /// # Errors
    /// Fails when a patient's identifier cannot be sealed.
    pub fn new(
        challenge: &Challenge,
        document: ConsentChallenge,
        images: Option<&ImageSource>,
    ) -> laravel::Result<Self> {
        let picker = picker::Picker::new(challenge, &document)?;
        let named = document.patient_details.as_ref();
        let in_context = match document.patient {
            Some(_) => Some(InContext {
                patient: named
                    .map(|patient| picker::PatientShown::new(challenge, patient))
                    .transpose()?,
            }),
            None => None,
        };
        let lasting = Lasting::of(&document.scopes);
        let (fixed, scopes): (Vec<_>, Vec<_>) = document
            .scopes
            .into_iter()
            .partition(|offered| offered.fixed);
        let shown =
            |offered: Vec<OfferedScope>| offered.into_iter().map(ScopeShown::from).collect();
        Ok(Self {
            challenge: challenge.as_str().to_owned(),
            app: App::new(document.client, images),
            person: document.person.name,
            audience: document.aud,
            asks_consent: document.consent,
            basis: document.basis,
            scopes: shown(scopes),
            fixed: shown(fixed),
            lasting,
            remember_allowed: document.remember_allowed,
            fhir_user_unknown: document.fhir_user_unknown,
            own_record_merged: document.own_record_merged == Some(true),
            representative: document.representative,
            remembered: document.remembered,
            remembered_scopes: document.remembered_scopes,
            consent_text: document.consent_text,
            picker,
            in_context,
        })
    }
}

/// How long an app's access lasts, by the refresh scope it asks.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Lasting {
    /// No refresh token: the access ends with the access token.
    Token,
    /// A refresh token that works while the person is signed in.
    Online,
    /// A refresh token that outlives the person's sign-in.
    Offline,
}

impl Lasting {
    /// The lasting the offered `scopes` ask.
    fn of(scopes: &[OfferedScope]) -> Self {
        // NOTE: SMART App Launch 2.2.0, Scopes and Launch Context, "Scopes for requesting a
        // refresh token": offline_access outlives the session, online_access does not.
        let asks = |name: &str| scopes.iter().any(|offered| offered.scope == name);
        if asks("offline_access") {
            Self::Offline
        } else if asks("online_access") {
            Self::Online
        } else {
            Self::Token
        }
    }
}
