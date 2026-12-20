// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The pages of a challenge (`docs/architecture.md` 13.34).
//!
//! FerroSMART sends the browser to `GET /interaction?challenge=<c>`, the page
//! the challenge's kind names is drawn, and the person's choice is posted
//! back here and passed on, so FerroSMART answers where the browser goes
//! next.
//!
//! The challenge travels in the query and in the form body, never in a
//! path, so no request span or log line carries it.

use laravel::inertia::{self, HttpResponse, Page, props};
use laravel::prelude::*;

use crate::http::handlers::manage::CONFIRMING;
use crate::http::middleware::content_security_policy::ImageSource;
use crate::http::middleware::handle_inertia_requests::NOTICE;
use crate::interaction::{
    Allowance, Challenge, Choice, Document, Interaction, InteractionError, Next, Patient,
};
use crate::preferences::{Locale, Preferences};
use crate::views::manage::ConnectedApps;
use crate::views::{App, LogoutConfirm, Refused, SignIn, StepUp, WalletSignIn};

/// The query FerroSMART sends the browser with.
#[laravel::query]
#[derive(Debug)]
pub struct ChallengeQuery {
    /// The challenge, as FerroSMART drew it.
    challenge: Option<String>,
}

/// A provider chosen on the sign-in page.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct LoginInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
    /// The provider's name, as the challenge listed it.
    #[validate(required.message("upstream"))]
    upstream: String,
}

/// A decision on a logout.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct DecisionInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
    /// Whether the person confirmed.
    #[validate(required.message("decision"))]
    decision: Decision,
}

/// A decision on a consent.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct ConsentInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
    /// Whether the person allowed.
    #[validate(required.message("decision"))]
    decision: Decision,
    /// The resource scopes the person kept.
    #[serde(default)]
    #[validate(each(required.message("scope")))]
    scope: Vec<String>,
    /// Whether the person asked to remember the consent.
    #[serde(default)]
    remember: bool,
    /// Whether the page asked the consent, so the allow carries the scopes
    /// kept and the remember choice.
    #[serde(default)]
    decides: bool,
    /// The patient chosen, sealed.
    patient: Option<String>,
    /// The encounter chosen.
    encounter: Option<String>,
    /// The purpose of use's code.
    purpose: Option<String>,
}

/// What the person decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, Enum)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// Go on.
    Accept,
    /// Stay.
    Reject,
}

/// `GET /interaction`: the page of the challenge in the query.
///
/// # Errors
/// Fails when a patient's identifier cannot be sealed.
pub async fn show(
    Query(query): Query<ChallengeQuery>,
    interaction: Inject<Interaction>,
    request: Request,
) -> laravel::Result<Page> {
    let Some(challenge) = query.challenge.as_deref().and_then(Challenge::parse) else {
        return Ok(ended());
    };
    match interaction.challenge(&challenge).await {
        Ok(document) => page(&interaction, &challenge, document, &request).await,
        Err(error) => Ok(failed(&error)),
    }
}

/// `POST /interaction/login`: passes the chosen provider on and sends the
/// browser back to FerroSMART, which begins that provider's login.
///
/// # Errors
/// Fails validation when the input is not a choice.
pub async fn login(
    interaction: Inject<Interaction>,
    Valid(input): Valid<LoginInput>,
) -> laravel::Result<Outcome> {
    let choice = Choice::Login {
        upstream: &input.upstream,
    };
    pass_on(&interaction, &input.challenge, choice).await
}

/// The person turning a step-up down.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct StepUpInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
}

/// `POST /interaction/step-up`: the person turns down a stronger login,
/// and FerroSMART tells the app the login was too weak (13.28).
///
/// # Errors
/// Fails validation when the input names no challenge.
pub async fn step_up(
    interaction: Inject<Interaction>,
    Valid(input): Valid<StepUpInput>,
) -> laravel::Result<Outcome> {
    pass_on(&interaction, &input.challenge, Choice::Reject).await
}

/// `POST /interaction/logout`: passes the person's decision on a logout on.
///
/// # Errors
/// Fails validation when the input is not a decision.
pub async fn logout(
    interaction: Inject<Interaction>,
    Valid(input): Valid<DecisionInput>,
) -> laravel::Result<Outcome> {
    let choice = match input.decision {
        Decision::Accept => Choice::Accept,
        Decision::Reject => Choice::Reject,
    };
    pass_on(&interaction, &input.challenge, choice).await
}

/// `POST /interaction/consent`: passes the person's decision on a consent
/// on: Allow with the resource scopes they kept, or Deny.
///
/// # Errors
/// Fails validation when the input is not a decision.
pub async fn consent(
    interaction: Inject<Interaction>,
    Valid(input): Valid<ConsentInput>,
) -> laravel::Result<Outcome> {
    let Some(challenge) = Challenge::parse(&input.challenge) else {
        return Ok(Outcome::Page(ended()));
    };
    let sealed = input.patient.as_deref().filter(|sealed| !sealed.is_empty());
    let patient =
        sealed.and_then(|sealed| crate::views::picker::open::<Patient>(&challenge, sealed));
    // NOTE: our own design: a patient whose seal does not open for the challenge is a
    // patient the person may not choose.
    if sealed.is_some() && patient.is_none() {
        let again = format!("/interaction?challenge={}", challenge.as_str());
        return Ok(Outcome::Again(
            Redirect::to(again).with(NOTICE, "patientRefused"),
        ));
    }
    let patient = patient.map(|patient| patient.id);
    let scope = input.scope.join(" ");
    let choice = match input.decision {
        Decision::Accept => Choice::Allow(Allowance {
            scope: input.decides.then_some(scope.as_str()),
            remember: input.decides.then_some(input.remember),
            patient: patient.as_deref(),
            encounter: input.encounter.as_deref(),
            purpose: input.purpose.as_deref(),
        }),
        Decision::Reject => Choice::Reject,
    };
    pass_on(&interaction, &input.challenge, choice).await
}

/// What a decision answers: the browser sent on, back to the page with a
/// notice, or a page of its own.
#[derive(Debug)]
pub enum Outcome {
    /// A full visit to FerroSMART.
    Away(HttpResponse),
    /// The challenge's page again, the choice refused.
    Again(Redirect),
    /// The page that says the request ended, or that FerroSMART failed.
    Page(Page),
}

impl IntoResponse for Outcome {
    fn into_response(self) -> Response {
        match self {
            Self::Away(away) => away.into_response(),
            Self::Again(again) => again.into_response(),
            Self::Page(page) => page.into_response(),
        }
    }
}

/// Passes `choice` on the challenge `posted` names, and answers where the
/// browser goes: on to FerroSMART, back to the page with a notice, or the
/// page that says the request ended or FerroSMART failed.
async fn pass_on(
    interaction: &Interaction,
    posted: &str,
    choice: Choice<'_>,
) -> laravel::Result<Outcome> {
    let Some(challenge) = Challenge::parse(posted) else {
        return Ok(Outcome::Page(ended()));
    };
    let notice = match choice {
        Choice::Allow(_) => "consentRefused",
        Choice::Login { .. } | Choice::Accept | Choice::Reject => "choiceRefused",
    };
    match interaction.choose(&challenge, choice).await {
        // NOTE: laravel-rust 0.4 inertia.md, "Redirects": an Inertia visit follows a
        // redirect to another origin only as a location visit.
        Ok(Next::Away(next)) => Ok(Outcome::Away(inertia::location(next.as_str())?)),
        Ok(Next::Wallet) => {
            let again = format!("/interaction?challenge={}", challenge.as_str());
            Ok(Outcome::Again(Redirect::to(again)))
        }
        Err(InteractionError::Refused { error, .. }) => {
            // NOTE: 13.34, The patient, encounter and purpose: `access_denied` refuses a
            // patient or encounter the person may not choose.
            let notice = if error == "access_denied" {
                "patientRefused"
            } else {
                notice
            };
            let again = format!("/interaction?challenge={}", challenge.as_str());
            Ok(Outcome::Again(Redirect::to(again).with(NOTICE, notice)))
        }
        Err(error) => Ok(Outcome::Page(failed(&error))),
    }
}

/// The page `document`'s kind names. A request's `ui_locales` picks the
/// language when the person chose none (OpenID Connect Core 1.0
/// §3.1.2.1).
pub(crate) async fn page(
    interaction: &Interaction,
    challenge: &Challenge,
    document: Document,
    request: &Request,
) -> laravel::Result<Page> {
    let posted = challenge.as_str().to_owned();
    let images = request.extension::<ImageSource>();
    match document {
        Document::Login(mut login) => {
            let asked = login
                .ui_locales
                .as_deref()
                .and_then(|locales| locales.split(' ').find_map(Locale::parse));
            let locale = language(request, asked);
            if let Some(presentation) = login.presentation.take() {
                let wallet = WalletSignIn::new(login, presentation, images);
                return Ok(inertia::render(
                    "Auth/Wallet",
                    props! { wallet => wallet, locale => locale },
                ));
            }
            let step = login.step_up;
            let sign_in = SignIn::new(posted, login, images);
            if let Some(step) = step {
                let step_up = StepUp::new(sign_in, step);
                return Ok(inertia::render(
                    "Auth/StepUp",
                    props! { stepUp => step_up, locale => locale },
                ));
            }
            Ok(inertia::render(
                "Auth/SignIn",
                props! { signIn => sign_in, locale => locale },
            ))
        }
        Document::Consent(consent) => {
            crate::http::handlers::picker::consent(interaction, challenge, *consent, None, request)
                .await
        }
        Document::Logout(logout) => {
            let confirm = LogoutConfirm::new(posted, logout);
            Ok(inertia::render(
                "Auth/LogoutConfirm",
                props! { confirm => confirm },
            ))
        }
        Document::Error(error) => {
            let refused = Refused {
                fault: error.error,
                app: App::new(error.client, images),
                roles: error.roles,
                back: error.redirect_to,
            };
            Ok(inertia::render(
                "Auth/Refused",
                props! { refused => refused },
            ))
        }
        Document::Manage(manage) => {
            let locale = language(request, Locale::parse(&manage.locale));
            let mut apps = ConnectedApps::new(posted, manage);
            apps.confirming = request
                .session()
                .ok()
                .and_then(|session| session.get::<String>(CONFIRMING))
                .filter(|asked| apps.apps.iter().any(|app| app.client_id == *asked));
            Ok(inertia::render(
                "Auth/ConnectedApps",
                props! { apps => apps, locale => locale },
            ))
        }
    }
}

/// The language of a page: the person's choice, else the one the request
/// `asked` for (OpenID Connect Core 1.0 §3.1.2.1), else the browser's.
pub(crate) fn language(request: &Request, asked: Option<Locale>) -> Locale {
    Preferences::of(request)
        .language
        .or(asked)
        .unwrap_or_else(|| Locale::of(request))
}

/// The page that says the request ended: the challenge is unknown,
/// expired or used, which FerroSMART answers as one.
pub(crate) fn ended() -> Page {
    inertia::render("Auth/Ended", props! {})
}

/// The page of a failed call. The log line names the failure's kind and
/// status alone.
pub(crate) fn failed(error: &InteractionError) -> Page {
    if matches!(error, InteractionError::Lapsed) {
        return ended();
    }
    tracing::warn!(error = %error, "a call to FerroSMART's interaction API failed");
    inertia::render("Auth/Unavailable", props! { reason => "unreachable" })
}
