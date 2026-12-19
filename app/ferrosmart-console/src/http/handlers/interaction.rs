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

use crate::http::middleware::handle_inertia_requests::NOTICE;
use crate::interaction::{Challenge, Choice, Document, Interaction, InteractionError};
use crate::preferences::{Locale, Preferences};
use crate::views::{LogoutConfirm, Refused, SignIn};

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
pub async fn show(
    Query(query): Query<ChallengeQuery>,
    interaction: Inject<Interaction>,
    request: Request,
) -> Page {
    let Some(challenge) = query.challenge.as_deref().and_then(Challenge::parse) else {
        return ended();
    };
    match interaction.challenge(&challenge).await {
        Ok(document) => page(&challenge, document, &request),
        Err(error) => failed(&error),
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
    match interaction.choose(&challenge, choice).await {
        // NOTE: laravel-rust 0.4 inertia.md, "Redirects": an Inertia visit follows a
        // redirect to another origin only as a location visit.
        Ok(next) => Ok(Outcome::Away(inertia::location(next.as_str())?)),
        Err(InteractionError::Refused { .. }) => {
            let again = format!("/interaction?challenge={}", challenge.as_str());
            Ok(Outcome::Again(
                Redirect::to(again).with(NOTICE, "choiceRefused"),
            ))
        }
        Err(error) => Ok(Outcome::Page(failed(&error))),
    }
}

/// The page `document`'s kind names. A request's `ui_locales` picks the
/// language when the person chose none (OpenID Connect Core 1.0
/// §3.1.2.1).
fn page(challenge: &Challenge, document: Document, request: &Request) -> Page {
    let challenge = challenge.as_str().to_owned();
    match document {
        Document::Login(login) => {
            let asked = login
                .ui_locales
                .as_deref()
                .and_then(|locales| locales.split(' ').find_map(Locale::parse));
            let locale = Preferences::of(request)
                .language
                .or(asked)
                .unwrap_or_else(|| Locale::of(request));
            let sign_in = SignIn::new(challenge, login);
            inertia::render(
                "Auth/SignIn",
                props! { signIn => sign_in, locale => locale },
            )
        }
        Document::Logout(logout) => {
            let confirm = LogoutConfirm::new(challenge, logout);
            inertia::render("Auth/LogoutConfirm", props! { confirm => confirm })
        }
        Document::Error(error) => {
            let refused = Refused {
                fault: error.error,
                app: error.client.into(),
                roles: error.roles,
                back: error.redirect_to,
            };
            inertia::render("Auth/Refused", props! { refused => refused })
        }
        // TODO(#1286): the consent and launch picker pages.
        // TODO(#1288): the connected apps page.
        Document::Consent {} | Document::Manage {} => {
            inertia::render("Auth/Unavailable", props! { reason => "notYet" })
        }
    }
}

/// The page that says the request ended: the challenge is unknown,
/// expired or used, which FerroSMART answers as one.
fn ended() -> Page {
    inertia::render("Auth/Ended", props! {})
}

/// The page of a failed call. The log line names the failure's kind and
/// status alone.
fn failed(error: &InteractionError) -> Page {
    if matches!(error, InteractionError::Lapsed) {
        return ended();
    }
    tracing::warn!(error = %error, "a call to FerroSMART's interaction API failed");
    inertia::render("Auth/Unavailable", props! { reason => "unreachable" })
}
