// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /apps/register`, `POST /apps` and `POST /apps/{client_id}`: one
//! form that registers and edits an app.
//!
//! It sends to FerroSMART's registration endpoint and a client's
//! configuration endpoint (RFC 7591 §3, RFC 7592 §2.2;
//! `docs/architecture.md` 13.27).
//!
//! The form posts JSON and reads JSON back, so a secret FerroSMART issues
//! is answered once to the page that asked and never reaches a page's
//! props, the browser's history or a log line. No specification governs the
//! form: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "a client metadata document is a JSON object whose members take any JSON type"
)]

use http::Method;
use laravel::inertia::{self, props};
use laravel::prelude::*;
use serde_json::{Map, Value};

use crate::admin::{AccessToken, Admin, AdminError};
use crate::http::handlers::overview::refused;
use crate::http::handlers::picker::Unanswered;
use crate::views::operator::SignedIn;
use crate::views::overview::Upstreams;
use crate::views::registration::{Answered, Authentication, Form, Problem, Provider, Saved, Shape};

/// The form as the page posts it.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct RegistrationInput {
    /// The name people see on the consent page.
    #[validate(required.message("name"))]
    name: String,
    /// The client ID asked for; empty lets FerroSMART name the app.
    client_id: Option<String>,
    /// What the app is; a registration names it, an edit keeps it.
    shape: Option<Shape>,
    /// How a confidential app authenticates.
    authentication: Option<Authentication>,
    /// The redirect URIs.
    #[serde(default)]
    redirect_uris: Vec<String>,
    /// The URIs a sign-out may send the browser back to.
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    /// The launch URL.
    launch_uri: Option<String>,
    /// The JWK Set URL.
    jwks_uri: Option<String>,
    /// The logo URL.
    logo_uri: Option<String>,
    /// The privacy policy URL.
    policy_uri: Option<String>,
    /// The terms of service URL.
    tos_uri: Option<String>,
    /// The scope ceiling.
    #[serde(default)]
    scopes: Vec<String>,
    /// The resource servers.
    #[serde(default)]
    resources: Vec<String>,
    /// The providers people log in at.
    #[serde(default)]
    upstreams: Vec<String>,
    /// Whether the app is the controller's own.
    #[serde(default)]
    first_party: bool,
    /// Whether it pushes its authorization requests.
    #[serde(default)]
    pushed: bool,
    /// Whether its tokens are bound to a `DPoP` key.
    #[serde(default)]
    dpop: bool,
}

/// The trimmed value of an optional field; empty when the page sent none.
fn address(value: Option<&str>) -> String {
    // NOTE: our own design, the input layer reads an empty field as absent, so
    // absent and empty mean the same: no address.
    value.map_or_else(String::new, |value| value.trim().to_owned())
}

impl From<RegistrationInput> for Form {
    fn from(input: RegistrationInput) -> Self {
        let lines = |values: Vec<String>| -> Vec<String> {
            values
                .into_iter()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .collect()
        };
        Self {
            name: input.name.trim().to_owned(),
            authentication: input.authentication,
            redirect_uris: lines(input.redirect_uris),
            post_logout_redirect_uris: lines(input.post_logout_redirect_uris),
            launch_uri: address(input.launch_uri.as_deref()),
            jwks_uri: address(input.jwks_uri.as_deref()),
            logo_uri: address(input.logo_uri.as_deref()),
            policy_uri: address(input.policy_uri.as_deref()),
            tos_uri: address(input.tos_uri.as_deref()),
            scopes: lines(input.scopes),
            resources: lines(input.resources),
            upstreams: lines(input.upstreams),
            first_party: input.first_party,
            pushed: input.pushed,
            dpop: input.dpop,
        }
    }
}

/// The form's answer: the app saved, a refusal on the field it names, or
/// why FerroSMART gave neither.
#[derive(Debug)]
pub enum Submitted {
    /// The app was saved.
    Saved(Saved),
    /// FerroSMART refused the document.
    Refused(Problem),
    /// FerroSMART did not answer the form.
    Unanswered(Unanswered),
}

impl IntoResponse for Submitted {
    fn into_response(self) -> Response {
        match self {
            Self::Saved(saved) => Json(saved).into_response(),
            Self::Refused(problem) => {
                (StatusCode::UNPROCESSABLE_ENTITY, Json(problem)).into_response()
            }
            Self::Unanswered(why) => why.into_response(),
        }
    }
}

impl From<Result<Answered, AdminError>> for Submitted {
    fn from(answer: Result<Answered, AdminError>) -> Self {
        match answer {
            Ok(answered) => Self::Saved(Saved::from(answered)),
            Err(AdminError::Rejected { refusal, .. }) => Self::Refused(Problem::from(refusal)),
            Err(AdminError::Refused { status }) if status == StatusCode::NOT_FOUND => {
                Self::Unanswered(Unanswered::Ended)
            }
            Err(AdminError::Refused { status })
                if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN =>
            {
                Self::Unanswered(Unanswered::Refused)
            }
            Err(error) => {
                tracing::warn!(kind = error.kind(), status = %error.status(), "a registration could not be saved");
                Self::Unanswered(Unanswered::Unavailable)
            }
        }
    }
}

/// The providers the form offers, from `GET /admin/upstreams`.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the providers
/// cannot be read.
pub async fn providers(admin: &Admin, token: &AccessToken) -> laravel::Result<Vec<Provider>> {
    let upstreams = admin
        .call::<Upstreams>(token, Method::GET, &["upstreams"], &[])
        .await
        .map_err(|error| refused(&error))?;
    Ok(upstreams
        .upstreams
        .into_iter()
        .map(|upstream| Provider {
            name: upstream.name,
            label: upstream.label,
        })
        .collect())
}

/// `GET /apps/register`: the empty form.
///
/// # Errors
/// As [`providers`].
pub async fn page(admin: Inject<Admin>, SignedIn(token): SignedIn) -> laravel::Result<Response> {
    let providers = providers(&admin, &token).await?;
    Ok(inertia::render("Apps/Register", props! { providers => providers }).into_response())
}

/// `POST /apps`: registers the app the form describes (RFC 7591 §3.1). The
/// log line names the app and never a secret.
pub async fn register(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Valid(input): Valid<RegistrationInput>,
) -> Submitted {
    let Some(shape) = input.shape else {
        return Submitted::Unanswered(Unanswered::Refused);
    };
    let client_id = address(input.client_id.as_deref());
    let document = Form::from(input).registration(shape, &client_id);
    let submitted = Submitted::from(
        admin
            .register::<Answered>(&token, Method::POST, &["register"], &document)
            .await,
    );
    if let Submitted::Saved(saved) = &submitted {
        tracing::info!(target: "ferrosmart_console::audit", client_id = %saved.client_id, "an app was registered");
    }
    submitted
}

/// `POST /apps/{client_id}`: replaces the app's registration with the
/// form's members over the one FerroSMART holds, so a member the form does
/// not show is kept (RFC 7592 §2.2).
pub async fn update(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(client_id): Params<String>,
    Valid(input): Valid<RegistrationInput>,
) -> Submitted {
    #[derive(serde::Deserialize)]
    struct Held {
        clients: Vec<Map<String, Value>>,
    }
    let held = match admin
        .call::<Held>(&token, Method::GET, &["clients"], &[])
        .await
    {
        Ok(held) => held,
        Err(error) => return Submitted::from(Err(error)),
    };
    let Some(registered) = held
        .clients
        .into_iter()
        .find(|client| client.get("client_id").and_then(Value::as_str) == Some(client_id.as_str()))
    else {
        return Submitted::Unanswered(Unanswered::Ended);
    };
    let document = Form::from(input).over(registered);
    let submitted = Submitted::from(
        admin
            .register::<Answered>(&token, Method::PUT, &["register", &client_id], &document)
            .await,
    );
    if let Submitted::Saved(saved) = &submitted {
        tracing::info!(target: "ferrosmart_console::audit", client_id = %saved.client_id, "an app's registration was changed");
    }
    submitted
}
