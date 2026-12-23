// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /scopes`, `/scopes/preview` and `/roles`: the scopes, the consent
//! words and the roles (`docs/architecture.md` 13.6 and 13.27).
//!
//! The Scopes page shows the scopes FerroSMART grants with the words
//! people see for them, the preview the consent page as a person with a
//! role reads it.
//!
//! The words come from FerroSMART's own catalog in the operator's
//! language, so the console shows what the consent page shows. No
//! specification governs the pages: our own design.

use http::Method;
use laravel::inertia::{self, props};
use laravel::prelude::*;

use crate::admin::{AccessToken, Admin};
use crate::http::handlers::overview::{found, refused};
use crate::preferences::Locale;
use crate::views::audit::Clients;
use crate::views::operator::SignedIn;
use crate::views::policy::{Catalog, ConsentPreview, Roles};

/// Reads `GET /admin/scopes` in the language tagged `locale`.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the scopes
/// cannot be read.
pub async fn scopes_in(
    admin: &Admin,
    token: &AccessToken,
    locale: &str,
) -> laravel::Result<Catalog> {
    admin
        .call::<Catalog>(token, Method::GET, &["scopes"], &[("locale", locale)])
        .await
        .map_err(|error| refused(&error))
}

/// `GET /scopes`: each scope FerroSMART can grant, in the operator's
/// language, with the apps that may ask for it.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the scopes
/// cannot be read.
pub async fn index(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    request: Request,
) -> laravel::Result<Response> {
    let locale = Locale::of(&request).tag();
    let (scopes, clients) = tokio::join!(
        scopes_in(&admin, &token, locale),
        admin.call::<Clients>(&token, Method::GET, &["clients"], &[]),
    );
    let scopes = scopes?;
    let apps = clients.map_err(|error| refused(&error))?.clients;
    Ok(inertia::render(
        "Scopes/Index",
        props! { scopes => scopes.scopes, languages => scopes.locales.len(), apps => apps },
    )
    .into_response())
}

/// What the consent wording preview shows: an app, a role and a language.
#[laravel::query]
#[derive(Debug)]
#[serde(deny_unknown_fields)]
pub struct PreviewQuery {
    /// The app's client id.
    app: Option<String>,
    /// The role.
    role: Option<String>,
    /// The language's tag.
    language: Option<String>,
}

/// `GET /scopes/preview?app=&role=&language=`: the consent page as a person
/// holding the role reads it.
///
/// The app asks for its whole ceiling, in the language chosen. The first
/// app and role and the operator's language stand until one is chosen.
///
/// # Errors
/// Fails with `422` for an app, a role or a language FerroSMART does not
/// have, with FerroSMART's `401` or `403`, and `503` when a read fails.
pub async fn preview(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Query(query): Query<PreviewQuery>,
    request: Request,
) -> laravel::Result<Response> {
    let operator = Locale::of(&request).tag();
    let (scopes, clients, roles) = tokio::join!(
        scopes_in(&admin, &token, operator),
        admin.call::<Clients>(&token, Method::GET, &["clients"], &[]),
        admin.call::<Roles>(&token, Method::GET, &["roles"], &[]),
    );
    let languages = scopes?.locales;
    let apps = clients.map_err(|error| refused(&error))?.clients;
    let roles: Vec<String> = roles
        .map_err(|error| refused(&error))?
        .roles
        .into_iter()
        .map(|row| row.role)
        .collect();
    let chosen = |asked: Option<String>, known: Vec<&str>| -> laravel::Result<Option<String>> {
        match asked {
            Some(asked) if known.contains(&asked.as_str()) => Ok(Some(asked)),
            Some(_) => Err(laravel::abort(422)),
            None => Ok(known.first().map(|first| (*first).to_owned())),
        }
    };
    let app = chosen(
        query.app,
        apps.iter().map(|app| app.client_id.as_str()).collect(),
    )?;
    let role = chosen(query.role, roles.iter().map(String::as_str).collect())?;
    let language = chosen(
        query.language.or_else(|| Some(operator.to_owned())),
        languages.iter().map(String::as_str).collect(),
    )?;
    let offered = match (&app, &role, &language) {
        (Some(app), Some(role), Some(language)) => Some(
            found(
                admin
                    .call::<ConsentPreview>(
                        &token,
                        Method::GET,
                        &["clients", app, "consent"],
                        &[("role", role), ("locale", language)],
                    )
                    .await,
            )?
            .scopes,
        ),
        _ => None,
    };
    Ok(inertia::render(
        "Scopes/Preview",
        props! {
            apps => apps,
            roles => roles,
            languages => languages,
            app => app,
            role => role,
            language => language,
            offered => offered,
        },
    )
    .into_response())
}

/// `GET /roles`: each configured role with its scopes and how many people
/// hold it, and where each identity provider carries roles.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the roles cannot
/// be read.
pub async fn roles(admin: Inject<Admin>, SignedIn(token): SignedIn) -> laravel::Result<Response> {
    let roles = admin
        .call::<Roles>(&token, Method::GET, &["roles"], &[])
        .await
        .map_err(|error| refused(&error))?;
    Ok(inertia::render(
        "Roles/Index",
        props! { roles => roles.roles, providers => roles.upstreams },
    )
    .into_response())
}
