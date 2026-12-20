// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /apps` and `GET /apps/{client_id}`: the registered apps and one
//! app's page.
//!
//! The page has its Overview, Redirects and launch, and Scopes, read from
//! the admin API as the operator, and the app's disable, enable and new
//! secret (`docs/architecture.md` 13.27).
//!
//! A new secret is answered once to the page that asked, as JSON, so it
//! never reaches a page's props, the browser's history or a log line. No
//! specification governs the pages: our own design.

use http::Method;
use laravel::inertia::{self, props};
use laravel::prelude::*;
use serde::Serialize;
use serde::de::IgnoredAny;

use crate::admin::{Admin, AdminError};
use crate::http::handlers::overview::{found, refused};
use crate::http::handlers::picker::{Lookup, Unanswered};
use crate::http::handlers::registration::providers;
use crate::http::paging::Paging;
use crate::views::apps::{AppRow, AppShown, IssuedSecret, NewSecret, Registry, Remembered};
use crate::views::operator::SignedIn;

/// The list's address as the browser sends it.
#[laravel::query]
#[derive(Debug)]
pub struct ListQuery {
    /// The page, from 1.
    page: Option<String>,
    /// The rows a page holds.
    size: Option<String>,
}

/// The list's page of apps and how many are registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Apps {
    total: u64,
    rows: Vec<AppRow>,
}

/// `GET /apps`: one page of the registered apps, by name.
///
/// # Errors
/// Fails with `422` for a page the list does not offer, with FerroSMART's
/// `401` or `403`, and `503` when the registry cannot be read.
pub async fn index(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Query(query): Query<ListQuery>,
) -> laravel::Result<Response> {
    let paging = Paging::read(query.page, query.size)?;
    let registry = admin
        .call::<Registry>(&token, Method::GET, &["clients"], &[])
        .await
        .map_err(|error| refused(&error))?;
    let mut rows: Vec<AppRow> = registry.clients.iter().map(AppRow::from).collect();
    rows.sort_by(|one, other| {
        one.name
            .to_lowercase()
            .cmp(&other.name.to_lowercase())
            .then_with(|| one.client_id.cmp(&other.client_id))
    });
    let total = u64::try_from(rows.len()).ok().or_abort(500)?;
    let skip = usize::try_from(paging.offset()).ok().or_abort(422)?;
    let take = usize::try_from(paging.size()).ok().or_abort(422)?;
    let apps = Apps {
        total,
        rows: rows.into_iter().skip(skip).take(take).collect(),
    };
    Ok(inertia::render("Apps/Index", props! { apps => apps, paging => paging }).into_response())
}

/// `GET /apps/{client_id}`: one app's page with its Overview.
///
/// # Errors
/// Fails with `404` for an app FerroSMART does not hold, with its `401` or
/// `403`, and `503` when the app cannot be read.
pub async fn show(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(client_id): Params<String>,
) -> laravel::Result<Response> {
    let grants = ["clients", client_id.as_str(), "grants"];
    let (registry, remembered, providers) = tokio::join!(
        admin.call::<Registry>(&token, Method::GET, &["clients"], &[]),
        admin.call::<Remembered>(&token, Method::GET, &grants, &[]),
        providers(&admin, &token),
    );
    let providers = providers?;
    let registry = registry.map_err(|error| refused(&error))?;
    let remembered = found(remembered)?;
    let client = registry
        .clients
        .into_iter()
        .find(|client| client.client_id == client_id)
        .or_abort(404)?;
    let app = AppShown::new(client, remembered);
    Ok(inertia::render("Apps/Show", props! { app => app, providers => providers }).into_response())
}

/// Sends `change` (`disable` or `enable`) for the app `client_id`, then
/// goes back to its page. A change FerroSMART finds made already goes back
/// as well, since the page then shows the state asked for.
async fn change(
    admin: &Admin,
    token: &crate::admin::AccessToken,
    client_id: &str,
    change: &str,
) -> laravel::Result<Response> {
    let answer = admin
        .call::<IgnoredAny>(token, Method::POST, &["clients", client_id, change], &[])
        .await;
    let made_already =
        matches!(&answer, Err(AdminError::Refused { status }) if *status == StatusCode::CONFLICT);
    if !made_already {
        found(answer)?;
    }
    Ok(Redirect::back().status(303).into_response())
}

/// `POST /apps/{client_id}/disable`: no request finds the app again, and
/// every grant and token it holds is revoked.
///
/// # Errors
/// Fails with `404` for an app FerroSMART does not hold, with its `401` or
/// `403`, and `503` when the change cannot be made.
pub async fn disable(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(client_id): Params<String>,
) -> laravel::Result<Response> {
    change(&admin, &token, &client_id, "disable").await
}

/// `POST /apps/{client_id}/enable`: a disabled app is found again.
///
/// # Errors
/// As [`disable`].
pub async fn enable(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(client_id): Params<String>,
) -> laravel::Result<Response> {
    change(&admin, &token, &client_id, "enable").await
}

/// `POST /apps/{client_id}/secret`: a new client secret for an app that
/// authenticates with one, answered once as JSON; the old secret stops
/// working. The log line names the app and never the secret.
pub async fn secret(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(client_id): Params<String>,
) -> Lookup<NewSecret> {
    match admin
        .call::<IssuedSecret>(
            &token,
            Method::POST,
            &["clients", &client_id, "secret"],
            &[],
        )
        .await
    {
        Ok(issued) => {
            tracing::info!(
                target: "ferrosmart_console::audit",
                client_id = %client_id,
                "an app was issued a new client secret"
            );
            Lookup::Found(NewSecret {
                secret: issued.client_secret,
            })
        }
        Err(AdminError::Refused { status })
            if status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND =>
        {
            Lookup::Unanswered(Unanswered::Refused)
        }
        Err(error) => {
            tracing::warn!(kind = error.kind(), status = %error.status(), "a new client secret could not be issued");
            Lookup::Unanswered(Unanswered::Unavailable)
        }
    }
}
