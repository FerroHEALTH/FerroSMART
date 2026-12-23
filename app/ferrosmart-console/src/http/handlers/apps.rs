// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /apps` and `GET /apps/{client_id}`: the registered apps and one
//! app's page.
//!
//! The page has its Overview, Redirects and launch, Scopes, Keys, Grants
//! and Activity, read from the admin API as the operator, and the app's
//! disable, enable, new secret and delete (`docs/architecture.md` 13.27).
//!
//! A new secret is answered once to the page that asked, as JSON, so it
//! never reaches a page's props, the browser's history or a log line. No
//! specification governs the pages: our own design.

use std::collections::BTreeMap;

use http::Method;
use laravel::inertia::{self, props};
use laravel::prelude::*;
use serde::Serialize;
use serde::de::{DeserializeOwned, IgnoredAny};

use crate::admin::{Admin, AdminError};
use crate::http::handlers::audit::Trail;
use crate::http::handlers::overview::{found, refused};
use crate::http::handlers::picker::Lookup;
use crate::http::handlers::policy::scopes_in;
use crate::http::handlers::registration::providers;
use crate::http::paging::Paging;
use crate::preferences::Locale;
use crate::views::apps::{
    AppRow, AppShown, ClientGrants, ClientKeySet, GrantRow, IssuedSecret, KeySet, KeysShown,
    Narrowed, NewSecret, Registry,
};
use crate::views::audit::AuditPage;
use crate::views::operator::SignedIn;
use crate::views::policy::{Catalog, CeilingRow, ScopeRow};

/// Whether an app is enabled, as the list's address names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// It is enabled.
    Enabled,
    /// It is disabled.
    Disabled,
}

/// The address of a list that is paged alone, as the browser sends it.
#[laravel::query]
#[derive(Debug)]
pub struct ListQuery {
    /// The page, from 1.
    page: Option<String>,
    /// The rows a page holds.
    size: Option<String>,
}

impl ListQuery {
    /// The page the query names.
    ///
    /// # Errors
    /// Fails with `422` for a page or a size the list does not offer.
    pub fn paging(self) -> laravel::Result<Paging> {
        Paging::read(self.page, self.size)
    }
}

/// The Apps list's address as the browser sends it.
#[laravel::query]
#[derive(Debug)]
pub struct AppsQuery {
    /// The text the name or the client id holds.
    search: Option<String>,
    /// The kind.
    kind: Option<String>,
    /// Whether the app is enabled.
    status: Option<String>,
    /// Who registered it.
    by: Option<String>,
    /// The page, from 1.
    page: Option<String>,
    /// The rows a page holds.
    size: Option<String>,
}

/// The filter `given` names, refused with `422` when the list does not offer it.
// NOTE: laravel-rust 0.5 requests.md, "Query string input": the framework drops an optional value that
// does not parse, and the page would then show every app under an address that names a filter.
fn offered<T: DeserializeOwned>(given: Option<String>) -> laravel::Result<Option<T>> {
    given
        .map(|name| serde_json::from_value(name.into()).ok().or_abort(422))
        .transpose()
}

impl AppsQuery {
    /// The page the query names and what it narrows the list to.
    ///
    /// # Errors
    /// Fails with `422` for a filter, a page or a size the list does not offer.
    pub fn read(self) -> laravel::Result<(Paging, Narrowed)> {
        let narrowed = Narrowed {
            search: self
                .search
                .map(|text| text.trim().to_owned())
                .filter(|text| !text.is_empty()),
            kind: offered(self.kind)?,
            disabled: offered(self.status)?.map(|status: Status| status == Status::Disabled),
            by: offered(self.by)?,
        };
        Ok((Paging::read(self.page, self.size)?, narrowed))
    }
}

/// The list's page of apps, how many match and how many are registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Apps {
    total: u64,
    registered: usize,
    rows: Vec<AppRow>,
}

/// `GET /apps`: one page of the registered apps the address narrows the
/// list to, by name.
///
/// # Errors
/// Fails with `422` for a page or a filter the list does not offer, with FerroSMART's
/// `401` or `403`, and `503` when the registry cannot be read.
pub async fn index(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Query(query): Query<AppsQuery>,
) -> laravel::Result<Response> {
    let (paging, narrowed) = query.read()?;
    let registry = admin
        .call::<Registry>(&token, Method::GET, &["clients"], &[])
        .await
        .map_err(|error| refused(&error))?;
    let registered = registry.clients.len();
    let mut rows: Vec<AppRow> = registry
        .clients
        .iter()
        .map(AppRow::from)
        .filter(|row| narrowed.keeps(row))
        .collect();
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
        registered,
        rows: rows.into_iter().skip(skip).take(take).collect(),
    };
    Ok(inertia::render(
        "Apps/Index",
        props! { apps => apps, narrowed => narrowed, paging => paging },
    )
    .into_response())
}

/// An app's page address as the browser sends it.
#[laravel::query]
#[derive(Debug)]
pub struct ShowQuery {
    /// The view: `redirects`, `scopes`, `keys`, `grants` or `activity`;
    /// the Overview when none.
    view: Option<String>,
    /// The page of the Grants or Activity view, from 1.
    page: Option<String>,
    /// The rows a page holds.
    size: Option<String>,
}

/// A page of an app's Grants view and how many live grants it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grants {
    total: u64,
    rows: Vec<GrantRow>,
}

/// `GET /apps/{client_id}`: one app's page with the view the address names.
///
/// Scopes names each scope of the ceiling in the words people see, Keys
/// reads the app's key set as FerroSMART reads it now, Grants
/// pages the app's live grants and Activity the audit trail's records of
/// the app.
///
/// # Errors
/// Fails with `404` for an app FerroSMART does not hold, `422` for a page
/// the view does not offer, with its `401` or `403`, and `503` when the app
/// cannot be read.
pub async fn show(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(client_id): Params<String>,
    Query(query): Query<ShowQuery>,
    request: Request,
) -> laravel::Result<Response> {
    let paging = Paging::read(query.page, query.size)?;
    let grants = ["clients", client_id.as_str(), "grants"];
    let (registry, read, providers) = tokio::join!(
        admin.call::<Registry>(&token, Method::GET, &["clients"], &[]),
        admin.call::<ClientGrants>(&token, Method::GET, &grants, &[]),
        providers(&admin, &token),
    );
    let providers = providers?;
    let registry = registry.map_err(|error| refused(&error))?;
    let read = found(read)?;
    let client = registry
        .clients
        .into_iter()
        .find(|client| client.client_id == client_id)
        .or_abort(404)?;
    let app = AppShown::new(client, read.remembered);
    let view = query.view.as_deref();
    let keys = match (view, &app.key_set) {
        (Some("keys"), KeySet::Url { .. } | KeySet::Registered { .. }) => {
            Some(key_set(&admin, &token, &client_id).await?)
        }
        _ => None,
    };
    let scopes = match view {
        Some("scopes") => Some(ceiling(
            &app.scopes,
            scopes_in(&admin, &token, Locale::of(&request).tag()).await?,
        )),
        _ => None,
    };
    let grants = match view {
        Some("grants") => Some(Grants {
            total: u64::try_from(read.grants.len()).ok().or_abort(500)?,
            rows: read
                .grants
                .into_iter()
                .skip(usize::try_from(paging.offset()).ok().or_abort(422)?)
                .take(usize::try_from(paging.size()).ok().or_abort(422)?)
                .map(GrantRow::from)
                .collect(),
        }),
        _ => None,
    };
    let activity = match view {
        Some("activity") => {
            let count = paging.size().to_string();
            let offset = paging.offset().to_string();
            let asked = [
                ("client", client_id.as_str()),
                ("_count", count.as_str()),
                ("_offset", offset.as_str()),
            ];
            let page = admin
                .call::<AuditPage>(&token, Method::GET, &["audit"], &asked)
                .await
                .map_err(|error| refused(&error))?;
            Some(Trail::from(page))
        }
        _ => None,
    };
    Ok(inertia::render(
        "Apps/Show",
        props! {
            app => app,
            providers => providers,
            keys => keys,
            scopes => scopes,
            grants => grants,
            activity => activity,
            paging => paging,
        },
    )
    .into_response())
}

/// The scopes of an app's ceiling, each with what FerroSMART's own list says
/// of it, or with its name alone when the list does not hold it.
fn ceiling(scopes: &[String], catalog: Catalog) -> Vec<CeilingRow> {
    let mut known: BTreeMap<String, ScopeRow> = catalog
        .scopes
        .into_iter()
        .map(|row| (row.words.scope.clone(), row))
        .collect();
    scopes
        .iter()
        .map(|scope| CeilingRow {
            scope: scope.clone(),
            row: known.remove(scope),
        })
        .collect()
}

/// Reads the keys of the app `client_id` as FerroSMART reads its key set
/// now. A set FerroSMART cannot read (its `502`) is shown as unreadable,
/// never as an empty set.
async fn key_set(
    admin: &Admin,
    token: &crate::admin::AccessToken,
    client_id: &str,
) -> laravel::Result<KeysShown> {
    match admin
        .call::<ClientKeySet>(token, Method::GET, &["clients", client_id, "keys"], &[])
        .await
    {
        Ok(set) => Ok(KeysShown::Listed { keys: set.keys }),
        Err(AdminError::Refused { status }) if status == StatusCode::BAD_GATEWAY => {
            Ok(KeysShown::Unreadable)
        }
        Err(error) => Err(refused(&error)),
    }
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
    let answer = admin
        .call::<IssuedSecret>(
            &token,
            Method::POST,
            &["clients", &client_id, "secret"],
            &[],
        )
        .await
        .map(|issued| NewSecret {
            secret: issued.client_secret,
        });
    changed(answer, &client_id, "secret")
}

/// `POST /apps/{client_id}/delete`: deletes the app (RFC 7592 §2.3).
///
/// The answer is JSON to the page that asked. FerroSMART revokes every
/// grant and token the app held, forgets its remembered consents and keeps
/// its audit records. The log line names the app.
pub async fn delete(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(client_id): Params<String>,
) -> Lookup<Deleted> {
    let answer = admin
        .delete(&token, &["register", &client_id])
        .await
        .map(|()| Deleted {
            client_id: client_id.clone(),
        });
    changed(answer, &client_id, "delete")
}

/// The answer to the operator's `change` of the app `client_id`: what
/// FerroSMART answered, or why it answered nothing. The log line names the
/// app and the change, never what FerroSMART answered.
fn changed<T>(answer: Result<T, AdminError>, client_id: &str, change: &'static str) -> Lookup<T> {
    let value = match answer {
        Ok(value) => value,
        Err(error) => return error.into(),
    };
    tracing::info!(
        target: "ferrosmart_console::audit",
        client_id = %client_id,
        change,
        "an operator changed an app"
    );
    Lookup::Found(value)
}

/// The app a delete removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Deleted {
    client_id: String,
}
