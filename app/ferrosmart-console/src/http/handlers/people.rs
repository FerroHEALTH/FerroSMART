// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /people`: everyone FerroSMART holds, and the person sheet's
//! lookup and changes (`docs/architecture.md` 13.8 and 13.27).
//!
//! The sheet reads a person's live grants and remembered consents, and the
//! operator revokes a grant, withdraws a consent or ends the person's
//! sessions at their identity provider, as the person can on the
//! management page (GDPR Art 7(3)). The person travels in the request body,
//! never in a path or a query, so neither a request span, a log line nor
//! the browser's history holds them; FerroSMART records each change. No
//! specification governs the pages: our own design.

use std::collections::BTreeMap;

use http::Method;
use laravel::inertia::{self, props};
use laravel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::admin::{AccessToken, Admin, AdminError};
use crate::http::handlers::apps::ListQuery;
use crate::http::handlers::overview::refused;
use crate::http::handlers::picker::Lookup;
use crate::views::audit::Clients;
use crate::views::operator::SignedIn;
use crate::views::people::{PeoplePage, PersonRow, PersonShown, Shown, SubjectGrants};

/// Reads `count` rows of the admin API's list `path` after the first
/// `offset`.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the list cannot
/// be read.
pub async fn listed<T: serde::de::DeserializeOwned>(
    admin: &Admin,
    token: &AccessToken,
    path: &str,
    count: u64,
    offset: u64,
) -> laravel::Result<T> {
    let (count, offset) = (count.to_string(), offset.to_string());
    let query = [("_count", count.as_str()), ("_offset", offset.as_str())];
    admin
        .call::<T>(token, Method::GET, &[path], &query)
        .await
        .map_err(|error| refused(&error))
}

/// `GET /people`: one page of the people FerroSMART holds, the one an app
/// was last authorized for first.
///
/// # Errors
/// Fails with `422` for a page the list does not offer, with FerroSMART's
/// `401` or `403`, and `503` when the people cannot be read.
pub async fn index(
    Query(query): Query<ListQuery>,
    SignedIn(token): SignedIn,
    admin: Inject<Admin>,
) -> laravel::Result<Response> {
    let paging = query.paging()?;
    let page: PeoplePage = listed(&admin, &token, "people", paging.size(), paging.offset()).await?;
    let people: Shown<PersonRow> = Shown {
        total: page.total,
        rows: page.people,
    };
    Ok(inertia::render(
        "People/Index",
        props! { people => people, paging => paging },
    )
    .into_response())
}

/// A person the sheet asks about.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct PersonInput {
    /// The person's pairwise subject.
    #[validate(required.message("subject"))]
    subject: String,
}

/// One grant of a person to revoke.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct GrantInput {
    /// The person's pairwise subject.
    #[validate(required.message("subject"))]
    subject: String,
    /// The grant's id.
    #[validate(required.message("grant"))]
    grant: String,
}

/// One app a person's consent is withdrawn from.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct ConsentInput {
    /// The person's pairwise subject.
    #[validate(required.message("subject"))]
    subject: String,
    /// The app's client id.
    #[validate(required.message("app"))]
    app: String,
}

/// `POST /people/person`: the person's live grants and remembered
/// consents, each app named while it is registered.
pub async fn person(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Valid(input): Valid<PersonInput>,
) -> Lookup<PersonShown> {
    let grants = ["subjects", input.subject.as_str(), "grants"];
    let (registry, read) = tokio::join!(
        admin.call::<Clients>(&token, Method::GET, &["clients"], &[]),
        admin.call::<SubjectGrants>(&token, Method::GET, &grants, &[]),
    );
    let (registry, read) = match (registry, read) {
        (Ok(registry), Ok(read)) => (registry, read),
        (Err(error), _) | (_, Err(error)) => return error.into(),
    };
    let names: BTreeMap<String, String> = registry
        .clients
        .into_iter()
        .map(|client| (client.client_id, client.client_name))
        .collect();
    Lookup::Found(PersonShown::new(read, &names))
}

/// What ending a person's access ended, as FerroSMART counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Ended {
    /// The grants revoked.
    #[serde(default)]
    grants: u64,
    /// The sessions ended, when sessions were ended.
    #[serde(default)]
    sessions: u64,
}

/// `POST /people/revoke`: revokes one grant of the person with every token
/// under it.
pub async fn revoke(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Valid(input): Valid<GrantInput>,
) -> Lookup<Ended> {
    let grant = ["admin", "subjects", &input.subject, "grants", &input.grant];
    let answer = admin.delete(&token, &grant).await.map(|()| Ended {
        grants: 1,
        sessions: 0,
    });
    changed(answer, "revoke")
}

/// `POST /people/withdraw`: forgets the person's remembered consent for
/// the app and revokes the app's grants about them.
pub async fn withdraw(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Valid(input): Valid<ConsentInput>,
) -> Lookup<Ended> {
    let consent = ["subjects", &input.subject, "consents", &input.app];
    let answer = admin
        .call::<Ended>(&token, Method::DELETE, &consent, &[])
        .await;
    changed(answer, "withdraw")
}

/// `POST /people/end-sessions`: ends every session of the person at an
/// identity provider, with the `online_access` grants made in them.
pub async fn end_sessions(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Valid(input): Valid<PersonInput>,
) -> Lookup<Ended> {
    let sessions = ["subjects", &input.subject, "sessions"];
    let answer = admin
        .call::<Ended>(&token, Method::DELETE, &sessions, &[])
        .await;
    changed(answer, "end-sessions")
}

/// The answer to the operator's `change` of a person's access: what
/// FerroSMART ended, or why it answered nothing. The log line names the
/// change and never the person.
fn changed(answer: Result<Ended, AdminError>, change: &'static str) -> Lookup<Ended> {
    let ended = match answer {
        Ok(ended) => ended,
        Err(error) => return error.into(),
    };
    tracing::info!(
        target: "ferrosmart_console::audit",
        change,
        "an operator changed a person's access"
    );
    Lookup::Found(ended)
}
