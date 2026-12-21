// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What FerroSMART holds of every person, for the operator console's
//! People and Sessions and tokens pages (`docs/architecture.md` §13.27).
//!
//! `GET /admin/people`, `/admin/grants`, `/admin/access-tokens`,
//! `/admin/refresh-tokens` and `/admin/sessions` each answer a page at a
//! time by position, with how many rows match.
//!
//! Each answers subjects, client ids, grant ids, `jti`s and times, never a
//! token, a hash or a claim beyond them (GDPR Art 5(1)(c)). A provider is
//! named as configured. No specification governs the routes: our own
//! design.

#![expect(
    clippy::disallowed_types,
    reason = "the admin API reads and writes JSON documents whose members take any JSON type"
)]

use std::sync::Arc;

use axum::Json;
use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use super::document::instant;
use super::{AdminError, no_store};
use crate::server::AppState;
use crate::store::people::{Page, Window};

/// The people.
pub const PEOPLE_ROUTE: &str = "/admin/people";
/// The grants that hold live access.
pub const ALL_GRANTS_ROUTE: &str = "/admin/grants";
/// The live access tokens.
pub const ACCESS_TOKENS_ROUTE: &str = "/admin/access-tokens";
/// The live refresh token chains.
pub const REFRESH_TOKENS_ROUTE: &str = "/admin/refresh-tokens";
/// The upstream sessions.
pub const UPSTREAM_SESSIONS_ROUTE: &str = "/admin/sessions";

/// The rows a page holds when the query names no `_count`.
const DEFAULT_COUNT: i64 = 25;
/// The most rows a page holds.
const MAX_COUNT: i64 = 100;
/// The most rows a page skips.
const MAX_OFFSET: i64 = 1_000_000;

/// Reads `_count` and `_offset`, the only parameters these routes take.
fn page(query: Option<String>) -> Result<Page, AdminError> {
    let params = crate::form::Params::parse(query.unwrap_or_default().as_bytes(), &[])?;
    if params
        .names()
        .any(|name| !matches!(name, "_count" | "_offset"))
    {
        return Err(AdminError::Query(
            "the query names a parameter this route does not read",
        ));
    }
    let number = |name: &str, default: i64, range: std::ops::RangeInclusive<i64>| {
        let value = params
            .get(name)
            .map(str::parse::<i64>)
            .transpose()
            .map_err(|_not_a_number| AdminError::Query("`_count` or `_offset` is no number"))?
            .unwrap_or(default);
        if range.contains(&value) {
            Ok(value)
        } else {
            Err(AdminError::Query("`_count` or `_offset` is out of range"))
        }
    };
    Ok(Page {
        limit: number("_count", DEFAULT_COUNT, 1..=MAX_COUNT)?,
        offset: number("_offset", 0, 0..=MAX_OFFSET)?,
    })
}

/// Returns `members` with each value of `optional` that is set.
fn with<'a>(
    mut members: Value,
    optional: impl IntoIterator<Item = (&'a str, Option<Value>)>,
) -> Value {
    if let Some(object) = members.as_object_mut() {
        for (name, value) in optional {
            if let Some(value) = value {
                object.insert(name.to_owned(), value);
            }
        }
    }
    members
}

/// Answers `window` as `{"total": n, "<name>": [..]}`, each row written by
/// `write`.
fn answer<T>(name: &str, window: Window<T>, write: impl Fn(T) -> Value) -> Response {
    let mut document = Map::new();
    document.insert(String::from("total"), Value::from(window.total));
    document.insert(
        name.to_owned(),
        Value::from(window.rows.into_iter().map(write).collect::<Vec<_>>()),
    );
    no_store(Json(Value::Object(document)).into_response())
}

/// Returns the configured name of the provider whose issuer is `issuer`,
/// else the issuer.
fn provider(state: &AppState, issuer: String) -> Value {
    let name = state
        .settings()
        .upstreams
        .iter()
        .find(|upstream| upstream.issuer() == issuer)
        .map_or(issuer, |upstream| upstream.name.clone());
    Value::from(name)
}

/// `GET /admin/people?_count=&_offset=`: each person, the one an app was
/// last authorized for first.
pub(super) async fn people(
    State(state): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    let window = state.store().people(page(query)?).await?;
    Ok(answer("people", window, |person| {
        with(
            json!({
                "sub": person.subject,
                "roles": person.roles,
                "grants": person.grants,
                "consents": person.consents,
            }),
            [
                (
                    "upstream",
                    person.issuer.map(|issuer| provider(&state, issuer)),
                ),
                ("acr", person.acr.map(Value::from)),
                (
                    "authorized_at",
                    person.authorized_at.map(|at| Value::from(instant(at))),
                ),
            ],
        )
    }))
}

/// `GET /admin/grants?_count=&_offset=`: each grant that holds live
/// access, newest first.
pub(super) async fn grants(
    State(state): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    let window = state.store().grants_window(page(query)?).await?;
    Ok(answer("grants", window, |grant| {
        with(
            json!({
                "grant_id": grant.id,
                "sub": grant.subject,
                "client_id": grant.client_id,
                "scope": grant.scope,
                "dpop": grant.dpop,
                "issued_at": instant(grant.issued_at),
            }),
            [
                ("client_name", grant.client_name.map(Value::from)),
                ("access", grant.access.map(Value::from)),
            ],
        )
    }))
}

/// `GET /admin/access-tokens?_count=&_offset=`: each live access token by
/// its `jti`, newest first.
pub(super) async fn access_tokens(
    State(state): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    let window = state.store().access_tokens_window(page(query)?).await?;
    Ok(answer("tokens", window, |token| {
        with(
            json!({
                "jti": token.jti,
                "sub": token.subject,
                "client_id": token.client_id,
                "issued_at": instant(token.issued_at),
                "expires_at": instant(token.expires_at),
            }),
            [
                ("client_name", token.client_name.map(Value::from)),
                ("grant_id", token.grant_id.map(Value::from)),
            ],
        )
    }))
}

/// `GET /admin/refresh-tokens?_count=&_offset=`: each grant's live refresh
/// token chain, the grant made last first.
pub(super) async fn refresh_tokens(
    State(state): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    let window = state.store().refresh_window(page(query)?).await?;
    Ok(answer("chains", window, |chain| {
        with(
            json!({
                "grant_id": chain.grant_id,
                "sub": chain.subject,
                "client_id": chain.client_id,
                "expires_at": instant(chain.expires_at),
                "uses": chain.uses,
            }),
            [
                ("client_name", chain.client_name.map(Value::from)),
                ("access", chain.access.map(Value::from)),
                ("used_at", chain.used_at.map(|at| Value::from(instant(at)))),
            ],
        )
    }))
}

/// `GET /admin/sessions?_count=&_offset=`: each session at an upstream
/// provider, the one seen last first.
pub(super) async fn sessions(
    State(state): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    let window = state.store().sessions_window(page(query)?).await?;
    Ok(answer("sessions", window, |session| {
        with(
            json!({
                "upstream": provider(&state, session.issuer),
                "seen_at": instant(session.seen_at),
                "grants": session.grants,
            }),
            [
                ("sub", session.subject.map(Value::from)),
                ("acr", session.acr.map(Value::from)),
                (
                    "ended_at",
                    session.ended_at.map(|at| Value::from(instant(at))),
                ),
            ],
        )
    }))
}
