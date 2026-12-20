// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin/audit` and `GET /admin/audit/{id}`: FerroSMART's audit
//! records as the operator console's audit trail reads them
//! (`docs/architecture.md` §13.27).
//!
//! The list takes the filters of `GET {issuer}/audit` and pages by
//! position with the number of records that match, so the trail can name
//! its pages. Every read is itself recorded, as DICOM Audit Log Used (DICOM
//! PS3.15 A.5.3.2), and a read whose record cannot be kept is refused.
//! No specification governs the routes: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the admin API reads and writes JSON documents whose members take any JSON type"
)]

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use ferrohealth_smart::resource::Access;
use serde_json::{Value, json};

use super::document::instant;
use super::{AdminError, no_store};
use crate::audit::{Connected, Event, Happening};
use crate::audit_log::read_filters;
use crate::server::AppState;
use crate::store::audit::AuditEntry;

/// The records, filtered and paged.
pub const AUDIT_ROUTE: &str = "/admin/audit";
/// One record.
pub const RECORD_ROUTE: &str = "/admin/audit/{id}";

/// The most records a page skips, so a count stays an `i64` offset the
/// store reads quickly.
const MAX_OFFSET: i64 = 1_000_000;

/// `GET /admin/audit?subject=&client=&event=&outcome=&since=&until=&_count=&_offset=`:
/// the records that match, newest first, from position `_offset` on.
pub(super) async fn list(
    State(state): State<Arc<AppState>>,
    Connected(from): Connected,
    access: Access,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    let params = crate::form::Params::parse(query.unwrap_or_default().as_bytes(), &[])
        .map_err(|_repeated| AdminError::Query("a parameter is named twice"))?;
    let asked = read_filters(&params, "_offset")
        .map_err(|_unread| AdminError::Query("the query is not one this route reads"))?;
    let offset = params
        .get("_offset")
        .map(str::parse::<i64>)
        .transpose()
        .map_err(|_not_a_number| AdminError::Query("`_offset` is no number"))?
        .unwrap_or(0);
    if !(0..=MAX_OFFSET).contains(&offset) {
        return Err(AdminError::Query("`_offset` is out of range"));
    }
    let mut details: Vec<(&'static str, String)> = [
        ("subject", &asked.subject),
        ("client", &asked.client),
        ("event", &asked.event),
        ("outcome", &asked.outcome),
        ("since", &asked.since),
        ("until", &asked.until),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.clone().map(|value| (name, value)))
    .collect();
    details.push(("offset", offset.to_string()));
    used(&state, &access, from, AUDIT_ROUTE, details).await?;
    let window = state.store().audit_window(&asked, offset).await?;
    let events: Vec<Value> = window.entries.iter().map(entry).collect();
    Ok(no_store(
        Json(json!({ "total": window.total, "events": events })).into_response(),
    ))
}

/// `GET /admin/audit/{id}`: one record with its `AuditEvent` and where the
/// feed took it.
pub(super) async fn record(
    State(state): State<Arc<AppState>>,
    Connected(from): Connected,
    access: Access,
    Path(id): Path<String>,
) -> Result<Response, AdminError> {
    let seq = id
        .parse::<i64>()
        .map_err(|_not_an_id| AdminError::NoRecord)?;
    let route = format!("{AUDIT_ROUTE}/{seq}");
    used(&state, &access, from, &route, vec![("record", id)]).await?;
    let record = state
        .store()
        .audit_record(seq)
        .await?
        .ok_or(AdminError::NoRecord)?;
    let mut answer = entry(&record.entry);
    if let Some(members) = answer.as_object_mut() {
        members.insert(String::from("document"), record.document);
        for (name, at) in [
            ("delivered_at", record.delivered_at),
            ("refused_at", record.refused_at),
        ] {
            if let Some(at) = at {
                members.insert(String::from(name), Value::from(instant(at)));
            }
        }
    }
    Ok(no_store(Json(answer).into_response()))
}

/// The `AuditEntry` of the admin API's OpenAPI document for `entry`.
fn entry(entry: &AuditEntry) -> Value {
    let mut answer = json!({
        "id": entry.seq,
        "recorded_at": instant(entry.recorded_at),
        "event": entry.kind,
        "outcome": entry.outcome,
    });
    if let Some(members) = answer.as_object_mut() {
        for (name, value) in [
            ("subject", &entry.subject),
            ("client_id", &entry.client_id),
            ("client_name", &entry.client_name),
        ] {
            if let Some(value) = value {
                members.insert(String::from(name), Value::from(value.as_str()));
            }
        }
    }
    answer
}

/// Keeps the record of a read of the records at `route` by `access` from
/// `from`, holding `details`.
async fn used(
    state: &AppState,
    access: &Access,
    from: std::net::IpAddr,
    route: &str,
    details: Vec<(&'static str, String)>,
) -> Result<(), AdminError> {
    let endpoint = state.settings().endpoint_url(route);
    let tx = state.store().begin().await?;
    state
        .audit()
        .commit_happening(
            tx,
            &Happening {
                event: Event::AuditLogUsed,
                issuer: state.settings().issuer.as_str(),
                client_id: access.caller().and_then(|caller| caller.client_id()),
                subject: super::guard::person(access),
                from,
                endpoint: &endpoint,
                details,
            },
        )
        .await
        .map_err(AdminError::Record)
}
