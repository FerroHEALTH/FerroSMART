// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /launches`: the EHR launches, read from the launch records of the
//! audit trail through the admin API as the operator
//! (`docs/architecture.md` 13.6 and 13.27).
//!
//! The page takes the trail's range of days, one launch event and its
//! page, and FerroSMART records the read as it records every read of the
//! trail. No specification governs the page: our own design.

use std::collections::BTreeMap;

use laravel::inertia::{self, props};
use laravel::prelude::*;
use serde::Serialize;

use crate::admin::Admin;
use crate::config::Site;
use crate::http::handlers::audit::{Filters, TrailQuery, read_trail, zone};
use crate::views::launches::{LAUNCH_EVENTS, LaunchPage, LaunchRow};
use crate::views::operator::SignedIn;

/// The page's address as the browser sends it: the trail's days, one launch
/// event and the page, and no other filter.
#[laravel::query]
#[derive(Debug)]
#[serde(deny_unknown_fields)]
pub struct LaunchQuery {
    /// The first day, `YYYY-MM-DD`.
    from: Option<String>,
    /// The last day, `YYYY-MM-DD`.
    to: Option<String>,
    /// The launch event.
    event: Option<String>,
    /// The page, from 1.
    page: Option<String>,
    /// The rows a page holds.
    size: Option<String>,
}

impl From<LaunchQuery> for TrailQuery {
    fn from(query: LaunchQuery) -> Self {
        Self {
            from: query.from,
            to: query.to,
            event: query.event,
            outcome: None,
            client: None,
            page: query.page,
            size: query.size,
        }
    }
}

/// The page's launch records and how many match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Launches {
    total: u64,
    rows: Vec<LaunchRow>,
}

/// `GET /launches`: one page of launch records, newest first, each client
/// named while it is registered.
///
/// # Errors
/// Fails with `400` for a filter the page does not have, `422` for a day,
/// a page or a size it does not offer or an event that is no launch event,
/// with FerroSMART's `401` or `403`, and `503` when the trail cannot be
/// read.
pub async fn index(
    admin: Inject<Admin>,
    site: Inject<Site>,
    SignedIn(token): SignedIn,
    Query(query): Query<LaunchQuery>,
    request: Request,
) -> laravel::Result<Response> {
    let filters = Filters::of(TrailQuery::from(query))?;
    laravel::abort_if(
        filters
            .event()
            .is_some_and(|event| !LAUNCH_EVENTS.contains(&event)),
        422,
    )?;
    let mut asked = filters.asked(&zone(&request, &site))?;
    if filters.event().is_none() {
        asked.push(("event", LAUNCH_EVENTS.join(",")));
    }
    let (page, apps) = read_trail::<LaunchPage>(&admin, &token, &asked).await?;
    let names: BTreeMap<String, String> = apps
        .into_iter()
        .map(|app| (app.client_id, app.client_name))
        .collect();
    let launches = Launches {
        total: page.total,
        rows: page
            .events
            .into_iter()
            .map(|entry| LaunchRow::new(entry, &names))
            .collect(),
    };
    Ok(inertia::render(
        "Launches/Index",
        props! { launches => launches, filters => filters },
    )
    .into_response())
}
