// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /audit` and `GET /audit/{id}`: the audit trail and one event, read
//! from the admin API as the operator (`docs/architecture.md` 13.27).
//!
//! The trail is filtered by a range of days in the operator's time zone,
//! the event, the outcome and the app, and paged by position. FerroSMART
//! records every read. No specification governs the pages: our own design.

use jiff::civil::Date;
use jiff::tz::TimeZone;
use laravel::inertia::{self, props};
use laravel::prelude::*;
use serde::Serialize;

use crate::admin::{Admin, AdminError};
use crate::config::Site;
use crate::http::handlers::overview::refused;
use crate::preferences::Preferences;
use crate::views::audit::{
    AppChoice, AuditEntry, AuditEventShown, AuditPage, AuditRecord, Clients,
};
use crate::views::operator::SignedIn;

/// The page sizes the trail offers, as the table's pager names them.
const SIZES: [u64; 3] = [25, 50, 100];

/// The `AuditEvent.outcome` codes (FHIR R4, the `AuditEventOutcome` value set).
const OUTCOMES: [&str; 4] = ["0", "4", "8", "12"];

/// The trail's address as the browser sends it.
#[laravel::query]
#[derive(Debug)]
pub struct TrailQuery {
    /// The first day, `YYYY-MM-DD`.
    from: Option<String>,
    /// The last day, `YYYY-MM-DD`.
    to: Option<String>,
    /// The event.
    event: Option<String>,
    /// The `AuditEvent.outcome` code.
    outcome: Option<String>,
    /// The app, by its client id.
    client: Option<String>,
    /// The page, from 1.
    page: Option<String>,
    /// The rows a page holds.
    size: Option<String>,
}

/// The filters and the page the trail shows, as the page's props name
/// them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Filters {
    from: Option<String>,
    to: Option<String>,
    event: Option<String>,
    outcome: Option<String>,
    client: Option<String>,
    page: u64,
    size: u64,
}

/// A value the browser sent, an empty one read as none.
fn given(text: Option<String>) -> Option<String> {
    text.filter(|text| !text.is_empty())
}

impl Filters {
    /// The filters `query` names.
    ///
    /// # Errors
    /// Fails with `422` for a day that is no ISO day, a range that ends
    /// before it starts, an outcome that is no outcome code, and a page or
    /// a size the trail does not offer.
    fn of(query: TrailQuery) -> laravel::Result<Self> {
        let day = |text: Option<String>| -> laravel::Result<Option<Date>> {
            given(text)
                .map(|text| text.parse::<Date>().ok().or_abort(422))
                .transpose()
        };
        let (from, to) = match (day(query.from)?, day(query.to)?) {
            (Some(from), Some(to)) => (Some(from), Some(to)),
            (Some(day), None) | (None, Some(day)) => (Some(day), Some(day)),
            (None, None) => (None, None),
        };
        laravel::abort_if(from > to, 422)?;
        let number = |text: Option<String>, default: u64| -> laravel::Result<u64> {
            given(text).map_or(Ok(default), |text| text.parse::<u64>().ok().or_abort(422))
        };
        let page = number(query.page, 1)?;
        let size = number(query.size, SIZES[0])?;
        laravel::abort_if(page == 0 || !SIZES.contains(&size), 422)?;
        let outcome = given(query.outcome);
        laravel::abort_if(
            outcome
                .as_deref()
                .is_some_and(|code| !OUTCOMES.contains(&code)),
            422,
        )?;
        Ok(Self {
            from: from.map(|day| day.to_string()),
            to: to.map(|day| day.to_string()),
            event: given(query.event),
            outcome,
            client: given(query.client),
            page,
            size,
        })
    }

    /// The admin API's query for the page, the days read as whole days in
    /// `zone`.
    ///
    /// # Errors
    /// Fails with `422` for a day `zone` cannot place.
    fn asked(&self, zone: &TimeZone) -> laravel::Result<Vec<(&'static str, String)>> {
        let instant = |day: Date| -> laravel::Result<String> {
            Ok(day
                .to_zoned_datetime(zone.clone())
                .ok()
                .or_abort(422)?
                .timestamp()
                .to_string())
        };
        let day =
            |text: &Option<String>| text.as_deref().and_then(|text| text.parse::<Date>().ok());
        let mut asked = vec![
            ("_count", self.size.to_string()),
            (
                "_offset",
                self.page
                    .saturating_sub(1)
                    .saturating_mul(self.size)
                    .to_string(),
            ),
        ];
        if let Some(from) = day(&self.from) {
            asked.push(("since", instant(from)?));
        }
        if let Some(to) = day(&self.to) {
            asked.push(("until", instant(to.tomorrow().ok().or_abort(422)?)?));
        }
        for (name, value) in [
            ("event", &self.event),
            ("outcome", &self.outcome),
            ("client", &self.client),
        ] {
            if let Some(value) = value {
                asked.push((name, value.clone()));
            }
        }
        Ok(asked)
    }
}

/// The time zone the operator reads days in: their own choice, else the
/// site's.
fn zone(request: &Request, site: &Site) -> TimeZone {
    let name = Preferences::of(request)
        .time_zone
        .map_or_else(|| site.time_zone.clone(), String::from);
    // NOTE: no specification governs this: our own design; both names are held to the
    // bundled IANA database when they are read, so a miss is never met and reads as UTC.
    TimeZone::get(&name).unwrap_or(TimeZone::UTC)
}

/// The trail's page of records and how many match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Trail {
    total: u64,
    rows: Vec<AuditEntry>,
}

/// `GET /audit`: one page of the trail, newest first, with the apps its
/// App filter offers.
///
/// # Errors
/// Fails with `422` for a filter the trail does not take, with
/// FerroSMART's `401` or `403`, and `503` when the trail cannot be read.
pub async fn index(
    admin: Inject<Admin>,
    site: Inject<Site>,
    SignedIn(token): SignedIn,
    Query(query): Query<TrailQuery>,
    request: Request,
) -> laravel::Result<Response> {
    let filters = Filters::of(query)?;
    let asked = filters.asked(&zone(&request, &site))?;
    let pairs: Vec<(&str, &str)> = asked
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let (trail, clients) = tokio::join!(
        admin.read::<AuditPage>(&token, &["audit"], &pairs),
        admin.read::<Clients>(&token, &["clients"], &[]),
    );
    let trail = trail.map_err(|error| refused(&error))?;
    // NOTE: our own design: the App filter is a help, so a failed read of the apps leaves it
    // out and the trail still shows.
    let mut apps: Vec<AppChoice> = clients.map_or_default(|read| read.clients);
    apps.sort_by(|one, other| one.client_name.cmp(&other.client_name));
    let trail = Trail {
        total: trail.total,
        rows: trail.events,
    };
    Ok(inertia::render(
        "Audit/Index",
        props! { trail => trail, filters => filters, apps => apps },
    )
    .into_response())
}

/// `GET /audit/{id}`: one event of the trail.
///
/// # Errors
/// Fails with `404` for a record FerroSMART does not hold, with its `401`
/// or `403`, and `503` when the record cannot be read.
pub async fn show(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(id): Params<u64>,
) -> laravel::Result<Response> {
    let id = id.to_string();
    let record = match admin
        .read::<AuditRecord>(&token, &["audit", &id], &[])
        .await
    {
        Ok(record) => record,
        Err(AdminError::Refused { status }) if status == StatusCode::NOT_FOUND => {
            laravel::abort!(404)
        }
        Err(error) => return Err(refused(&error)),
    };
    let event = AuditEventShown::from(record);
    Ok(inertia::render("Audit/Event", props! { event => event }).into_response())
}
