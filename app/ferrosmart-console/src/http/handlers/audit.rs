// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /audit` and `GET /audit/{id}`: the audit trail and one event, read
//! from the admin API as the operator (`docs/architecture.md` 13.27).
//!
//! The trail is filtered by a range of days in the operator's time zone,
//! the event, the outcome and the app, and paged by position. FerroSMART
//! records every read. No specification governs the pages: our own design.

use http::Method;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use laravel::inertia::{self, props};
use laravel::prelude::*;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::admin::{AccessToken, Admin};
use crate::config::Site;
use crate::http::handlers::overview::{found, refused};
use crate::http::paging::Paging;
use crate::preferences::Preferences;
use crate::views::audit::{
    AppChoice, AuditEntry, AuditEventShown, AuditPage, AuditRecord, Clients,
};
use crate::views::operator::SignedIn;

/// The `AuditEvent.outcome` codes (FHIR R4, the `AuditEventOutcome` value set).
const OUTCOMES: [&str; 4] = ["0", "4", "8", "12"];

/// The trail's address as the browser sends it.
#[laravel::query]
#[derive(Debug)]
pub struct TrailQuery {
    /// The first day, `YYYY-MM-DD`.
    pub(crate) from: Option<String>,
    /// The last day, `YYYY-MM-DD`.
    pub(crate) to: Option<String>,
    /// The event.
    pub(crate) event: Option<String>,
    /// The `AuditEvent.outcome` code.
    pub(crate) outcome: Option<String>,
    /// The app, by its client id.
    pub(crate) client: Option<String>,
    /// The page, from 1.
    pub(crate) page: Option<String>,
    /// The rows a page holds.
    pub(crate) size: Option<String>,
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
    #[serde(flatten)]
    paging: Paging,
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
    pub(crate) fn of(query: TrailQuery) -> laravel::Result<Self> {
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
        let paging = Paging::read(query.page, query.size)?;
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
            paging,
        })
    }

    /// The event the trail is filtered to, when one.
    pub(crate) fn event(&self) -> Option<&str> {
        self.event.as_deref()
    }

    /// The admin API's query for the page, the days read as whole days in
    /// `zone`.
    ///
    /// # Errors
    /// Fails with `422` for a day `zone` cannot place.
    pub(crate) fn asked(&self, zone: &TimeZone) -> laravel::Result<Vec<(&'static str, String)>> {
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
            ("_count", self.paging.size().to_string()),
            ("_offset", self.paging.offset().to_string()),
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
pub(crate) fn zone(request: &Request, site: &Site) -> TimeZone {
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

impl From<AuditPage> for Trail {
    fn from(page: AuditPage) -> Self {
        Self {
            total: page.total,
            rows: page.events,
        }
    }
}

/// One page of the trail `asked` names, read beside the registered apps that
/// name its rows and its App filter.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the trail
/// cannot be read.
pub(crate) async fn read_trail<T: DeserializeOwned>(
    admin: &Admin,
    token: &AccessToken,
    asked: &[(&'static str, String)],
) -> laravel::Result<(T, Vec<AppChoice>)> {
    let pairs: Vec<(&str, &str)> = asked
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let (trail, clients) = tokio::join!(
        admin.call::<T>(token, Method::GET, &["audit"], &pairs),
        admin.call::<Clients>(token, Method::GET, &["clients"], &[]),
    );
    let trail = trail.map_err(|error| refused(&error))?;
    // NOTE: our own design: the apps name the rows and offer the App filter, a help, so a
    // failed read of them names each app by its client id and the trail still shows.
    Ok((trail, clients.map_or_default(|read| read.clients)))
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
    let (trail, mut apps) = read_trail::<AuditPage>(&admin, &token, &asked).await?;
    apps.sort_by(|one, other| one.client_name.cmp(&other.client_name));
    let trail = Trail::from(trail);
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
    let record = found(
        admin
            .call::<AuditRecord>(&token, Method::GET, &["audit", &id], &[])
            .await,
    )?;
    let event = AuditEventShown::from(record);
    Ok(inertia::render("Audit/Event", props! { event => event }).into_response())
}
