// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The person's `fhirUser` found by an identifier when the upstream provider
//! sends none (`docs/architecture.md` §13.6 item 9).
//!
//! SMART App Launch 2.2.0 requires the `fhirUser` claim when `fhirUser` is
//! granted and leaves how the server knows it to the server. Each
//! `[[ferrosmart.resource.fhir_user_lookup]]` names a resource type, the
//! upstream claim whose text is an identifier's value and that identifier's
//! system; FerroSMART searches `[base]/[type]?identifier=[system]|[value]`
//! (FHIR R4 search, token parameters) as the signed-in person, and one match
//! across the lookups is the `fhirUser`. None or several leave it out: never
//! a guess. A wallet login is looked up by its administrative number alone,
//! and only in the system its issuing country is configured with (§13.32),
//! since two countries may give two people one number. The lookup tables and
//! the one-match rule are our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the picker reads FHIR and openEHR resources as JSON from the record it picks from"
)]

use std::net::IpAddr;

use ehds_logging::record::{Action, DataSubject};
use serde_json::{Map, Value};
use url::Url;

use super::send::as_person;
use super::{Access, Ask, entries, fhir_request, is_fhir_id};
use crate::config::{FhirUserLookupSection, LookupType};
use crate::server::AppState;
use crate::store::Pending;
use crate::upstream::{Protocol, Upstream};
use crate::wallet::pid::search_token;

/// What the lookups found of the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// One resource: the `fhirUser`, relative to the request's base or
    /// absolute at a paired one.
    Found(String),
    /// No resource carries the person's identifier, or the provider sent no
    /// value for any lookup.
    NoMatch,
    /// More than one resource carries it.
    Several,
    /// The wallet's PID is of a country whose system no lookup searches.
    UnnamedCountry,
    /// A search failed or was refused.
    Failed,
}

impl Resolved {
    /// Returns the outcome as an audit line names it.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Found(_) => "found",
            Self::NoMatch => "no-match",
            Self::Several => "several",
            Self::UnnamedCountry => "unnamed-country",
            Self::Failed => "failed",
        }
    }
}

/// Looks the person of `pending` up at the FHIR server the request to
/// `audience` reads, by the lookups configured there for `upstream` and the
/// `claims` of the login at it; `None` when no lookup is configured there.
pub(crate) async fn resolve(
    state: &AppState,
    pending: &Pending,
    from: IpAddr,
    audience: &str,
    claims: &Map<String, Value>,
    upstream: &Upstream,
) -> Option<Resolved> {
    let settings = state.settings();
    let base = match settings.pairings.get(audience) {
        Some(pairing) => pairing.fhir_base.as_str(),
        None => audience,
    };
    let lookups = settings.fhir_user_lookups.get(base)?;
    let Some(searches) = searches(lookups, claims, upstream) else {
        return Some(Resolved::UnnamedCountry);
    };
    let mut found: Vec<String> = Vec::new();
    for (resource_type, token) in searches {
        let kind = resource_type.as_str();
        let Ok(mut url) = Url::parse(&format!("{}/{kind}", base.trim_end_matches('/'))) else {
            return Some(Resolved::Failed);
        };
        url.query_pairs_mut().append_pair("identifier", &token);
        let asked = &url;
        let ask = Ask {
            url: asked,
            audience: base,
            scope: resource_type.scope(),
            accept: "application/fhir+json",
            describe: Box::new(move |fetched| Access {
                action: Action::Query,
                delivered: fetched
                    .as_ref()
                    .ok()
                    .map(|bundle| entries(bundle, kind).count()),
                subject: DataSubject::default(),
                request: fhir_request(asked, Action::Query, kind),
            }),
            purpose: None,
        };
        match as_person(state, pending, from, &ask).await {
            Ok(bundle) => found.extend(
                // NOTE: FHIR R4 link-type, `replaced-by`: a merged record "must no longer be used".
                entries(&bundle, kind)
                    .filter(|resource| super::record::merged(resource).is_none())
                    .filter_map(|resource| resource.get("id").and_then(Value::as_str))
                    .filter(|id| is_fhir_id(id))
                    .map(|id| format!("{kind}/{id}")),
            ),
            Err(_) => return Some(Resolved::Failed),
        }
    }
    found.sort();
    found.dedup();
    Some(match found.as_slice() {
        [] => Resolved::NoMatch,
        [one] if base == audience => Resolved::Found(one.clone()),
        [one] => Resolved::Found(format!("{}/{one}", base.trim_end_matches('/'))),
        _ => Resolved::Several,
    })
}

/// Returns the searches the lookups of `upstream` among `lookups` make for
/// the person of `claims`: the type and the `identifier` token of each. A
/// wallet's PID is searched by its number alone, in its issuing country's
/// system; `None` when lookups take the number and none searches that system.
fn searches(
    lookups: &[FhirUserLookupSection],
    claims: &Map<String, Value>,
    upstream: &Upstream,
) -> Option<Vec<(LookupType, String)>> {
    let own = lookups.iter().filter(|lookup| {
        let named = lookup.upstream.as_ref();
        named.is_none_or(|name| name == &upstream.name)
    });
    let Protocol::Wallet(wallet) = &upstream.protocol else {
        return Some(
            own.filter_map(|lookup| {
                let value = ferrohealth_smart::roles::claim_text(claims, &lookup.claim)?;
                Some((lookup.resource_type, search_token(&lookup.system, value)))
            })
            .collect(),
        );
    };
    let mut by_number = own
        .filter(|lookup| lookup.claim == wallet.identifier_claim())
        .peekable();
    if by_number.peek().is_none() {
        return Some(Vec::new());
    }
    // NOTE: Implementing Regulation (EU) 2024/2977 Annex, as amended by 2026/1731,
    // §4.2 Table 8: the number names a person together with the issuing country.
    let identifier = wallet.identifier(claims).ok()?;
    let searches: Vec<_> = by_number
        .filter(|lookup| lookup.system == identifier.system)
        .map(|lookup| (lookup.resource_type, identifier.token()))
        .collect();
    (!searches.is_empty()).then_some(searches)
}
