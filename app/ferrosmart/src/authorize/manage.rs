// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The management page of the apps a person allowed, the
//! `management_endpoint` (SMART App Launch 2.2.0, Conformance, Metadata).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse as _, Response};
use http::HeaderMap;

use crate::audit::{self};
use crate::authorize::fault::Fault;
use crate::server::AppState;
use crate::store::consent::Given;
use crate::store::grant::Access;
use crate::store::{Asking, Pending, Purpose};

use super::{COOKIE, MANAGE_ROUTE, REQUEST_SECONDS, Stop, cookie, fail, now, random, set_cookie};

/// `GET {issuer}/manage`: the person's remembered consents and the apps
/// holding live access to their data, once they logged in at the provider
/// for it; the visit begins that login.
pub async fn manage_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(id) = cookie(&headers, COOKIE) {
        match state.store().pending(&id).await {
            Ok(Some(pending))
                if pending.purpose == Purpose::Manage && pending.subject.is_some() =>
            {
                // NOTE: SMART App Launch 2.2.0, Conformance, Metadata, the
                // management_endpoint stays FerroSMART's; the deployment's own UI draws it.
                let ui = &state.settings().interaction;
                let kind = crate::store::interaction::Kind::Manage;
                return super::interaction::hand_over(&state, &pending, ui, kind).await;
            }
            Ok(_) => {}
            Err(error) => return crate::authorize::fault::server_error(&error),
        }
    }
    let every: Vec<_> = state.providers().iter().collect();
    let begun = (|| {
        let start = super::choose::start(&state, &every, &Asking::default())?;
        Ok::<_, Stop>((start, random().map_err(fail)?, random().map_err(fail)?))
    })();
    let (start, id, form_token) = match begun {
        Ok(begun) => begun,
        Err(Stop::Deny(_)) => return Fault::BadRequest.into_response(),
        Err(Stop::Fail(_)) => return Fault::Server.into_response(),
    };
    let [upstream_state, upstream_nonce, upstream_verifier] = start.sign_in;
    let pending = Pending {
        id: id.clone(),
        client_id: None,
        redirect_uri: String::new(),
        scope: String::new(),
        state: String::new(),
        nonce: None,
        code_challenge: String::new(),
        dpop_jkt: None,
        audience: String::new(),
        upstream_state,
        upstream_nonce,
        upstream_verifier,
        upstream_provider: start.provider,
        form_token,
        subject: None,
        fhir_user: None,
        display_name: None,
        offered_scope: None,
        auth_time: None,
        expires_at: now().saturating_add(REQUEST_SECONDS),
        purpose: Purpose::Manage,
        launch_context: None,
        upstream_session: None,
        roles: Vec::new(),
        asking: Asking::default(),
        person_claims: crate::store::PersonClaims::default(),
        upstream_login: None,
        purpose_of_use: None,
        acr: None,
    };
    if let Err(error) = state.store().begin_authorization(&pending).await {
        return crate::authorize::fault::server_error(&error);
    }
    let mut response = start.departure.respond(&state, &id);
    set_cookie(&state, &mut response, COOKIE, &id, REQUEST_SECONDS);
    response
}

/// Forgets the recent patients of `subject` with its record in one
/// transaction (`docs/architecture.md` §13.6 item 4).
pub(crate) async fn forget_recent(
    state: &AppState,
    subject: &str,
    from: IpAddr,
) -> Result<(), audit::RecordFailure> {
    let mut tx = begin(state).await?;
    let forgotten = tx
        .forget_recent(subject)
        .await
        .map_err(audit::RecordFailure::Store)?;
    let done = (audit::Event::RecentForgotten, None);
    let details = vec![("patients", forgotten.to_string())];
    commit(state, tx, (subject, from), done, details).await
}

/// Disconnects `client_id` from `subject` with its record in one
/// transaction, leaving the client's registration in place.
pub(crate) async fn disconnect(
    state: &AppState,
    subject: &str,
    client_id: &str,
    from: IpAddr,
) -> Result<(), audit::RecordFailure> {
    let mut tx = begin(state).await?;
    let ended = tx
        .revoke_consent(subject, client_id)
        .await
        .map_err(audit::RecordFailure::Store)?;
    let details = vec![
        ("remembered", ended.remembered.to_string()),
        ("grants", ended.grants.to_string()),
    ];
    let done = (audit::Event::ConsentWithdrawn, Some(client_id));
    commit(state, tx, (subject, from), done, details).await
}

/// Opens the transaction of a change the person makes on the page.
async fn begin(state: &AppState) -> Result<crate::store::Transaction, audit::RecordFailure> {
    state
        .store()
        .begin()
        .await
        .map_err(audit::RecordFailure::Store)
}

/// Commits `tx` with the record of the change `done` that `subject` made
/// from `from`, holding `details`.
async fn commit(
    state: &AppState,
    tx: crate::store::Transaction,
    (subject, from): (&str, IpAddr),
    (event, client_id): (audit::Event, Option<&str>),
    details: Vec<(&'static str, String)>,
) -> Result<(), audit::RecordFailure> {
    let endpoint = state.settings().endpoint_url(MANAGE_ROUTE);
    state
        .audit()
        .commit_happening(
            tx,
            &audit::Happening {
                event,
                issuer: &state.settings().issuer,
                client_id,
                subject: Some(subject),
                from,
                endpoint: &endpoint,
                details,
            },
        )
        .await
}

/// An app the person remembered a consent for or that holds live access
/// to their data, as the management screen lists it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Remembered {
    /// The client.
    pub client_id: String,
    /// Its name.
    pub name: String,
    /// Whether the person remembered a consent for it, so it does not ask
    /// again.
    pub consented: bool,
    /// The scopes it may use at each resource server, remembered or held by
    /// a live grant.
    pub servers: BTreeMap<String, Vec<String>>,
    /// The refresh access the app holds now, if any: how long it may reach
    /// the person's data without them.
    pub access: Option<Access>,
    /// Whether the app holds its access on its registration, with no page,
    /// which disconnecting leaves in place (`docs/architecture.md` §13.6
    /// item 6).
    pub organisation: bool,
    /// Whether the app is the organisation's own (first party), which the
    /// screen names as such.
    pub first_party: bool,
}

impl Remembered {
    /// Adds what `given` lets the app do, leaving out a scope another one of
    /// the same server covers.
    fn unite(&mut self, given: &Given) {
        let held = self.servers.entry(given.audience.clone()).or_default();
        for scope in given.scope.split_whitespace() {
            if crate::scopes::admits(held, scope) {
                continue;
            }
            let wider = [scope.to_owned()];
            held.retain(|narrower| !crate::scopes::admits(&wider, narrower));
            held.extend(wider);
        }
    }
}

/// Returns the apps `subject` allowed, remembered or holding live access,
/// with how many recent patients they keep.
///
/// # Errors
/// Returns the [`crate::store::StoreError`] of a read that failed.
pub(crate) async fn listed(
    state: &AppState,
    subject: &str,
) -> Result<(Vec<Remembered>, i32), crate::store::StoreError> {
    let consents = state.store().consents(subject).await?;
    // NOTE: SMART App Launch 2.2.0, Best Practices, remind users which apps have
    // offline access: every app with live access is listed, remembered or not.
    let connected = state.store().connected_apps(subject).await?;
    let mut apps: BTreeMap<String, Remembered> = BTreeMap::new();
    for app in connected {
        let listed = apps.entry(app.client_id).or_default();
        listed.access = app.access;
        listed.organisation = app.organisation;
        listed.first_party = app.first_party;
        for given in &app.given {
            listed.unite(given);
        }
    }
    for (client_id, given) in consents {
        let listed = apps.entry(client_id).or_default();
        listed.consented = true;
        listed.unite(&given);
    }
    let mut named = Vec::with_capacity(apps.len());
    for (client_id, app) in apps {
        let name = state
            .store()
            .client(&client_id)
            .await?
            .map_or_else(|| client_id.clone(), |client| client.name);
        named.push(Remembered {
            client_id,
            name,
            ..app
        });
    }
    let recent = state.store().recent_count(subject).await?;
    Ok((named, recent))
}

#[cfg(test)]
mod tests {
    use super::{Given, Remembered};

    fn united(given: &[(&str, &str)]) -> Vec<(String, Vec<String>)> {
        let mut app = Remembered::default();
        for (audience, scope) in given {
            app.unite(&Given {
                audience: (*audience).to_owned(),
                scope: (*scope).to_owned(),
            });
        }
        app.servers.into_iter().collect()
    }

    fn at(audience: &str, scopes: &[&str]) -> (String, Vec<String>) {
        let scopes = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        (audience.to_owned(), scopes)
    }

    #[test]
    fn a_scope_another_one_covers_is_listed_once_whichever_came_first() {
        let wide = at("fhir", &["user/Observation.rs"]);
        for given in [
            ["user/Observation.r", "user/Observation.rs"],
            ["user/Observation.rs", "user/Observation.r"],
        ] {
            let [first, second] = given;
            assert_eq!(
                vec![wide.clone()],
                united(&[("fhir", first), ("fhir", second)])
            );
        }
    }

    #[test]
    fn scopes_that_reach_further_on_their_own_are_both_listed() {
        assert_eq!(
            vec![at("fhir", &["user/Observation.rs", "user/Observation.cud"])],
            united(&[("fhir", "user/Observation.rs user/Observation.cud")])
        );
    }

    #[test]
    fn each_resource_server_keeps_its_own_scopes() {
        assert_eq!(
            vec![
                at("fhir", &["user/Observation.rs"]),
                at("openehr", &["user/Observation.rs"]),
            ],
            united(&[
                ("openehr", "user/Observation.rs"),
                ("fhir", "user/Observation.rs"),
            ])
        );
    }
}
