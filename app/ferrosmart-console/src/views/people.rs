// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The People and Sessions and tokens pages' rows, read from FerroSMART's
//! admin API (`docs/architecture.md` 13.27).
//!
//! Each row is the admin API's own entry, read as written and handed to the
//! page in camel case. FerroSMART keeps no person's name and answers no
//! token, hash or claim beyond a person's pairwise subject, so no row holds
//! one. No specification governs the shape: our own design.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::views::launches::Party;

/// A page of rows and how many match, as a page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Shown<T> {
    /// How many rows match.
    pub total: u64,
    /// The rows of the page.
    pub rows: Vec<T>,
}

/// One person, as `GET /admin/people` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct PersonRow {
    /// The person's pairwise subject.
    pub sub: String,
    /// The provider they last logged in at, by its configured name.
    pub upstream: Option<String>,
    /// The roles their last login carried.
    pub roles: Vec<String>,
    /// The authentication context class of their last login.
    pub acr: Option<String>,
    /// Their grants that hold live access.
    pub grants: u64,
    /// The consents they remembered.
    pub consents: u64,
    /// When an app was last authorized for them.
    pub authorized_at: Option<String>,
}

/// One grant that holds live access, as `GET /admin/grants` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct GrantRow {
    /// The grant's id.
    pub grant_id: String,
    /// The person it is for.
    pub sub: String,
    /// The app it is for.
    pub client_id: String,
    /// The app's name while it is registered.
    pub client_name: Option<String>,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// Whether its tokens are bound to a `DPoP` key.
    pub dpop: bool,
    /// `offline` or `online`, when it holds a refresh token.
    pub access: Option<String>,
    /// When it was granted.
    pub issued_at: String,
}

/// One live access token, as `GET /admin/access-tokens` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct TokenRow {
    /// The token's `jti`.
    pub jti: String,
    /// The person it is for.
    pub sub: String,
    /// The app it was issued to.
    pub client_id: String,
    /// The app's name while it is registered.
    pub client_name: Option<String>,
    /// The grant it was issued under.
    pub grant_id: Option<String>,
    /// When it was issued.
    pub issued_at: String,
    /// When it expires.
    pub expires_at: String,
}

/// One grant's live refresh token chain, as `GET /admin/refresh-tokens`
/// writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct ChainRow {
    /// The grant the chain belongs to.
    pub grant_id: String,
    /// The person it is for.
    pub sub: String,
    /// The app it was issued to.
    pub client_id: String,
    /// The app's name while it is registered.
    pub client_name: Option<String>,
    /// `offline` or `online`.
    pub access: Option<String>,
    /// When it was last used.
    pub used_at: Option<String>,
    /// When it ends.
    pub expires_at: String,
    /// How many times it was used.
    pub uses: u64,
}

/// One session at an upstream provider, as `GET /admin/sessions` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct SessionRow {
    /// The person, once a login in the session made them known.
    pub sub: Option<String>,
    /// The provider, by its configured name.
    pub upstream: String,
    /// The authentication context class of the session's login.
    pub acr: Option<String>,
    /// When FerroSMART last saw the session.
    pub seen_at: String,
    /// When the session ended.
    pub ended_at: Option<String>,
    /// The `online_access` grants made in it.
    pub grants: u64,
}

/// `GET /admin/people` as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PeoplePage {
    /// How many people match.
    pub total: u64,
    /// The people of the page.
    pub people: Vec<PersonRow>,
}

/// `GET /admin/grants` as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GrantsPage {
    /// How many grants match.
    pub total: u64,
    /// The grants of the page.
    pub grants: Vec<GrantRow>,
}

/// `GET /admin/access-tokens` as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TokensPage {
    /// How many tokens match.
    pub total: u64,
    /// The tokens of the page.
    pub tokens: Vec<TokenRow>,
}

/// `GET /admin/refresh-tokens` as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ChainsPage {
    /// How many chains match.
    pub total: u64,
    /// The chains of the page.
    pub chains: Vec<ChainRow>,
}

/// `GET /admin/sessions` as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SessionsPage {
    /// How many sessions match.
    pub total: u64,
    /// The sessions of the page.
    pub sessions: Vec<SessionRow>,
}

/// One live grant of a person, as `GET /admin/subjects/{sub}/grants`
/// writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SubjectGrant {
    /// The grant's id.
    pub grant_id: String,
    /// The app it is for.
    pub client_id: String,
    /// The resource server it reaches.
    pub aud: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// `offline` or `online`, when it holds a refresh token.
    pub access: Option<String>,
    /// When it was granted.
    pub issued_at: String,
    /// When a token of it was last used.
    pub last_used_at: Option<String>,
}

/// One consent a person remembered, as `GET /admin/subjects/{sub}/grants`
/// writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SubjectConsent {
    /// The app it is for.
    pub client_id: String,
    /// The resource server it holds at.
    pub aud: String,
    /// The scopes it covers, space-separated.
    pub scope: String,
    /// When it was given.
    pub granted_at: String,
}

/// `GET /admin/subjects/{sub}/grants` as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SubjectGrants {
    /// The person's live grants, newest first.
    pub grants: Vec<SubjectGrant>,
    /// The consents they remembered.
    pub consents: Vec<SubjectConsent>,
}

/// One app a person's grant gives access, as the person sheet shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessShown {
    /// The grant's id.
    pub grant_id: String,
    /// The app.
    pub app: Party,
    /// `offline` or `online`, when it holds a refresh token.
    pub access: Option<String>,
    /// The resource server it reaches.
    pub server: String,
    /// How many scopes it holds.
    pub scopes: usize,
    /// When it was granted.
    pub since: String,
    /// When a token of it was last used.
    pub last_used_at: Option<String>,
}

/// One remembered consent, as the person sheet shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentShown {
    /// The app.
    pub app: Party,
    /// The resource server it holds at.
    pub server: String,
    /// How many scopes it covers.
    pub scopes: usize,
    /// When it was given.
    pub granted_at: String,
}

/// What the person sheet shows of one person: the apps they gave access
/// and the consents they remembered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersonShown {
    /// The apps with access, newest first.
    pub access: Vec<AccessShown>,
    /// The remembered consents.
    pub consents: Vec<ConsentShown>,
}

impl PersonShown {
    /// What `read` holds of a person, each app named from `names`, the
    /// registered apps by id.
    #[must_use]
    pub fn new(read: SubjectGrants, names: &BTreeMap<String, String>) -> Self {
        let party = |client_id: String| Party {
            name: names.get(&client_id).cloned(),
            client_id,
        };
        Self {
            access: read
                .grants
                .into_iter()
                .map(|grant| AccessShown {
                    server: grant.aud,
                    scopes: grant.scope.split_whitespace().count(),
                    app: party(grant.client_id),
                    grant_id: grant.grant_id,
                    access: grant.access,
                    since: grant.issued_at,
                    last_used_at: grant.last_used_at,
                })
                .collect(),
            consents: read
                .consents
                .into_iter()
                .map(|consent| ConsentShown {
                    server: consent.aud,
                    scopes: consent.scope.split_whitespace().count(),
                    app: party(consent.client_id),
                    granted_at: consent.granted_at,
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    #[expect(clippy::disallowed_types, reason = "the admin API's answer is JSON")]
    fn a_person_is_read_as_written_and_shown_in_camel_case() {
        let page: PeoplePage = serde_json::from_value(json!({
            "total": 1,
            "people": [{
                "sub": "synthetic-subject", "roles": ["ward-nurse"], "grants": 3,
                "consents": 2, "upstream": "hospital", "acr": "substantial",
                "authorized_at": "2026-12-18T13:57:00Z",
            }],
        }))
        .expect("a people page");
        let shown = serde_json::to_value(&page.people).expect("the rows");
        assert_eq!(
            json!([{
                "sub": "synthetic-subject", "upstream": "hospital", "roles": ["ward-nurse"],
                "acr": "substantial", "grants": 3, "consents": 2,
                "authorizedAt": "2026-12-18T13:57:00Z",
            }]),
            shown
        );
    }

    #[test]
    #[expect(clippy::disallowed_types, reason = "the admin API's answer is JSON")]
    fn a_person_who_never_logged_in_through_a_provider_has_none() {
        let page: PeoplePage = serde_json::from_value(json!({
            "total": 1,
            "people": [{ "sub": "synthetic-subject", "roles": [], "grants": 0, "consents": 0 }],
        }))
        .expect("a people page");
        let person = page.people.first().expect("one person");
        assert_eq!(None, person.upstream);
        assert_eq!(None, person.authorized_at);
    }

    #[test]
    #[expect(clippy::disallowed_types, reason = "the admin API's answer is JSON")]
    fn the_person_sheet_names_each_app_and_counts_its_scopes() {
        let read: SubjectGrants = serde_json::from_value(json!({
            "subject": "synthetic-subject",
            "grants": [{
                "grant_id": "G-0001", "sub": "synthetic-subject", "client_id": "ward-board",
                "aud": "https://fhir.example.org", "scope": "openid fhirUser user/Observation.rs",
                "issued_at": "2026-12-18T13:57:00Z", "access": "online",
            }],
            "consents": [{
                "client_id": "gone-app", "aud": "https://fhir.example.org",
                "scope": "openid launch", "granted_at": "2026-12-03T09:00:00Z",
            }],
        }))
        .expect("a person's grants");
        let names = BTreeMap::from([(String::from("ward-board"), String::from("Ward Board"))]);
        let shown = PersonShown::new(read, &names);
        let access = shown.access.first().expect("one grant");
        assert_eq!(Some("Ward Board"), access.app.name.as_deref());
        assert_eq!(3, access.scopes);
        assert_eq!("https://fhir.example.org", access.server);
        assert_eq!(None, access.last_used_at);
        let consent = shown.consents.first().expect("one consent");
        assert_eq!(
            None, consent.app.name,
            "an app no longer registered keeps its id"
        );
        assert_eq!("gone-app", consent.app.client_id);
        assert_eq!(2, consent.scopes);
        assert_eq!("https://fhir.example.org", consent.server);
    }
}
