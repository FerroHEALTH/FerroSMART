// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The scopes, roles and consent words the policy pages show.
//!
//! They are read from `GET /admin/scopes`, `/admin/roles` and
//! `/admin/clients/{client_id}/consent` (`docs/architecture.md` 13.27).
//!
//! Each holds configuration and counts, never a person. No specification
//! governs the pages: our own design.

use serde::{Deserialize, Serialize};

/// A scope in the words the consent page shows it in.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ScopeWords {
    /// The scope.
    pub scope: String,
    /// Whether the consent page shows it without a box to untick.
    pub fixed: bool,
    /// The scope in plain words.
    pub words: String,
    /// What it lets an app do, in plain words.
    pub operations: Vec<String>,
}

/// One scope FerroSMART can grant.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ScopeRow {
    /// The scope and its words.
    #[serde(flatten)]
    pub words: ScopeWords,
    /// The roles whose list admits it.
    pub roles: Vec<String>,
    /// The client ids whose ceiling admits it.
    pub clients: Vec<String>,
    /// How many grants that hold live access hold a scope it covers.
    pub grants: u64,
}

/// One scope of an app's ceiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CeilingRow {
    /// The scope, as the registration names it.
    pub scope: String,
    /// What FerroSMART's list says of it; none for a scope the list does not
    /// hold.
    pub row: Option<ScopeRow>,
}

/// `GET /admin/scopes`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Catalog {
    /// The languages of FerroSMART's catalog.
    pub locales: Vec<String>,
    /// The language the words are in.
    pub locale: String,
    /// The scopes.
    pub scopes: Vec<ScopeRow>,
}

/// One configured role.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoleRow {
    /// The role, as the providers' role claims carry it.
    pub role: String,
    /// The scopes a person holding it may be granted.
    pub scopes: Vec<String>,
    /// How many people's newest grant carries it.
    pub people: u64,
}

/// Where one identity provider carries roles and `fhirUser`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct ProviderClaims {
    /// The provider's configured name.
    pub name: String,
    /// The words its chooser button shows.
    pub label: String,
    /// The claims its roles are read from.
    pub role_claims: Vec<String>,
    /// The claim its `fhirUser` is read from, if any.
    pub fhir_user_claim: Option<String>,
}

/// `GET /admin/roles`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Roles {
    /// The roles.
    pub roles: Vec<RoleRow>,
    /// The providers.
    pub upstreams: Vec<ProviderClaims>,
}

/// `GET /admin/clients/{client_id}/consent`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ConsentPreview {
    /// The scopes the consent page offers, in its words.
    pub scopes: Vec<ScopeWords>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "the test builds the admin API's JSON answer"
    )]
    fn a_provider_is_shown_in_camel_case() {
        let provider: ProviderClaims = serde_json::from_value(json!({
            "name": "hospital",
            "label": "Hospital account",
            "role_claims": ["realm_access.roles"],
            "fhir_user_claim": null,
        }))
        .expect("reads");
        let shown = serde_json::to_value(&provider).expect("writes");
        assert_eq!(json!(["realm_access.roles"]), shown["roleClaims"]);
        assert_eq!(serde_json::Value::Null, shown["fhirUserClaim"]);
    }
}
