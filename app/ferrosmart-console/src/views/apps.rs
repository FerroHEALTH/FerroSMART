// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The registry as `GET /admin/clients` writes it (`docs/architecture.md`
//! 13.27), and what of each app the Apps pages show.
//!
//! An app's kind is read from its registration: an EHR that launches apps
//! holds `system/launch.c` (13.6 item 3), a backend service holds the
//! client credentials grant alone (SMART App Launch 2.2.0, Backend
//! Services), and the rest are first-party, public or confidential apps.
//! The pages never carry a key, a secret or a registration access token.
//! No specification governs the shape: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "a registered JWK Set is a JSON document whose members take any JSON type"
)]

use laravel::prelude::Enum;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The scope an EHR's client holds to launch apps.
const LAUNCH_SCOPE: &str = "system/launch.c";

/// The grant a backend service holds alone.
const CLIENT_CREDENTIALS: &str = "client_credentials";

/// The client authentication methods that use a client secret (RFC 7591
/// §2).
const SECRET_METHODS: [&str; 2] = ["client_secret_basic", "client_secret_post"];

/// `GET /admin/clients` as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Registry {
    /// Every registered client, disabled ones included.
    pub clients: Vec<Listed>,
}

/// Who registered an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Enum)]
#[serde(rename_all = "lowercase")]
pub enum RegisteredBy {
    /// An administrator.
    Admin,
    /// The app itself (RFC 7591 §5).
    #[serde(rename = "self")]
    Itself,
}

/// The addresses a registration names, read as `GET /admin/clients` writes
/// them and shown under the pages' own names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct Addresses {
    /// Its redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Its launch URL.
    pub launch_uri: Option<String>,
    /// The URIs a sign-out may send the browser back to.
    pub post_logout_redirect_uris: Vec<String>,
    /// Its logo.
    pub logo_uri: Option<String>,
    /// Its privacy policy.
    pub policy_uri: Option<String>,
    /// Its terms of service.
    pub tos_uri: Option<String>,
    /// The resource servers its tokens may name.
    pub resources: Vec<String>,
}

/// One client of the registry as written, with what the pages read of it.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an RFC 7591 client metadata boolean of its own"
)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Listed {
    /// The client's id.
    pub client_id: String,
    /// Its name.
    pub client_name: String,
    /// How it authenticates at the token endpoint.
    pub token_endpoint_auth_method: String,
    /// Its JWK Set URL.
    pub jwks_uri: Option<String>,
    /// Its JWK Set by value.
    pub jwks: Option<Value>,
    /// The addresses its registration names.
    #[serde(flatten)]
    pub addresses: Addresses,
    /// The providers its people log in at, every one when empty.
    pub upstreams: Vec<String>,
    /// Its scope ceiling, space-separated.
    pub scope: String,
    /// Its grant types.
    pub grant_types: Vec<String>,
    /// Whether the app is the controller's own or acts for it.
    pub first_party: bool,
    /// Whether it starts an authorization request only by pushing it.
    pub require_pushed_authorization_requests: bool,
    /// Whether it sends a `DPoP` proof with every token request.
    pub dpop_bound_access_tokens: bool,
    /// Whether its tokens are bound to its mutual-TLS certificate.
    pub tls_client_certificate_bound_access_tokens: bool,
    /// Who registered it.
    pub registered_by: RegisteredBy,
    /// When it was disabled; none while it is enabled.
    pub disabled_at: Option<String>,
    /// Its grants that still hold a live token.
    pub live_grants: u64,
    /// When it was registered.
    pub registered_at: String,
    /// When its registration last changed.
    pub changed_at: String,
}

/// What an app is, as the pages name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Enum)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    /// An EHR that launches apps.
    EhrLauncher,
    /// A backend service with no person behind it.
    BackendService,
    /// The controller's own app.
    FirstParty,
    /// An app that holds no credential.
    Public,
    /// An app that authenticates.
    Confidential,
}

impl Kind {
    /// The kind of `client`.
    #[must_use]
    pub fn of(client: &Listed) -> Self {
        if client.scope.split(' ').any(|scope| scope == LAUNCH_SCOPE) {
            Self::EhrLauncher
        } else if client
            .grant_types
            .iter()
            .all(|grant| grant == CLIENT_CREDENTIALS)
            && !client.grant_types.is_empty()
        {
            Self::BackendService
        } else if client.first_party {
            Self::FirstParty
        } else if client.token_endpoint_auth_method == "none" {
            Self::Public
        } else {
            Self::Confidential
        }
    }
}

/// One row of the Apps list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRow {
    /// The client's id.
    pub client_id: String,
    /// Its name.
    pub name: String,
    /// What it is.
    pub kind: Kind,
    /// Who registered it.
    pub registered_by: RegisteredBy,
    /// Its grants that still hold a live token.
    pub live_grants: u64,
    /// Whether it is disabled.
    pub disabled: bool,
}

impl From<&Listed> for AppRow {
    fn from(client: &Listed) -> Self {
        Self {
            client_id: client.client_id.clone(),
            name: client.client_name.clone(),
            kind: Kind::of(client),
            registered_by: client.registered_by,
            live_grants: client.live_grants,
            disabled: client.disabled_at.is_some(),
        }
    }
}

/// What the Apps list is narrowed to; an empty filter keeps every app.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Narrowed {
    /// The text the name or the client id holds, whatever its case.
    pub search: Option<String>,
    /// The kind.
    pub kind: Option<Kind>,
    /// Whether the app is disabled.
    pub disabled: Option<bool>,
    /// Who registered it.
    pub by: Option<RegisteredBy>,
}

impl Narrowed {
    /// Whether `row` is one of the apps asked for.
    #[must_use]
    pub fn keeps(&self, row: &AppRow) -> bool {
        self.search.as_ref().is_none_or(|text| {
            let text = text.to_lowercase();
            row.name.to_lowercase().contains(&text) || row.client_id.to_lowercase().contains(&text)
        }) && self.kind.is_none_or(|kind| kind == row.kind)
            && self
                .disabled
                .is_none_or(|disabled| disabled == row.disabled)
            && self.by.is_none_or(|by| by == row.registered_by)
    }
}

/// Where an app's public keys are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "at", rename_all = "camelCase")]
pub enum KeySet {
    /// At a JWK Set URL.
    Url {
        /// The URL.
        url: String,
    },
    /// In the registration, by value.
    Registered {
        /// How many keys the set holds.
        keys: usize,
    },
    /// The app holds no keys.
    None,
}

/// `GET /admin/clients/{client_id}/grants` as written: the app's live
/// grants, newest first, and how many consents people remembered for it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClientGrants {
    /// The live grants.
    pub grants: Vec<LiveGrant>,
    /// How many consents people remembered for the app.
    pub remembered: u64,
}

/// One live grant as `GET /admin/clients/{client_id}/grants` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LiveGrant {
    /// The grant's id.
    pub grant_id: String,
    /// The person, by their FerroSMART subject.
    pub sub: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// Whether the grant holds offline or online access, when it holds a
    /// refresh token.
    pub access: Option<String>,
    /// When it was granted.
    pub issued_at: String,
}

/// One row of an app's Grants view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantRow {
    /// The grant's id.
    pub grant_id: String,
    /// The person, by their FerroSMART subject.
    pub subject: String,
    /// `offline` or `online`, when the grant holds a refresh token.
    pub access: Option<String>,
    /// How many scopes it holds.
    pub scopes: usize,
    /// When it was granted.
    pub since: String,
}

impl From<LiveGrant> for GrantRow {
    fn from(grant: LiveGrant) -> Self {
        Self {
            scopes: grant
                .scope
                .split(' ')
                .filter(|scope| !scope.is_empty())
                .count(),
            grant_id: grant.grant_id,
            subject: grant.sub,
            access: grant.access,
            since: grant.issued_at,
        }
    }
}

/// `GET /admin/clients/{client_id}/keys` as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClientKeySet {
    /// The keys, in the set's order.
    pub keys: Vec<PublicKey>,
}

/// One public key of an app as the admin API writes it and the Keys view
/// shows it: never its key material.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PublicKey {
    /// Its id.
    pub kid: Option<String>,
    /// Its type.
    pub kty: String,
    /// The algorithm it is for.
    pub alg: Option<String>,
    /// Its use.
    #[serde(rename = "use")]
    pub usage: Option<String>,
}

/// What an app's Keys view shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum KeysShown {
    /// The keys FerroSMART read from the app's key set.
    Listed {
        /// The keys.
        keys: Vec<PublicKey>,
    },
    /// FerroSMART could not read the app's key set.
    Unreadable,
}

/// An app's page: its header and its Overview.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a fact of the registration the page shows on its own"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppShown {
    /// The client's id.
    pub client_id: String,
    /// Its name.
    pub name: String,
    /// What it is.
    pub kind: Kind,
    /// Who registered it.
    pub registered_by: RegisteredBy,
    /// Its grants that still hold a live token.
    pub live_grants: u64,
    /// How many consents people remembered for it.
    pub remembered: u64,
    /// When it was disabled; none while it is enabled.
    pub disabled_at: Option<String>,
    /// How it authenticates at the token endpoint.
    pub auth_method: String,
    /// Its grant types.
    pub grant_types: Vec<String>,
    /// Where its public keys are.
    pub key_set: KeySet,
    /// The addresses its registration names.
    #[serde(flatten)]
    pub addresses: Addresses,
    /// The providers its people log in at, every one when empty.
    pub upstreams: Vec<String>,
    /// Its scope ceiling.
    pub scopes: Vec<String>,
    /// Whether the app is the controller's own.
    pub first_party: bool,
    /// Whether it starts an authorization request only by pushing it.
    pub pushed: bool,
    /// Whether its tokens are bound to a `DPoP` key.
    pub dpop: bool,
    /// Whether its tokens are bound to its mutual-TLS certificate.
    pub mtls: bool,
    /// Whether it authenticates with a client secret, which the More menu
    /// can replace.
    pub uses_secret: bool,
    /// When it was registered.
    pub registered_at: String,
    /// When its registration last changed.
    pub changed_at: String,
}

impl AppShown {
    /// The page of `client`, for which people remembered `remembered`
    /// consents.
    #[must_use]
    pub fn new(client: Listed, remembered: u64) -> Self {
        let kind = Kind::of(&client);
        let key_set = match (client.jwks_uri, &client.jwks) {
            (Some(url), _) => KeySet::Url { url },
            (None, Some(set)) => KeySet::Registered {
                keys: set
                    .get("keys")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len),
            },
            (None, None) => KeySet::None,
        };
        Self {
            uses_secret: SECRET_METHODS.contains(&client.token_endpoint_auth_method.as_str()),
            client_id: client.client_id,
            name: client.client_name,
            kind,
            registered_by: client.registered_by,
            live_grants: client.live_grants,
            remembered,
            disabled_at: client.disabled_at,
            auth_method: client.token_endpoint_auth_method,
            grant_types: client.grant_types,
            key_set,
            addresses: client.addresses,
            upstreams: client.upstreams,
            scopes: client
                .scope
                .split(' ')
                .filter(|scope| !scope.is_empty())
                .map(str::to_owned)
                .collect(),
            first_party: client.first_party,
            pushed: client.require_pushed_authorization_requests,
            dpop: client.dpop_bound_access_tokens,
            mtls: client.tls_client_certificate_bound_access_tokens,
            registered_at: client.registered_at,
            changed_at: client.changed_at,
        }
    }
}

/// A new client secret as `POST /admin/clients/{client_id}/secret` writes
/// it. Its `Debug` names no part of it.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct IssuedSecret {
    /// The secret, answered once.
    pub client_secret: String,
}

impl std::fmt::Debug for IssuedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IssuedSecret(..)")
    }
}

/// The new secret the page shows once. Its `Debug` names no part of it.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct NewSecret {
    /// The secret.
    pub secret: String,
}

impl std::fmt::Debug for NewSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NewSecret(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(scope: &str, grants: &[&str], method: &str, first_party: bool) -> Listed {
        Listed {
            client_id: String::from("synthetic-app"),
            client_name: String::from("Synthetic App"),
            token_endpoint_auth_method: String::from(method),
            jwks_uri: None,
            jwks: None,
            addresses: Addresses {
                redirect_uris: Vec::new(),
                launch_uri: None,
                post_logout_redirect_uris: Vec::new(),
                logo_uri: None,
                policy_uri: None,
                tos_uri: None,
                resources: Vec::new(),
            },
            upstreams: Vec::new(),
            scope: String::from(scope),
            grant_types: grants.iter().map(|grant| String::from(*grant)).collect(),
            first_party,
            require_pushed_authorization_requests: false,
            dpop_bound_access_tokens: false,
            tls_client_certificate_bound_access_tokens: false,
            registered_by: RegisteredBy::Admin,
            disabled_at: None,
            live_grants: 0,
            registered_at: String::from("2026-10-03T09:00:00Z"),
            changed_at: String::from("2026-12-02T09:00:00Z"),
        }
    }

    #[test]
    fn an_app_s_kind_is_read_from_its_registration() {
        let code = ["authorization_code"];
        let backend = ["client_credentials"];
        let ehr = client("system/launch.c", &backend, "private_key_jwt", false);
        assert_eq!(Kind::EhrLauncher, Kind::of(&ehr));
        let service = client("system/Patient.rs", &backend, "private_key_jwt", false);
        assert_eq!(Kind::BackendService, Kind::of(&service));
        let own = client("openid", &code, "private_key_jwt", true);
        assert_eq!(Kind::FirstParty, Kind::of(&own));
        let public = client("openid", &code, "none", false);
        assert_eq!(Kind::Public, Kind::of(&public));
        let confidential = client("openid", &code, "client_secret_basic", false);
        assert_eq!(Kind::Confidential, Kind::of(&confidential));
    }

    #[test]
    fn a_grant_row_counts_the_scopes_its_grant_holds() {
        let grant = LiveGrant {
            grant_id: String::from("G-0001"),
            sub: String::from("synthetic-subject"),
            scope: String::from("openid  launch user/Observation.rs"),
            access: Some(String::from("offline")),
            issued_at: String::from("2026-12-02T09:00:00Z"),
        };
        let row = GrantRow::from(grant);
        assert_eq!(3, row.scopes);
        assert_eq!("synthetic-subject", row.subject);
        assert_eq!("2026-12-02T09:00:00Z", row.since);
    }

    #[test]
    fn a_public_key_keeps_the_jwk_name_of_its_use() {
        let key: PublicKey =
            serde_json::from_str(r#"{"kid":"one","kty":"EC","alg":"ES384","use":"sig"}"#)
                .expect("a key");
        assert_eq!(Some("sig"), key.usage.as_deref());
        let shown = serde_json::to_string(&key).expect("serialises");
        assert_eq!(
            r#"{"kid":"one","kty":"EC","alg":"ES384","use":"sig"}"#,
            shown
        );
    }

    #[test]
    fn a_secret_debug_names_no_part_of_it() {
        let issued = IssuedSecret {
            client_secret: String::from("synthetic-secret"),
        };
        assert_eq!("IssuedSecret(..)", format!("{issued:?}"));
        let shown = NewSecret {
            secret: String::from("synthetic-secret"),
        };
        assert_eq!("NewSecret(..)", format!("{shown:?}"));
    }
}
