// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What the registration form sends and reads back.
//!
//! The form writes a client metadata document (RFC 7591 §2), shows the
//! answer once, and places a refusal on the field it names (RFC 7591
//! §3.2.2). No specification governs the form's shape: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "a client metadata document is a JSON object whose members take any JSON type"
)]

use laravel::prelude::Enum;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::admin::Refusal;

/// The scope an EHR's client holds to launch apps (`docs/architecture.md`
/// 13.6 item 3).
const LAUNCH_SCOPE: &str = "system/launch.c";

/// What the operator registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Enum)]
#[serde(rename_all = "camelCase")]
pub enum Shape {
    /// An app that signs in a person and authenticates.
    Confidential,
    /// An app in a browser or on a phone that holds no credential.
    Public,
    /// A service with no person behind it (SMART App Launch 2.2.0, Backend
    /// Services).
    BackendService,
    /// An EHR that launches apps.
    EhrLauncher,
}

/// How a confidential app authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Enum)]
pub enum Authentication {
    /// A JWT signed with the app's key (RFC 7523 §2.2).
    #[serde(rename = "private_key_jwt")]
    PrivateKeyJwt,
    /// A client secret in the `Authorization` header (RFC 6749 §2.3.1).
    #[serde(rename = "client_secret_basic")]
    ClientSecretBasic,
}

impl Authentication {
    /// The RFC 7591 §2 `token_endpoint_auth_method` value.
    const fn method(self) -> &'static str {
        match self {
            Self::PrivateKeyJwt => "private_key_jwt",
            Self::ClientSecretBasic => "client_secret_basic",
        }
    }
}

/// The members the form sets, read from the operator's input.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Form {
    /// The name people see on the consent page.
    pub name: String,
    /// How a confidential app authenticates; none keeps the method a
    /// registration holds.
    pub authentication: Option<Authentication>,
    /// The redirect URIs.
    pub redirect_uris: Vec<String>,
    /// The URIs the end-session endpoint may send the browser back to.
    pub post_logout_redirect_uris: Vec<String>,
    /// The launch URL; empty for none.
    pub launch_uri: String,
    /// The JWK Set URL; empty for none, which keeps a set registered by
    /// value.
    pub jwks_uri: String,
    /// The logo URL; empty for none.
    pub logo_uri: String,
    /// The privacy policy URL; empty for none.
    pub policy_uri: String,
    /// The terms of service URL; empty for none.
    pub tos_uri: String,
    /// The scope ceiling.
    pub scopes: Vec<String>,
    /// The resource servers the app's tokens may name.
    pub resources: Vec<String>,
    /// The providers people log in at, every one when empty.
    pub upstreams: Vec<String>,
    /// Whether the app is the controller's own.
    pub first_party: bool,
    /// Whether it starts an authorization request only by pushing it.
    pub pushed: bool,
    /// Whether its tokens are bound to a `DPoP` key.
    pub dpop: bool,
}

impl Form {
    /// The registration of a new app of `shape`, named `client_id` when it
    /// is not empty, otherwise named by FerroSMART (RFC 7591 §3.2.1).
    #[must_use]
    pub fn registration(self, shape: Shape, client_id: &str) -> Map<String, Value> {
        let (method, grants): (&str, &[&str]) = match shape {
            Shape::Confidential => (
                self.authentication
                    .unwrap_or(Authentication::PrivateKeyJwt)
                    .method(),
                &["authorization_code", "refresh_token"],
            ),
            Shape::Public => ("none", &["authorization_code", "refresh_token"]),
            Shape::BackendService | Shape::EhrLauncher => {
                ("private_key_jwt", &["client_credentials"])
            }
        };
        let mut document = Map::new();
        if !client_id.is_empty() {
            document.insert("client_id".into(), Value::from(client_id));
        }
        document.insert("token_endpoint_auth_method".into(), Value::from(method));
        document.insert("grant_types".into(), Value::from(grants.to_vec()));
        let launches = shape == Shape::EhrLauncher;
        let mut document = self.over(document);
        if launches {
            let scope = document
                .get("scope")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !scope.split(' ').any(|held| held == LAUNCH_SCOPE) {
                let scope = format!("{scope} {LAUNCH_SCOPE}").trim().to_owned();
                document.insert("scope".into(), Value::from(scope));
            }
        }
        document
    }

    /// `registered`, the document FerroSMART holds, with the form's members
    /// set over it; every member the form does not show is kept as held,
    /// since an update replaces the whole document (RFC 7592 §2.2).
    #[must_use]
    pub fn over(self, mut registered: Map<String, Value>) -> Map<String, Value> {
        registered.insert("client_name".into(), Value::from(self.name));
        if let Some(authentication) = self.authentication {
            registered.insert(
                "token_endpoint_auth_method".into(),
                Value::from(authentication.method()),
            );
        }
        registered.insert("redirect_uris".into(), Value::from(self.redirect_uris));
        registered.insert(
            "post_logout_redirect_uris".into(),
            Value::from(self.post_logout_redirect_uris),
        );
        for (member, value) in [
            ("launch_uri", self.launch_uri),
            ("jwks_uri", self.jwks_uri),
            ("logo_uri", self.logo_uri),
            ("policy_uri", self.policy_uri),
            ("tos_uri", self.tos_uri),
        ] {
            if value.is_empty() {
                registered.remove(member);
            } else {
                // NOTE: RFC 7591 §2, `jwks_uri` and `jwks` are exclusive, so a key set
                // URL replaces a set registered by value.
                if member == "jwks_uri" {
                    registered.remove("jwks");
                }
                registered.insert(member.into(), Value::from(value));
            }
        }
        registered.insert("scope".into(), Value::from(self.scopes.join(" ")));
        registered.insert("resources".into(), Value::from(self.resources));
        registered.insert("upstreams".into(), Value::from(self.upstreams));
        registered.insert("first_party".into(), Value::from(self.first_party));
        registered.insert(
            "require_pushed_authorization_requests".into(),
            Value::from(self.pushed),
        );
        registered.insert("dpop_bound_access_tokens".into(), Value::from(self.dpop));
        registered
    }
}

/// The members of a registration's answer the console reads (RFC 7591
/// §3.2.1). Its `Debug` names no secret.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct Answered {
    /// The client's id.
    pub client_id: String,
    /// The client secret, answered once when FerroSMART issued one.
    pub client_secret: Option<String>,
}

impl std::fmt::Debug for Answered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answered")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// What the form shows once a registration is saved: the app's id and, once,
/// a secret FerroSMART issued. Its `Debug` names no secret.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Saved {
    /// The client's id.
    pub client_id: String,
    /// The client secret, when one was issued.
    pub secret: Option<String>,
}

impl From<Answered> for Saved {
    fn from(answered: Answered) -> Self {
        Self {
            client_id: answered.client_id,
            secret: answered.client_secret,
        }
    }
}

impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saved")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// The form field a refusal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Field {
    /// The client ID.
    ClientId,
    /// The redirect addresses.
    RedirectUris,
    /// The post-logout addresses.
    PostLogoutRedirectUris,
    /// The launch address.
    LaunchUri,
    /// The key set address.
    JwksUri,
    /// The logo address.
    LogoUri,
    /// The privacy policy address.
    PolicyUri,
    /// The terms of service address.
    TosUri,
    /// The resource servers.
    Resources,
}

impl Field {
    /// The field that edits the client metadata member `member`; none for a
    /// member the form does not show as a field of its own.
    fn of(member: &str) -> Option<Self> {
        Some(match member {
            "client_id" => Self::ClientId,
            "redirect_uris" => Self::RedirectUris,
            "post_logout_redirect_uris" => Self::PostLogoutRedirectUris,
            "launch_uri" => Self::LaunchUri,
            "jwks_uri" => Self::JwksUri,
            "logo_uri" => Self::LogoUri,
            "policy_uri" => Self::PolicyUri,
            "tos_uri" => Self::TosUri,
            "resources" => Self::Resources,
            _ => return None,
        })
    }
}

/// A refusal as the form shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    /// The RFC 7591 §3.2.2 error code.
    pub error: String,
    /// FerroSMART's words for it.
    pub description: Option<String>,
    /// The field it names; none for the document as a whole.
    pub field: Option<Field>,
}

impl From<Refusal> for Problem {
    fn from(refusal: Refusal) -> Self {
        let field = match refusal.error.as_str() {
            "client_exists" => Some(Field::ClientId),
            "invalid_redirect_uri" => Some(Field::RedirectUris),
            "launch_uri_taken" => Some(Field::LaunchUri),
            _ => refusal.member.as_deref().and_then(Field::of),
        };
        Self {
            error: refusal.error,
            description: refusal.error_description,
            field,
        }
    }
}

/// A provider the form offers, by name and the words the chooser shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Provider {
    /// The provider's name, which the registration names.
    pub name: String,
    /// The words the chooser shows.
    pub label: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> Form {
        Form {
            name: String::from("Synthetic App"),
            redirect_uris: vec![String::from("https://app.example.org/callback")],
            scopes: vec![String::from("openid"), String::from("launch")],
            ..Form::default()
        }
    }

    #[test]
    fn a_confidential_app_signs_with_its_key_unless_it_asks_a_secret() {
        let document = form().registration(Shape::Confidential, "");
        assert_eq!(
            Some("private_key_jwt"),
            document["token_endpoint_auth_method"].as_str()
        );
        assert!(
            !document.contains_key("client_id"),
            "FerroSMART names the client"
        );
        let secret = Form {
            authentication: Some(Authentication::ClientSecretBasic),
            ..form()
        }
        .registration(Shape::Confidential, "synthetic-app");
        assert_eq!(
            Some("client_secret_basic"),
            secret["token_endpoint_auth_method"].as_str()
        );
        assert_eq!(Some("synthetic-app"), secret["client_id"].as_str());
    }

    #[test]
    fn each_shape_holds_its_grants_and_method() {
        let grants = |shape| form().registration(shape, "")["grant_types"].clone();
        assert_eq!(
            serde_json::json!(["client_credentials"]),
            grants(Shape::BackendService)
        );
        assert_eq!(
            serde_json::json!(["authorization_code", "refresh_token"]),
            grants(Shape::Public)
        );
        assert_eq!(
            Some("none"),
            form().registration(Shape::Public, "")["token_endpoint_auth_method"].as_str()
        );
    }

    #[test]
    fn an_ehr_launcher_holds_the_launch_scope_once() {
        let document = form().registration(Shape::EhrLauncher, "");
        assert_eq!(
            Some("openid launch system/launch.c"),
            document["scope"].as_str()
        );
        let held = Form {
            scopes: vec![String::from(LAUNCH_SCOPE)],
            ..form()
        }
        .registration(Shape::EhrLauncher, "");
        assert_eq!(Some(LAUNCH_SCOPE), held["scope"].as_str());
    }

    #[test]
    fn an_edit_keeps_every_member_the_form_does_not_show() {
        let registered = serde_json::json!({
            "client_id": "synthetic-app",
            "client_name": "Old Name",
            "default_acr_values": ["urn:example:loa:high"],
            "jwks": { "keys": [] },
            "logo_uri": "https://app.example.org/logo.png",
        });
        let Value::Object(registered) = registered else {
            panic!("the registration is an object");
        };
        let edited = form().over(registered);
        assert_eq!(Some("Synthetic App"), edited["client_name"].as_str());
        assert_eq!(
            serde_json::json!(["urn:example:loa:high"]),
            edited["default_acr_values"]
        );
        assert!(
            edited.contains_key("jwks"),
            "an empty key set URL keeps the set by value"
        );
        assert!(
            !edited.contains_key("logo_uri"),
            "an emptied address is removed"
        );
        let keyed = Form {
            jwks_uri: String::from("https://app.example.org/jwks.json"),
            ..form()
        }
        .over(edited);
        assert!(
            !keyed.contains_key("jwks"),
            "a key set URL replaces the set by value"
        );
    }

    #[test]
    fn a_refusal_names_the_field_its_code_names() {
        let problem = |error: &str| {
            Problem::from(Refusal {
                error: error.to_owned(),
                error_description: None,
                member: None,
            })
            .field
        };
        assert_eq!(Some(Field::ClientId), problem("client_exists"));
        assert_eq!(Some(Field::RedirectUris), problem("invalid_redirect_uri"));
        assert_eq!(Some(Field::LaunchUri), problem("launch_uri_taken"));
        assert_eq!(None, problem("invalid_client_metadata"));
    }

    #[test]
    fn a_refusal_names_the_field_of_its_member() {
        let field = |member: &str| {
            Problem::from(Refusal {
                error: String::from("invalid_client_metadata"),
                error_description: None,
                member: Some(member.to_owned()),
            })
            .field
        };
        assert_eq!(Some(Field::JwksUri), field("jwks_uri"));
        assert_eq!(
            Some(Field::PostLogoutRedirectUris),
            field("post_logout_redirect_uris")
        );
        assert_eq!(
            None,
            field("grant_types"),
            "a member the form does not show"
        );
    }

    #[test]
    fn an_emptied_key_set_address_is_removed() {
        let held = |document: Value| match document {
            Value::Object(registered) => form().over(registered),
            _ => panic!("the registration is an object"),
        };
        let emptied = held(serde_json::json!({
            "client_id": "synthetic-app",
            "jwks_uri": "https://app.example.org/jwks.json",
        }));
        assert!(!emptied.contains_key("jwks_uri"));
        let by_value = held(serde_json::json!({
            "client_id": "synthetic-app",
            "jwks": { "keys": [{ "kty": "EC" }] },
        }));
        assert_eq!(
            serde_json::json!({ "keys": [{ "kty": "EC" }] }),
            by_value["jwks"],
            "a set by value stays"
        );
    }

    #[test]
    fn a_saved_registration_debug_names_no_secret() {
        let saved = Saved {
            client_id: String::from("synthetic-app"),
            secret: Some(String::from("synthetic-secret")),
        };
        assert!(!format!("{saved:?}").contains("synthetic-secret"));
    }
}
