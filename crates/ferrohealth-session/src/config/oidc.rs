// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The `[oidc]` section: the console's client at its OpenID Provider.

#![cfg_attr(
    feature = "schema",
    expect(
        clippy::disallowed_types,
        reason = "the `schema` feature's schemars derive expands to serde_json::Map"
    )
)]

use std::path::PathBuf;

use ferrohealth_config::tls::TlsClientSection;
use ferrohealth_config::units::Duration as ConfigDuration;
use ferrohealth_secret::secret::Secret;
use ferrohealth_secret::secret_url::SecretUrl;
use ferrohealth_smart::client::{PresentedTls, Reach, Tls};
use ferrohealth_smart::config::TlsBuilder;
use ferrohealth_smart::jws::algorithm::Algorithm;
use ferrohealth_smart::metadata::ServerMetadata;
use ferrohealth_smart::oidc::{OFFLINE_ACCESS, OPENID};
use serde::{Deserialize, Serialize};
use url::Url;

use super::client::{ClientAuthentication, OidcSettings};
use super::{ConfigError, endpoint, provider_url, required, resolve_entry, web_url};
use crate::launch::LaunchSection;

/// `[oidc]`: the console's client at its OpenID Provider.
///
/// With `issuer` alone, the endpoints are discovered (RFC 8414 §3, OpenID
/// Connect Discovery 1.0 §4); each endpoint given here takes the place of
/// the discovered one. The issuer, the endpoints and the two redirection
/// URIs render with their userinfo and their query masked, as [`SecretUrl`]
/// renders itself, in `Debug` and when serialized.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcSection {
    /// The provider's issuer identifier, which an ID Token's `iss` must
    /// equal exactly (OpenID Connect Core 1.0 §3.1.3.7).
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub issuer: SecretUrl,
    /// The authorization endpoint (RFC 6749 §3.1).
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub authorization_endpoint: Option<SecretUrl>,
    /// The token endpoint (RFC 6749 §3.2).
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub token_endpoint: Option<SecretUrl>,
    /// The JWK Set of the keys that sign the ID Tokens.
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub jwks_uri: Option<SecretUrl>,
    /// The end-session endpoint (OpenID Connect RP-Initiated Logout 1.0 §2).
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub end_session_endpoint: Option<SecretUrl>,
    /// The revocation endpoint (RFC 7009 §2).
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub revocation_endpoint: Option<SecretUrl>,
    /// The console's client identifier (RFC 6749 §2.2).
    pub client_id: String,
    /// The console's client secret, inline, for a confidential client.
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub client_secret: Option<Secret>,
    /// A file holding the console's client secret.
    pub client_secret_file: Option<PathBuf>,
    /// The console's private key, inline PEM, for a confidential client
    /// that authenticates by `private_key_jwt` (SMART App Launch 2.2.0,
    /// Client Authentication: Asymmetric); never set with a client secret.
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub private_key: Option<Secret>,
    /// A file holding the console's private key PEM.
    pub private_key_file: Option<PathBuf>,
    /// The `kid` the console's public key is registered under; unset, its
    /// RFC 7638 thumbprint.
    pub kid: Option<String>,
    /// The redirection endpoint, the console's `/auth/callback`
    /// (RFC 6749 §3.1.2).
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub redirect_uri: SecretUrl,
    /// Where the provider sends the operator after a sign-out.
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub post_logout_redirect_uri: Option<SecretUrl>,
    /// The scopes requested, `openid` among them.
    pub scopes: Vec<String>,
    /// Whether the sign-in asks for `offline_access` (OpenID Connect Core
    /// 1.0 §11), so the provider issues a refresh token.
    pub offline_access: bool,
    /// Provider hosts reached at a fixed address in place of resolving
    /// their names, each `host=ip:port`, for a provider whose name resolves
    /// only inside a private network. The URL's port and the certificate
    /// check against the host name stay as the URL names them.
    pub resolve: Vec<String>,
    /// `[oidc.tls]`: the trust roots, the client certificate (RFC 8705 §2)
    /// and the TLS floor of the provider connection, built by the console's
    /// [`TlsBuilder`]; the crate reads no TLS file.
    pub tls: TlsClientSection,
    /// How long one call to the provider may take; never zero.
    pub timeout: ConfigDuration,
    /// The signature algorithms an ID Token may be signed with, ML-DSA-44,
    /// ML-DSA-65 and ML-DSA-87 among the names (RFC 9964 §5); unset, the
    /// relying party's own list. No symmetric algorithm or `none` has a
    /// name (RFC 8725 §3.1, §3.2).
    #[cfg_attr(feature = "schema", schemars(with = "Option<Vec<String>>"))]
    pub algorithms: Option<Vec<Algorithm>>,
    /// `[oidc.launch]`: the SMART App Launch 2.2.0 launches the console
    /// takes.
    pub launch: LaunchSection,
}

impl Default for OidcSection {
    fn default() -> Self {
        Self {
            issuer: SecretUrl::default(),
            authorization_endpoint: None,
            token_endpoint: None,
            jwks_uri: None,
            end_session_endpoint: None,
            revocation_endpoint: None,
            client_id: String::new(),
            client_secret: None,
            client_secret_file: None,
            private_key: None,
            private_key_file: None,
            kid: None,
            redirect_uri: SecretUrl::default(),
            post_logout_redirect_uri: None,
            scopes: vec![String::from(OPENID)],
            offline_access: false,
            resolve: Vec::new(),
            tls: TlsClientSection::default(),
            timeout: ConfigDuration::from_secs(10),
            algorithms: None,
            launch: LaunchSection::default(),
        }
    }
}

impl OidcSection {
    /// Checks the section and reads its client secret.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Missing`] for an empty `issuer`, `client_id`
    /// or `redirect_uri` or an empty `algorithms` list, [`ConfigError::Url`] for a value that is not a
    /// URL, [`ConfigError::UrlShape`] for a provider URL that is not `https`
    /// off loopback or a redirection endpoint that is no `http` or `https`
    /// URL with a host, no userinfo and no fragment,
    /// [`ConfigError::NoOpenId`] and [`ConfigError::OfflineAccessScope`] for
    /// `scopes` without `openid` or with `offline_access`,
    /// [`ConfigError::Zero`] for a zero `timeout`,
    /// [`ConfigError::Resolve`] for a `resolve` entry that is not
    /// `host=ip:port`, [`ConfigError::TlsNotBuilt`] when `tls` names TLS
    /// material, the errors of [`LaunchSection::check`], and the errors of
    /// reading the client authentication: [`ConfigError::TwoClientAuthentications`]
    /// for a client secret beside a private key, [`ConfigError::Missing`] for
    /// an empty `kid` or one without a private key, [`ConfigError::Key`] for
    /// a private key the console cannot sign with, and the errors of reading
    /// either secret.
    pub fn check(&self) -> Result<OidcSettings, ConfigError> {
        if self.tls.names_material() {
            return Err(ConfigError::TlsNotBuilt);
        }
        self.check_over(None)
    }

    /// Checks the section as [`Self::check`] does, `oidc.tls` built by
    /// `tls`, the console's reader of TLS material.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::check`], and [`ConfigError::TlsBuild`] when
    /// `tls` refuses `oidc.tls`.
    pub fn check_with_tls(&self, tls: &dyn TlsBuilder) -> Result<OidcSettings, ConfigError> {
        // NOTE: no specification governs which endpoints are cleared: the issuer, whose
        // metadata and token endpoint `oidc.tls` reaches (check refuses a malformed one).
        let endpoints: Vec<Url> = Url::parse(self.issuer.expose()).into_iter().collect();
        let presented = tls
            .build("oidc.tls", &self.tls, &endpoints)
            .map_err(ConfigError::TlsBuild)?;
        self.check_over(Some(presented))
    }

    /// Checks the section, over the configuration the console built.
    fn check_over(&self, presented: Option<PresentedTls>) -> Result<OidcSettings, ConfigError> {
        let issuer = required("oidc.issuer", self.issuer.expose())?;
        provider_url("oidc.issuer", issuer)?;
        let client_id = required("oidc.client_id", &self.client_id)?;
        let redirect_uri = web_url(
            "oidc.redirect_uri",
            required("oidc.redirect_uri", self.redirect_uri.expose())?,
        )?;
        // NOTE: RFC 6749 §3.1.2: the redirection endpoint URI MUST NOT include a fragment
        // component.
        if redirect_uri.fragment().is_some() {
            return Err(ConfigError::UrlShape {
                key: "oidc.redirect_uri",
                reason: "must not carry a fragment",
            });
        }
        // NOTE: OpenID Connect Core 1.0 §3.1.2.1: an OpenID Connect request MUST carry the
        // `openid` scope value.
        if !self.scopes.iter().any(|scope| scope == OPENID) {
            return Err(ConfigError::NoOpenId);
        }
        // NOTE: OpenID Connect Core 1.0 §11: `offline_access` goes with `prompt=consent`,
        // which the relying party sends only for `offline_access = true`.
        if self.scopes.iter().any(|scope| scope == OFFLINE_ACCESS) {
            return Err(ConfigError::OfflineAccessScope);
        }
        let endpoints = ServerMetadata {
            issuer: issuer.to_owned(),
            authorization_endpoint: endpoint(
                "oidc.authorization_endpoint",
                self.authorization_endpoint.as_ref().map(SecretUrl::expose),
            )?,
            token_endpoint: endpoint(
                "oidc.token_endpoint",
                self.token_endpoint.as_ref().map(SecretUrl::expose),
            )?,
            jwks_uri: endpoint(
                "oidc.jwks_uri",
                self.jwks_uri.as_ref().map(SecretUrl::expose),
            )?,
            end_session_endpoint: endpoint(
                "oidc.end_session_endpoint",
                self.end_session_endpoint.as_ref().map(SecretUrl::expose),
            )?,
            revocation_endpoint: endpoint(
                "oidc.revocation_endpoint",
                self.revocation_endpoint.as_ref().map(SecretUrl::expose),
            )?,
            ..ServerMetadata::default()
        };
        let post_logout_redirect_uri = self
            .post_logout_redirect_uri
            .as_ref()
            .map(SecretUrl::expose)
            .map(|value| web_url("oidc.post_logout_redirect_uri", value))
            .transpose()?;
        if self.timeout.is_zero() {
            return Err(ConfigError::Zero {
                key: "oidc.timeout",
            });
        }
        if self.algorithms.as_ref().is_some_and(Vec::is_empty) {
            return Err(ConfigError::Missing {
                key: "oidc.algorithms",
            });
        }
        let client_authentication = ClientAuthentication::read(self)?;
        let tls = Tls {
            presented,
            min_version: self.tls.min_version,
        };
        let launch = self.launch.check()?;
        let mut reach = Reach::default();
        for (index, entry) in self.resolve.iter().enumerate() {
            let (host, address) = resolve_entry(entry).ok_or(ConfigError::Resolve { index })?;
            reach = reach.with_resolve(host, address);
        }
        Ok(OidcSettings {
            issuer: issuer.to_owned(),
            endpoints,
            client_id: client_id.to_owned(),
            client_authentication,
            redirect_uri,
            post_logout_redirect_uri,
            scopes: self.scopes.clone(),
            offline_access: self.offline_access,
            tls,
            reach,
            timeout: self.timeout.get(),
            algorithms: self.algorithms.clone(),
            launch,
        })
    }
}

#[cfg(test)]
mod tests {
    use ferrohealth_secret::secret::Secret;
    use ferrohealth_secret::secret_url::SecretUrl;

    use ferrohealth_smart::jws::algorithm::Algorithm;
    use ferrohealth_smart::oidc::{OFFLINE_ACCESS, OPENID};

    use super::{ConfigError, OidcSection};

    #[test]
    fn the_checked_algorithms_are_read_back_and_shown_with_no_secret() {
        let base = "issuer = \"https://idp.example.org\"\nclient_id = \"console\"\nredirect_uri = \"https://console.example.org/auth/callback\"\nclient_secret = \"synthetic-console-secret\"\n";
        let named: OidcSection =
            toml::from_str(&format!("{base}algorithms = [\"ML-DSA-65\", \"ES256\"]"))
                .expect("reads");
        let settings = named.check().expect("checks");
        assert_eq!(
            Some(&[Algorithm::MlDsa65, Algorithm::Es256][..]),
            settings.algorithms()
        );
        let shown = format!("{settings:?}");
        assert!(
            shown.contains("algorithms: Some([MlDsa65, Es256])"),
            "{shown}"
        );
        assert!(!shown.contains("synthetic-console-secret"), "{shown}");
        let unnamed: OidcSection = toml::from_str(base).expect("reads");
        assert_eq!(None, unnamed.check().expect("checks").algorithms());
    }

    // NOTE: RFC 9964 §5 names the ML-DSA algorithms, and RFC 8725 §3.1 and §3.2 leave
    // `none` and the HMAC algorithms no name, so the list cannot hold one.
    #[test]
    fn algorithms_name_ml_dsa_and_refuse_an_empty_list_and_a_symmetric_name() {
        let base = "issuer = \"https://idp.example.org\"\nclient_id = \"console\"\nredirect_uri = \"https://console.example.org/auth/callback\"\n";
        let named: OidcSection =
            toml::from_str(&format!("{base}algorithms = [\"ML-DSA-65\", \"ES256\"]"))
                .expect("reads");
        assert!(named.check().is_ok(), "an ML-DSA list is accepted");
        let empty: OidcSection = toml::from_str(&format!("{base}algorithms = []")).expect("reads");
        assert!(matches!(
            empty.check(),
            Err(ConfigError::Missing {
                key: "oidc.algorithms"
            })
        ));
        for name in ["HS256", "none"] {
            let read = toml::from_str::<OidcSection>(&format!("{base}algorithms = [\"{name}\"]"));
            assert!(read.is_err(), "{name} is no algorithm");
        }
    }

    #[test]
    fn the_section_refuses_an_unknown_key() {
        let refused = toml::from_str::<OidcSection>("issuer = \"x\"\nclient = \"y\"");
        assert!(refused.is_err(), "deny_unknown_fields");
    }

    // NOTE: RFC 3986 §3.2.1: a password in a URI's userinfo is not rendered in clear text.
    #[test]
    fn every_endpoint_masks_its_userinfo_in_every_rendering() {
        let section: OidcSection = toml::from_str(
            r#"
issuer = "https://idp.example.org"
client_id = "console"
redirect_uri = "https://console.example.org/auth/callback"
authorization_endpoint = "https://u:AUTHORIZE_PW@idp.example.org/authorize"
token_endpoint = "https://u:TOKEN_PW@idp.example.org/token"
jwks_uri = "https://u:JWKS_PW@idp.example.org/jwks"
end_session_endpoint = "https://u:LOGOUT_PW@idp.example.org/logout"
revocation_endpoint = "https://u:REVOKE_PW@idp.example.org/revoke"
"#,
        )
        .expect("the section parses");
        let renderings = [
            toml::to_string(&section).expect("renders"),
            serde_json::to_string(&section).expect("renders"),
            format!("{section:?}"),
        ];
        for shown in &renderings {
            for password in [
                "AUTHORIZE_PW",
                "TOKEN_PW",
                "JWKS_PW",
                "LOGOUT_PW",
                "REVOKE_PW",
            ] {
                assert!(!shown.contains(password), "{password}: {shown}");
            }
            for kept in [
                "idp.example.org/authorize",
                "idp.example.org/token",
                "idp.example.org/jwks",
                "idp.example.org/logout",
                "idp.example.org/revoke",
            ] {
                assert!(shown.contains(kept), "{kept}: {shown}");
            }
        }
    }

    // NOTE: RFC 3986 §3.2.1: a password in a URI's userinfo is not rendered in clear text.
    #[test]
    fn the_issuer_and_the_redirection_uris_mask_their_userinfo_in_every_rendering() {
        let section: OidcSection = toml::from_str(
            r#"
issuer = "https://u:ISSUER_PW@idp.example.org/realms/r"
client_id = "console"
redirect_uri = "https://u:REDIRECT_PW@console.example.org/auth/callback"
post_logout_redirect_uri = "https://u:LOGOUT_REDIRECT_PW@console.example.org/"
"#,
        )
        .expect("the section parses");
        let renderings = [
            toml::to_string(&section).expect("renders"),
            serde_json::to_string(&section).expect("renders"),
            format!("{section:?}"),
        ];
        for (index, shown) in renderings.iter().enumerate() {
            for (key, sentinel) in [
                ("issuer", "ISSUER_PW"),
                ("redirect_uri", "REDIRECT_PW"),
                ("post_logout_redirect_uri", "LOGOUT_REDIRECT_PW"),
            ] {
                assert!(!shown.contains(sentinel), "rendering {index}: {key}");
            }
            for kept in [
                "idp.example.org/realms/r",
                "console.example.org/auth/callback",
                "console.example.org/",
            ] {
                assert!(shown.contains(kept), "rendering {index}: {kept}");
            }
        }
        assert_eq!(
            "https://u:ISSUER_PW@idp.example.org/realms/r",
            section.issuer.expose(),
            "the identifier itself is held as written"
        );
        let refused = section.check();
        assert!(
            matches!(
                refused,
                Err(ConfigError::UrlShape {
                    key: "oidc.issuer",
                    ..
                })
            ),
            "the issuer's userinfo is still refused"
        );
        let shown = refused.err().map(|error| format!("{error} {error:?}"));
        assert!(
            shown.is_some_and(|shown| !shown.contains("ISSUER_PW")),
            "the refusal names no password"
        );
    }

    #[test]
    fn no_secret_reaches_a_debug_rendering_or_an_error() {
        let oidc = OidcSection {
            issuer: SecretUrl::new("https://idp.example.org"),
            client_id: String::from("console"),
            client_secret: Some(Secret::new("synthetic-client-secret")),
            redirect_uri: SecretUrl::new("https://console.example.org/auth/callback"),
            ..OidcSection::default()
        };
        let shown = format!("{oidc:?} {:?}", oidc.check().expect("valid"));
        assert!(!shown.contains("synthetic-client-secret"), "{shown}");
    }

    fn oidc() -> OidcSection {
        OidcSection {
            issuer: SecretUrl::new("https://idp.example.org"),
            client_id: String::from("console"),
            redirect_uri: SecretUrl::new("https://console.example.org/auth/callback"),
            ..OidcSection::default()
        }
    }

    #[test]
    fn a_provider_url_off_loopback_must_be_https() {
        assert!(oidc().check().is_ok(), "https");
        for (key, section) in [
            (
                "oidc.issuer",
                OidcSection {
                    issuer: SecretUrl::new("http://idp.example.org"),
                    ..oidc()
                },
            ),
            (
                "oidc.token_endpoint",
                OidcSection {
                    token_endpoint: Some(SecretUrl::new(String::from(
                        "http://idp.example.org/token",
                    ))),
                    ..oidc()
                },
            ),
            (
                "oidc.revocation_endpoint",
                OidcSection {
                    revocation_endpoint: Some(SecretUrl::new(String::from(
                        "http://idp.example.org/revoke",
                    ))),
                    ..oidc()
                },
            ),
        ] {
            let refused = section.check();
            assert!(
                matches!(refused, Err(ConfigError::UrlShape { key: named, .. }) if named == key),
                "{key}: {refused:?}"
            );
        }
        let loopback = OidcSection {
            issuer: SecretUrl::new("http://127.0.0.1:8081/realm"),
            jwks_uri: Some(SecretUrl::new(String::from("http://localhost:8081/jwks"))),
            ..oidc()
        };
        assert!(loopback.check().is_ok(), "plain http on loopback");
    }

    #[test]
    fn a_redirect_with_a_fragment_or_userinfo_is_refused() {
        for redirect in [
            "https://console.example.org/auth/callback#x",
            "https://u:p@console.example.org/auth/callback",
            "ftp://console.example.org/auth/callback",
        ] {
            let refused = OidcSection {
                redirect_uri: SecretUrl::new(redirect),
                ..oidc()
            }
            .check();
            assert!(
                matches!(
                    refused,
                    Err(ConfigError::UrlShape {
                        key: "oidc.redirect_uri",
                        ..
                    })
                ),
                "{redirect}: {refused:?}"
            );
        }
    }

    #[test]
    fn the_scopes_hold_openid_and_never_offline_access() {
        let refused = OidcSection {
            scopes: vec![String::from("profile")],
            ..oidc()
        }
        .check();
        assert!(matches!(refused, Err(ConfigError::NoOpenId)), "{refused:?}");
        let refused = OidcSection {
            scopes: vec![String::from(OPENID), String::from(OFFLINE_ACCESS)],
            ..oidc()
        }
        .check();
        assert!(
            matches!(refused, Err(ConfigError::OfflineAccessScope)),
            "{refused:?}"
        );
        let asked = OidcSection {
            offline_access: true,
            ..oidc()
        };
        assert!(asked.check().is_ok(), "offline_access = true asks for it");
    }

    #[test]
    fn an_oidc_section_needs_an_issuer_a_client_and_a_redirect() {
        let refused = OidcSection::default().check();
        assert!(
            matches!(refused, Err(ConfigError::Missing { key: "oidc.issuer" })),
            "{refused:?}"
        );
        let refused = OidcSection {
            issuer: SecretUrl::new("https://idp.example.org"),
            client_id: String::from("console"),
            redirect_uri: SecretUrl::new("not a url"),
            ..OidcSection::default()
        }
        .check();
        assert!(
            matches!(
                refused,
                Err(ConfigError::Url {
                    key: "oidc.redirect_uri",
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn resolve_entries_name_a_host_and_its_address() {
        let section: OidcSection = toml::from_str(
            "issuer = \"https://keycloak:8443/realms/console\"\n\
             client_id = \"console\"\n\
             redirect_uri = \"https://console.example.org/auth/callback\"\n\
             resolve = [\"Keycloak = 127.0.0.1:8443\"]\n\
             [tls]\nmin_version = \"1.3\"\n",
        )
        .expect("the section reads");
        let settings = section.check().expect("valid");
        assert_eq!(
            settings.reach.resolve(),
            [(
                String::from("keycloak"),
                "127.0.0.1:8443".parse().expect("an address")
            )]
        );
        assert_eq!(
            settings.tls.min_version,
            ferrohealth_config::tls::TlsVersion::Tls13
        );
        assert!(
            toml::from_str::<OidcSection>("[tls]\nmin_version = \"1.1\"").is_err(),
            "no floor below TLS 1.2"
        );
        for (index, entry) in [
            "keycloak",
            "=127.0.0.1:8443",
            "keycloak=localhost:8443",
            "keycloak=127.0.0.1",
        ]
        .into_iter()
        .enumerate()
        {
            let refused = OidcSection {
                resolve: vec![String::from("idp.example.org=127.0.0.1:443"); index]
                    .into_iter()
                    .chain([entry.to_owned()])
                    .collect(),
                ..oidc()
            }
            .check();
            assert!(
                matches!(refused, Err(ConfigError::Resolve { index: found }) if found == index),
                "{entry}: {refused:?}"
            );
        }
    }

    /// A console's TLS builder in the tests: a configuration over no roots,
    /// or a refusal when `refuse`.
    struct Builder {
        refuse: bool,
    }

    impl ferrohealth_smart::config::TlsBuilder for Builder {
        fn build(
            &self,
            _key: &str,
            _section: &ferrohealth_config::tls::TlsClientSection,
            _endpoints: &[url::Url],
        ) -> Result<ferrohealth_smart::client::PresentedTls, Box<dyn std::error::Error + Send + Sync>>
        {
            if self.refuse {
                return Err("the identity file could not be read".into());
            }
            let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
            Ok(ferrohealth_smart::client::PresentedTls::new(
                std::sync::Arc::new(config),
                None,
            ))
        }
    }

    #[test]
    fn the_tls_table_is_built_by_the_console_s_builder() {
        let with_identity = OidcSection {
            tls: ferrohealth_config::tls::TlsClientSection {
                client_identity: Some(Secret::new("synthetic-client-identity")),
                ..ferrohealth_config::tls::TlsClientSection::default()
            },
            ..oidc()
        };
        assert!(matches!(
            with_identity.check(),
            Err(ConfigError::TlsNotBuilt)
        ));
        let settings = with_identity
            .check_with_tls(&Builder { refuse: false })
            .expect("valid");
        assert!(settings.tls.presented.is_some(), "the built TLS is held");
        let shown = format!("{with_identity:?} {settings:?}");
        assert!(!shown.contains("synthetic-client-identity"), "{shown}");
        assert!(matches!(
            with_identity.check_with_tls(&Builder { refuse: true }),
            Err(ConfigError::TlsBuild(_))
        ));
    }

    #[test]
    fn the_retired_keys_are_unknown_keys() {
        for retired in [
            "ca_file = \"/run/ca.pem\"",
            "timeout_s = 10",
            "[tls]\nclient_certificate = \"/run/cert.pem\"",
            "[tls]\nclient_key = \"inline-private-key\"",
            "[tls]\nclient_key_file = \"/run/key.pem\"",
        ] {
            assert!(
                toml::from_str::<OidcSection>(retired).is_err(),
                "{retired} is no key of [oidc]"
            );
        }
    }

    #[test]
    fn the_tls_table_still_refuses_an_unknown_key_and_reads_its_own() {
        assert!(toml::from_str::<OidcSection>("[tls]\nca_file = \"/run/ca.pem\"\n").is_err());
        let oidc: OidcSection = toml::from_str(
            "[tls]\ntrust_roots_file = \"/run/ca.pem\"\nclient_identity_file = \"/run/id.pem\"\nmin_version = \"1.2\"\n",
        )
        .expect("the shared table reads");
        assert_eq!(
            oidc.tls.trust_roots_file.as_deref(),
            Some(std::path::Path::new("/run/ca.pem"))
        );
        assert_eq!(
            oidc.tls.min_version,
            ferrohealth_config::tls::TlsVersion::Tls12
        );
    }
}
