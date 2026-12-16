// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The checked `[oidc]`: the console's client at its OpenID Provider, how it
//! authenticates at the token endpoint, and the relying party it builds.

use std::fmt;
use std::time::Duration;

use ferrohealth_secret::file::read_secret;
use ferrohealth_secret::secret::Secret;
use ferrohealth_smart::client::assertion::AssertionKey;
use ferrohealth_smart::client::{Reach, Tls};
use ferrohealth_smart::jws::algorithm::Algorithm;
use ferrohealth_smart::metadata::{Http, ServerMetadata};
use ferrohealth_smart::oidc::{OidcError, Provider, RelyingParty};
use url::Url;

use super::oidc::OidcSection;
use super::{ConfigError, required};
use crate::launch::LaunchSettings;

/// The `token_endpoint_auth_methods_supported` value of a client that signs
/// a JWT with its private key (OpenID Connect Core 1.0 §9).
const PRIVATE_KEY_JWT: &str = "private_key_jwt";

/// How the console authenticates at the token and revocation endpoints.
#[derive(Debug, Clone)]
pub(super) enum ClientAuthentication {
    /// A public client, which names itself (RFC 6749 §2.1).
    Public,
    /// A confidential client with a shared secret (SMART App Launch 2.2.0,
    /// Client Authentication: Symmetric).
    Secret(Secret),
    /// A confidential client signing a JWT with its private key (SMART App
    /// Launch 2.2.0, Client Authentication: Asymmetric; RFC 7523 §2.2).
    PrivateKeyJwt(Box<AssertionKey>),
}

impl ClientAuthentication {
    /// Reads how `section` authenticates the console: its client secret, its
    /// private key, or neither for a public client.
    pub(super) fn read(section: &OidcSection) -> Result<Self, ConfigError> {
        let secret = read_secret(
            "oidc.client_secret",
            section.client_secret.clone(),
            section.client_secret_file.as_deref(),
        )?;
        let key = read_secret(
            "oidc.private_key",
            section.private_key.clone(),
            section.private_key_file.as_deref(),
        )?;
        let kid = section
            .kid
            .as_deref()
            .map(|kid| required("oidc.kid", kid).map(str::to_owned))
            .transpose()?;
        match (secret, key) {
            (Some(_), Some(_)) => Err(ConfigError::TwoClientAuthentications),
            (_, None) if kid.is_some() => Err(ConfigError::Missing {
                key: "oidc.private_key, which oidc.kid names",
            }),
            (Some(secret), None) => Ok(Self::Secret(secret)),
            (None, None) => Ok(Self::Public),
            (None, Some(pem)) => AssertionKey::from_pem(pem.expose().as_bytes(), None, kid)
                .map(|key| Self::PrivateKeyJwt(Box::new(key)))
                .map_err(ConfigError::Key),
        }
    }

    /// The name of the method (RFC 8414 §2, OpenID Connect Core 1.0 §9).
    const fn method(&self) -> &'static str {
        match self {
            Self::Public => "none",
            Self::Secret(_) => "client_secret_basic",
            Self::PrivateKeyJwt(_) => PRIVATE_KEY_JWT,
        }
    }
}

/// The checked `[oidc]`.
#[derive(Clone)]
pub struct OidcSettings {
    pub(super) issuer: String,
    pub(super) endpoints: ServerMetadata,
    pub(super) client_id: String,
    pub(super) client_authentication: ClientAuthentication,
    pub(super) redirect_uri: Url,
    pub(super) post_logout_redirect_uri: Option<Url>,
    pub(super) scopes: Vec<String>,
    pub(super) offline_access: bool,
    pub(super) tls: Tls,
    pub(super) reach: Reach,
    pub(super) timeout: Duration,
    pub(super) algorithms: Option<Vec<Algorithm>>,
    pub(super) launch: Option<LaunchSettings>,
}

impl fmt::Debug for OidcSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcSettings")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_authentication",
                &self.client_authentication.method(),
            )
            .field("redirect_uri", &self.redirect_uri.as_str())
            .field("scopes", &self.scopes)
            .field("offline_access", &self.offline_access)
            .field("algorithms", &self.algorithms)
            .finish_non_exhaustive()
    }
}

impl OidcSettings {
    /// Whether the sign-in asks for a refresh token.
    #[must_use]
    pub const fn offline_access(&self) -> bool {
        self.offline_access
    }

    /// The checked `[oidc] algorithms`, the ID Token signature algorithms
    /// the relying party accepts; `None` when the section leaves the key
    /// out and the relying party keeps its default list.
    #[must_use]
    pub fn algorithms(&self) -> Option<&[Algorithm]> {
        self.algorithms.as_deref()
    }

    /// The checked `[oidc.launch]`, `None` when the section is empty.
    #[must_use]
    pub const fn launch(&self) -> Option<&LaunchSettings> {
        self.launch.as_ref()
    }

    /// The console's relying party at the provider, its endpoints discovered
    /// unless the section names the three the sign-in needs. A console that
    /// authenticates with a private key always reads the metadata, which
    /// names the algorithms its assertion may be signed with.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Http`] when the client cannot be built,
    /// [`ConfigError::Provider`] when discovery fails or the metadata names
    /// no authorization, token or key-set endpoint, and for a private key
    /// [`ConfigError::PrivateKeyJwtNotOffered`] when the metadata does not
    /// list `private_key_jwt` and [`ConfigError::NoSigningAlgorithm`] when it
    /// lists no algorithm the key signs with.
    pub async fn relying_party(&self) -> Result<RelyingParty, ConfigError> {
        let http =
            Http::reaching(self.timeout, &self.tls, &self.reach).map_err(ConfigError::Http)?;
        let given = &self.endpoints;
        let complete = given.authorization_endpoint.is_some()
            && given.token_endpoint.is_some()
            && given.jwks_uri.is_some()
            && !matches!(
                self.client_authentication,
                ClientAuthentication::PrivateKeyJwt(_)
            );
        let metadata = if complete {
            given.clone()
        } else {
            let found = http
                .discover(&self.issuer)
                .await
                .map_err(|error| ConfigError::Provider(OidcError::Discovery(error)))?;
            ServerMetadata {
                authorization_endpoint: given
                    .authorization_endpoint
                    .clone()
                    .or(found.authorization_endpoint.clone()),
                token_endpoint: given
                    .token_endpoint
                    .clone()
                    .or(found.token_endpoint.clone()),
                jwks_uri: given.jwks_uri.clone().or(found.jwks_uri.clone()),
                end_session_endpoint: given
                    .end_session_endpoint
                    .clone()
                    .or(found.end_session_endpoint.clone()),
                revocation_endpoint: given
                    .revocation_endpoint
                    .clone()
                    .or(found.revocation_endpoint.clone()),
                ..found
            }
        };
        let provider = Provider::from_metadata(&metadata).map_err(ConfigError::Provider)?;
        let mut party = RelyingParty::new(
            http,
            provider,
            self.client_id.clone(),
            self.redirect_uri.clone(),
        )
        .with_scopes(self.scopes.iter().cloned());
        match &self.client_authentication {
            ClientAuthentication::Public => {}
            ClientAuthentication::Secret(secret) => {
                party = party.with_client_secret(secret.to_secret_string());
            }
            ClientAuthentication::PrivateKeyJwt(key) => {
                party = party.with_private_key_jwt(signing_key(key, &metadata)?);
            }
        }
        if self.offline_access {
            party = party.with_offline_access();
        }
        if let Some(redirect) = &self.post_logout_redirect_uri {
            party = party.with_post_logout_redirect_uri(redirect.clone());
        }
        if let Some(algorithms) = &self.algorithms {
            party = party.with_algorithms(algorithms.iter().copied());
        }
        Ok(party)
    }
}

/// Returns `key` signing with an algorithm the provider takes for
/// `private_key_jwt`: the key's own when the provider lists it, else the
/// first one the provider lists that the key signs with.
///
/// # Errors
///
/// Returns [`ConfigError::PrivateKeyJwtNotOffered`] when the metadata does
/// not list `private_key_jwt`, and [`ConfigError::NoSigningAlgorithm`] when
/// it lists no algorithm the key signs with.
fn signing_key(key: &AssertionKey, metadata: &ServerMetadata) -> Result<AssertionKey, ConfigError> {
    // NOTE: RFC 8414 §2: an absent token_endpoint_auth_methods_supported means
    // client_secret_basic alone, and the signing algorithms are listed beside private_key_jwt.
    let offered = metadata
        .token_endpoint_auth_methods_supported
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|method| method == PRIVATE_KEY_JWT);
    if !offered {
        return Err(ConfigError::PrivateKeyJwtNotOffered);
    }
    // NOTE: a listed name that is no algorithm of the family (HS256 among them, RFC 8725
    // §3.2) is one the console never signs with, so it is passed over.
    let listed: Vec<Algorithm> = metadata
        .token_endpoint_auth_signing_alg_values_supported
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|name| name.parse().ok())
        .collect();
    let own = key.algorithm();
    // NOTE: AssertionKey::with_algorithm refuses an algorithm of another key type, curve or
    // parameter set, which is an algorithm this key does not sign with.
    std::iter::once(own)
        .filter(|algorithm| listed.contains(algorithm))
        .chain(listed.iter().copied())
        .find_map(|algorithm| key.clone().with_algorithm(algorithm).ok())
        .ok_or(ConfigError::NoSigningAlgorithm)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::encoding::AsDer as _;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, ML_DSA_44_SIGNING, PqdsaKeyPair, RsaKeyPair,
    };
    use base64::Engine as _;
    use ferrohealth_secret::secret::Secret;
    use ferrohealth_secret::secret_url::SecretUrl;
    use ferrohealth_smart::client::assertion::AssertionKey;
    use ferrohealth_smart::jws::algorithm::Algorithm;
    use ferrohealth_smart::metadata::ServerMetadata;

    use super::{ClientAuthentication, ConfigError, OidcSection, signing_key};

    /// `der` as a PKCS#8 PEM document.
    fn pem(der: &[u8]) -> String {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
            .collect();
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            lines.join("\n")
        )
    }

    fn p256() -> String {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("a key pair");
        pem(pkcs8.as_ref())
    }

    fn rsa() -> String {
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("a key pair");
        pem(pair.as_der().expect("PKCS#8").as_ref())
    }

    fn ml_dsa_44() -> String {
        let pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).expect("a key pair");
        pem(pair.to_pkcs8v1().expect("PKCS#8").as_ref())
    }

    fn section() -> OidcSection {
        OidcSection {
            issuer: SecretUrl::new("https://idp.example.org"),
            client_id: String::from("console"),
            redirect_uri: SecretUrl::new("https://console.example.org/auth/callback"),
            ..OidcSection::default()
        }
    }

    fn key(pem: &str) -> AssertionKey {
        AssertionKey::from_pem(pem.as_bytes(), None, None).expect("the key reads")
    }

    fn offering(methods: Option<&[&str]>, algorithms: Option<&[&str]>) -> ServerMetadata {
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        ServerMetadata {
            token_endpoint_auth_methods_supported: methods.map(names),
            token_endpoint_auth_signing_alg_values_supported: algorithms.map(names),
            ..ServerMetadata::default()
        }
    }

    #[test]
    fn a_section_authenticates_by_secret_by_key_or_not_at_all() {
        assert!(matches!(
            ClientAuthentication::read(&section()),
            Ok(ClientAuthentication::Public)
        ));
        let secret = OidcSection {
            client_secret: Some(Secret::new("synthetic-console-secret")),
            ..section()
        };
        assert!(matches!(
            ClientAuthentication::read(&secret),
            Ok(ClientAuthentication::Secret(_))
        ));
        for (pem, algorithm) in [
            (p256(), Algorithm::Es256),
            (rsa(), Algorithm::Rs384),
            (ml_dsa_44(), Algorithm::MlDsa44),
        ] {
            let keyed = OidcSection {
                private_key: Some(Secret::new(pem)),
                kid: Some(String::from("console-1")),
                ..section()
            };
            match ClientAuthentication::read(&keyed) {
                Ok(ClientAuthentication::PrivateKeyJwt(key)) => {
                    assert_eq!(algorithm, key.algorithm(), "the key's own algorithm");
                    assert_eq!("console-1", key.kid(), "the kid configured");
                }
                other => panic!("{algorithm}: {other:?}"),
            }
        }
    }

    // NOTE: SMART App Launch 2.2.0, Client Authentication: a confidential client
    // authenticates one way, so a secret beside a key is refused.
    #[test]
    fn a_secret_beside_a_key_is_refused() {
        let both = OidcSection {
            client_secret: Some(Secret::new("synthetic-console-secret")),
            private_key: Some(Secret::new(p256())),
            ..section()
        };
        assert!(matches!(
            both.check(),
            Err(ConfigError::TwoClientAuthentications)
        ));
    }

    #[test]
    fn a_kid_needs_a_key_and_a_value() {
        let alone = OidcSection {
            kid: Some(String::from("console-1")),
            ..section()
        };
        assert!(matches!(
            alone.check(),
            Err(ConfigError::Missing {
                key: "oidc.private_key, which oidc.kid names"
            })
        ));
        let empty = OidcSection {
            private_key: Some(Secret::new(p256())),
            kid: Some(String::from(" ")),
            ..section()
        };
        assert!(matches!(
            empty.check(),
            Err(ConfigError::Missing { key: "oidc.kid" })
        ));
    }

    #[test]
    fn a_key_the_console_cannot_sign_with_is_refused_naming_no_key() {
        let refused = OidcSection {
            private_key: Some(Secret::new("synthetic-not-a-key")),
            ..section()
        }
        .check();
        assert!(matches!(refused, Err(ConfigError::Key(_))), "{refused:?}");
        let shown = refused.err().map(|error| format!("{error} {error:?}"));
        assert!(
            shown.is_some_and(|shown| !shown.contains("synthetic-not-a-key")),
            "the refusal names no key"
        );
    }

    #[test]
    fn no_key_reaches_a_debug_rendering() {
        let pem = p256();
        let keyed = OidcSection {
            private_key: Some(Secret::new(pem.clone())),
            ..section()
        };
        let settings = keyed.check().expect("valid");
        let shown = format!("{keyed:?} {settings:?}");
        let body = pem.lines().nth(1).expect("a PEM body line");
        assert!(!shown.contains(body), "{shown}");
        assert!(shown.contains("private_key_jwt"), "{shown}");
    }

    // NOTE: RFC 8414 §2: the provider lists private_key_jwt and the algorithms it takes, and
    // SMART App Launch 2.2.0 has a client sign with RS384 or ES384 among them.
    #[test]
    fn the_key_signs_with_its_own_algorithm_else_the_first_listed_one_it_can() {
        let rsa = key(&rsa());
        for (listed, signed) in [
            (&["PS256", "RS384"][..], Algorithm::Rs384),
            (&["HS256", "PS256", "RS256"][..], Algorithm::Ps256),
            (&["ES256", "RS512"][..], Algorithm::Rs512),
        ] {
            let chosen = signing_key(&rsa, &offering(Some(&["private_key_jwt"]), Some(listed)))
                .expect("an algorithm");
            assert_eq!(signed, chosen.algorithm(), "{listed:?}");
        }
        let ml_dsa = key(&ml_dsa_44());
        let chosen = signing_key(
            &ml_dsa,
            &offering(
                Some(&["private_key_jwt"]),
                Some(&["ML-DSA-65", "ML-DSA-44"]),
            ),
        )
        .expect("an algorithm");
        assert_eq!(Algorithm::MlDsa44, chosen.algorithm());
    }

    #[test]
    fn a_provider_without_private_key_jwt_or_an_algorithm_the_key_signs_with_is_refused() {
        let ec = key(&p256());
        for methods in [None, Some(&["client_secret_basic", "none"][..])] {
            assert!(
                matches!(
                    signing_key(&ec, &offering(methods, Some(&["ES256"]))),
                    Err(ConfigError::PrivateKeyJwtNotOffered)
                ),
                "{methods:?}"
            );
        }
        for listed in [None, Some(&["ES384", "RS256", "HS256", "none"][..])] {
            assert!(
                matches!(
                    signing_key(&ec, &offering(Some(&["private_key_jwt"]), listed)),
                    Err(ConfigError::NoSigningAlgorithm)
                ),
                "{listed:?}"
            );
        }
        let ml_dsa = key(&ml_dsa_44());
        assert!(matches!(
            signing_key(
                &ml_dsa,
                &offering(Some(&["private_key_jwt"]), Some(&["ML-DSA-65"]))
            ),
            Err(ConfigError::NoSigningAlgorithm)
        ));
    }
}
