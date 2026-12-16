// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A console that authenticates by `private_key_jwt` (SMART App Launch
//! 2.2.0, Client Authentication: Asymmetric; RFC 7523 §2.2 and §3): every
//! call to the token and revocation endpoints carries a fresh client
//! assertion, and a provider that does not take one refuses the start.

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair, RsaKeyPair,
};
use base64::Engine as _;
use ferrohealth_secret::secret::Secret;
use ferrohealth_secret::secret_url::SecretUrl;
use ferrohealth_session::config::ConfigError;
use ferrohealth_session::config::oidc::OidcSection;
use ferrohealth_smart::client::assertion::AssertionKey;
use ferrohealth_smart::jws::algorithm::Algorithm;
use ferrohealth_smart::jws::compact;
use ferrohealth_smart::jws::jwk::Jwk;
use http::{Method, StatusCode};

use crate::console::{Browser, console_of, query, sign_in_by};
use crate::provider::{CLIENT, Provider, REDIRECT, REVOKE, TOKEN};

/// The `client_assertion_type` of a JWT client assertion (RFC 7523 §2.2).
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The console's private key in PKCS#8 PEM, generated for the case.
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

/// A fresh P-256 key.
fn p256() -> String {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("a key pair");
    pem(pkcs8.as_ref())
}

/// A fresh RSA key.
fn rsa() -> String {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("a key pair");
    pem(pair.as_der().expect("PKCS#8").as_ref())
}

/// A fresh ML-DSA-65 key (RFC 9881 §6).
fn ml_dsa_65() -> String {
    let pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("a key pair");
    pem(pair.to_pkcs8v1().expect("PKCS#8").as_ref())
}

/// The `[oidc]` of a console at `provider` that authenticates with `key`.
fn keyed(provider: &Provider, key: &str) -> OidcSection {
    OidcSection {
        issuer: SecretUrl::new(provider.uri()),
        client_id: String::from(CLIENT),
        private_key: Some(Secret::new(key)),
        kid: Some(String::from("console-1")),
        redirect_uri: SecretUrl::new(REDIRECT),
        scopes: vec![String::from("openid"), String::from("profile")],
        ..OidcSection::default()
    }
}

/// The public key of `key` for `algorithm`, as the provider registered it.
fn registered(key: &str, algorithm: Algorithm) -> Jwk {
    let key = AssertionKey::from_pem(key.as_bytes(), Some(algorithm), None).expect("the key reads");
    Jwk::try_from(&key.public_jwk()).expect("a public JWK")
}

/// Checks that every call `provider` took at the token and revocation
/// endpoints authenticated with an assertion `key` signed with `algorithm`
/// (RFC 7523 §3, RFC 10070 §4), each with its own `jti`, and answers how
/// many calls there were.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn every_call_asserted(provider: &Provider, key: &Jwk, algorithm: Algorithm) -> usize {
    let requests = provider
        .server
        .received_requests()
        .await
        .expect("requests are recorded");
    let mut identifiers = Vec::new();
    for request in requests
        .iter()
        .filter(|request| [TOKEN, REVOKE].contains(&request.url.path()))
    {
        assert!(
            request.headers.get(http::header::AUTHORIZATION).is_none(),
            "no HTTP Basic beside the assertion"
        );
        let form: std::collections::BTreeMap<String, String> =
            url::form_urlencoded::parse(&request.body)
                .into_owned()
                .collect();
        assert!(!form.contains_key("client_secret"), "{form:?}");
        assert_eq!(
            Some(ASSERTION_TYPE),
            form.get("client_assertion_type").map(String::as_str),
            "RFC 7523 §2.2"
        );
        let assertion = form.get("client_assertion").expect("an assertion");
        let decoded = compact::decode(assertion).expect("a compact JWS");
        assert_eq!(algorithm, decoded.header().alg, "the algorithm");
        assert_eq!(
            Some("console-1"),
            decoded.header().kid.as_deref(),
            "the kid"
        );
        let claims = decoded.verify_claims(key).expect("the signature verifies");
        let text = |name: &str| claims.get(name).and_then(serde_json::Value::as_str);
        assert_eq!(Some(CLIENT), text("iss"), "RFC 7523 §3 iss");
        assert_eq!(Some(CLIENT), text("sub"), "RFC 7523 §3 sub");
        assert_eq!(
            Some(provider.uri().as_str()),
            text("aud"),
            "RFC 10070 §4 aud"
        );
        let now = jiff::Timestamp::now().as_second();
        let expires = claims
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .expect("an exp");
        assert!(expires > now && expires <= now + 300, "a short exp");
        let jti = text("jti").expect("a jti").to_owned();
        assert!(!identifiers.contains(&jti), "a fresh jti");
        identifiers.push(jti);
    }
    identifiers.len()
}

#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn refreshable(id_token: &str) -> serde_json::Value {
    serde_json::json!({
        "access_token": "synthetic-access-1",
        "token_type": "Bearer",
        "expires_in": 0,
        "refresh_token": "synthetic-refresh-1",
        "id_token": id_token
    })
}

/// Signs an operator in at `provider` through a console configured by
/// `oidc`, the provider answering `tokens`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn signed_in(
    provider: &Provider,
    oidc: OidcSection,
    tokens: impl Fn(&str) -> serde_json::Value,
) -> (axum::Router, Browser) {
    let app = console_of(sign_in_by(oidc).await);
    let mut browser = Browser::default();
    let answer = browser.get(&app, "/login").await;
    assert_eq!(StatusCode::SEE_OTHER, answer.status, "{answer:?}");
    let sent = query(&answer.location.expect("a redirect"));
    let challenge = sent.get("code_challenge").expect("a challenge");
    let nonce = sent.get("nonce").expect("a nonce");
    provider
        .mount_exchange(challenge, tokens(&provider.id_token(nonce)))
        .await;
    let state = sent.get("state").expect("a state");
    let answer = browser
        .get(
            &app,
            &format!("/auth/callback?code=synthetic-code&state={state}"),
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, answer.status, "{answer:?}");
    (app, browser)
}

// NOTE: SMART App Launch 2.2.0, Client Authentication: Asymmetric, and RFC 7523 §2.2:
// the code exchange, the refresh and the revocation each carry a fresh assertion.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_exchange_the_refresh_and_the_revocation_each_carry_an_assertion() {
    let provider = Provider::start_offering(
        Some(&["client_secret_basic", "private_key_jwt"]),
        Some(&["RS256", "ES256"]),
    )
    .await;
    let key = p256();
    let (app, mut browser) = signed_in(&provider, keyed(&provider, &key), refreshable).await;
    provider
        .mount_refresh(
            "synthetic-refresh-1",
            200,
            serde_json::json!({
                "access_token": "synthetic-access-2",
                "token_type": "Bearer",
                "expires_in": 3600
            }),
        )
        .await;
    let page = browser.get(&app, "/").await;
    assert_eq!("Synthetic Operator synthetic-access-2", page.body);
    provider
        .mount_revoke("synthetic-refresh-1", "refresh_token")
        .await;
    browser.send(&app, Method::POST, "/logout").await;
    provider.server.verify().await;
    let calls = every_call_asserted(
        &provider,
        &registered(&key, Algorithm::Es256),
        Algorithm::Es256,
    )
    .await;
    assert_eq!(3, calls, "the exchange, the refresh and the revocation");
}

// NOTE: SMART App Launch 2.2.0, Client Authentication: Asymmetric, names RS384 and ES384;
// RFC 8414 §2 lists the algorithms a provider takes, and RFC 9964 §5 the ML-DSA ones.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_assertion_is_signed_with_an_algorithm_the_provider_lists() {
    for (key, offered, signed) in [
        (rsa(), "RS384", Algorithm::Rs384),
        (rsa(), "PS256", Algorithm::Ps256),
        (ml_dsa_65(), "ML-DSA-65", Algorithm::MlDsa65),
    ] {
        let provider =
            Provider::start_offering(Some(&["private_key_jwt"]), Some(&["HS256", offered])).await;
        let (_app, _browser) = signed_in(&provider, keyed(&provider, &key), |id_token| {
            serde_json::json!({
                "access_token": "synthetic-access-1",
                "token_type": "Bearer",
                "expires_in": 300,
                "id_token": id_token
            })
        })
        .await;
        let calls = every_call_asserted(&provider, &registered(&key, signed), signed).await;
        assert_eq!(1, calls, "{offered}: the exchange");
    }
}

// NOTE: RFC 8414 §2: without token_endpoint_auth_methods_supported the provider takes
// client_secret_basic alone, so a console with a key cannot authenticate there.
#[tokio::test]
async fn a_provider_that_does_not_offer_private_key_jwt_refuses_the_start() {
    for methods in [None, Some(&["client_secret_basic"][..])] {
        let provider = Provider::start_offering(methods, Some(&["ES256"])).await;
        let refused = keyed(&provider, &p256())
            .check()
            .expect("a valid [oidc]")
            .relying_party()
            .await;
        assert!(
            matches!(refused, Err(ConfigError::PrivateKeyJwtNotOffered)),
            "{methods:?}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn a_provider_that_lists_no_algorithm_the_key_signs_with_refuses_the_start() {
    for algorithms in [None, Some(&["ES384", "RS256", "HS256"][..])] {
        let provider = Provider::start_offering(Some(&["private_key_jwt"]), algorithms).await;
        let refused = keyed(&provider, &p256())
            .check()
            .expect("a valid [oidc]")
            .relying_party()
            .await;
        assert!(
            matches!(refused, Err(ConfigError::NoSigningAlgorithm)),
            "{algorithms:?}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn a_console_with_a_key_reads_the_metadata_even_with_every_endpoint_given() {
    let provider = Provider::start_offering(Some(&["client_secret_basic"]), None).await;
    let uri = provider.uri();
    let refused = OidcSection {
        authorization_endpoint: Some(SecretUrl::new(format!("{uri}/authorize"))),
        token_endpoint: Some(SecretUrl::new(format!("{uri}{TOKEN}"))),
        jwks_uri: Some(SecretUrl::new(format!("{uri}/jwks"))),
        ..keyed(&provider, &p256())
    }
    .check()
    .expect("a valid [oidc]")
    .relying_party()
    .await;
    assert!(
        matches!(refused, Err(ConfigError::PrivateKeyJwtNotOffered)),
        "{refused:?}"
    );
}
