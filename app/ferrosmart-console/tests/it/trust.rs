// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The Identity providers and Signing keys pages (`docs/architecture.md`
//! 13.8, 13.11 and 13.27): each read from the admin API with the
//! operator's own token, and the public key set as FerroSMART serves it.
//! No failure text and no key material beyond the served set reaches a
//! prop.

use http::StatusCode;
use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::operator::{OPERATOR, SESSION_COOKIE, operator_console, signed_in};
use crate::support::{carried, refusal};

/// A failure text FerroSMART reports that no page may show.
const FAILURE: &str = "synthetic failure text";

/// An RSA modulus of 3072 bits that no page may show.
fn modulus() -> String {
    "q".repeat(512)
}

/// Answers `route` with `body` for the operator.
async fn answer(smart: &MockServer, route: &str, body: serde_json::Value) {
    Mock::given(method("GET"))
        .and(path(route))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(smart)
        .await;
}

/// Answers `GET /admin/upstreams` and `GET /admin/roles`.
async fn mount_providers(smart: &MockServer) {
    answer(
        smart,
        "/admin/upstreams",
        serde_json::json!({ "upstreams": [
            {
                "name": "hospital", "label": "Hospital account", "protocol": "oidc",
                "issuer": "https://idp.example.org/realms/staff", "clients": ["ward-board", "portal"],
                "documents": [
                    { "document": "openid_configuration", "read_at": "2026-12-21T14:07:00Z", "ok": true },
                    { "document": "jwks", "read_at": "2026-12-21T14:07:00Z", "ok": true,
                      "certificates_expire_at": [] },
                ],
            },
            {
                "name": "partner", "label": "Partner region login", "protocol": "saml",
                "issuer": "https://idp.region.example.org/saml", "clients": [],
                "documents": [
                    { "document": "saml_metadata", "read_at": "2026-12-21T06:00:00Z", "ok": false,
                      "error": FAILURE, "last_good_read_at": "2026-12-20T06:00:00Z",
                      "certificates_expire_at": ["2026-12-30T00:00:00Z"] },
                ],
            },
        ]}),
    )
    .await;
    answer(
        smart,
        "/admin/roles",
        serde_json::json!({
            "roles": [],
            "upstreams": [
                { "name": "hospital", "label": "Hospital account",
                  "role_claims": ["realm_access.roles"], "fhir_user_claim": "fhir_user" },
                { "name": "partner", "label": "Partner region login",
                  "role_claims": ["roles"], "fhir_user_claim": null },
            ],
        }),
    )
    .await;
}

/// Answers `GET /admin/keys` with an active RS256 key and its next key.
async fn mount_keys(smart: &MockServer) {
    answer(
        smart,
        "/admin/keys",
        serde_json::json!({
            "rotation_period": 7_776_000,
            "retirement": 3960,
            "keys": [
                { "state": "active",
                  "jwk": { "kty": "RSA", "alg": "RS256", "kid": "k1", "n": modulus(), "e": "AQAB" },
                  "published_at": "2026-11-11T00:00:00Z", "active_at": "2026-11-14T00:00:00Z",
                  "signs_until": "2027-02-09T00:00:00Z" },
                { "state": "next",
                  "jwk": { "kty": "RSA", "alg": "RS256", "kid": "k2", "n": modulus(), "e": "AQAB" },
                  "published_at": "2026-12-10T00:00:00Z", "signs_from": "2027-02-09T00:00:00Z" },
            ],
        }),
    )
    .await;
}

#[tokio::test]
async fn the_providers_page_shows_each_provider_its_documents_and_its_role_claims() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_providers(&console.smart).await;
    let page = console
        .app
        .get("/upstreams")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Upstreams/Index")
        .equals("providers.0.issuer", "https://idp.example.org/realms/staff")
        .equals("providers.0.ok", true)
        .equals("providers.0.clients.1", "portal")
        .equals("providers.0.roleClaims.0", "realm_access.roles")
        .equals("providers.1.ok", false)
        .equals("providers.1.certificatesEnd", "2026-12-30T00:00:00Z")
        .equals(
            "providers.1.documents.0.lastGoodReadAt",
            "2026-12-20T06:00:00Z",
        );
    assert!(!carried(&page).contains(FAILURE), "no failure text");
}

#[tokio::test]
async fn a_provider_page_shows_the_one_named_and_an_unknown_name_is_not_found() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_providers(&console.smart).await;
    let page = console
        .app
        .get("/upstreams/partner")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Upstreams/Show")
        .equals("provider.label", "Partner region login")
        .equals("provider.protocol", "saml")
        .equals("provider.fhirUserClaim", serde_json::Value::Null);
    assert!(!carried(&page).contains(FAILURE), "no failure text");
    let unknown = console
        .app
        .get("/upstreams/nobody")
        .cookie(SESSION_COOKIE, &session)
        .await;
    unknown.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_keys_page_shows_each_key_with_its_rotation_and_never_its_material() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_keys(&console.smart).await;
    let page = console
        .app
        .get("/keys")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Keys/Index")
        .equals("rotation.period", 7_776_000)
        .equals("keys.0.kid", "k1")
        .equals("keys.0.bits", 3072)
        .equals("keys.0.signsUntil", "2027-02-09T00:00:00Z")
        .equals("keys.1.state", "next");
    assert!(!carried(&page).contains(&modulus()), "no key material");
}

#[tokio::test]
async fn a_key_page_shows_the_key_and_the_one_that_takes_over_from_it() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_keys(&console.smart).await;
    let page = console
        .app
        .get("/keys/k1")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Keys/Show")
        .equals("signing.kid", "k1")
        .equals("signing.activeAt", "2026-11-14T00:00:00Z")
        .equals("next.kid", "k2")
        .equals("next.publishedAt", "2026-12-10T00:00:00Z");
    assert!(!carried(&page).contains(&modulus()), "no key material");
    let unknown = console
        .app
        .get("/keys/nothing")
        .cookie(SESSION_COOKIE, &session)
        .await;
    unknown.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_key_set_page_shows_the_set_as_served_with_its_cache_lifetime() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_keys(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "public, max-age=3600")
                .set_body_json(serde_json::json!({ "keys": [
                    { "kty": "AKP", "kid": "k3", "use": "sig", "alg": "ML-DSA-65", "pub": "synthetic" },
                ]})),
        )
        .with_priority(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/keys/set")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Keys/Set")
        .equals("address", format!("{}/jwks", console.smart.uri()))
        .equals("lifetime", 3600)
        .equals("set.keys.0.alg", "ML-DSA-65")
        .equals("keys.0.state", "active");
}

#[tokio::test]
async fn a_refusal_of_a_trust_read_draws_its_status() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid").await;
    for route in ["/admin/upstreams", "/admin/roles", "/admin/keys"] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(refusal(403, "insufficient_scope"))
            .mount(&console.smart)
            .await;
    }
    for page in [
        "/upstreams",
        "/upstreams/hospital",
        "/keys",
        "/keys/k1",
        "/keys/set",
    ] {
        let answer = console.app.get(page).cookie(SESSION_COOKIE, &session).await;
        answer.assert_status(StatusCode::FORBIDDEN);
        answer.assert_inertia().component("Error");
    }
}

#[tokio::test]
async fn an_unreadable_key_set_draws_the_unavailable_page() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_keys(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(500))
        .with_priority(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/keys/set")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    page.assert_inertia().component("Error");
}
