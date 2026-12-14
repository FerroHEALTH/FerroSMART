// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The CDS Hooks 2.0.1 client JWT profile (Trusting CDS Clients): a JWT of
//! an allow-listed client verifies with the key set at its allow-listed
//! `jku` or its out-of-band key set, and every check of the profile refuses
//! with its own typed error.

#![expect(
    clippy::disallowed_types,
    reason = "the tests' fixtures and wire assertions are JSON"
)]

use std::collections::BTreeMap;

use ferrohealth_smart::jws::algorithm::Algorithm;
use ferrohealth_smart::jws::claims::ClaimError;
use ferrohealth_smart::jws::compact::Header;
use ferrohealth_smart::resource::cds_hooks::CdsConfigError;
use ferrohealth_smart::resource::cds_hooks::CdsHooks;
use ferrohealth_smart::resource::cds_hooks::CdsRefusal;
use ferrohealth_smart::resource::cds_hooks::Endpoint;
use ferrohealth_smart::resource::cds_hooks::config::CdsClientEntry;
use ferrohealth_smart::resource::cds_hooks::config::CdsHooksSection;
use http::StatusCode;
use serde_json::Value;
use serde_json::json;
use wiremock::Mock;
use wiremock::MockServer;
use wiremock::ResponseTemplate;
use wiremock::matchers;

use crate::support::SigningKey;
use crate::support::ec_key;
use crate::support::mint_with;
use crate::support::ml_dsa_key;
use crate::support::now;
use crate::support::rsa_key;
use crate::support::temp_file;

/// The CDS Service base URL of the cases.
const BASE: &str = "https://cds.example.org";

/// The `iss` of the client whose key set is at its `jku`.
const EHR: &str = "https://fhir-ehr.example.com/";

/// The `iss` of the client whose key set was handed over in a file.
const OFFLINE: &str = "https://offline-ehr.example.com/";

/// The service the cases call.
fn service() -> Endpoint {
    Endpoint::Service(String::from("some-service"))
}

/// A client JWT with its header and claims, signed by `key`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn jwt(key: &SigningKey, jku: Option<&str>, claims: &Value) -> String {
    let mut header = Header::new(key.alg);
    header.kid = Some(key.kid.clone());
    header.typ = Some(String::from("JWT"));
    header.jku = jku.map(str::to_owned);
    mint_with(key, &header, claims)
}

/// The claims of a JWT of `iss` for `aud`, issued now for a minute.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn claims(iss: &str, aud: &str, jti: &str) -> Value {
    let issued = now();
    json!({
        "iss": iss,
        "aud": aud,
        "iat": issued,
        "exp": issued + 60,
        "jti": jti,
        "tenant": "2ddd6c3a-8e9a-44c6-a305-52111ad302a2",
    })
}

/// The URL of the service the cases call.
fn audience() -> String {
    format!("{BASE}/cds-services/some-service")
}

/// The stub that serves `key`'s set at `/jwks`, and the client table of
/// the two clients: one whose `jku` is the stub, one whose set is a file
/// holding `offline`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn section(key: &SigningKey, offline: &SigningKey) -> (MockServer, CdsHooksSection) {
    let stub = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk] })))
        .mount(&stub)
        .await;
    let file = temp_file(
        "cds-client-jwks.json",
        json!({ "keys": [offline.jwk] }).to_string().as_bytes(),
    );
    let mut clients = BTreeMap::new();
    clients.insert(
        String::from("ehr"),
        CdsClientEntry {
            iss: EHR.to_owned(),
            jku: vec![format!("{}/jwks", stub.uri())],
            ..CdsClientEntry::default()
        },
    );
    clients.insert(
        String::from("offline"),
        CdsClientEntry {
            iss: OFFLINE.to_owned(),
            jwks_file: file.display().to_string(),
            ..CdsClientEntry::default()
        },
    );
    let section = CdsHooksSection {
        base_url: BASE.to_owned(),
        clients,
        ..CdsHooksSection::default()
    };
    (stub, section)
}

/// The keys, the stub and the check of the cases.
async fn fixture() -> (SigningKey, SigningKey, MockServer, CdsHooks) {
    let key = ec_key("example-kid", Algorithm::Es384);
    let offline = rsa_key("offline-kid", Algorithm::Rs384);
    let (stub, section) = section(&key, &offline).await;
    let check = CdsHooks::new(&section).expect("the table is valid");
    (key, offline, stub, check)
}

#[tokio::test]
async fn a_client_jwt_verifies_with_the_key_set_at_its_allow_listed_jku() {
    let (key, _offline, stub, check) = fixture().await;
    let jku = format!("{}/jwks", stub.uri());
    let token = jwt(&key, Some(&jku), &claims(EHR, &audience(), "jti-1"));
    let client = check
        .verify(&token, &service())
        .await
        .expect("the JWT verifies");
    assert_eq!("ehr", client.name());
    assert_eq!(EHR, client.issuer());
    assert_eq!("jti-1", client.jti());
    assert_eq!(
        Some("2ddd6c3a-8e9a-44c6-a305-52111ad302a2"),
        client.tenant()
    );
    let rendered = format!("{client:?}");
    assert!(!rendered.contains(&token), "the client carries no JWT");
    assert!(
        !rendered.contains("jti-1") && !rendered.contains("2ddd6c3a"),
        "no claim but iss is rendered"
    );
    let usage = check.replay_usage().expect("the in-memory store");
    assert_eq!(1, usage.entries, "the jti is recorded");
}

#[tokio::test]
async fn a_client_jwt_without_a_jku_verifies_with_the_out_of_band_key_set() {
    let (_key, offline, _stub, check) = fixture().await;
    let token = jwt(&offline, None, &claims(OFFLINE, &audience(), "jti-2"));
    let client = check
        .verify(&token, &service())
        .await
        .expect("the JWT verifies");
    assert_eq!("offline", client.name());
}

#[tokio::test]
async fn the_aud_is_the_url_of_the_endpoint_invoked_as_a_string_or_an_array() {
    let (_key, offline, _stub, check) = fixture().await;
    let discovery = format!("{BASE}/cds-services");
    assert_eq!(discovery, check.audience(&Endpoint::Discovery));
    let mut array = claims(OFFLINE, &discovery, "jti-3");
    array["aud"] = json!([discovery]);
    check
        .verify(&jwt(&offline, None, &array), &Endpoint::Discovery)
        .await
        .expect("an array naming the discovery endpoint");
    let feedback = Endpoint::Feedback(String::from("some-service"));
    let url = format!("{BASE}/cds-services/some-service/feedback");
    check
        .verify(
            &jwt(&offline, None, &claims(OFFLINE, &url, "jti-4")),
            &feedback,
        )
        .await
        .expect("the feedback endpoint");
    let refused = check
        .verify(
            &jwt(&offline, None, &claims(OFFLINE, &discovery, "jti-5")),
            &service(),
        )
        .await;
    assert!(
        matches!(refused, Err(CdsRefusal::Audience)),
        "a JWT for the discovery endpoint is refused at a service: {refused:?}"
    );
}

#[tokio::test]
async fn an_iss_off_the_allow_list_is_refused() {
    let (_key, offline, _stub, check) = fixture().await;
    let token = jwt(
        &offline,
        None,
        &claims("https://other.example.com/", &audience(), "jti-6"),
    );
    let refused = check.verify(&token, &service()).await;
    assert!(matches!(refused, Err(CdsRefusal::Issuer)), "{refused:?}");
    let mut anonymous = claims(OFFLINE, &audience(), "jti-7");
    anonymous.as_object_mut().expect("an object").remove("iss");
    let refused = check
        .verify(&jwt(&offline, None, &anonymous), &service())
        .await;
    assert!(matches!(refused, Err(CdsRefusal::Issuer)), "{refused:?}");
}

#[tokio::test]
async fn a_jku_off_the_client_s_allow_list_is_refused_before_it_is_read() {
    let (key, _offline, stub, check) = fixture().await;
    let elsewhere = format!("{}/other-jwks", stub.uri());
    let token = jwt(&key, Some(&elsewhere), &claims(EHR, &audience(), "jti-8"));
    let refused = check.verify(&token, &service()).await;
    assert!(matches!(refused, Err(CdsRefusal::Jku)), "{refused:?}");
    let requests = stub.received_requests().await.unwrap_or_default();
    assert!(
        requests
            .iter()
            .all(|request| request.url.path() != "/other-jwks"),
        "an unlisted jku is never fetched"
    );
}

#[tokio::test]
async fn a_jwt_without_a_jku_of_a_client_with_no_out_of_band_set_is_refused() {
    let (key, _offline, _stub, check) = fixture().await;
    let token = jwt(&key, None, &claims(EHR, &audience(), "jti-9"));
    let refused = check.verify(&token, &service()).await;
    assert!(matches!(refused, Err(CdsRefusal::NoKeySet)), "{refused:?}");
}

#[tokio::test]
async fn a_replayed_jti_is_refused() {
    let (key, _offline, stub, check) = fixture().await;
    let jku = format!("{}/jwks", stub.uri());
    let token = jwt(&key, Some(&jku), &claims(EHR, &audience(), "jti-10"));
    check
        .verify(&token, &service())
        .await
        .expect("the first use verifies");
    let refused = check.verify(&token, &service()).await;
    assert!(matches!(refused, Err(CdsRefusal::Replayed)), "{refused:?}");
    let other = jwt(&key, Some(&jku), &claims(EHR, &audience(), "jti-10"));
    let refused = check.verify(&other, &service()).await;
    assert!(
        matches!(refused, Err(CdsRefusal::Replayed)),
        "a new JWT reusing the jti: {refused:?}"
    );
}

#[tokio::test]
async fn an_expired_or_long_lived_or_future_jwt_is_refused() {
    let (_key, offline, _stub, check) = fixture().await;
    let issued = now();
    let mut expired = claims(OFFLINE, &audience(), "jti-11");
    expired["iat"] = json!(issued - 600);
    expired["exp"] = json!(issued - 300);
    let refused = check
        .verify(&jwt(&offline, None, &expired), &service())
        .await;
    assert!(matches!(refused, Err(CdsRefusal::Expired)), "{refused:?}");
    let mut long = claims(OFFLINE, &audience(), "jti-12");
    long["exp"] = json!(issued + 3600);
    let refused = check.verify(&jwt(&offline, None, &long), &service()).await;
    assert!(matches!(refused, Err(CdsRefusal::Lifetime)), "{refused:?}");
    let mut future = claims(OFFLINE, &audience(), "jti-13");
    future["iat"] = json!(issued + 600);
    future["exp"] = json!(issued + 660);
    let refused = check
        .verify(&jwt(&offline, None, &future), &service())
        .await;
    assert!(
        matches!(refused, Err(CdsRefusal::IssuedInFuture)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_required_claim_missing_or_of_another_form_is_refused() {
    let (_key, offline, _stub, check) = fixture().await;
    for (claim, value) in [
        ("jti", None),
        ("iat", None),
        ("exp", None),
        ("jti", Some(json!(""))),
        ("jti", Some(json!(7))),
        ("tenant", Some(json!(["a"]))),
    ] {
        let mut body = claims(OFFLINE, &audience(), "jti-14");
        let object = body.as_object_mut().expect("an object");
        match value {
            Some(value) => {
                object.insert(claim.to_owned(), value);
            }
            None => {
                object.remove(claim);
            }
        }
        let refused = check.verify(&jwt(&offline, None, &body), &service()).await;
        assert!(
            matches!(
                refused,
                Err(CdsRefusal::Claim(
                    ClaimError::Missing { .. } | ClaimError::Format { .. }
                ))
            ),
            "{claim}: {refused:?}"
        );
    }
    let mut no_aud = claims(OFFLINE, &audience(), "jti-15");
    no_aud.as_object_mut().expect("an object").remove("aud");
    let refused = check
        .verify(&jwt(&offline, None, &no_aud), &service())
        .await;
    assert!(
        matches!(
            refused,
            Err(CdsRefusal::Claim(ClaimError::Missing { name: "aud" }))
        ),
        "{refused:?}"
    );
}

#[tokio::test]
async fn the_header_names_an_allowed_alg_a_kid_and_typ_jwt() {
    let (_key, offline, _stub, check) = fixture().await;
    let body = claims(OFFLINE, &audience(), "jti-16");
    let mut header = Header::new(offline.alg);
    header.typ = Some(String::from("JWT"));
    let refused = check
        .verify(&mint_with(&offline, &header, &body), &service())
        .await;
    assert!(matches!(refused, Err(CdsRefusal::NoKid)), "{refused:?}");
    header.kid = Some(offline.kid.clone());
    header.typ = Some(String::from("at+jwt"));
    let refused = check
        .verify(&mint_with(&offline, &header, &body), &service())
        .await;
    assert!(matches!(refused, Err(CdsRefusal::Type)), "{refused:?}");
    header.typ = None;
    let refused = check
        .verify(&mint_with(&offline, &header, &body), &service())
        .await;
    assert!(matches!(refused, Err(CdsRefusal::Type)), "{refused:?}");
    let es256 = ec_key("offline-kid", Algorithm::Es256);
    let refused = check.verify(&jwt(&es256, None, &body), &service()).await;
    assert!(
        matches!(refused, Err(CdsRefusal::Algorithm)),
        "ES256 is not on the table's list: {refused:?}"
    );
    let refused = check.verify("not.a-jwt", &service()).await;
    assert!(matches!(refused, Err(CdsRefusal::Malformed)), "{refused:?}");
}

#[tokio::test]
async fn an_unknown_kid_or_a_forged_signature_is_refused() {
    let (_key, _offline, _stub, check) = fixture().await;
    let body = claims(OFFLINE, &audience(), "jti-17");
    let stranger = rsa_key("stranger-kid", Algorithm::Rs384);
    let refused = check.verify(&jwt(&stranger, None, &body), &service()).await;
    assert!(
        matches!(refused, Err(CdsRefusal::UnknownKey)),
        "{refused:?}"
    );
    let forger = rsa_key("offline-kid", Algorithm::Rs384);
    let refused = check.verify(&jwt(&forger, None, &body), &service()).await;
    assert!(matches!(refused, Err(CdsRefusal::Signature)), "{refused:?}");
}

#[tokio::test]
async fn a_key_set_that_cannot_be_read_answers_503() {
    let key = ec_key("example-kid", Algorithm::Es384);
    let stub = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&stub)
        .await;
    let jku = format!("{}/jwks", stub.uri());
    let mut clients = BTreeMap::new();
    clients.insert(
        String::from("ehr"),
        CdsClientEntry {
            iss: EHR.to_owned(),
            jku: vec![jku.clone()],
            ..CdsClientEntry::default()
        },
    );
    let check = CdsHooks::new(&CdsHooksSection {
        base_url: BASE.to_owned(),
        clients,
        ..CdsHooksSection::default()
    })
    .expect("the table is valid");
    let refused = check
        .verify(
            &jwt(&key, Some(&jku), &claims(EHR, &audience(), "jti-18")),
            &service(),
        )
        .await
        .expect_err("the key set answers 500");
    assert!(matches!(refused, CdsRefusal::KeySet(_)), "{refused:?}");
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, refused.status());
    assert_eq!(StatusCode::UNAUTHORIZED, CdsRefusal::Replayed.status());
}

#[tokio::test]
async fn a_table_that_breaks_a_rule_is_refused() {
    let key = ec_key("example-kid", Algorithm::Es384);
    let offline = rsa_key("offline-kid", Algorithm::Rs384);
    let (_stub, valid) = section(&key, &offline).await;
    let refused = |section: &CdsHooksSection| CdsHooks::new(section).expect_err("refused");

    let mut empty = valid.clone();
    empty.clients.clear();
    assert!(matches!(refused(&empty), CdsConfigError::Missing { key } if key == "clients"));

    let mut plain = valid.clone();
    plain.base_url = String::from("http://cds.example.org");
    assert!(matches!(refused(&plain), CdsConfigError::Insecure { .. }));

    let mut skew = valid.clone();
    skew.clock_skew = ferrohealth_config::units::Duration::from_mins(10);
    assert!(matches!(refused(&skew), CdsConfigError::ClockSkew));

    let mut twice = valid.clone();
    let mut copy = twice.clients.get("offline").expect("a client").clone();
    copy.iss = EHR.to_owned();
    twice.clients.insert(String::from("copy"), copy);
    assert!(matches!(
        refused(&twice),
        CdsConfigError::DuplicateIssuer { .. }
    ));

    let mut keyless = valid.clone();
    keyless.clients.insert(
        String::from("keyless"),
        CdsClientEntry {
            iss: String::from("https://keyless.example.com/"),
            ..CdsClientEntry::default()
        },
    );
    assert!(matches!(refused(&keyless), CdsConfigError::NoKeySet { .. }));

    let mut both = valid.clone();
    both.clients.insert(
        String::from("both"),
        CdsClientEntry {
            iss: String::from("https://both.example.com/"),
            jwks_uri: String::from("https://both.example.com/jwks"),
            jwks_file: String::from("/etc/jwks.json"),
            ..CdsClientEntry::default()
        },
    );
    assert!(matches!(refused(&both), CdsConfigError::Exclusive { .. }));

    let mut insecure_jku = valid;
    insecure_jku.clients.insert(
        String::from("insecure"),
        CdsClientEntry {
            iss: String::from("https://insecure.example.com/"),
            jku: vec![String::from("http://insecure.example.com/jwks")],
            ..CdsClientEntry::default()
        },
    );
    assert!(matches!(
        refused(&insecure_jku),
        CdsConfigError::Insecure { .. }
    ));
}

#[test]
fn the_table_reads_from_toml_and_refuses_an_unknown_key() {
    let read: CdsHooksSection = toml::from_str(
        r#"
        base_url = "https://cds.example.org"
        [clients.ehr]
        iss = "https://fhir-ehr.example.com/"
        jku = ["https://fhir-ehr.example.com/jwk_uri"]
        "#,
    )
    .expect("the table reads");
    assert_eq!(vec![Algorithm::Es384, Algorithm::Rs384], read.algorithms);
    assert!(CdsHooks::new(&read).is_ok());
    let unknown = toml::from_str::<CdsHooksSection>("audience = \"x\"");
    assert!(unknown.is_err(), "deny_unknown_fields");
}

#[tokio::test]
async fn an_ml_dsa_65_client_jwt_verifies_only_when_the_table_names_ml_dsa_65() {
    let key = ml_dsa_key("pq-kid", Algorithm::MlDsa65);
    let offline = rsa_key("offline-kid", Algorithm::Rs384);
    let (stub, mut section) = section(&key, &offline).await;
    let jku = format!("{}/jwks", stub.uri());
    let refused = CdsHooks::new(&section)
        .expect("the table is valid")
        .verify(
            &jwt(&key, Some(&jku), &claims(EHR, &audience(), "jti-pq-1")),
            &service(),
        )
        .await;
    assert!(
        matches!(refused, Err(CdsRefusal::Algorithm)),
        "ML-DSA-65 is not on the default list: {refused:?}"
    );
    section.algorithms.push(Algorithm::MlDsa65);
    let check = CdsHooks::new(&section).expect("the table is valid");
    let token = jwt(&key, Some(&jku), &claims(EHR, &audience(), "jti-pq-2"));
    let client = check
        .verify(&token, &service())
        .await
        .expect("RFC 9964 §5: an AKP key at the jku verifies the JWT");
    assert_eq!("ehr", client.name());
    assert_eq!("jti-pq-2", client.jti());
}
