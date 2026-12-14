// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The token exchange of a user the product asserts: a JWT the client signs
//! sent as the `subject_token` of the JWT type with no actor token (RFC 8693
//! §2.1, §3), and the issued token held to naming that user.

use std::time::Duration;

use ferrohealth_smart::client::TokenError;
use ferrohealth_smart::client::onward::ActorToken;
use ferrohealth_smart::client::onward::AssertedUser;
use ferrohealth_smart::client::onward::OnwardError;
use ferrohealth_smart::client::onward::Rejected;
use ferrohealth_smart::client::onward::SubjectToken;
use ferrohealth_smart::client::onward::Target;
use ferrohealth_smart::client::onward::USER_ASSERTION_TYPE;
use ferrohealth_smart::client::onward::exchange::OnwardToken;
use ferrohealth_smart::jws::jwk::Jwk;
use ferrohealth_smart::kind::Actor;
use ferrohealth_smart::scope::ScopeSet;
use http::StatusCode;
use secrecy::SecretString;
use serde_json::json;
use wiremock::ResponseTemplate;

use super::harness::Flavor;
use super::harness::Harness;
use super::param;
use super::received;

/// The target of the cases: the harness target asked for the scope its
/// tokens grant, the ceiling of a token for an asserted user.
fn target() -> Target {
    Flavor::Generic
        .target()
        .with_scope(ScopeSet::parse("user/*.rs").expect("a legal scope"))
}

/// Returns a token for [`target`] on behalf of `subject`.
async fn exchange(
    harness: &Harness,
    subject: &SubjectToken,
    actor: Option<&ActorToken>,
) -> Result<OnwardToken, OnwardError> {
    harness.onward.token(subject, actor, &target()).await
}

/// The user the cases assert, as the authorization server knows them.
const USER: &str = "practitioner-7";

/// The user of the cases, with the CDS Hooks call they came from.
fn user(subject: &str) -> AssertedUser {
    AssertedUser::new(subject)
        .and_then(|user| user.with_claim("cds_client", json!("https://fhir-ehr.example.com/")))
        .and_then(|user| {
            user.with_claim(
                "hook_instance",
                json!("d1577c69-dfbe-44ad-ba6d-3e05e953b2ea"),
            )
        })
        .expect("the user is well formed")
}

/// The claims of the token an exchange for `sub` issues at `now`: a minute,
/// the assertion's lifetime, naming the client `bridge` as its actor.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn issued(sub: &str, now: i64) -> serde_json::Value {
    let mut issued = Flavor::Generic.issued_claims(&json!({ "sub": sub }), now);
    let object = issued.as_object_mut().expect("an object");
    object.insert(String::from("exp"), json!(now + 60));
    object.insert(String::from("act"), json!({ "sub": "bridge" }));
    issued
}

/// A harness whose token endpoint issues `issued`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn harness_issuing(issued: impl Fn(i64) -> serde_json::Value) -> (Harness, i64) {
    let harness = Harness::start(Flavor::Generic).await;
    let now = harness.now();
    harness.issue(&issued(now), None).await;
    (harness, now)
}

/// A harness whose token endpoint issues a token naming `issued_sub`.
async fn harness(issued_sub: &str) -> (Harness, i64) {
    let sub = issued_sub.to_owned();
    harness_issuing(move |now| issued(&sub, now)).await
}

#[tokio::test]
async fn an_asserted_user_is_sent_as_a_signed_jwt_subject_token_with_no_actor() {
    let (harness, now) = harness(USER).await;
    let subject = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("the assertion signs");
    let token = exchange(&harness, &subject, None)
        .await
        .expect("the exchange answers");
    assert_eq!(now + 60, token.expires_at());
    let forms = received(&harness.server).await;
    let form = forms.first().expect("one request");
    assert_eq!(
        Some("urn:ietf:params:oauth:token-type:jwt"),
        param(form, "subject_token_type"),
        "RFC 8693 §3"
    );
    assert_eq!(None, param(form, "actor_token"));
    assert_eq!(None, param(form, "actor_token_type"));
    let sent = param(form, "subject_token").expect("a subject token");
    let jws = ferrohealth_smart::jws::compact::decode(sent).expect("a compact JWS");
    assert_eq!(Some(USER_ASSERTION_TYPE), jws.header().typ.as_deref());
    let jwk: Jwk = serde_json::from_value(harness.client.key.jwk.clone()).expect("the client JWK");
    let claims = jws.verify_claims(&jwk).expect("the client key signed it");
    assert_eq!(Some("bridge"), claims["iss"].as_str());
    assert_eq!(Some(USER), claims["sub"].as_str());
    assert_eq!(
        Some(format!("{}/token", harness.server.uri()).as_str()),
        claims["aud"].as_str(),
        "the assertion is for the token endpoint"
    );
    assert_eq!(
        Some(60),
        claims["exp"]
            .as_i64()
            .zip(claims["iat"].as_i64())
            .map(|(e, i)| e - i)
    );
    assert!(claims["jti"].as_str().is_some_and(|jti| jti.len() >= 22));
    assert_eq!(
        Some("d1577c69-dfbe-44ad-ba6d-3e05e953b2ea"),
        claims["hook_instance"].as_str()
    );
}

#[tokio::test]
async fn each_assertion_is_signed_anew_and_one_user_s_token_is_held() {
    let (harness, _now) = harness(USER).await;
    let first = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("signs");
    let second = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("signs");
    exchange(&harness, &first, None)
        .await
        .expect("the exchange answers");
    exchange(&harness, &second, None)
        .await
        .expect("the held token is served");
    assert_eq!(
        1,
        harness.calls().await,
        "the same user and claims hit the cache"
    );
}

#[tokio::test]
async fn an_issued_token_naming_another_user_is_refused() {
    let (harness, _now) = harness("practitioner-8").await;
    let subject = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("signs");
    let error = exchange(&harness, &subject, None)
        .await
        .expect_err("another user is refused");
    assert!(
        matches!(&error, OnwardError::Rejected(Rejected::Person { claim }) if claim == "sub"),
        "{error:?}"
    );
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_issued_token_without_act_or_outliving_the_assertion_is_refused() {
    let (harness, _now) = harness_issuing(|now| {
        let mut token = issued(USER, now);
        token.as_object_mut().expect("an object").remove("act");
        token
    })
    .await;
    let subject = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("signs");
    let error = exchange(&harness, &subject, None)
        .await
        .expect_err("no act");
    assert!(
        matches!(error, OnwardError::Rejected(Rejected::Actor)),
        "{error:?}"
    );
    let (harness, _now) = harness_issuing(|now| {
        let mut token = issued(USER, now);
        token["act"] = json!({ "sub": "someone-else" });
        token
    })
    .await;
    let subject = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("signs");
    let error = exchange(&harness, &subject, None)
        .await
        .expect_err("another actor");
    assert!(
        matches!(error, OnwardError::Rejected(Rejected::Actor)),
        "{error:?}"
    );
    let (harness, _now) = harness_issuing(|now| {
        let mut token = issued(USER, now);
        token["scope"] = json!("user/*.rs user/*.cud");
        token
    })
    .await;
    let subject = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("signs");
    let error = exchange(&harness, &subject, None)
        .await
        .expect_err("a wider scope");
    assert!(
        matches!(error, OnwardError::Rejected(Rejected::Scope)),
        "{error:?}"
    );
    let (harness, _now) = harness_issuing(|now| {
        let mut token = issued(USER, now);
        token["exp"] = json!(now + 300);
        token
    })
    .await;
    let subject = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("signs");
    let error = exchange(&harness, &subject, None)
        .await
        .expect_err("outlives the assertion");
    assert!(
        matches!(error, OnwardError::Rejected(Rejected::Lifetime)),
        "{error:?}"
    );
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_refused_exchange_fails_closed_with_its_status() {
    let harness = Harness::start(Flavor::Generic).await;
    harness
        .answer(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant", "error_description": "the subject is not allowed"
        })))
        .await;
    let subject = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("signs");
    let error = exchange(&harness, &subject, None)
        .await
        .expect_err("the authorization server refused");
    assert!(matches!(error, OnwardError::Token(_)), "{error:?}");
    assert_eq!(Some(StatusCode::BAD_REQUEST), error.status());
}

#[tokio::test]
async fn an_asserted_user_takes_no_actor_and_no_other_route() {
    let harness = Harness::start(Flavor::Generic).await;
    let subject = harness
        .onward
        .assert_user(&user(USER))
        .await
        .expect("signs");
    let actor = ActorToken::new(
        SecretString::from("actor"),
        Actor {
            issuer: Flavor::Generic.issuer(),
            sub: String::from("bridge"),
        },
    );
    let error = exchange(&harness, &subject, Some(&actor))
        .await
        .expect_err("an actor token is refused");
    assert!(matches!(error, OnwardError::ActorToken), "{error:?}");
    let error = harness
        .onward
        .token(&subject, None, &Flavor::Generic.target())
        .await
        .expect_err("a target naming no scope is refused");
    assert!(matches!(error, OnwardError::NoScope), "{error:?}");
    let asserting = harness
        .onward
        .clone()
        .with_actor_assertion()
        .expect("the client holds a key ring");
    let error = asserting
        .token(&subject, None, &target())
        .await
        .expect_err("an actor assertion is refused");
    assert!(matches!(error, OnwardError::ActorToken), "{error:?}");
    assert_eq!(0, harness.calls().await, "nothing is sent");
    let bearer = Harness::start(Flavor::GenericJwtBearer).await;
    let error = bearer
        .onward
        .assert_user(&user(USER))
        .await
        .expect_err("the JWT bearer grant takes no asserted user");
    assert!(matches!(error, OnwardError::AssertedRoute), "{error:?}");
}

#[test]
fn an_asserted_user_names_a_subject_and_writes_its_own_claims() {
    assert!(matches!(
        AssertedUser::new(" "),
        Err(OnwardError::NoAssertedUser)
    ));
    for reserved in [
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "jti",
        "act",
        "client_id",
        "scope",
    ] {
        let refused =
            AssertedUser::new(USER).and_then(|user| user.with_claim(reserved, json!("x")));
        assert!(
            matches!(&refused, Err(OnwardError::ReservedClaim { claim }) if claim == reserved),
            "{reserved}: {refused:?}"
        );
    }
    let twice = user(USER).with_claim("cds_client", json!("again"));
    assert!(matches!(twice, Err(OnwardError::ReservedClaim { .. })));
    for lifetime in [Duration::ZERO, Duration::from_secs(301)] {
        let refused = AssertedUser::new(USER).and_then(|user| user.with_lifetime(lifetime));
        assert!(
            matches!(refused, Err(OnwardError::AssertionLifetime)),
            "{lifetime:?}"
        );
    }
    let rendered = format!("{:?}", user(USER));
    assert!(rendered.contains("hook_instance"));
    assert!(!rendered.contains("d1577c69"), "no claim value is rendered");
}

#[tokio::test]
async fn a_client_without_an_assertion_key_ring_signs_no_assertion() {
    let harness = Harness::start(Flavor::Generic).await;
    let mut credentials = harness
        .client
        .credentials(super::endpoint(&harness.server, "/token"), "bridge");
    credentials.assertion_keys = None;
    credentials.client_auth = ferrohealth_smart::client::ClientAuth::ClientSecretBasic;
    credentials.client_secret = Some(SecretString::from("synthetic-secret"));
    let onward = ferrohealth_smart::client::onward::exchange::Onward::new(
        Flavor::Generic.settings(3600),
        credentials,
    )
    .expect("the client builds");
    let error = onward
        .assert_user(&user(USER))
        .await
        .expect_err("no key ring");
    assert!(
        matches!(error, OnwardError::Token(TokenError::Credential { .. })),
        "{error:?}"
    );
}
