// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The write a person's consent needs in the CDR, from the token exchange:
//! for a client the operator lists, when the request names it and the
//! person's own token may write a `Consent` (RFC 8693 §2.1;
//! `docs/architecture.md` §13.29). No specification governs the rule: our
//! own design.

use super::token_exchange::{Allowed, Platform, exchange, platform_allowing, token_at_fhir};
use super::*;

/// The operator's setting that lets `bridge` ask for the write.
const LISTED: &str = "[ferrosmart.token_exchange]\nconsent_writers = [\"bridge\"]\n";
/// An app whose person may read and write their `Consent`.
const APP: &str = "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/Observation.rs\", \"patient/Consent.crus\", \"user/Observation.rs\", \"user/Consent.crus\"]";
/// A role whose professional may too.
const ROLE: &str = "[\"user/Observation.rs\", \"user/Consent.crus\"]";
/// A ceiling of `bridge` that lists the write.
const BRIDGE: &str = "[\"patient/composition-*.cru\", \"patient/aql-*.s\", \"user/composition-*.cru\", \"user/aql-*.s\"]";
/// The scope of a patient who may write their `Consent`.
const WRITES: &str = "openid fhirUser launch/patient patient/Observation.rs patient/Consent.crs";
/// The write in the patient's compartment.
const WRITE: &str = "patient/composition-*.cru";

/// The rules under which `bridge` may ask for the write.
const fn allowed() -> Allowed<'static> {
    Allowed {
        app: APP,
        role: ROLE,
        bridge: BRIDGE,
        settings: LISTED,
    }
}

/// Exchanges the token a patient granted with `held`, asking for `scope`,
/// and returns the status and the JSON body.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn ask(platform: &Platform, held: &str, scope: &str) -> (StatusCode, Value) {
    let subject = token_at_fhir(platform, held, "Patient/p-1").await;
    let subject_token = subject
        .get("access_token")
        .and_then(Value::as_str)
        .expect("a token");
    exchange(&platform.smart, subject_token, &[("scope", scope)]).await
}

/// Asserts that a patient who granted `held` is refused `scope` under
/// `allowed` with `invalid_scope`.
async fn refused(allowed: Allowed<'_>, held: &str, scope: &str) {
    let platform = Box::pin(platform_allowing(allowed)).await;
    let (status, body) = ask(&platform, held, scope).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    assert_eq!(
        Some(&json!("invalid_scope")),
        body.get("error"),
        "held {held}, asked {scope}"
    );
    assert!(body.get("access_token").is_none(), "no token: {body}");
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_listed_client_gets_the_write_of_a_patient_who_may_write_a_consent() {
    let platform = Box::pin(platform_allowing(allowed())).await;
    let (status, body) = ask(&platform, WRITES, WRITE).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(json!(WRITE), body["scope"], "the write and nothing beside");
    let issued = jwt_claims(&body, "access_token");
    assert_eq!(json!(WRITE), issued["scope"]);
    assert_eq!(json!(platform.openehr_base), issued["aud"]);
    assert_eq!(json!("bridge"), issued["client_id"]);
    assert_eq!(json!("p-1"), issued["patient"]);
    let lives = issued["exp"].as_i64().expect("exp") - issued["iat"].as_i64().expect("iat");
    assert!(lives <= 300, "as short as every exchanged token: {lives} s");
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_listed_client_gets_the_write_of_a_gate_keeper_who_may_write_a_consent() {
    let platform = Box::pin(platform_allowing(allowed())).await;
    let subject = token_at_fhir(
        &platform,
        "openid fhirUser user/Observation.rs user/Consent.crs",
        "Practitioner/synthetic-1",
    )
    .await;
    let subject_token = subject["access_token"].as_str().expect("a token");
    let (status, body) = exchange(
        &platform.smart,
        subject_token,
        &[("scope", "user/composition-*.cru")],
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(json!("user/composition-*.cru"), body["scope"]);
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_request_that_names_no_scope_keeps_getting_the_reads() {
    let platform = Box::pin(platform_allowing(allowed())).await;
    let subject = token_at_fhir(&platform, WRITES, "Patient/p-1").await;
    let subject_token = subject["access_token"].as_str().expect("a token");
    let (status, body) = exchange(&platform.smart, subject_token, &[]).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(
        json!("patient/composition-*.r patient/aql-*.s"),
        body["scope"]
    );
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_client_the_operator_does_not_list_is_refused_whatever_its_ceiling() {
    let unlisted = Allowed {
        settings: "",
        ..allowed()
    };
    refused(unlisted, WRITES, WRITE).await;
}

#[tokio::test]
async fn a_listed_client_whose_ceiling_lacks_the_write_is_refused() {
    let reads = Allowed {
        bridge: "[\"patient/composition-*.r\", \"patient/aql-*.s\"]",
        ..allowed()
    };
    refused(reads, WRITES, WRITE).await;
}

#[tokio::test]
async fn a_patient_whose_token_only_reads_a_consent_is_refused() {
    let reads = "openid fhirUser launch/patient patient/Observation.rs patient/Consent.rs";
    refused(allowed(), reads, WRITE).await;
}

#[tokio::test]
async fn a_gate_keeper_whose_token_writes_no_consent_is_refused() {
    let platform = Box::pin(platform_allowing(allowed())).await;
    let subject = token_at_fhir(
        &platform,
        "openid fhirUser user/Observation.rs",
        "Practitioner/synthetic-1",
    )
    .await;
    let subject_token = subject["access_token"].as_str().expect("a token");
    let (status, body) = exchange(
        &platform.smart,
        subject_token,
        &[("scope", "user/composition-*.cru")],
    )
    .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    assert_eq!(json!("invalid_scope"), body["error"]);
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_delete_is_never_part_of_the_write() {
    let deletes = Allowed {
        bridge: "[\"patient/composition-*.cruds\"]",
        ..allowed()
    };
    refused(deletes, WRITES, "patient/composition-*.crud").await;
}

#[tokio::test]
async fn a_patient_s_token_never_becomes_a_write_beyond_their_record() {
    refused(allowed(), WRITES, "user/composition-*.cru").await;
}

// NOTE: RFC 8693 §2.1, a token at the openEHR base shows no write on a `Consent`, so it
// is exchanged for no second write, and no base is paired with the one it is for.
#[tokio::test]
async fn an_issued_write_is_exchanged_for_nothing_more() {
    let platform = Box::pin(platform_allowing(allowed())).await;
    let (status, first) = ask(&platform, WRITES, WRITE).await;
    assert_eq!(StatusCode::OK, status, "{first}");
    let issued = first["access_token"].as_str().expect("a token");
    for (extra, error) in [
        (vec![("scope", WRITE)], "invalid_scope"),
        (vec![], "invalid_target"),
    ] {
        let (status, body) = exchange(&platform.smart, issued, &extra).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{extra:?}: {body}");
        assert_eq!(json!(error), body["error"], "{extra:?}");
        assert!(body.get("access_token").is_none(), "no token: {body}");
    }
    platform.smart.stop().await;
}

// NOTE: RFC 8693 §2.2.2, a subject token whose grant is revoked is no valid one, and
// the write issued under that grant ends with it (RFC 7009 §2.1).
#[tokio::test]
async fn the_write_ends_with_the_person_s_grant() {
    let platform = Box::pin(platform_allowing(allowed())).await;
    let smart = &platform.smart;
    let subject = token_at_fhir(&platform, WRITES, "Patient/p-1").await;
    let subject_token = subject["access_token"].as_str().expect("a token");
    let (status, first) = exchange(smart, subject_token, &[("scope", WRITE)]).await;
    assert_eq!(StatusCode::OK, status, "{first}");
    let claims = jwt_claims(&first, "access_token");
    let jti = claims["jti"].as_str().expect("a jti");
    let write = smart.store.access_token(jti).await.expect("reads");
    let write = write.expect("the write is recorded");
    assert!(write.active, "live before the revocation");
    let grant = write.grant.expect("it is under the person's grant").id;
    let mut tx = smart.store.begin().await.expect("a transaction");
    assert!(tx.revoke_grant(&grant).await.expect("revoked"));
    commit(tx).await;
    let ended = smart.store.access_token(jti).await.expect("reads");
    assert!(
        ended.is_none_or(|write| !write.active),
        "the issued write is live no more"
    );
    let (status, body) = exchange(smart, subject_token, &[("scope", WRITE)]).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    assert_eq!(json!("invalid_request"), body["error"]);
    assert!(body.get("access_token").is_none(), "no token: {body}");
    platform.smart.stop().await;
}
