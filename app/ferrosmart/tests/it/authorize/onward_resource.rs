// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The token exchange of a professional's token at an openEHR base for a
//! token at an onward resource that base names, as a server serving an
//! openEHR API reads its CDR as the person (RFC 8693 §2;
//! `docs/architecture.md` §13.29).

use super::*;

/// The exchanging server's secret.
const SECRET: &str = "synthetic-task-secret";
/// The secret of the client that reaches only the task server's base.
const NARROW_SECRET: &str = "synthetic-narrow-secret";
/// The token type of an access token (RFC 8693 §3).
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
/// The openEHR API of the task planning server, whose onward resource is
/// the CDR.
const TASK: &str = "https://task.example.org/openehr/v1";
/// The CDR.
const CDR: &str = "https://cdr.example.org/openehr/v1";
/// Another openEHR base, onward from no base but `MULTI`.
const OTHER: &str = "https://other.example.org/openehr/v1";
/// An openEHR base with two onward resources.
const MULTI: &str = "https://multi.example.org/openehr/v1";
/// The scope a professional is granted at an openEHR base.
const READS: &str = "openid user/composition-*.r user/aql-*.s";
/// The scope ceiling of the app and of each exchanging client, and the
/// professional role.
const CEILING: &str = "[\"user/composition-*.r\", \"user/aql-*.s\"]";

/// Starts FerroSMART over the four openEHR bases, with the confidential
/// client `task` that reaches each and may exchange tokens, and `narrow`
/// that reaches only the task server's base. The case's last line closes
/// `narrow` with its scope ceiling.
async fn platform() -> Smart {
    let client = |client_id: &str, resources: &str| {
        format!(
            "[[client]]\nclient_id = {client_id:?}\ntoken_endpoint_auth_method = \"client_secret_post\"\n\
             resources = {resources}\n\
             grant_types = [\"urn:ietf:params:oauth:grant-type:token-exchange\"]\n"
        )
    };
    let grants = format!(
        "[\"authorization_code\"]\n\
         scope = [\"openid\", \"user/composition-*.r\", \"user/aql-*.s\"]\n\
         {}scope = {CEILING}\n{}",
        client(
            "task",
            &format!("[{TASK:?}, {CDR:?}, {OTHER:?}, {MULTI:?}]")
        ),
        client("narrow", &format!("[{TASK:?}]")).trim_end(),
    );
    let smart = Smart::serving(Over {
        grants: &grants,
        ceiling: CEILING,
        role: CEILING,
        resource: &format!(
            "[[ferrosmart.resource]]\nbase = {TASK:?}\nkind = \"openehr\"\n\
             onward_resources = [{CDR:?}]\n\
             [[ferrosmart.resource]]\nbase = {CDR:?}\nkind = \"openehr\"\n\
             [[ferrosmart.resource]]\nbase = {OTHER:?}\nkind = \"openehr\"\n\
             [[ferrosmart.resource]]\nbase = {MULTI:?}\nkind = \"openehr\"\n\
             onward_resources = [{CDR:?}, {OTHER:?}]\n"
        ),
        ..Over::default()
    })
    .await;
    crate::support::set_secret(&smart.store, "task", SECRET).await;
    crate::support::set_secret(&smart.store, "narrow", NARROW_SECRET).await;
    smart
}

/// Logs a professional holding `roles` in at the openEHR base `aud`, asking
/// `scope`, approves every scope offered, and returns the token response.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn token_holding(smart: &Smart, aud: &str, scope: &str, roles: &[&str]) -> Value {
    let code = code_for(
        smart,
        (aud, scope),
        roles,
        ("synthetic-professional", "Practitioner/synthetic-1"),
    )
    .await;
    let (status, body) = redeemed(smart, &code).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    body
}

/// Logs the `person`, by their upstream `sub` and `fhirUser`, in with `roles`
/// at the openEHR base `aud`, asking `scope`, approves every scope offered,
/// and returns the code.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn code_for(
    smart: &Smart,
    (aud, scope): (&str, &str),
    roles: &[&str],
    person: (&str, &str),
) -> String {
    let path = authorize_path(&[("aud", aud), ("scope", scope)]);
    let (cookie, mut back) = smart.login_through(&path, roles, person).await;
    if back.path() == "/consent" {
        let challenge = smart.challenged(&cookie, &back).await;
        back = smart
            .accept((&cookie, &challenge), &json!({ "scope": scope }))
            .await;
    }
    param(&back, "code").expect("a code")
}

/// Redeems `code` as the app, and returns the status and the JSON body.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn redeemed(smart: &Smart, code: &str) -> (StatusCode, Value) {
    let redeem = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, _, body) = smart.post("/token", &redeem, None).await;
    (status, serde_json::from_str(&body).expect("JSON"))
}

/// Returns the token response of a clinician at `aud` who granted `scope`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn token_at(smart: &Smart, aud: &str, scope: &str) -> Value {
    token_holding(smart, aud, scope, &["clinician"]).await
}

/// Exchanges `subject_token` as `client` with its `secret` and `extra`
/// parameters, and returns the status and the JSON body.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn exchange_as(
    smart: &Smart,
    (client, secret): (&str, &str),
    subject_token: &str,
    extra: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut form = vec![
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("client_id", client),
        ("client_secret", secret),
        ("subject_token", subject_token),
        ("subject_token_type", ACCESS_TOKEN),
    ];
    form.extend_from_slice(extra);
    let (status, _, body) = smart.post("/token", &form, None).await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

// NOTE: RFC 8693 §2.1, the issued token names the subject token's subject at
// the onward resource, with no actor, scopes and lifetime no wider than its own.
#[tokio::test]
async fn a_professional_s_token_is_exchanged_for_the_onward_resource() {
    let smart = platform().await;
    let subject = token_at(&smart, TASK, READS).await;
    let subject_token = subject["access_token"].as_str().expect("a token");
    for extra in [vec![], vec![("resource", CDR)], vec![("audience", CDR)]] {
        let (status, body) = exchange_as(&smart, ("task", SECRET), subject_token, &extra).await;
        assert_eq!(StatusCode::OK, status, "{extra:?}: {body}");
        assert_eq!(json!(ACCESS_TOKEN), body["issued_token_type"]);
        assert_eq!(json!("user/composition-*.r user/aql-*.s"), body["scope"]);
        let issued = jwt_claims(&body, "access_token");
        let original = jwt_claims(&subject, "access_token");
        assert_eq!(original["sub"], issued["sub"]);
        assert_eq!(json!(CDR), issued["aud"]);
        assert_eq!(json!("task"), issued["client_id"]);
        assert!(issued.get("act").is_none(), "no actor: {issued}");
        assert!(issued.get("patient").is_none(), "no patient: {issued}");
        assert!(issued.get("ehrId").is_none(), "no EHR: {issued}");
        assert!(
            issued["exp"].as_i64().expect("exp") <= original["exp"].as_i64().expect("exp"),
            "never outlives its subject token"
        );
    }
    smart.stop().await;
}

// NOTE: RFC 8693 §2.1, the scope of the issued token lies within the subject
// token's own, so a read the subject token lacks is never added.
#[tokio::test]
async fn the_exchanged_scope_is_no_wider_than_the_subject_token_s() {
    let smart = platform().await;
    let subject = token_at(&smart, TASK, "openid user/composition-*.r").await;
    let subject_token = subject["access_token"].as_str().expect("a token");
    let (status, body) = exchange_as(&smart, ("task", SECRET), subject_token, &[]).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(json!("user/composition-*.r"), body["scope"]);
    for scope in [
        "user/aql-*.s",
        "user/composition-*.r user/aql-*.s",
        "user/composition-*.cr",
        "patient/composition-*.r",
    ] {
        let (status, body) =
            exchange_as(&smart, ("task", SECRET), subject_token, &[("scope", scope)]).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{scope}: {body}");
        assert_eq!(json!("invalid_scope"), body["error"], "{scope}");
    }
    smart.stop().await;
}

// NOTE: RFC 8693 §2.2.2, a target the server will not issue a token for is
// `invalid_target`: a base the subject token's base does not name onward.
#[tokio::test]
async fn a_target_that_is_not_an_onward_resource_is_refused() {
    let smart = platform().await;
    let subject = token_at(&smart, TASK, READS).await;
    let subject_token = subject["access_token"].as_str().expect("a token");
    for extra in [
        vec![("resource", OTHER)],
        vec![("audience", OTHER)],
        vec![("resource", TASK)],
        vec![("resource", CDR), ("audience", OTHER)],
        vec![("resource", "https://cdr.example.org/openehr/v1/")],
    ] {
        let (status, body) = exchange_as(&smart, ("task", SECRET), subject_token, &extra).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{extra:?}: {body}");
        assert_eq!(json!("invalid_target"), body["error"], "{extra:?}");
    }
    let (status, body) = exchange_as(&smart, ("narrow", NARROW_SECRET), subject_token, &[]).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    assert_eq!(
        json!("invalid_target"),
        body["error"],
        "a client that does not reach the onward resource"
    );
    smart.stop().await;
}

// NOTE: RFC 8693 §2.2.2, no target is issued for from a base that names no
// onward resource.
#[tokio::test]
async fn a_token_at_a_base_without_onward_resources_is_not_exchanged() {
    let smart = platform().await;
    let subject = token_at(&smart, CDR, READS).await;
    let subject_token = subject["access_token"].as_str().expect("a token");
    for extra in [vec![], vec![("resource", OTHER)]] {
        let (status, body) = exchange_as(&smart, ("task", SECRET), subject_token, &extra).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{extra:?}: {body}");
        assert_eq!(json!("invalid_target"), body["error"], "{extra:?}");
    }
    smart.stop().await;
}

// NOTE: no specification governs this: our own design; with several onward
// resources the request names its target, since none is the default.
#[tokio::test]
async fn among_several_onward_resources_the_request_names_one() {
    let smart = platform().await;
    let subject = token_at(&smart, MULTI, READS).await;
    let subject_token = subject["access_token"].as_str().expect("a token");
    let (status, body) = exchange_as(&smart, ("task", SECRET), subject_token, &[]).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    assert_eq!(json!("invalid_request"), body["error"]);
    for base in [CDR, OTHER] {
        let (status, body) = exchange_as(
            &smart,
            ("task", SECRET),
            subject_token,
            &[("resource", base)],
        )
        .await;
        assert_eq!(StatusCode::OK, status, "{base}: {body}");
        assert_eq!(json!(base), jwt_claims(&body, "access_token")["aud"]);
    }
    smart.stop().await;
}
