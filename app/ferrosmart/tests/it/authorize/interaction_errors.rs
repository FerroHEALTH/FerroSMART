// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The error pages through the interaction API (`docs/architecture.md`
//! §13.34, #828): a fault page of a browser whose request cookie names a
//! live authorization request becomes an `error` challenge, the no-scope
//! fault with the roles that would grant a scope and the way back to the
//! app with `access_denied` (RFC 6749 §4.1.2.1); a fault with no such
//! request, and every fault at the return, goes to the UI's error page with
//! its code alone. No specification governs the API: our own design.

use super::interaction::{Case, error_code, route};
use super::interaction_context::holds_answer;
use super::*;

/// Where the UI answers.
const UI: &str = "https://ui.example.org/consent";

/// Returns the `error` challenge the UI's answer `headers` carries.
fn error_challenge(status: StatusCode, headers: &http::HeaderMap) -> String {
    assert_eq!(StatusCode::SEE_OTHER, status, "the fault goes to the UI");
    let ui = location(headers);
    assert!(ui.as_str().starts_with(UI), "{ui}");
    param(&ui, "challenge").expect("a challenge")
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_person_without_a_granting_role_gets_the_no_scope_challenge() {
    let case = Case::start().await;
    let ui = case.token("ui", "system/interaction").await;
    let path = authorize_path(&[("scope", "user/Patient.rs")]);
    let (_, headers, _) = case.smart.get(&path, None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    case.smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=c&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, _) = case.smart.get(&callback, Some(&cookie)).await;
    let challenge = error_challenge(status, &headers);
    let (status, _, shown) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    holds_answer(
        &case,
        ("get", "/interaction/challenges/{challenge}"),
        (status, shown.clone()),
    )
    .await;
    assert_eq!(json!("error"), shown["kind"]);
    assert_eq!(json!("no_scope"), shown["error"]);
    assert_eq!(json!("app"), shown["client"]["client_id"]);
    let back = Url::parse(shown["redirect_to"].as_str().expect("a way back")).expect("a URL");
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(Some(String::from("access_denied")), param(&back, "error"));
    assert_eq!(Some(String::from("synthetic-state")), param(&back, "state"));

    for (suffix, body) in [
        ("/accept", Some(json!({}))),
        ("/reject", None),
        ("/login", Some(json!({ "upstream": "idp" }))),
    ] {
        let (status, _, refused) = case
            .api(&route(&challenge, suffix), Some(&ui), body.as_ref())
            .await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{suffix}: {refused}");
    }
    let (status, headers, _) = case.smart.get(&callback, Some(&cookie)).await;
    let again = error_challenge(status, &headers);
    let (_, _, shown) = case.api(&route(&again, ""), Some(&ui), None).await;
    assert_ne!(
        json!("no_scope"),
        shown["error"],
        "the sealed request takes no login answer again: {shown}"
    );
    case.smart.stop().await;
}

#[tokio::test]
async fn a_fault_of_a_live_request_is_a_challenge_and_one_without_is_the_error_page() {
    let case = Case::start().await;
    let ui = case.token("ui", "system/interaction").await;
    let (status, headers, _) = case.smart.get("/consent", None).await;
    assert_eq!(
        "lapsed",
        error_code(status, &headers),
        "no request, so the error page"
    );

    let (cookie, back) = case_login(&case).await;
    assert_eq!("/consent", back.path());
    let (status, headers, _) = case
        .smart
        .post("/consent", &[("decision", "approve")], Some(&cookie))
        .await;
    let challenge = error_challenge(status, &headers);
    let (_, _, shown) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(json!("bad_request"), shown["error"]);
    assert_eq!(json!([]), shown["roles"]);
    assert_eq!(Value::Null, shown["redirect_to"]);
    case.smart.stop().await;
}

#[tokio::test]
async fn a_fault_with_no_request_goes_to_the_error_page_with_its_code() {
    let case = Case::start().await;
    for (path, code) in [
        (
            authorize_path(&[("client_id", "synthetic-unknown")]),
            "unknown_client",
        ),
        (
            authorize_path(&[("redirect_uri", "https://elsewhere.example.org/cb")]),
            "unknown_redirect",
        ),
        (String::from("/interaction/return"), "bad_request"),
        (
            String::from("/interaction/return?verifier=synthetic-unknown"),
            "lapsed",
        ),
    ] {
        let (status, headers, _) = case.smart.get(&path, None).await;
        assert_eq!(code, error_code(status, &headers), "{path}");
    }
    case.smart.stop().await;
}

/// Runs a request of `case` past the login and returns the cookie and where
/// the callback sends the browser.
async fn case_login(case: &Case) -> (String, Url) {
    let path = authorize_path(&[("scope", "openid fhirUser user/Observation.rs")]);
    let (_, headers, _) = case.smart.get(&path, None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    case.smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=c&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (_, headers, _) = case.smart.get(&callback, Some(&cookie)).await;
    (cookie, location(&headers))
}
