// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The management page through the interaction API (`docs/architecture.md`
//! §13.34, #828): `{issuer}/manage` logs the person in and hands the UI a
//! `manage` challenge bound to them, which lists their apps, disconnects or
//! forgets with the records of the built-in page, refuses another person's
//! app, and ends with its done call (SMART App Launch 2.2.0, Conformance,
//! Metadata, `management_endpoint`). No specification governs the API: our
//! own design.

use super::interaction::{Case, recorded, route};
use super::interaction_context::holds_answer;
use super::*;

/// Remembers the person's consent to `app` through the UI.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn remember(case: &Case, ui: &str) {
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
    case.smart.get(&callback, Some(&cookie)).await;
    let (_, headers, _) = case.smart.get("/consent", Some(&cookie)).await;
    let challenge = param(&location(&headers), "challenge").expect("a challenge");
    let (_, _, decided) = case
        .api(
            &route(&challenge, "/accept"),
            Some(ui),
            Some(&json!({ "scope": "user/Observation.rs", "remember": true })),
        )
        .await;
    let (status, _) = case
        .back(
            decided.get("redirect_to").expect("a redirect_to"),
            Some(&cookie),
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the code is issued");
}

/// Runs the management visit to the UI and returns its challenge.
async fn to_manage(case: &Case) -> String {
    let (_, headers, _) = case.smart.get("/manage", None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    case.smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=m&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (_, headers, _) = case.smart.get(&callback, Some(&cookie)).await;
    assert_eq!("/manage", location(&headers).path(), "to the page's route");
    let (status, headers, page) = case.smart.get("/manage", Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "never the page: {page}");
    let ui = location(&headers);
    assert!(
        ui.as_str().starts_with("https://ui.example.org/consent"),
        "{ui}"
    );
    param(&ui, "challenge").expect("a challenge")
}

/// Returns the client ids the `manage` challenge `shown` lists.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn listed(shown: &Value) -> Vec<String> {
    shown["apps"]
        .as_array()
        .expect("the apps")
        .iter()
        .filter_map(|app| app["client_id"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_ui_lists_and_disconnects_the_person_s_own_apps_alone() {
    let case = Case::start().await;
    let ui = case.token("ui", "system/interaction").await;
    remember(&case, &ui).await;
    let challenge = to_manage(&case).await;

    let (status, _, shown) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    holds_answer(
        &case,
        ("get", "/interaction/challenges/{challenge}"),
        (status, shown.clone()),
    )
    .await;
    assert_eq!(json!("manage"), shown["kind"]);
    assert_eq!(vec![String::from("app")], listed(&shown));
    assert_eq!(
        json!("user/Observation.rs"),
        shown["apps"][0]["scopes"]
            .as_array()
            .and_then(|scopes| scopes.iter().find(|scope| scope["fixed"] == json!(false)))
            .map_or(json!(null), |scope| scope["scope"].clone()),
        "the resource scope given, with its words: {shown}"
    );

    let disconnect = route(&challenge, "/disconnect");
    let (status, _, refused) = case
        .api(
            &disconnect,
            Some(&ui),
            Some(&json!({ "client_id": "other" })),
        )
        .await;
    assert_eq!(
        StatusCode::FORBIDDEN,
        status,
        "another person's app: {refused}"
    );
    assert_eq!(json!("access_denied"), refused["error"]);
    assert_eq!(1, recorded(&case.smart, "interaction-refused").await.len());
    let (status, _, accepted) = case
        .api(&route(&challenge, "/accept"), Some(&ui), Some(&json!({})))
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{accepted}");

    let (status, _, after) = case
        .api(&disconnect, Some(&ui), Some(&json!({ "client_id": "app" })))
        .await;
    assert_eq!(StatusCode::OK, status, "{after}");
    assert!(listed(&after).is_empty(), "{after}");
    assert_eq!(1, recorded(&case.smart, "consent-withdrawn").await.len());
    let (status, _, after) = case
        .api(&route(&challenge, "/forget"), Some(&ui), Some(&json!({})))
        .await;
    assert_eq!(StatusCode::OK, status, "{after}");
    assert_eq!(json!(0), after["recent_patients"]);
    assert_eq!(
        1,
        recorded(&case.smart, "recent-patients-forgotten")
            .await
            .len()
    );

    let (status, _, _) = case
        .api(&route(&challenge, "/done"), Some(&ui), Some(&json!({})))
        .await;
    assert_eq!(StatusCode::NO_CONTENT, status);
    let (status, _, _) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::NOT_FOUND, status, "the done call ended it");
    case.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_management_challenge_takes_only_the_ui_client_s_token() {
    let case = Case::start().await;
    let challenge = to_manage(&case).await;
    let other = case.token("other", "system/interaction").await;
    let (status, _, refused) = case.api(&route(&challenge, ""), Some(&other), None).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{refused}");
    let (status, _, _) = case
        .api(
            &route(&challenge, "/forget"),
            Some(&other),
            Some(&json!({})),
        )
        .await;
    assert_eq!(StatusCode::FORBIDDEN, status);
    case.smart.stop().await;
}
