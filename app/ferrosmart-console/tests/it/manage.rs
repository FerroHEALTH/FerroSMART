// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The connected apps page of a `manage` challenge and the changes it
//! posts (`docs/architecture.md` 13.34, The management page).

use std::collections::BTreeMap;

use laravel::testing::{MakesHttpRequests as _, TestResponse};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, ResponseTemplate};

use crate::support::{CHALLENGE, Console};

/// An invented person's management visit with two apps.
fn manage() -> serde_json::Value {
    serde_json::json!({
        "kind": "manage",
        "person": { "name": "Sam Example", "sub": "synthetic-subject-0123" },
        "locale": "nl",
        "apps": [
            {
                "client_id": "ward-board",
                "client_name": "Ward Board",
                "remembered": false,
                "servers": [
                    { "aud": "https://fhir.example.org", "scopes": [
                        { "scope": "openid", "fixed": true, "words": "Uw naam", "operations": [] },
                        { "scope": "user/Observation.rs", "fixed": false, "words": "Metingen", "operations": ["lezen", "zoeken"] },
                    ] },
                    { "aud": "https://openehr.example.org", "scopes": [
                        { "scope": "openid", "fixed": true, "words": "Uw naam", "operations": [] },
                    ] },
                ],
                "access": "online",
                "organisation": true,
                "first_party": false,
            },
            {
                "client_id": "med-review",
                "client_name": "Medication Review",
                "remembered": true,
                "servers": [],
                "access": null,
                "organisation": false,
                "first_party": false,
            },
        ],
        "recent_patients": 6,
        "access_token_lifetime": 90,
        "expires_at": 1_900_000_000,
    })
}

async fn post(console: &Console, to: &str, form: BTreeMap<&str, &str>) -> TestResponse {
    console
        .app
        .post(to)
        .header("sec-fetch-site", "same-origin")
        .form(form)
        .await
}

fn back() -> String {
    format!("/interaction?challenge={CHALLENGE}")
}

#[tokio::test]
async fn a_manage_challenge_draws_the_connected_apps_with_their_resource_scopes() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, manage()).await;
    let page = console.app.get(back()).await;
    page.assert_inertia()
        .component("Auth/ConnectedApps")
        .equals("apps.challenge", CHALLENGE)
        .equals("apps.subject", "synthetic-subject-0123")
        .equals("apps.recentPatients", 6)
        .equals("apps.endsWithin", 2)
        .equals("apps.apps.0.remembered", false)
        .equals("apps.apps.1.remembered", true)
        .equals("apps.apps.0.clientId", "ward-board")
        .equals("apps.apps.0.access", "online")
        .equals("apps.apps.0.organisation", true)
        .equals("apps.apps.0.servers.0.address", "https://fhir.example.org")
        .equals(
            "apps.apps.0.servers.0.scopes.0.scope",
            "user/Observation.rs",
        )
        .equals("apps.apps.0.servers.0.scopes.0.operations.1", "zoeken")
        .missing("apps.apps.0.servers.1")
        .equals("apps.apps.1.access", serde_json::Value::Null)
        .equals("locale", "nl");
}

#[tokio::test]
async fn disconnect_posts_the_app_and_goes_back_with_a_notice() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("POST"))
        .and(path(format!(
            "/interaction/challenges/{CHALLENGE}/disconnect"
        )))
        .and(body_json(serde_json::json!({ "client_id": "ward-board" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(manage()))
        .mount(&console.smart)
        .await;
    let answer = post(
        &console,
        "/interaction/disconnect",
        BTreeMap::from([("challenge", CHALLENGE), ("client_id", "ward-board")]),
    )
    .await;
    answer.assert_redirect_to(back());
    answer.assert_session_has("notice", "disconnected");
}

#[tokio::test]
async fn a_refused_disconnect_goes_back_to_the_live_page_with_its_notice() {
    for (status, error, notice) in [
        (403, "access_denied", "nothingHeld"),
        (400, "invalid_request", "changeRefused"),
    ] {
        let console = Console::start().await.expect("the console starts");
        console
            .decision("disconnect", status, serde_json::json!({ "error": error }))
            .await;
        let answer = post(
            &console,
            "/interaction/disconnect",
            BTreeMap::from([("challenge", CHALLENGE), ("client_id", "other")]),
        )
        .await;
        answer.assert_redirect_to(back());
        answer.assert_session_has("notice", notice);
    }
}

#[tokio::test]
async fn a_disconnect_on_a_lapsed_visit_draws_the_ended_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision(
            "disconnect",
            404,
            serde_json::json!({ "error": "not_found" }),
        )
        .await;
    let answer = post(
        &console,
        "/interaction/disconnect",
        BTreeMap::from([("challenge", CHALLENGE), ("client_id", "ward-board")]),
    )
    .await;
    answer.assert_inertia().component("Auth/Ended");
}

#[tokio::test]
async fn forget_goes_back_with_a_notice() {
    let console = Console::start().await.expect("the console starts");
    console.decision("forget", 200, manage()).await;
    let answer = post(
        &console,
        "/interaction/forget",
        BTreeMap::from([("challenge", CHALLENGE)]),
    )
    .await;
    answer.assert_redirect_to(back());
    answer.assert_session_has("notice", "forgotten");
}

#[tokio::test]
async fn a_failing_ferrosmart_at_forget_draws_the_unavailable_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision(
            "forget",
            500,
            serde_json::json!({ "error": "server_error" }),
        )
        .await;
    let answer = post(
        &console,
        "/interaction/forget",
        BTreeMap::from([("challenge", CHALLENGE)]),
    )
    .await;
    answer.assert_inertia().component("Auth/Unavailable");
}

#[tokio::test]
async fn done_ends_the_visit_and_draws_the_done_page() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("POST"))
        .and(path(format!("/interaction/challenges/{CHALLENGE}/done")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = post(
        &console,
        "/interaction/done",
        BTreeMap::from([("challenge", CHALLENGE)]),
    )
    .await;
    answer.assert_inertia().component("Auth/ManageDone");
}

#[tokio::test]
async fn done_on_a_lapsed_visit_still_draws_the_done_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision("done", 404, serde_json::json!({ "error": "not_found" }))
        .await;
    let answer = post(
        &console,
        "/interaction/done",
        BTreeMap::from([("challenge", CHALLENGE)]),
    )
    .await;
    answer.assert_inertia().component("Auth/ManageDone");
}

#[tokio::test]
async fn an_ask_to_disconnect_posts_nothing_and_opens_the_confirmation() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, manage()).await;
    let answer = post(
        &console,
        "/interaction/disconnect",
        BTreeMap::from([
            ("challenge", CHALLENGE),
            ("client_id", "med-review"),
            ("ask", "1"),
        ]),
    )
    .await;
    answer.assert_redirect_to(back());
    answer.assert_session_has("confirming", "med-review");
    let page = console.app.get(back()).with_cookies_from(&answer).await;
    page.assert_inertia()
        .component("Auth/ConnectedApps")
        .equals("apps.confirming", "med-review");
    let posted = console
        .smart
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|request| {
            request.method.as_str() == "POST" && request.url.path().ends_with("/disconnect")
        })
        .count();
    assert_eq!(posted, 0, "an ask disconnects nothing");
}

#[tokio::test]
async fn an_ask_for_an_app_the_page_does_not_list_opens_no_confirmation() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, manage()).await;
    let answer = post(
        &console,
        "/interaction/disconnect",
        BTreeMap::from([
            ("challenge", CHALLENGE),
            ("client_id", "elsewhere"),
            ("ask", "1"),
        ]),
    )
    .await;
    let page = console.app.get(back()).with_cookies_from(&answer).await;
    page.assert_inertia()
        .component("Auth/ConnectedApps")
        .equals("apps.confirming", serde_json::Value::Null);
}

#[tokio::test]
async fn the_page_opens_no_confirmation_unasked() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, manage()).await;
    let page = console.app.get(back()).await;
    page.assert_inertia()
        .equals("apps.confirming", serde_json::Value::Null);
}
