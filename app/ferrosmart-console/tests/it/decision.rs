// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A choice is passed on to FerroSMART, and the browser goes where
//! FerroSMART answers (`docs/architecture.md` 13.34).

use std::collections::BTreeMap;

use laravel::testing::MakesHttpRequests as _;

use crate::support::{CHALLENGE, Console};

const BACK: &str = "https://smart.example.org/interaction/return?verifier=synthetic";

#[tokio::test]
async fn a_chosen_provider_sends_the_browser_back_to_ferrosmart() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision("login", 200, serde_json::json!({ "redirect_to": BACK }))
        .await;
    let answer = console
        .app
        .post("/interaction/login")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("upstream", "hospital"),
        ]))
        .await;
    answer.assert_status(409);
    answer.assert_header("x-inertia-location", BACK);
}

#[tokio::test]
async fn a_refused_provider_goes_back_to_the_chooser_with_a_notice() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision(
            "login",
            400,
            serde_json::json!({ "error": "invalid_request" }),
        )
        .await;
    let answer = console
        .app
        .post("/interaction/login")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("upstream", "elsewhere"),
        ]))
        .await;
    answer.assert_redirect_to(format!("/interaction?challenge={CHALLENGE}"));
    answer.assert_session_has("notice", "choiceRefused");
}

#[tokio::test]
async fn a_confirmed_and_a_refused_logout_each_go_where_ferrosmart_answers() {
    for (decision, tail) in [("accept", "accept"), ("reject", "reject")] {
        let console = Console::start().await.expect("the console starts");
        console
            .decision(tail, 200, serde_json::json!({ "redirect_to": BACK }))
            .await;
        let answer = console
            .app
            .post("/interaction/logout")
            .header("sec-fetch-site", "same-origin")
            .header("x-inertia", "true")
            .form(BTreeMap::from([
                ("challenge", CHALLENGE),
                ("decision", decision),
            ]))
            .await;
        answer.assert_header("x-inertia-location", BACK);
    }
}

#[tokio::test]
async fn a_used_challenge_at_the_decision_draws_the_ended_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision("accept", 404, serde_json::json!({ "error": "not_found" }))
        .await;
    let answer = console
        .app
        .post("/interaction/logout")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "accept"),
        ]))
        .await;
    answer.assert_inertia().component("Auth/Ended");
}

#[tokio::test]
async fn a_decision_without_its_challenge_is_refused_by_validation() {
    let console = Console::start().await.expect("the console starts");
    let answer = console
        .app
        .post("/interaction/logout")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([("decision", "accept")]))
        .await;
    answer.assert_redirect();
    let posted = console
        .smart
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|request| request.url.path().starts_with("/interaction"))
        .count();
    assert_eq!(posted, 0, "nothing reached FerroSMART");
}
