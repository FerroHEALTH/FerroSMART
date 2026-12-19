// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The step-up page of a `login` challenge whose login fell short of the
//! level of assurance its request needs (`docs/architecture.md` 13.28,
//! 13.34, The step-up).

use std::collections::BTreeMap;

use laravel::testing::MakesHttpRequests as _;

use crate::support::{CHALLENGE, Console, login};

const BACK: &str = "https://smart.example.org/interaction/return?verifier=synthetic";

fn stepping(reached: Option<&str>) -> serde_json::Value {
    let mut document = login(None);
    document["upstreams"] = serde_json::json!([
        { "name": "strong", "label": "Hospital account with second step", "protocol": "oidc" },
        { "name": "wallet", "label": "EUDI Wallet", "protocol": "openid4vp" },
    ]);
    document["step_up"] = serde_json::json!({ "reached": reached, "needed": "substantial" });
    document
}

#[tokio::test]
async fn a_step_up_challenge_draws_the_levels_and_the_stronger_providers() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, stepping(Some("low"))).await;
    let page = console
        .app
        .get(format!("/interaction?challenge={CHALLENGE}"))
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/StepUp")
        .equals("stepUp.challenge", CHALLENGE)
        .equals("stepUp.app.name", "Ward Board")
        .equals("stepUp.reached", "low")
        .equals("stepUp.needed", "substantial")
        .equals("stepUp.ways.0.name", "strong")
        .equals("stepUp.ways.1.wallet", true);
}

#[tokio::test]
async fn a_login_value_no_map_names_draws_no_level_reached() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, stepping(None)).await;
    let page = console
        .app
        .get(format!("/interaction?challenge={CHALLENGE}"))
        .await;
    page.assert_inertia()
        .component("Auth/StepUp")
        .equals("stepUp.reached", serde_json::Value::Null);
}

#[tokio::test]
async fn a_plain_login_challenge_still_draws_the_chooser() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, login(None)).await;
    let page = console
        .app
        .get(format!("/interaction?challenge={CHALLENGE}"))
        .await;
    page.assert_inertia().component("Auth/SignIn");
}

#[tokio::test]
async fn cancel_rejects_the_step_up_and_sends_the_browser_on() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision("reject", 200, serde_json::json!({ "redirect_to": BACK }))
        .await;
    let answer = console
        .app
        .post("/interaction/step-up")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .form(BTreeMap::from([("challenge", CHALLENGE)]))
        .await;
    answer.assert_header("x-inertia-location", BACK);
}

#[tokio::test]
async fn a_refused_cancel_goes_back_to_the_live_page_with_a_notice() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision(
            "reject",
            400,
            serde_json::json!({ "error": "invalid_request" }),
        )
        .await;
    let answer = console
        .app
        .post("/interaction/step-up")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([("challenge", CHALLENGE)]))
        .await;
    answer.assert_redirect_to(format!("/interaction?challenge={CHALLENGE}"));
    answer.assert_session_has("notice", "choiceRefused");
}

#[tokio::test]
async fn a_used_step_up_challenge_draws_the_ended_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision("reject", 404, serde_json::json!({ "error": "not_found" }))
        .await;
    let answer = console
        .app
        .post("/interaction/step-up")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([("challenge", CHALLENGE)]))
        .await;
    answer.assert_inertia().component("Auth/Ended");
}
