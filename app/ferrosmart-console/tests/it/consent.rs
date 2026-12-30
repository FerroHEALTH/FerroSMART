// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The consent page of a `consent` challenge and the decision it posts
//! (`docs/architecture.md` 13.34, The decision; 13.6 item 3).

use std::collections::BTreeMap;

use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, ResponseTemplate};

use crate::support::{CHALLENGE, Console, consent};

const BACK: &str = "https://smart.example.org/interaction/return?verifier=synthetic";

fn at() -> String {
    format!("/interaction?challenge={CHALLENGE}")
}

#[tokio::test]
async fn a_consent_challenge_draws_the_resource_scopes_apart_from_the_fixed_ones() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, consent(None)).await;
    let page = console.app.get(at()).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/Consent")
        .equals("consent.challenge", CHALLENGE)
        .equals("consent.app.name", "Ward Board")
        .equals("consent.app.registeredByAdmin", true)
        .equals("consent.person", "Sam Example")
        .equals("consent.asksConsent", true)
        .equals("consent.inContext", serde_json::Value::Null)
        .equals("consent.scopes.0.scope", "patient/Observation.rs")
        .equals("consent.scopes.0.operations.1", "zoeken")
        .equals("consent.scopes.1.scope", "patient/Condition.rs")
        .equals("consent.fixed.0.scope", "openid")
        .equals("consent.fixed.1.scope", "online_access")
        .equals("consent.lasting", "online")
        .equals("consent.rememberAllowed", true)
        .equals("consent.fhirUserUnknown", false)
        .equals("consent.consentText", "Synthetic consent text.")
        .equals("consent.app.policy", "https://wardboard.example/privacy")
        .equals("locale", "nl");
}

// NOTE: RFC 7591 §5, an app that registered itself vouches for its own metadata, so the page
// has to know it from an app an administrator registered.
#[tokio::test]
async fn an_app_that_registered_itself_reaches_the_consent_page_as_such() {
    let console = Console::start().await.expect("the console starts");
    let mut document = consent(None);
    document["client"]["registered_by"] = serde_json::json!("self");
    document["remember_allowed"] = serde_json::json!(false);
    console.challenge(200, document).await;
    console
        .app
        .get(at())
        .await
        .assert_inertia()
        .component("Auth/Consent")
        .equals("consent.app.registeredByAdmin", false)
        .equals("consent.rememberAllowed", false);
}

#[tokio::test]
async fn an_https_logo_is_drawn_and_its_origin_alone_joins_img_src() {
    let console = Console::start().await.expect("the console starts");
    console
        .challenge(200, consent(Some("https://cdn.wardboard.example/logo.png")))
        .await;
    let page = console.app.get(at()).await;
    page.assert_inertia()
        .equals("consent.app.logo", "https://cdn.wardboard.example/logo.png");
    let policy = page
        .header("content-security-policy")
        .expect("a policy")
        .to_owned();
    assert!(
        policy.contains("img-src 'self' data: https://cdn.wardboard.example;"),
        "{policy}"
    );
}

#[tokio::test]
async fn a_logo_of_another_scheme_is_not_drawn_and_img_src_stays_the_consoles() {
    let console = Console::start().await.expect("the console starts");
    console
        .challenge(200, consent(Some("http://cdn.wardboard.example/logo.png")))
        .await;
    let page = console.app.get(at()).await;
    page.assert_inertia()
        .equals("consent.app.logo", serde_json::Value::Null);
    let policy = page
        .header("content-security-policy")
        .expect("a policy")
        .to_owned();
    assert!(policy.contains("img-src 'self' data:;"), "{policy}");
}

#[tokio::test]
async fn allow_posts_the_kept_scopes_and_remember_and_sends_the_browser_on() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("POST"))
        .and(path(format!("/interaction/challenges/{CHALLENGE}/accept")))
        .and(body_json(serde_json::json!({
            "scope": "patient/Observation.rs patient/Condition.rs",
            "remember": true,
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "redirect_to": BACK })),
        )
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .form(vec![
            ("challenge", CHALLENGE),
            ("decision", "accept"),
            ("scope[]", "patient/Observation.rs"),
            ("scope[]", "patient/Condition.rs"),
            ("remember", "1"),
            ("decides", "1"),
        ])
        .await;
    answer.assert_header("x-inertia-location", BACK);
}

#[tokio::test]
async fn allow_with_every_scope_unticked_posts_an_empty_scope_and_no_remember() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("POST"))
        .and(path(format!("/interaction/challenges/{CHALLENGE}/accept")))
        .and(body_json(
            serde_json::json!({ "scope": "", "remember": false }),
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "redirect_to": BACK })),
        )
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "accept"),
            ("decides", "1"),
        ]))
        .await;
    answer.assert_header("x-inertia-location", BACK);
}

#[tokio::test]
async fn deny_posts_a_reject_and_sends_the_browser_on() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision("reject", 200, serde_json::json!({ "redirect_to": BACK }))
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "reject"),
        ]))
        .await;
    answer.assert_header("x-inertia-location", BACK);
}

#[tokio::test]
async fn a_refused_allow_goes_back_to_the_live_consent_with_a_notice() {
    for error in ["invalid_scope", "invalid_request"] {
        let console = Console::start().await.expect("the console starts");
        console
            .decision("accept", 400, serde_json::json!({ "error": error }))
            .await;
        let answer = console
            .app
            .post("/interaction/consent")
            .header("sec-fetch-site", "same-origin")
            .form(BTreeMap::from([
                ("challenge", CHALLENGE),
                ("decision", "accept"),
                ("scope[]", "patient/Patient.rs"),
            ]))
            .await;
        answer.assert_redirect_to(format!("/interaction?challenge={CHALLENGE}"));
        answer.assert_session_has("notice", "consentRefused");
    }
}

#[tokio::test]
async fn a_used_consent_challenge_draws_the_ended_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision("accept", 404, serde_json::json!({ "error": "not_found" }))
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "accept"),
        ]))
        .await;
    answer.assert_inertia().component("Auth/Ended");
}

#[tokio::test]
async fn a_failing_ferrosmart_at_the_decision_draws_the_unavailable_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision(
            "reject",
            500,
            serde_json::json!({ "error": "server_error" }),
        )
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "reject"),
        ]))
        .await;
    answer.assert_inertia().component("Auth/Unavailable");
}

// NOTE: docs/architecture.md 13.6 item 9, the person is told when the app asked
// who they are and no single record of theirs is known.
#[tokio::test]
async fn an_unknown_fhir_user_reaches_the_page() {
    let console = Console::start().await.expect("the console starts");
    let mut document = consent(None);
    document["fhir_user_unknown"] = serde_json::json!(true);
    console.challenge(200, document).await;
    let page = console.app.get(at()).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/Consent")
        .equals("consent.fhirUserUnknown", true);
}

// NOTE: docs/architecture.md 13.6 item 4, the person is told when the app gets
// their old record because the one it was merged into could not be opened.
#[tokio::test]
async fn a_merged_own_record_reaches_the_page() {
    let console = Console::start().await.expect("the console starts");
    let mut document = consent(None);
    document["own_record_merged"] = serde_json::json!(true);
    console.challenge(200, document).await;
    let page = console.app.get(at()).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/Consent")
        .equals("consent.ownRecordMerged", true);
}

// NOTE: docs/architecture.md 13.6 item 16, the record server decides which records the
// person opens, so the page asks for a number and offers to remember nothing.
#[tokio::test]
async fn a_representative_s_consent_reaches_the_page_as_one() {
    let console = Console::start().await.expect("the console starts");
    let mut document = consent(None);
    document["representative"] = serde_json::json!(true);
    document["remember_allowed"] = serde_json::json!(false);
    console.challenge(200, document).await;
    let page = console.app.get(at()).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/Consent")
        .equals("consent.representative", true)
        .equals("consent.rememberAllowed", false);
}

// NOTE: docs/architecture.md 13.6 item 6, a remembered consent the request still
// asks about reaches the page with the scopes it kept.
#[tokio::test]
async fn a_remembered_consent_reaches_the_page_with_the_scopes_it_kept() {
    let console = Console::start().await.expect("the console starts");
    let mut document = consent(None);
    document["remembered"] = serde_json::json!(true);
    document["remembered_scopes"] = serde_json::json!(["openid", "patient/Observation.rs"]);
    console.challenge(200, document).await;
    let page = console.app.get(at()).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/Consent")
        .equals("consent.remembered", true)
        .equals("consent.rememberedScopes.0", "openid")
        .equals("consent.rememberedScopes.1", "patient/Observation.rs");
}
