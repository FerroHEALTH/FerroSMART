// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What every answer keeps: no token, `no-store`, no referrer, no framing,
//! the CSP with this request's nonce and a `form-action` that admits
//! FerroSMART, and history encryption on every page.

use laravel::testing::{MakesHttpRequests as _, TestResponse};

use crate::support::{ACCESS, CHALLENGE, Console, carried, login};

async fn answers(console: &Console) -> Vec<TestResponse> {
    console.challenge(200, login(None)).await;
    vec![
        console
            .app
            .get(format!("/interaction?challenge={CHALLENGE}"))
            .await,
        console.app.get("/signed-out").await,
        console.app.get("/error?code=refused").await,
        console.app.get("/no-such-page").await,
    ]
}

#[tokio::test]
async fn no_answer_carries_the_consoles_token() {
    let console = Console::start().await.expect("the console starts");
    for answer in answers(&console).await {
        let carried = carried(&answer);
        assert!(
            !carried.contains(ACCESS),
            "a token reached the browser: {carried}"
        );
    }
}

#[tokio::test]
async fn every_answer_is_no_store_with_no_referrer_and_refuses_framing() {
    let console = Console::start().await.expect("the console starts");
    for answer in answers(&console).await {
        answer.assert_header("cache-control", "no-store");
        answer.assert_header("referrer-policy", "no-referrer");
        answer.assert_header("x-frame-options", "DENY");
        answer.assert_header("x-content-type-options", "nosniff");
    }
}

#[tokio::test]
async fn a_page_carries_its_nonce_and_a_form_action_that_admits_ferrosmart() {
    let console = Console::start().await.expect("the console starts");
    let page = console.app.get("/signed-out").await;
    page.assert_ok();
    let policy = page
        .header("content-security-policy")
        .expect("a policy")
        .to_owned();
    let nonce = policy
        .split("'nonce-")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .expect("a nonce");
    assert!(policy.contains("object-src 'none'"), "{policy}");
    assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
    let issuer = url::Url::parse(&console.smart.uri()).expect("an issuer");
    let origin = issuer.origin().ascii_serialization();
    assert!(
        policy.contains(&format!("form-action 'self' {origin};")),
        "{policy}"
    );
    page.assert_see(&format!("nonce=\"{nonce}\""));
}

#[tokio::test]
async fn every_page_encrypts_its_history() {
    let console = Console::start().await.expect("the console starts");
    let page = console.app.get("/signed-out").await;
    assert!(
        page.assert_inertia().page().encrypt_history,
        "the page encrypts its history"
    );
}

#[tokio::test]
async fn a_form_another_site_posts_reaches_nothing() {
    let console = Console::start().await.expect("the console starts");
    let forged = console
        .app
        .post("/interaction/login")
        .header("sec-fetch-site", "cross-site")
        .form(std::collections::BTreeMap::from([
            ("challenge", CHALLENGE),
            ("upstream", "hospital"),
        ]))
        .await;
    forged.assert_status(403);
    let posted = console
        .smart
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|request| request.url.path().starts_with("/interaction"))
        .count();
    assert_eq!(posted, 0, "a cross-site form reached FerroSMART");
}
