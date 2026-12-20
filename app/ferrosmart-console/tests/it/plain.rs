// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A decision posted by a browser that runs no script: a plain form post
//! with the session's token in `_token` and no Inertia header gets the same
//! outcome as an Inertia visit, and a redirect is a `303` (RFC 9110
//! §15.4.4, RFC 9700 §4.12; `docs/architecture.md` 13.34).

use laravel::testing::{MakesHttpRequests as _, TestResponse};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, ResponseTemplate};

use crate::support::{CHALLENGE, Console, login};

const BACK: &str = "https://smart.example.org/interaction/return?verifier=synthetic";

/// A form's fields, in the order the page writes them.
type Fields<'a> = &'a [(&'a str, &'a str)];

/// The sign-in page as a browser first loads it, and the session token its
/// forms carry.
async fn page(console: &Console) -> (TestResponse, String) {
    console.challenge(200, login(None)).await;
    let page = console
        .app
        .get(format!("/interaction?challenge={CHALLENGE}"))
        .await;
    let html = page.text();
    let token = html
        .split_once("name=\"csrf-token\" content=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(token, _)| token.to_owned())
        .expect("the page carries the session's token");
    page.assert_inertia().equals("csrfToken", token.as_str());
    (page, token)
}

/// Posts `fields` to `to` as a browser without script does: a form, the
/// token in `_token`, no Inertia header, and no `Sec-Fetch-Site` that
/// vouches for the origin.
async fn post_plain(console: &Console, to: &str, fields: &[(&str, &str)]) -> TestResponse {
    let (page, token) = page(console).await;
    let mut form: Vec<(&str, &str)> = fields.to_vec();
    form.push(("_token", &token));
    console
        .app
        .post(to)
        .with_cookies_from(&page)
        .header("sec-fetch-site", "cross-site")
        .form(form)
        .await
}

#[tokio::test]
async fn each_decision_posted_without_script_is_a_303_to_where_ferrosmart_sends_the_browser() {
    let decisions: [(&str, &str, Fields); 6] = [
        ("login", "/interaction/login", &[("upstream", "hospital")]),
        ("accept", "/interaction/consent", &[("decision", "accept")]),
        ("reject", "/interaction/consent", &[("decision", "reject")]),
        ("accept", "/interaction/logout", &[("decision", "accept")]),
        ("reject", "/interaction/logout", &[("decision", "reject")]),
        ("reject", "/interaction/step-up", &[]),
    ];
    for (tail, to, fields) in decisions {
        let console = Console::start().await.expect("the console starts");
        console
            .decision(tail, 200, serde_json::json!({ "redirect_to": BACK }))
            .await;
        let mut form = vec![("challenge", CHALLENGE)];
        form.extend_from_slice(fields);
        let answer = post_plain(&console, to, &form).await;
        answer.assert_status(303);
        answer.assert_header("location", BACK);
        answer.assert_header_missing("x-inertia-location");
    }
}

#[tokio::test]
async fn an_allow_posted_without_script_carries_the_kept_scopes_and_remember() {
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
    let answer = post_plain(
        &console,
        "/interaction/consent",
        &[
            ("challenge", CHALLENGE),
            ("decision", "accept"),
            ("scope[]", "patient/Observation.rs"),
            ("scope[]", "patient/Condition.rs"),
            ("remember", "1"),
            ("decides", "1"),
        ],
    )
    .await;
    answer.assert_status(303);
    answer.assert_header("location", BACK);
}

#[tokio::test]
async fn a_refused_choice_posted_without_script_is_a_303_back_to_the_page_with_a_notice() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision(
            "login",
            400,
            serde_json::json!({ "error": "invalid_request" }),
        )
        .await;
    let answer = post_plain(
        &console,
        "/interaction/login",
        &[("challenge", CHALLENGE), ("upstream", "elsewhere")],
    )
    .await;
    answer.assert_status(303);
    answer.assert_header(
        "location",
        format!("/interaction?challenge={CHALLENGE}").as_str(),
    );
    answer.assert_session_has("notice", "choiceRefused");
}

#[tokio::test]
async fn a_decision_posted_without_script_and_without_the_token_is_refused() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision("accept", 200, serde_json::json!({ "redirect_to": BACK }))
        .await;
    let (page, _) = page(&console).await;
    let answer = console
        .app
        .post("/interaction/logout")
        .with_cookies_from(&page)
        .header("sec-fetch-site", "cross-site")
        .form(vec![("challenge", CHALLENGE), ("decision", "accept")])
        .await;
    answer.assert_status(403);
    let posted = console
        .smart
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|request| {
            request.method.as_str() == "POST" && request.url.path().starts_with("/interaction")
        })
        .count();
    assert_eq!(posted, 0, "nothing reached FerroSMART");
}
