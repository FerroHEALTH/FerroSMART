// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The consent step through an external UI over the interaction API
//! (`docs/architecture.md` §13.34, #825): the challenge, the accept and the
//! reject as the UI's client, and the browser's return that checks the
//! verifier and the request cookie before the code is issued. No
//! specification governs the API: our own design.

use super::self_registered::{execute, registers_itself};
use super::*;

/// Returns the challenge route of `challenge` with `suffix`.
pub(super) fn route(challenge: &str, suffix: &str) -> String {
    format!("/interaction/challenges/{challenge}{suffix}")
}

/// Returns the fault code of the UI's error page the answer `status` and
/// `headers` send the browser to: a `303` to `error` beside the UI's URL
/// with the code alone in the query, uncached and with no Referer.
pub(super) fn error_code(status: StatusCode, headers: &http::HeaderMap) -> String {
    assert_eq!(StatusCode::SEE_OTHER, status, "the fault goes to the UI");
    let page = location(headers);
    assert_eq!(
        "https://ui.example.org/error",
        format!(
            "{}://{}{}",
            page.scheme(),
            page.host_str().unwrap_or_default(),
            page.path()
        ),
        "the UI's error page"
    );
    let pairs: Vec<(String, String)> = page.query_pairs().into_owned().collect();
    assert_eq!(1, pairs.len(), "the code alone: {page}");
    let (name, code) = pairs.first().expect("the code");
    assert_eq!("code", name, "{page}");
    assert_eq!(
        Some("no-store"),
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        "nothing cached"
    );
    assert_eq!(
        Some("no-referrer"),
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|value| value.to_str().ok()),
        "no Referer"
    );
    code.clone()
}

/// Returns the `AuditEvent` records of `smart` whose own event is `code`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn recorded(smart: &Smart, code: &str) -> Vec<Value> {
    records(&smart.store)
        .await
        .into_iter()
        .filter(|record| {
            events(std::slice::from_ref(record))
                .iter()
                .any(|event| event == code)
        })
        .collect()
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_challenge_shows_the_request_and_each_answer_holds_to_its_schema() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    let (_, challenge) = smart.to_challenge(&[]).await;
    let (_, _, document) = smart.get("/admin/openapi.json", None).await;
    let document: Value = serde_json::from_str(&document).expect("the OpenAPI document");
    let (status, headers, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    let answer = (status, headers.clone(), shown.clone());
    let template = "/interaction/challenges/{challenge}";
    crate::openapi::holds(&document, "get", template, "application/json", &answer);
    assert_eq!(
        Some("no-store"),
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
    );
    assert_eq!(json!("consent"), shown["kind"]);
    assert_eq!(json!("app"), shown["client"]["client_id"]);
    assert_eq!(json!("Synthetic App"), shown["client"]["client_name"]);
    assert_eq!(
        json!("https://app.example.org/privacy"),
        shown["client"]["policy_uri"]
    );
    assert_eq!(json!("admin"), shown["client"]["registered_by"]);
    assert_eq!(json!("Synthetic Clinician"), shown["person"]["name"]);
    assert_eq!(json!(RESOURCE), shown["aud"]);
    assert_eq!(json!(false), shown["remembered"]);
    assert_eq!(json!(true), shown["remember_allowed"]);
    assert_eq!(json!([]), shown["prompt"]);
    let scopes = shown["scopes"].as_array().expect("the offered scopes");
    let of = |scope: &str| {
        scopes
            .iter()
            .find(|offered| offered["scope"] == json!(scope))
            .cloned()
            .unwrap_or_else(|| panic!("{scope} is offered: {shown}"))
    };
    assert_eq!(json!(true), of("openid")["fixed"]);
    let observations = of("user/Observation.rs");
    assert_eq!(json!(false), observations["fixed"]);
    assert_eq!(2, observations["operations"].as_array().map_or(0, Vec::len));
    assert!(
        observations["words"]
            .as_str()
            .is_some_and(|words| !words.is_empty()),
        "{observations}"
    );
    assert!(
        !scopes
            .iter()
            .any(|offered| offered["scope"] == json!("user/Patient.rs")),
        "no role grants it, so it is not offered"
    );

    let (status, _, decided) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let accept = format!("{template}/accept");
    let answer = (status, http::HeaderMap::new(), decided.clone());
    crate::openapi::holds(&document, "post", &accept, "application/json", &answer);
    let (status, _, again) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(
        StatusCode::NOT_FOUND,
        status,
        "the accept used it up: {again}"
    );
    let answer = (status, http::HeaderMap::new(), again);
    crate::openapi::holds(&document, "get", template, "application/json", &answer);

    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_consent_step_runs_through_the_ui_and_the_code_names_it() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;

    let (status, _, decided) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let (status, _, again) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(
        StatusCode::NOT_FOUND,
        status,
        "the accept used it up: {again}"
    );

    let (status, headers) = smart.back(&decided["redirect_to"], Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let back = location(&headers);
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(Some(String::from("synthetic-state")), param(&back, "state"));
    let code = param(&back, "code").expect("a code");
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, _, body) = smart.post("/token", &exchange, None).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let body: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(json!(SCOPE), body["scope"], "the fixed scopes stay");

    let accepted = recorded(&smart, "interaction-accepted").await;
    assert_eq!(1, accepted.len(), "one acceptance recorded");
    let text = accepted[0].to_string();
    assert!(
        text.contains("\"ui\"") && text.contains("user/Observation.rs"),
        "{text}"
    );
    let issued = recorded(&smart, "authorization-code").await;
    let text = issued.first().expect("the code is recorded").to_string();
    assert!(
        text.contains("interaction_client") && text.contains("\"ui\""),
        "{text}"
    );
    assert_eq!(
        vec![String::from("page")],
        bases(&records(&smart.store).await)
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_rejected_challenge_sends_access_denied_back_and_is_recorded() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let (status, _, decided) = smart
        .api(&route(&challenge, "/reject"), Some(&ui), None)
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let (status, headers) = smart.back(&decided["redirect_to"], Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let back = location(&headers);
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(Some(String::from("access_denied")), param(&back, "error"));
    assert_eq!(None, param(&back, "code"));
    assert_eq!(1, recorded(&smart, "interaction-rejected").await.len());
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_unknown_expired_or_used_challenge_is_one_404() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, unknown) = smart
        .api(&route("synthetic-unknown-challenge", ""), Some(&ui), None)
        .await;
    assert_eq!(StatusCode::NOT_FOUND, status);
    assert_eq!(json!("not_found"), unknown["error"]);

    let (_, used) = smart.to_challenge(&[]).await;
    let (status, _, _) = smart.api(&route(&used, "/reject"), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status);
    for suffix in ["", "/accept", "/reject"] {
        let body = (suffix == "/accept").then(|| json!({}));
        let (status, _, answer) = smart
            .api(&route(&used, suffix), Some(&ui), body.as_ref())
            .await;
        assert_eq!(StatusCode::NOT_FOUND, status, "{suffix}");
        assert_eq!(unknown, answer, "one answer for each: {suffix}");
    }

    let (_, expired) = smart.to_challenge(&[]).await;
    execute(
        &smart,
        "UPDATE pending_authorization SET expires_at = now() - interval '1 second'",
    )
    .await
    .expect("the request lapses");
    let (status, _, answer) = smart.api(&route(&expired, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::NOT_FOUND, status);
    assert_eq!(unknown, answer, "an expired challenge answers the same");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_scope_outside_the_offer_is_refused_recorded_and_leaves_the_challenge_live() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    let (_, challenge) = smart.to_challenge(&[]).await;
    let accept = route(&challenge, "/accept");
    for scope in ["user/Patient.rs", "user/Observation.rs system/introspect"] {
        let (status, _, refused) = smart
            .api(&accept, Some(&ui), Some(&json!({ "scope": scope })))
            .await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{scope}");
        assert_eq!(json!("invalid_scope"), refused["error"], "{scope}");
    }
    let (status, _, refused) = smart
        .api(
            &accept,
            Some(&ui),
            Some(&json!({ "subject": "someone-else" })),
        )
        .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "the UI never names the person"
    );
    assert_eq!(json!("invalid_request"), refused["error"]);
    assert_eq!(2, recorded(&smart, "interaction-refused").await.len());
    let (status, _, _) = smart
        .api(
            &accept,
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "the challenge stayed live");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn remember_is_refused_for_an_app_that_registered_itself() {
    let smart = Smart::serving(Over::default()).await;
    registers_itself(&smart).await;
    let ui = smart.token("ui", "system/interaction").await;
    let (_, challenge) = smart.to_challenge(&[]).await;
    let (_, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(json!("self"), shown["client"]["registered_by"]);
    assert_eq!(json!(false), shown["remember_allowed"]);
    let (status, _, refused) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs", "remember": true })),
        )
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status);
    assert_eq!(json!("invalid_request"), refused["error"]);
    assert_eq!(1, recorded(&smart, "interaction-refused").await.len());
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn another_browser_is_refused_at_the_return_and_a_replayed_verifier_lapses() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let (_, _, decided) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs" })),
        )
        .await;
    let redirect_to = &decided["redirect_to"];
    let (status, headers) = smart.back(redirect_to, None).await;
    assert_eq!(
        "other_browser",
        error_code(status, &headers),
        "no cookie, another browser"
    );
    let (status, headers) = smart
        .back(redirect_to, Some("synthetic-other-request"))
        .await;
    assert_eq!(
        "other_browser",
        error_code(status, &headers),
        "another request's cookie"
    );
    let (status, headers) = smart.back(redirect_to, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the browser that began it");
    assert!(param(&location(&headers), "code").is_some());
    let (status, headers) = smart.back(redirect_to, Some(&cookie)).await;
    assert_eq!(
        "lapsed",
        error_code(status, &headers),
        "a verifier is used once"
    );
    smart.stop().await;
}

#[tokio::test]
async fn only_the_ui_client_with_its_scope_reaches_the_api() {
    let smart = Smart::serving(Over::default()).await;
    let (_, challenge) = smart.to_challenge(&[]).await;
    let path = route(&challenge, "");
    let (status, headers, _) = smart.api(&path, None, None).await;
    assert_eq!(StatusCode::UNAUTHORIZED, status);
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));
    let introspect = smart.token("other", "system/introspect").await;
    let (status, _, refused) = smart.api(&path, Some(&introspect), None).await;
    assert_eq!(
        StatusCode::FORBIDDEN,
        status,
        "a token without system/interaction"
    );
    assert_eq!(json!("insufficient_scope"), refused["error"]);
    let other = smart.token("other", "system/interaction").await;
    let (status, _, refused) = smart.api(&path, Some(&other), None).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "a token of another client");
    assert_eq!(json!("insufficient_scope"), refused["error"]);
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, _) = smart.api(&path, Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "the challenge is untouched");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn prompt_none_never_reaches_the_ui_and_prompt_consent_always_does() {
    let smart = Smart::serving(Over::default()).await;
    let (status, headers, _) = smart
        .get(
            &authorize_path(&[("scope", SCOPE), ("prompt", "none")]),
            None,
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let back = location(&headers);
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(Some(String::from("login_required")), param(&back, "error"));

    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let (_, _, decided) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs", "remember": true })),
        )
        .await;
    let (status, _) = smart.back(&decided["redirect_to"], Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let (_, back) = smart.login(&[]).await;
    assert!(back.as_str().starts_with(REDIRECT), "remembered: {back}");
    let (cookie, challenge) = smart.to_challenge(&[("prompt", "consent")]).await;
    let (_, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(json!(["consent"]), shown["prompt"]);
    assert_eq!(json!(true), shown["remembered"]);
    let (status, headers, _) = smart
        .post("/consent", &[("decision", "approve")], Some(&cookie))
        .await;
    // NOTE: #828, the built-in page's refusal of the decision is an error
    // challenge for the UI, never a code.
    assert_eq!(StatusCode::SEE_OTHER, status);
    let refused = location(&headers);
    assert!(
        refused.as_str().starts_with(UI) && param(&refused, "code").is_none(),
        "the built-in page takes no decision while the UI answers: {refused}"
    );
    let error = param(&refused, "challenge").expect("an error challenge");
    let (_, _, shown) = smart.api(&route(&error, ""), Some(&ui), None).await;
    assert_eq!(json!("bad_request"), shown["error"]);
    smart.stop().await;
}
