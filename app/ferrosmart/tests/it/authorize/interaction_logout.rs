// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The logout confirmation through the interaction API
//! (`docs/architecture.md` §13.34, #828): after the checks of OpenID
//! Connect RP-Initiated Logout 1.0 §2 and §3, a `logout` challenge whose
//! accept ends the person's online grants and goes on to the upstream
//! logout, and whose reject keeps them, each through the logout cookie. No
//! specification governs the API: our own design.

use ferrosmart::logout::end_session::LOGOUT_COOKIE;

use super::interaction::{error_code, recorded};
use super::interaction_context::holds_answer;
use super::*;
use crate::interface::route;

/// Runs an authorization for `scope` through the UI and returns the ID Token
/// issued.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn id_token(smart: &Smart, ui: &str, scope: &str) -> String {
    let path = authorize_path(&[("scope", scope)]);
    let (_, headers, _) = smart.get(&path, None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=c&state={}",
        param(&upstream, "state").expect("a state")
    );
    smart.get(&callback, Some(&cookie)).await;
    let (_, headers, _) = smart.get("/consent", Some(&cookie)).await;
    let challenge = param(&location(&headers), "challenge").expect("a challenge");
    let (_, _, decided) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(ui),
            Some(&json!({ "scope": "user/Observation.rs" })),
        )
        .await;
    let (_, headers) = smart
        .back(
            decided.get("redirect_to").expect("a redirect_to"),
            Some(&cookie),
        )
        .await;
    let code = param(&location(&headers), "code").expect("a code");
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
    body.get("id_token")
        .and_then(Value::as_str)
        .expect("an ID Token")
        .to_owned()
}

/// Asks for the logout with `hint` and returns the logout cookie and the
/// challenge the browser carries to the UI.
async fn to_logout(smart: &Smart, hint: &str) -> (String, String) {
    to_logout_with(
        smart,
        &[
            ("id_token_hint", hint),
            ("post_logout_redirect_uri", POST_LOGOUT),
            ("state", "synthetic-logout-state"),
        ],
    )
    .await
}

/// Asks for the logout with the end-session parameters `pairs` and returns
/// the logout cookie and the challenge the browser carries to the UI.
pub(super) async fn to_logout_with(smart: &Smart, pairs: &[(&str, &str)]) -> (String, String) {
    let path = format!(
        "/logout?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    );
    let (status, headers, page) = smart.get(&path, None).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "never the page: {page}");
    let ui = location(&headers);
    assert!(
        ui.as_str().starts_with("https://ui.example.org/consent"),
        "{ui}"
    );
    let cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| value.strip_prefix(&format!("{LOGOUT_COOKIE}=")))
        .and_then(|rest| rest.split(';').next())
        .expect("the logout cookie")
        .to_owned();
    (cookie, param(&ui, "challenge").expect("a challenge"))
}

/// Follows `redirect_to` with the logout cookie `cookie`, if any.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn back(
    smart: &Smart,
    redirect_to: &Value,
    cookie: Option<&str>,
) -> (StatusCode, http::HeaderMap) {
    let url = Url::parse(redirect_to.as_str().expect("a redirect_to")).expect("a URL");
    let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, format!("{LOGOUT_COOKIE}={cookie}"));
    }
    let (status, headers, _) = smart
        .send(request.body(Body::empty()).expect("a request"))
        .await;
    (status, headers)
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_accepted_logout_goes_on_to_the_upstream_logout() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    let hint = id_token(&smart, &ui, SCOPE).await;
    let (cookie, challenge) = to_logout(&smart, &hint).await;

    let (status, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    holds_answer(
        &smart,
        ("get", "/interaction/challenges/{challenge}"),
        (status, shown.clone()),
    )
    .await;
    assert_eq!(json!("logout"), shown["kind"]);
    assert_eq!(json!("app"), shown["client_id"]);
    assert_eq!(json!(true), shown["person_known"]);
    assert_eq!(json!(true), shown["returns_to_app"]);
    for suffix in ["/patients?name=x", "/login"] {
        let body = (suffix == "/login").then(|| json!({ "upstream": "idp" }));
        let (status, _, _) = smart
            .api(&route(&challenge, suffix), Some(&ui), body.as_ref())
            .await;
        assert_eq!(
            StatusCode::NOT_FOUND,
            status,
            "{suffix} takes no logout challenge"
        );
    }

    let (status, _, decided) = smart
        .api(&route(&challenge, "/accept"), Some(&ui), Some(&json!({})))
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let redirect_to = decided.get("redirect_to").expect("a redirect_to");
    let (status, headers) = back(&smart, redirect_to, None).await;
    assert_eq!(
        "other_browser",
        error_code(status, &headers),
        "another browser"
    );
    let (status, headers) = back(&smart, redirect_to, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let upstream = location(&headers);
    assert!(
        upstream.as_str().starts_with(&smart.provider.server.uri()),
        "on to the provider's logout: {upstream}"
    );
    let (status, headers) = back(&smart, redirect_to, Some(&cookie)).await;
    assert_eq!(
        "lapsed",
        error_code(status, &headers),
        "a verifier is used once"
    );
    let (status, _, _) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::NOT_FOUND, status, "a used challenge");
    assert!(
        events(&records(&smart.store).await).contains(&String::from("logged-out")),
        "the logout is recorded"
    );
    assert_eq!(2, recorded(&smart, "interaction-accepted").await.len());
    smart.stop().await;
}

#[tokio::test]
async fn a_rejected_logout_keeps_the_grants() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    let hint = id_token(&smart, &ui, SCOPE).await;
    let (cookie, challenge) = to_logout(&smart, &hint).await;
    let (status, _, decided) = smart
        .api(&route(&challenge, "/reject"), Some(&ui), None)
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let (status, headers) = back(
        &smart,
        decided.get("redirect_to").expect("a redirect_to"),
        Some(&cookie),
    )
    .await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    assert_eq!(
        "https://ui.example.org/stayed",
        location(&headers).as_str(),
        "the UI's stayed page"
    );
    assert!(
        !events(&records(&smart.store).await).contains(&String::from("logged-out")),
        "nothing ended"
    );
    assert_eq!(1, recorded(&smart, "interaction-rejected").await.len());
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_logout_challenge_lists_each_app_and_whether_the_logout_stops_it() {
    for (refresh, stops) in [("online_access", true), ("offline_access", false)] {
        let smart = Smart::serving(Over {
            grants: "[\"authorization_code\", \"refresh_token\"]",
            ceiling: "[\"openid\", \"fhirUser\", \"online_access\", \"offline_access\", \
                      \"user/Observation.rs\"]",
            role: "[\"user/Observation.rs\"]",
            scope: SCOPE,
            ..Over::default()
        })
        .await;
        let ui = smart.token("ui", "system/interaction").await;
        let scope = format!("{SCOPE} {refresh}");
        let hint = id_token(&smart, &ui, &scope).await;
        let (_, challenge) = to_logout(&smart, &hint).await;
        let (status, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
        assert_eq!(StatusCode::OK, status, "{shown}");
        assert_eq!(
            json!([{ "client_id": "app", "client_name": "Synthetic App", "stops": stops }]),
            shown["apps"],
            "{refresh}"
        );
        holds_answer(
            &smart,
            ("get", "/interaction/challenges/{challenge}"),
            (status, shown),
        )
        .await;
        smart.stop().await;
    }
}

#[tokio::test]
async fn a_logout_with_no_hint_lists_no_app() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    id_token(&smart, &ui, SCOPE).await;
    let (status, headers, page) = smart.get("/logout", None).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "never the page: {page}");
    let challenge = param(&location(&headers), "challenge").expect("a challenge");
    let (status, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    assert_eq!(json!(false), shown["person_known"]);
    assert_eq!(
        json!([]),
        shown["apps"],
        "an unknown person's apps stay unnamed"
    );
    smart.stop().await;
}
