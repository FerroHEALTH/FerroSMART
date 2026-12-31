// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A login too weak for its request, offered a stronger provider through the
//! interaction API before the request is refused (`docs/architecture.md`
//! §13.28, §13.34, #1305): the `login` challenge with `step_up`, a second
//! login there, and the reject that sends the app the refusal of the check.
//! No specification governs the second chance: our own design.

use super::interaction::recorded;
use super::interaction_context::holds_answer;
use super::interaction_login::{over_two, to_login};
use super::*;
use crate::interface::route;

/// Logs the request of `challenge` in at the provider `upstream` through the
/// UI, its ID Token naming `acr`, and returns where the callback sends the
/// browser.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn logged_in(
    smart: &Smart,
    (cookie, challenge, ui): (&str, &str, &str),
    (upstream, provider, acr): (&str, &Provider, &str),
) -> Url {
    let (status, _, decided) = smart
        .api(
            &route(challenge, "/login"),
            Some(ui),
            Some(&json!({ "upstream": upstream })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let (status, headers) = smart
        .back(
            decided.get("redirect_to").expect("a redirect_to"),
            Some(cookie),
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the browser is sent on");
    let departed = location(&headers);
    provider
        .answer_claims(&json!({
            "sub": "synthetic-person", "roles": ["clinician"],
            "fhir_user": PERSON,
            "nonce": param(&departed, "nonce").expect("a nonce"),
            "acr": acr,
        }))
        .await;
    let callback = format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(&departed, "state").expect("a state")
    );
    let (status, headers, page) = smart.get(&callback, Some(cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{page}");
    location(&headers)
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_weak_login_is_offered_a_stronger_provider_and_a_login_there_goes_on() {
    let (smart, patients, _dir) = over_two().await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = to_login(&smart).await;
    let held = (cookie.as_str(), challenge.as_str(), ui.as_str());
    let weak = ("idp", &smart.provider, "urn:synthetic:loa:low");
    let back = logged_in(&smart, held, weak).await;
    assert!(
        back.as_str().starts_with("https://ui.example.org/consent"),
        "back to the UI, never the app: {back}"
    );
    let stepping = param(&back, "challenge").expect("a step-up challenge");

    let (status, _, shown) = smart.api(&route(&stepping, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    holds_answer(
        &smart,
        ("get", "/interaction/challenges/{challenge}"),
        (status, shown.clone()),
    )
    .await;
    assert_eq!(json!("login"), shown["kind"]);
    assert_eq!(
        json!({ "reached": "low", "needed": "substantial" }),
        shown["step_up"]
    );
    let names: Vec<&Value> = shown["upstreams"]
        .as_array()
        .expect("the providers")
        .iter()
        .map(|upstream| &upstream["name"])
        .collect();
    assert_eq!(
        vec![&json!("patients")],
        names,
        "the provider used is left out"
    );

    let (status, _, refused) = smart
        .api(
            &route(&stepping, "/login"),
            Some(&ui),
            Some(&json!({ "upstream": "idp" })),
        )
        .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "the provider used is not offered again: {refused}"
    );

    let stronger = ("patients", &patients, "urn:synthetic:loa:substantial");
    let held = (cookie.as_str(), stepping.as_str(), ui.as_str());
    let next = logged_in(&smart, held, stronger).await;
    assert_eq!("/consent", next.path(), "the stronger login goes on");
    smart.stop().await;
}

#[tokio::test]
async fn a_rejected_step_up_sends_the_app_the_refusal_of_the_check() {
    let (smart, _patients, _dir) = over_two().await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = to_login(&smart).await;
    let held = (cookie.as_str(), challenge.as_str(), ui.as_str());
    let weak = ("idp", &smart.provider, "urn:synthetic:loa:low");
    let back = logged_in(&smart, held, weak).await;
    let stepping = param(&back, "challenge").expect("a step-up challenge");
    let (status, _, decided) = smart
        .api(&route(&stepping, "/reject"), Some(&ui), None)
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let (status, headers) = smart
        .back(
            decided.get("redirect_to").expect("a redirect_to"),
            Some(&cookie),
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the browser is sent on");
    let app = location(&headers);
    assert_eq!(
        REDIRECT,
        format!("{}{}", app.origin().ascii_serialization(), app.path())
    );
    // NOTE: RFC 6749 §4.1.2.1, the deployment's floor unmet is a denial of access.
    assert_eq!(Some(String::from("access_denied")), param(&app, "error"));
    assert_eq!(1, recorded(&smart, "interaction-rejected").await.len());
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_weak_login_with_no_stronger_provider_is_refused_at_once() {
    let smart = Smart::serving(Over::default()).await;
    let path = authorize_path(&[("scope", "openid fhirUser user/Observation.rs")]);
    let (status, headers, body) = smart.get(&path, None).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer_claims(&json!({
            "sub": "synthetic-person", "roles": ["clinician"],
            "fhir_user": PERSON,
            "nonce": param(&upstream, "nonce").expect("a nonce"),
            "acr": "urn:synthetic:loa:low",
        }))
        .await;
    let callback = format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, page) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{page}");
    let app = location(&headers);
    assert_eq!(
        REDIRECT,
        format!("{}{}", app.origin().ascii_serialization(), app.path()),
        "one provider, so the app hears at once"
    );
    assert_eq!(Some(String::from("access_denied")), param(&app, "error"));
    smart.stop().await;
}
