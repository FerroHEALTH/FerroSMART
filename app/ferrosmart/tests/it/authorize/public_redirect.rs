// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! No silent code for a public client without a claimed `https` redirect:
//! an organisation approval or a remembered consent answers for the person
//! only when the request's redirect URI assures the app's identity, and the
//! person is asked otherwise, starting from the remembered decision (RFC 8252
//! §8.6, §7.2; RFC 6749 §10.2).

use super::*;

/// A custom-scheme redirect of a native app (RFC 8252 §7.1).
const CUSTOM: &str = "com.example.app:/callback";

/// A loopback redirect of a native app (RFC 8252 §7.3).
const LOOPBACK: &str = "http://127.0.0.1:8400/callback";

/// Starts FerroSMART whose public app is the organisation's own, approved
/// for what a patient's launch asks, and registers `REDIRECT`, [`CUSTOM`]
/// and [`LOOPBACK`].
async fn start_first_party() -> Smart {
    Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\"]\n\
                  first_party = true",
        redirects: &[REDIRECT, CUSTOM, LOOPBACK],
        ..Over::default()
    })
    .await
}

/// Runs the request to `redirect` asking for `scope` and the login of a
/// patient, and returns the cookie and where the callback sends the browser.
pub(super) async fn login(smart: &Smart, redirect: &str, scope: &str) -> (String, Url) {
    let path = authorize_path(&[("redirect_uri", redirect), ("scope", scope)]);
    smart
        .login_through(
            &path,
            &["clinician"],
            ("synthetic-person", "Patient/synthetic-2"),
        )
        .await
}

#[tokio::test]
async fn a_first_party_public_app_with_a_claimed_https_redirect_gets_a_silent_code() {
    let smart = start_first_party().await;
    let (_, back) = login(&smart, REDIRECT, "openid fhirUser").await;
    assert!(
        back.as_str().starts_with(REDIRECT) && param(&back, "code").is_some(),
        "the claimed https redirect assures the app: {back}"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_first_party_public_app_with_a_custom_scheme_redirect_shows_the_page() {
    let smart = start_first_party().await;
    let (_, back) = login(&smart, CUSTOM, "openid fhirUser").await;
    assert_eq!("/consent", back.path(), "a custom scheme assures nothing");
    smart.stop().await;
}

#[tokio::test]
async fn a_first_party_public_app_with_a_loopback_redirect_shows_the_page() {
    let smart = start_first_party().await;
    let (_, back) = login(&smart, LOOPBACK, "openid fhirUser").await;
    assert_eq!("/consent", back.path(), "any app may listen on loopback");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_remembered_consent_of_a_custom_scheme_app_asks_again_from_the_remembered_decision() {
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\"]",
        redirects: &[CUSTOM],
        ..Over::default()
    })
    .await;
    let scope = "openid fhirUser user/Observation.rs";
    let (cookie, back) = login(&smart, CUSTOM, scope).await;
    let challenge = smart.challenged(&cookie, &back).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!(true), shown["consent"], "the person is asked");
    assert_eq!(json!(false), shown["remembered"], "nothing remembered yet");
    assert_eq!(
        json!([]),
        shown["remembered_scopes"],
        "nothing remembered yet"
    );
    let decided = json!({ "scope": "user/Observation.rs", "remember": true });
    let code = smart.accept((&cookie, &challenge), &decided).await;
    assert!(code.as_str().starts_with(CUSTOM), "the code: {code}");

    let (cookie, back) = login(&smart, CUSTOM, scope).await;
    // NOTE: RFC 8252 §8.6, a custom scheme does not prove the app's identity,
    // so the remembered consent never answers for the person.
    let challenge = smart.challenged(&cookie, &back).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(
        json!(true),
        shown["consent"],
        "the remembered consent does not answer for an unassured app"
    );
    assert_eq!(
        json!(true),
        shown["remembered"],
        "the remembered decision is preselected"
    );
    assert_eq!(
        json!(["openid", "fhirUser", "user/Observation.rs"]),
        shown["remembered_scopes"],
        "the remembered scopes are named, the kept resource scope among them"
    );
    smart.stop().await;
}
