// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A login that needs no consent is stored only for a client that is
//! first-party at that moment, and clearing the mark ends all that was
//! stored on it before (`docs/architecture.md` §13.6 item 6, §13.27). No
//! specification governs the order of the two: our own design.

use ferrosmart::clients::Registration;

use super::logout_codes::{HELD_CODES, HELD_ENDINGS, HELD_GRANTS, in_order, no_code};
use super::withdrawal::{connected, redeemed};
use super::*;

/// The scope every request of the cases asks for.
const SCOPE: &str = "openid fhirUser";

/// The patient who logs in, by the provider's `sub` and the `fhirUser`.
const PATIENT: (&str, &str) = ("synthetic-person", "Patient/synthetic-2");

/// Starts FerroSMART with the app of the cases, first party when
/// `first_party`.
async fn start(first_party: bool) -> Smart {
    Smart::serving(Over {
        ceiling: &format!("[\"openid\", \"fhirUser\"]\nfirst_party = {first_party}"),
        ..Over::default()
    })
    .await
}

/// Changes the app's first-party mark to `first_party` as an administrator
/// does.
async fn mark(smart: &Smart, first_party: bool) {
    let mut tx = smart.store.begin().await.expect("begins");
    let held = tx.lock_client("app").await.expect("read");
    let mut client = held.expect("the app").client;
    client.registration = Registration::Administered { first_party };
    if !first_party {
        tx.revoke_first_party("app").await.expect("revoked");
    }
    tx.update_client(&client).await.expect("updated");
    commit(tx).await;
}

/// Runs the patient's request to the provider and returns the cookie and the
/// callback the browser comes back at.
async fn at_the_provider(smart: &Smart) -> (String, String) {
    let (status, headers, body) = smart.get(&authorize_path(&[("scope", SCOPE)]), None).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    let upstream = location(&headers);
    let nonce = param(&upstream, "nonce").expect("a nonce");
    let (subject, fhir_user) = PATIENT;
    smart
        .provider
        .answer_as(&nonce, &["clinician"], subject, fhir_user)
        .await;
    let state = param(&upstream, "state").expect("a state");
    (
        set_cookie(&headers),
        format!("/callback?code=c&state={state}"),
    )
}

/// Comes back from the provider at `callback` and returns where the browser
/// is sent.
async fn logged_in(smart: &Smart, (cookie, callback): &(String, String)) -> Url {
    let (status, headers, body) = smart.get(callback, Some(cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    location(&headers)
}

/// Asserts that the browser with `cookie`, sent to `back`, is asked for the
/// person's consent, and that the app has no code.
async fn asked(smart: &Smart, cookie: &str, back: &Url) {
    assert_eq!("/consent", back.path(), "on to the consent step: {back}");
    no_code(smart).await;
    let challenge = smart.challenged(cookie, back).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(
        json!(true),
        shown.get("consent").cloned().unwrap_or_default(),
        "the person is asked"
    );
}

#[tokio::test]
async fn a_login_beside_the_clearing_of_the_mark_asks_the_person() {
    let smart = start(true).await;
    let request = at_the_provider(&smart).await;
    let login = async {
        let back = logged_in(&smart, &request).await;
        asked(&smart, &request.0, &back).await;
    };
    Box::pin(in_order(&smart, &HELD_ENDINGS, mark(&smart, false), login)).await;
    smart.stop().await;
}

#[tokio::test]
async fn clearing_the_mark_ends_a_code_that_is_being_stored_on_it() {
    let smart = start(true).await;
    let request = at_the_provider(&smart).await;
    let login = logged_in(&smart, &request);
    let back = Box::pin(in_order(&smart, &HELD_CODES, login, mark(&smart, false))).await;
    assert!(
        param(&back, "code").is_some(),
        "the code was stored: {back}"
    );
    no_code(&smart).await;
    let (status, body) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    assert_eq!("invalid_grant", body["error"], "{body}");
    smart.stop().await;
}

#[tokio::test]
async fn clearing_the_mark_ends_a_grant_that_is_being_stored_on_it() {
    let smart = start(true).await;
    let request = at_the_provider(&smart).await;
    let back = logged_in(&smart, &request).await;
    let redemption = redeemed(&smart, &back);
    Box::pin(in_order(
        &smart,
        &HELD_GRANTS,
        redemption,
        mark(&smart, false),
    ))
    .await;
    let live = "SELECT count(*) FROM authorization_grant WHERE revoked_at IS NULL";
    let live: i64 = sqlx::query_scalar(live)
        .fetch_one(&mut connected(&smart).await)
        .await
        .expect("counted");
    assert_eq!(0, live, "the grant has ended");
    smart.stop().await;
}

// NOTE: docs/architecture.md §13.34, the UI accepts first and the browser comes back after,
// so the mark is read when the code is stored.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_mark_cleared_before_the_browser_returns_from_the_ui_asks_the_person() {
    let smart = start(false).await;
    let request = at_the_provider(&smart).await;
    let back = logged_in(&smart, &request).await;
    let challenge = smart.challenged(&request.0, &back).await;
    mark(&smart, true).await;
    let ui = smart.token("ui", "system/interaction").await;
    let accept = route(&challenge, "/accept");
    let (status, _, decided) = smart
        .api(&accept, Some(&ui), Some(&json!({ "scope": SCOPE })))
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    mark(&smart, false).await;
    let (status, headers) = smart.back(&decided["redirect_to"], Some(&request.0)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the browser goes on");
    asked(&smart, &request.0, &location(&headers)).await;
    smart.stop().await;
}
