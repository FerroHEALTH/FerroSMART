// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A logout ends the authorization codes of the person nobody redeemed and
//! the requests they have not answered, with their online access (OpenID
//! Connect RP-Initiated Logout 1.0 §2; `docs/architecture.md` §13.6 item 7).
//! No specification governs the codes and the requests: our own design.

use super::logout::{SID, decide, with_sid};
use super::onward_resource::{code_for, redeemed};
use super::*;

/// The openEHR base the person signs in at.
const TASK: &str = "https://task.example.org/openehr/v1";
/// What the person grants.
const SCOPE: &str = "openid user/composition-*.r";
/// The person who signs out.
const LEAVES: (&str, &str) = ("synthetic-leaves", "Practitioner/synthetic-1");
/// Another person, who stays.
const STAYS: (&str, &str) = ("synthetic-stays", "Practitioner/synthetic-2");

/// Returns a code of `person` the app has not redeemed.
async fn code_of(smart: &Smart, person: (&str, &str)) -> String {
    code_for(smart, (TASK, SCOPE), &["clinician"], person).await
}

/// Asserts that the app gets no access for `code`.
async fn ended(smart: &Smart, code: &str) {
    let (status, body) = redeemed(smart, code).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    assert_eq!(Some(&json!("invalid_grant")), body.get("error"), "{body}");
}

/// Asserts that the app gets access for `code`.
async fn stands(smart: &Smart, code: &str) {
    let (status, body) = redeemed(smart, code).await;
    assert_eq!(StatusCode::OK, status, "{body}");
}

/// Logs `person` in and returns the cookie and the challenge of the consent
/// page, which waits for the answer.
async fn waiting(smart: &Smart, person: (&str, &str)) -> (String, String) {
    let path = authorize_path(&[("aud", TASK), ("scope", SCOPE), ("prompt", "consent")]);
    let (cookie, back) = smart.login_through(&path, &["clinician"], person).await;
    let challenge = smart.challenged(&cookie, &back).await;
    (cookie, challenge)
}

/// Asserts that the consent page of `challenge` takes no answer.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn unanswerable(smart: &Smart, (_, challenge): &(String, String)) {
    let ui = smart.token("ui", "system/interaction").await;
    let path = route(challenge, "/accept");
    let (status, _, body) = smart
        .api(&path, Some(&ui), Some(&json!({ "scope": SCOPE })))
        .await;
    assert_eq!(StatusCode::NOT_FOUND, status, "{body}");
}

/// Asserts that the consent page of `held` takes the answer, which gives the
/// app access.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn answerable(smart: &Smart, held: &(String, String)) {
    let back = smart
        .accept((&held.0, &held.1), &json!({ "scope": SCOPE }))
        .await;
    stands(smart, &param(&back, "code").expect("a code")).await;
}

/// Logs the person `hint` names out at FerroSMART, as they confirm it.
async fn log_out(smart: &Smart, hint: &str) {
    let (cookie, challenge) =
        interaction_logout::to_logout_with(smart, &[("id_token_hint", hint)]).await;
    let (status, _) = decide(smart, (&cookie, &challenge), true).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the logout succeeds");
}

/// Sends the provider's notice that the session [`SID`] ended.
async fn notice(smart: &Smart) {
    let issuer: String =
        url::form_urlencoded::byte_serialize(smart.provider.server.uri().as_bytes()).collect();
    let path = format!("/frontchannel-logout?iss={issuer}&sid={SID}");
    let (status, _, _) = smart.get(&path, None).await;
    assert_eq!(StatusCode::OK, status, "the logout succeeds");
}

#[tokio::test]
async fn a_logout_at_ferrosmart_ends_the_person_s_unanswered_requests() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let request = waiting(&smart, LEAVES).await;
    let other = waiting(&smart, STAYS).await;
    log_out(&smart, signed_in["id_token"].as_str().expect("an ID Token")).await;
    unanswerable(&smart, &request).await;
    answerable(&smart, &other).await;
    answerable(&smart, &waiting(&smart, LEAVES).await).await;
    smart.stop().await;
}

#[tokio::test]
async fn an_administrator_s_end_of_the_sessions_ends_the_person_s_unanswered_requests() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let subject = jwt_claims(&signed_in, "access_token")["sub"].clone();
    let request = waiting(&smart, LEAVES).await;
    let other = waiting(&smart, STAYS).await;
    let mut tx = smart.store.begin().await.expect("begins");
    tx.end_sessions(subject.as_str().expect("a sub"))
        .await
        .expect("ends");
    commit(tx).await;
    unanswerable(&smart, &request).await;
    answerable(&smart, &other).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_logout_at_the_provider_ends_the_unanswered_requests_of_its_session() {
    let smart = onward_write::platform().await;
    let request = waiting(&smart, LEAVES).await;
    with_sid(&smart).await;
    let later = waiting(&smart, LEAVES).await;
    notice(&smart).await;
    unanswerable(&smart, &request).await;
    answerable(&smart, &later).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_logout_at_ferrosmart_ends_the_person_s_codes() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let code = code_of(&smart, LEAVES).await;
    let other = code_of(&smart, STAYS).await;
    log_out(&smart, signed_in["id_token"].as_str().expect("an ID Token")).await;
    ended(&smart, &code).await;
    stands(&smart, &other).await;
    stands(&smart, &code_of(&smart, LEAVES).await).await;
    smart.stop().await;
}

#[tokio::test]
async fn an_administrator_s_end_of_the_sessions_ends_the_person_s_codes() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let subject = jwt_claims(&signed_in, "access_token")["sub"].clone();
    let code = code_of(&smart, LEAVES).await;
    let other = code_of(&smart, STAYS).await;
    let mut tx = smart.store.begin().await.expect("begins");
    tx.end_sessions(subject.as_str().expect("a sub"))
        .await
        .expect("ends");
    commit(tx).await;
    ended(&smart, &code).await;
    stands(&smart, &other).await;
    smart.stop().await;
}

// NOTE: OpenID Connect Front-Channel Logout 1.0 §2, the notice names one session, whose
// codes end with it; a later login is another session.
#[tokio::test]
async fn a_logout_at_the_provider_ends_the_codes_of_its_session() {
    let smart = onward_write::platform().await;
    let code = code_of(&smart, LEAVES).await;
    with_sid(&smart).await;
    let later = code_of(&smart, LEAVES).await;
    notice(&smart).await;
    ended(&smart, &code).await;
    stands(&smart, &later).await;
    smart.stop().await;
}
