// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! An app that registered itself (RFC 7591): its metadata is self-asserted
//! (§5), so it carries no organisation approval, the person always sees the
//! consent page with a notice and only the links on its redirect URI's
//! host, and an error before the person signed in is a page, never a
//! redirect (RFC 9700 §4.11.2). The rows are written as the registration
//! endpoint will write them.

use sqlx::Connection as _;

use super::interaction::error_code;
use super::public_redirect::login;
use super::*;

/// The scope every request of these cases asks for.
const SCOPE: &str = "openid fhirUser user/Observation.rs";

/// Runs `statement` against the case's database.
pub(super) async fn execute(smart: &Smart, statement: &'static str) -> Result<u64, sqlx::Error> {
    let url = secrecy::ExposeSecret::expose_secret(&smart.database.url).to_owned();
    let mut connection = sqlx::PgConnection::connect(&url).await?;
    Ok(sqlx::query(statement)
        .execute(&mut connection)
        .await?
        .rows_affected())
}

/// Marks the app `app` as one that registered itself.
pub(super) async fn registers_itself(smart: &Smart) {
    let marked = execute(
        smart,
        "UPDATE client SET registered_by = 'self' WHERE client_id = 'app'",
    )
    .await
    .expect("the row is marked");
    assert_eq!(1, marked, "one row is the app");
}

/// Shows the consent step the browser with `cookie` was sent on to at
/// `back`, and returns the challenge and what the UI reads of it.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn consent_step(smart: &Smart, cookie: &str, back: &Url) -> (String, Value) {
    assert_eq!("/consent", back.path(), "on to the consent step");
    let challenge = smart.challenged(cookie, back).await;
    let shown = smart.shown(&challenge).await;
    (challenge, shown)
}

/// Accepts `user/Observation.rs` on `challenge` as the UI, remembering it
/// when `remember`, and returns where the browser goes.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn approve(smart: &Smart, (cookie, challenge): (&str, &str), remember: bool) -> Url {
    smart
        .accept(
            (cookie, challenge),
            &json!({ "scope": "user/Observation.rs", "remember": remember }),
        )
        .await
}

#[tokio::test]
async fn an_error_before_the_login_is_a_page_for_an_app_that_registered_itself() {
    let smart = Smart::serving(Over::default()).await;
    let path = authorize_path(&[("response_type", "token")]);
    let (status, headers, _) = smart.get(&path, None).await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        status,
        "an administered app is sent back"
    );
    assert_eq!(
        Some(String::from("unsupported_response_type")),
        param(&location(&headers), "error")
    );

    registers_itself(&smart).await;
    let (status, headers, _) = smart.get(&path, None).await;
    // NOTE: RFC 9700 §4.11.2, never sent back to the app: the UI's error page
    // says the request cannot be accepted.
    assert_eq!("refused", error_code(status, &headers));
    smart.stop().await;
}

#[tokio::test]
async fn a_decline_at_the_provider_is_a_page_for_an_app_that_registered_itself() {
    let smart = Smart::serving(Over::default()).await;
    registers_itself(&smart).await;
    let path = authorize_path(&[("scope", SCOPE)]);
    let (status, headers, _) = smart.get(&path, None).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "on to the provider");
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    let callback = format!(
        "/callback?error=access_denied&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, _) = smart.get(&callback, Some(&cookie)).await;
    // NOTE: RFC 9700 §4.11.2, never sent back to the app: the request is
    // forgotten, so the UI's error page.
    assert_eq!("refused", error_code(status, &headers));
    smart.stop().await;
}

#[tokio::test]
async fn an_app_that_registered_itself_always_gets_the_page_with_its_notice() {
    let smart = Smart::serving(Over::default()).await;
    let (cookie, back) = login(&smart, REDIRECT, SCOPE).await;
    let (challenge, shown) = consent_step(&smart, &cookie, &back).await;
    assert_eq!(json!("admin"), shown["client"]["registered_by"], "{shown}");
    assert_eq!(
        json!("https://cdn.example.org/app.png"),
        shown["client"]["logo_uri"],
        "{shown}"
    );
    let code = approve(&smart, (&cookie, &challenge), true).await;
    assert!(code.as_str().starts_with(REDIRECT));
    let (_, back) = login(&smart, REDIRECT, SCOPE).await;
    assert!(
        back.as_str().starts_with(REDIRECT),
        "the remembered consent answers for an administered app: {back}"
    );

    registers_itself(&smart).await;
    let (cookie, back) = login(&smart, REDIRECT, SCOPE).await;
    assert_eq!(
        "/consent",
        back.path(),
        "no remembered consent answers for it"
    );
    let (challenge, shown) = consent_step(&smart, &cookie, &back).await;
    assert_eq!(
        json!("self"),
        shown["client"]["registered_by"],
        "the notice: {shown}"
    );
    assert_eq!(
        json!(false),
        shown["remember_allowed"],
        "nothing to remember: {shown}"
    );
    for (link, uri) in [
        ("policy_uri", "https://app.example.org/privacy"),
        ("tos_uri", "https://app.example.org/terms"),
        ("client_uri", "https://app.example.org/"),
    ] {
        assert_eq!(
            json!(uri),
            shown["client"][link],
            "the links on the redirect URI's host: {shown}"
        );
    }
    assert_eq!(
        Value::Null,
        shown["client"]["logo_uri"],
        "no logo from another host: {shown}"
    );
    let code = approve(&smart, (&cookie, &challenge), false).await;
    assert!(code.as_str().starts_with(REDIRECT));
    let (_, back) = login(&smart, REDIRECT, SCOPE).await;
    assert_eq!("/consent", back.path(), "the page again");
    smart.stop().await;
}

#[tokio::test]
async fn the_row_of_an_app_that_registered_itself_is_never_first_party() {
    let smart = Smart::serving(Over::default()).await;
    registers_itself(&smart).await;
    let client = smart
        .store
        .client("app")
        .await
        .expect("reads")
        .expect("registered");
    assert_eq!(
        ferrosmart::clients::Registration::Dynamic,
        client.registration
    );
    assert!(!client.first_party());
    let marked = execute(
        &smart,
        "UPDATE client SET first_party = true WHERE client_id = 'app'",
    )
    .await;
    assert!(
        marked.is_err(),
        "the store refuses the first-party mark on it"
    );
    smart.stop().await;
}
